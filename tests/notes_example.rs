//! Drive the notes example through both loopback servers. Keep one session
//! per person and check what actually reached the note after each save.

#[path = "../examples/notes/main.rs"]
#[allow(dead_code)] // the test starts the router without running main
mod notes;

use http::{header, StatusCode};
use janiform::{LOGIN_COOKIE, SESSION_COOKIE};
use reqwest::{Client, Response};
use serde_json::{json, Value};

fn cookie(response: &Response, name: &str) -> String {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().split(';').next().unwrap())
        .find(|v| v.starts_with(&format!("{name}=")))
        .unwrap()
        .to_owned()
}

// Both pages submit forms: no-referrer can suppress the Origin needed
// for a same-origin POST. Neither page should look like a real login.
async fn demo_page(page: Response) -> String {
    assert_eq!(page.status(), StatusCode::OK);
    assert_eq!(page.headers()[header::REFERRER_POLICY], "same-origin");
    let html = page.text().await.unwrap();
    assert!(html.contains("Demo only"));
    html
}

struct Browser<'a> {
    user: &'a str,
    client: &'a Client,
    origin: &'a str,
    session: String,
}

impl<'a> Browser<'a> {
    async fn sign_in(client: &'a Client, origin: &'a str, who: &'a str) -> Self {
        let start = client
            .get(format!("{origin}/auth/login"))
            .send()
            .await
            .unwrap();
        let login = cookie(&start, LOGIN_COOKIE);
        let page = client
            .get(start.headers()[header::LOCATION].to_str().unwrap())
            .send()
            .await
            .unwrap();
        let issuer = page.url().origin().ascii_serialization();
        let html = demo_page(page).await;
        let flow = html
            .split_once("name=\"flow\" value=\"")
            .unwrap()
            .1
            .split('"')
            .next()
            .unwrap();
        let choice = client
            .post(format!("{issuer}/choose"))
            .header(header::ORIGIN, &issuer)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(format!("flow={flow}&subject={who}"))
            .send()
            .await
            .unwrap();
        assert_eq!(choice.status(), StatusCode::SEE_OTHER);
        let callback = choice.headers()[header::LOCATION].to_str().unwrap();
        assert!(callback.starts_with(&format!("{origin}/auth/callback?")));
        let done = client
            .get(callback)
            .header(header::COOKIE, login)
            .send()
            .await
            .unwrap();
        assert_eq!(done.status(), StatusCode::SEE_OTHER);
        Self {
            user: who,
            client,
            origin,
            session: cookie(&done, SESSION_COOKIE),
        }
    }

    async fn read(&self) -> Value {
        let response = self
            .client
            .get(format!("{}/note", self.origin))
            .header(header::COOKIE, &self.session)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        serde_json::from_slice(&response.bytes().await.unwrap()).unwrap()
    }

    fn request(&self, path: &str, body: Value) -> reqwest::RequestBuilder {
        self.client
            .post(format!("{}{path}", self.origin))
            .header(header::COOKIE, &self.session)
            .header(header::CONTENT_TYPE, "application/json")
            .body(body.to_string())
    }

    async fn post(&self, path: &str, body: Value, expected: StatusCode) {
        let response = self
            .request(path, body)
            .header("x-notes-user", self.user)
            .header(header::ORIGIN, self.origin)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
    }
}

#[tokio::test]
async fn bob_can_save_the_same_draft_only_while_alice_shares_edit_access() {
    use StatusCode as S;
    let (listener, router, origin) = notes::app().await.unwrap();
    let client = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .resolve("localhost", listener.local_addr().unwrap())
        .build()
        .unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let welcome = demo_page(client.get(&origin).send().await.unwrap()).await;
    assert!(welcome.contains("Chrome or Firefox"));
    let note = format!("{origin}/note");
    assert_eq!(
        client.get(&note).send().await.unwrap().status(),
        S::UNAUTHORIZED
    );
    assert_eq!(
        client
            .get(&note)
            .header(header::HOST, "other.invalid")
            .send()
            .await
            .unwrap()
            .status(),
        S::FORBIDDEN
    );

    let bob = Browser::sign_in(&client, &origin, "bob").await;
    let initial = bob.read().await;
    assert_eq!(initial["user"], "bob");
    assert_eq!(initial["enabled"], false);
    assert_eq!(
        initial["text"],
        "Meet at the trailhead at 9. Bring water and a map."
    );
    let draft = json!({"revision": initial["revision"], "text": "Let's meet at ten."});
    bob.post("/share", json!({"enabled": true}), S::FORBIDDEN)
        .await;
    bob.post("/note", draft.clone(), S::FORBIDDEN).await;
    assert_eq!(bob.read().await, initial);

    let alice = Browser::sign_in(&client, &origin, "alice").await;
    let grant = json!({"enabled": true});
    for request in [
        alice.request("/share", grant.clone()),
        alice
            .request("/share", grant.clone())
            .header(header::ORIGIN, "https://other.invalid"),
    ] {
        assert_eq!(
            request
                .header("x-notes-user", "alice")
                .send()
                .await
                .unwrap()
                .status(),
            S::FORBIDDEN
        );
    }
    assert_eq!(bob.read().await, initial);
    // Alice's cookie now accompanies an old Bob tab. Neither its save
    // nor its sharing request may use Alice's privileges.
    for (path, body) in [("/note", draft.clone()), ("/share", grant.clone())] {
        for request in [
            alice.request(path, body.clone()),
            alice.request(path, body).header("x-notes-user", "bob"),
        ] {
            let response = request
                .header(header::ORIGIN, &origin)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), S::CONFLICT);
        }
    }
    assert_eq!(bob.read().await, initial);
    alice.post("/share", grant, S::NO_CONTENT).await;
    bob.post("/share", json!({"enabled": false}), S::FORBIDDEN)
        .await;
    bob.post("/note", draft.clone(), S::NO_CONTENT).await;
    // Alice still has the original text open. Saving it must not undo Bob’s edit.
    alice
        .post(
            "/note",
            json!({"text": initial["text"], "revision": initial["revision"]}),
            S::PRECONDITION_FAILED,
        )
        .await;
    assert_eq!(
        alice.read().await,
        json!({"revision": 1, "text": draft["text"], "user": "alice", "enabled": true})
    );
    bob.post(
        "/note",
        json!({"revision": 1, "text": "x".repeat(4097)}),
        S::PAYLOAD_TOO_LARGE,
    )
    .await;
    alice
        .post("/share", json!({"enabled": false}), S::NO_CONTENT)
        .await;
    bob.post(
        "/note",
        json!({"revision": 1, "text": "Too late"}),
        S::FORBIDDEN,
    )
    .await;
    assert_eq!(
        bob.read().await,
        json!({"revision": 1, "text": draft["text"], "user": "bob", "enabled": false})
    );
}
