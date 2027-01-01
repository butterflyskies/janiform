//! Run with `cargo run --example notes`. Use separate browser profiles for
//! Alice and Bob. Demo only: anybody on this computer can sign in as either.
//!
//! Start with policy.cedar and App::facts below. The policy stays put;
//! Alice changes a fact, and Bob's next Save checks that fact again.
//! For a real app replace provider.rs with your identity provider. Use
//! dedicated browser profiles if you run other Janiform apps on localhost:
//! cookies are shared between ports.

mod provider;

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::middleware::{from_fn_with_state, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use http::{header, HeaderMap, Method, StatusCode};
use janiform::{
    Action, AuditMode, Decision, Facts, IssuerId, Janiform, MemoryPolicyStore, MemorySessionStore,
    Policies, Principal, Resource, RoutesAt, SignInMode, SignInSettings, SubjectId,
    VerifiedPrincipal,
};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, MutexGuard};

const SCHEMA: &str = r#"
namespace Notes {
    entity Note = { owner: Janiform::Principal, reader: Janiform::Principal, shared: Bool };
}
action read, edit, share appliesTo {
    principal: [Janiform::Principal],
    resource: [Notes::Note],
    context: {},
};
"#;

struct Note {
    text: String,
    revision: u64,
    shared: bool,
}

struct App {
    jf: Janiform,
    issuer: IssuerId,
    note: Mutex<Note>,
}

impl App {
    // The host supplies ownership and sharing, never the request body.
    fn facts(&self, note: &Note) -> Facts {
        let person = |name| Principal {
            issuer: self.issuer.clone(),
            subject: SubjectId::new(name),
            session: None,
        };
        Facts::new()
            .attr("owner", Facts::entity_of(&person("alice")))
            .attr("reader", Facts::entity_of(&person("bob")))
            .attr("shared", note.shared)
    }

    // Keep the note locked from the check through the operation. An edit
    // and a change to sharing cannot slip past one another.
    async fn authorized(
        &self,
        who: &VerifiedPrincipal,
        action: &str,
    ) -> Result<MutexGuard<'_, Note>, StatusCode> {
        let note = self.note.lock().await;
        let checked = self
            .jf
            .check(
                who,
                &Action::new(action),
                &Resource::new("Notes::Note", "hike"),
                &self.facts(&note),
            )
            .await;
        match checked {
            Ok(c) if c.decision == Decision::Allow => Ok(note),
            Ok(_) => Err(StatusCode::FORBIDDEN),
            Err(_) => Err(StatusCode::SERVICE_UNAVAILABLE),
        }
    }
}

async fn read(
    State(app): State<Arc<App>>,
    who: VerifiedPrincipal,
) -> Result<Json<Value>, StatusCode> {
    let note = app.authorized(&who, "read").await?;
    Ok(Json(
        json!({"user": who.subject.as_str(), "text": note.text, "enabled": note.shared, "revision": note.revision}),
    ))
}

// Cookies are shared across tabs. Reject writes from a page still
// showing Bob after another tab signed in as Alice. Only the verified
// principal supplies the caller; this header can only refuse a write.
fn current_user(headers: &HeaderMap, who: &VerifiedPrincipal) -> Result<(), StatusCode> {
    if matches_once(headers, "x-notes-user", who.subject.as_str()) {
        Ok(())
    } else {
        Err(StatusCode::CONFLICT)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Edit {
    text: String,
    revision: u64,
}

async fn edit(
    State(app): State<Arc<App>>,
    who: VerifiedPrincipal,
    headers: HeaderMap,
    Json(edit): Json<Edit>,
) -> Result<StatusCode, StatusCode> {
    current_user(&headers, &who)?;
    if edit.text.len() > 4096 {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let mut note = app.authorized(&who, "edit").await?;
    // Sharing changes who can save, not the text a draft was based on.
    if note.revision != edit.revision {
        return Err(StatusCode::PRECONDITION_FAILED);
    }
    note.text = edit.text;
    note.revision += 1;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Share {
    enabled: bool,
}

async fn share(
    State(app): State<Arc<App>>,
    who: VerifiedPrincipal,
    headers: HeaderMap,
    Json(share): Json<Share>,
) -> Result<StatusCode, StatusCode> {
    current_user(&headers, &who)?;
    app.authorized(&who, "share").await?.shared = share.enabled;
    Ok(StatusCode::NO_CONTENT)
}

fn matches_once(headers: &HeaderMap, name: impl header::AsHeaderName, expected: &str) -> bool {
    let mut values = headers.get_all(name).iter();
    values.next().is_some_and(|v| v == expected) && values.next().is_none()
}

async fn local_only(State(host): State<String>, req: Request, next: Next) -> Response {
    if !matches_once(req.headers(), header::HOST, &host)
        || (req.method() == Method::POST
            && !matches_once(req.headers(), header::ORIGIN, &format!("http://{host}")))
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("same-origin"),
    );
    headers.insert(header::CONTENT_SECURITY_POLICY, header::HeaderValue::from_static(
        "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
    ));
    response
}

/// Start the demo provider and prepare the app on a free loopback port.
pub(crate) async fn app() -> Result<(TcpListener, Router, String), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let host = format!("localhost:{}", listener.local_addr()?.port());
    let origin = format!("http://{host}");
    let callback = format!("{origin}/auth/callback");
    let issuer = provider::start(&callback).await;
    let sign_in = SignInSettings {
        issuer: Some(issuer.clone()),
        client_id: Some(provider::CLIENT_ID.into()),
        client_secret: Some(provider::APP_SECRET.into()),
        redirect_url: Some(callback),
        session_ttl: Some(Duration::from_secs(3600)),
        ..Default::default()
    }
    .check(SignInMode::Login)?
    .ok_or("sign-in is off")?;
    let policies = Policies::parse(include_str!("policy.cedar"), SCHEMA)?;
    let jf = Janiform::new(
        sign_in.config,
        Arc::new(MemorySessionStore::default()),
        AuditMode::DiagnosticOnly,
    )?
    .with_policies(Arc::new(MemoryPolicyStore::new(policies)));
    let routes = jf.routes().await?;
    let layer = jf.layer();
    let app = App {
        jf,
        issuer: IssuerId::new(issuer),
        note: Mutex::new(Note {
            text: "Meet at the trailhead at 9. Bring water and a map.".into(),
            revision: 0,
            shared: false,
        }),
    };
    let router = Router::new()
        .route("/", get(|| async { Html(include_str!("index.html")) }))
        .route("/note", get(read).post(edit))
        .route("/share", post(share))
        .with_state(Arc::new(app));
    let router = match sign_in.routes_at {
        RoutesAt::Root => router.merge(routes),
        RoutesAt::Nested(path) => router.nest(&path, routes),
    };
    let router = router
        .layer(DefaultBodyLimit::max(32 * 1024))
        .layer(layer)
        .layer(from_fn_with_state(host, local_only));
    Ok((listener, router, origin))
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (listener, router, origin) = app().await?;
    println!("Demo only. Open {origin}/ in Chrome or Firefox. Sign in as Bob, then as Alice in a private window.");
    axum::serve(listener, router).await?;
    Ok(())
}
