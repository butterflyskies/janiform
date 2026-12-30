//! What a provider sends about a person never reaches janiform's logs, even
//! when janiform cannot read it (#293). Each test makes the provider's token
//! endpoint fail one sign-in, and captures every event of every target.

mod common;

use common::fake_idp::{By, FakeIdp, APP_SECRET, CLIENT_ID, REDIRECT_URL, SUBJECT};
use common::sentinel::Event;
use common::trace::{install_all, CollectAll};
use common::{app_with, Browser};
use http::StatusCode;
use janiform::ProviderConfig;
use serde_json::{json, Value};

/// An invented value of a claim.
const PERSONAL: &str = "1 Test Street";
const EMAIL: &str = "alice@example.test";

/// Signs in once, with the token endpoint as `prepare` leaves it, and gives
/// the callback's status and every event captured from there on.
async fn sign_in(prepare: impl FnOnce(FakeIdp) -> Option<FakeIdp>) -> (StatusCode, Vec<Event>) {
    let idp = FakeIdp::start().await;
    let provider =
        ProviderConfig::new(&idp.issuer, CLIENT_ID, REDIRECT_URL).with_secret(APP_SECRET);
    let app = app_with(provider).await;
    let mut b = Browser::default();
    let authorize = b.start_login(&app).await;
    let callback = idp.sign_in(&authorize).await;
    let _idp = prepare(idp);
    let all = CollectAll::default();
    let _guard = install_all(&all);
    let status = b.get(&app, &callback).await.status();
    let events = all.0.lock().unwrap().clone();
    (status, events)
}

/// The `error` field of the one event whose message is `message`.
fn error_of(events: &[Event], message: &str) -> String {
    let hits: Vec<&Event> = events
        .iter()
        .filter(|e| e.get("message").is_some_and(|m| m == message))
        .collect();
    assert_eq!(hits.len(), 1, "{message}: {events:#?}");
    hits[0]["error"].clone()
}

fn assert_absent(events: &[Event], value: &str) {
    for e in events {
        for (name, text) in e {
            assert!(!text.contains(value), "{value} is in `{name}` of {e:?}");
        }
    }
}

const JSON: &str = "application/json";

/// A token answer whose ID token is right but for its nonce, with `header`
/// and `claims` set over its own, signed `by`.
fn answer(idp: &FakeIdp, header: &Value, claims: &Value, by: By) -> String {
    let mut h = json!({ "alg": "EdDSA", "kid": idp.signer_kid() });
    let mut c = json!({
        "iss": idp.issuer,
        "aud": [CLIENT_ID],
        "sub": SUBJECT,
        "iat": 1_700_000_000,
        "exp": 4_000_000_000_u64,
    });
    for (into, from) in [(&mut h, header), (&mut c, claims)] {
        for (name, value) in from.as_object().unwrap() {
            into[name] = value.clone();
        }
    }
    json!({
        "access_token": "fake-access-token",
        "token_type": "Bearer",
        "id_token": idp.mint(&h, &c, by),
    })
    .to_string()
}

#[tokio::test]
async fn a_claim_of_the_wrong_type_is_logged_without_its_value() {
    for (claims, text) in [
        (json!({ "address": PERSONAL }), PERSONAL),
        (json!({ "email_verified": EMAIL }), EMAIL),
        (json!({ "nickname": 5_550_123 }), "5550123"),
    ] {
        let (status, events) = sign_in(|idp| {
            let body = answer(&idp, &json!({}), &claims, By::Signer);
            idp.answer_token_with(StatusCode::OK, JSON, body);
            Some(idp)
        })
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{claims}");
        assert_absent(&events, text);
        let error = error_of(&events, "token exchange failed");
        assert!(
            error.starts_with("the provider's token answer does not parse: Data error"),
            "{error}"
        );
    }
}

/// janiform reads an answer's `Content-Type` before its body, and says no
/// more than that it was wrong.
#[tokio::test]
async fn an_answer_that_is_not_json_is_logged_without_its_content_type() {
    let (status, events) = sign_in(|idp| {
        let body = "sorry".to_string();
        idp.answer_token_with(StatusCode::OK, "text/plain; note=alice@example.test", body);
        Some(idp)
    })
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_absent(&events, EMAIL);
    assert_eq!(
        error_of(&events, "token exchange failed"),
        "the provider's token answer is empty or not JSON"
    );
}

/// The operator can still tell an answer janiform cannot read from no answer
/// at all.
#[tokio::test]
async fn a_provider_that_is_gone_is_logged_as_a_failed_request() {
    let (status, events) = sign_in(|idp| {
        drop(idp);
        None
    })
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    let error = error_of(&events, "token exchange failed");
    assert!(error.starts_with("Request failed: "), "{error}");
}

/// A provider's `error_description` is free text and may name the person. So
/// may its `error`, unless RFC 6749 defines the code.
#[tokio::test]
async fn a_refused_code_is_logged_by_a_known_error_code_alone() {
    for (code, logged) in [("invalid_grant", "invalid_grant"), (EMAIL, "other")] {
        let (status, events) = sign_in(|idp| {
            let body = json!({
                "error": code,
                "error_description": format!("{EMAIL} is not assigned to this application"),
            });
            idp.answer_token_with(StatusCode::BAD_REQUEST, JSON, body.to_string());
            Some(idp)
        })
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{code}");
        assert_absent(&events, EMAIL);
        assert_eq!(error_of(&events, "token endpoint refused the code"), logged);
    }
}

/// An ID token janiform refuses is logged by the check it failed. What the
/// token says of its issuer, audience and type is anyone's text until its
/// signature is checked.
#[tokio::test]
async fn a_refused_id_token_is_logged_by_the_check_it_failed_alone() {
    let none = json!({});
    for (header, claims, by, logged) in [
        (
            &none,
            json!({ "iss": format!("https://{EMAIL}") }),
            By::Signer,
            "issuer",
        ),
        (&none, json!({ "aud": [EMAIL] }), By::Signer, "audience"),
        (
            &json!({ "typ": EMAIL }),
            json!({}),
            By::Signer,
            "unsupported",
        ),
        (&none, json!({ "nonce": EMAIL }), By::Signer, "nonce"),
        (
            &none,
            json!({ "exp": 1_700_000_001 }),
            By::Signer,
            "expired",
        ),
        (&none, json!({}), By::Foreign, "signature"),
        // Named apart, so an operator looks at the provider's algorithm and
        // not at its keys.
        (
            &json!({ "alg": "HS256" }),
            json!({}),
            By::Signer,
            "algorithm",
        ),
        (&json!({ "kid": EMAIL }), json!({}), By::Signer, "no_key"),
    ] {
        let (status, events) = sign_in(|idp| {
            let body = answer(&idp, header, &claims, by);
            idp.answer_token_with(StatusCode::OK, JSON, body);
            Some(idp)
        })
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{logged}");
        assert_absent(&events, EMAIL);
        assert_eq!(error_of(&events, "ID token rejected"), logged);
    }
}
