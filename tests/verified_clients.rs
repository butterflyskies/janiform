//! The client a handler reads from its caller, `VerifiedPrincipal::client`,
//! for a session and for another issuer's token (ADR-0017, amended).
//! Janiform's own tokens are in `src/issuer/verified_clients.rs`, and an
//! empty or missing `client_id` on another issuer's is in `tests/bearer.rs`.

mod common;

use common::bearer::{rs, RESOURCE, SERVICE, USER};
use common::policy::caller;
use janiform::{Principal, VerifiedPrincipal};
use serde_json::json;

/// The issuer and id of the caller's client, as text.
fn named(caller: &VerifiedPrincipal) -> Option<(&str, &str)> {
    caller
        .client()
        .map(|c| (c.issuer().as_str(), c.id().as_str()))
}

/// No token authenticated a session's caller, so no client did.
#[tokio::test]
async fn a_sessions_caller_names_no_client() {
    assert_eq!(caller("alice").await.client(), None);
}

/// Another issuer's token gives its `client_id`, verbatim, under that
/// issuer. `azp`, which some issuers send, is not read.
#[tokio::test]
async fn another_issuers_token_names_its_client_under_that_issuer() {
    let rs = rs().await;
    for id in ["slack-agent", " Slack-Agent ", "https://agent.test/client"] {
        let token = rs.with(|_, c| {
            c["client_id"] = json!(id);
            c["azp"] = json!("another-app");
        });
        let who = rs.caller(&token).await.expect("a valid token");
        assert_eq!(who.subject.as_str(), USER);
        assert_eq!(named(&who), Some((rs.idp.issuer.as_str(), id)));
    }
}

/// Another issuer's client acting for itself.
#[tokio::test]
async fn another_issuers_client_acting_for_itself_names_itself() {
    let rs = rs().await;
    let token = rs.with(|_, c| {
        c["sub"] = json!(SERVICE);
        c["client_id"] = json!(SERVICE);
    });
    let who = rs.caller(&token).await.expect("a valid token");
    assert_eq!(who.subject.as_str(), SERVICE);
    assert_eq!(named(&who), Some((rs.idp.issuer.as_str(), SERVICE)));
}

/// Two issuers may give the same id to different apps.
#[tokio::test]
async fn one_id_under_two_issuers_is_two_clients() {
    let (a, b) = (rs().await, rs().await);
    let mut clients = Vec::new();
    for rs in [&a, &b] {
        let token = rs.with(|_, c| {
            assert_eq!(c["aud"], json!([RESOURCE]));
            c["client_id"] = json!("slack-agent");
        });
        let who = rs.caller(&token).await.expect("a valid token");
        clients.push(who.client().expect("a token has a client").clone());
    }
    assert_eq!(clients[0].id(), clients[1].id());
    assert_ne!(clients[0].issuer(), clients[1].issuer());
    assert_ne!(clients[0], clients[1]);
}

/// The plain principal a caller turns into has no client to carry: one
/// person's tokens from two clients give the same one.
#[tokio::test]
async fn the_client_stays_off_the_principal() {
    let rs = rs().await;
    let mut callers = Vec::new();
    for id in ["slack-agent", "desktop"] {
        let token = rs.with(|_, c| c["client_id"] = json!(id));
        callers.push(rs.caller(&token).await.expect("a valid token"));
    }
    assert_ne!(callers[0], callers[1]);
    let [a, b] = [0, 1].map(|i| callers[i].clone().into_principal());
    assert_eq!(a, b);
    let Principal {
        subject: _,
        issuer: _,
        session: _,
    } = a;
}
