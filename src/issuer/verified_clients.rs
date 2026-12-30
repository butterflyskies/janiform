//! The client a verified caller carries for one of janiform's own tokens
//! (ADR-0017, amended): the token's issuer, janiform's own, with the
//! `client_id` the token names, whoever the principal is and whichever
//! upstream they signed in with.
//!
//! Sessions and another issuer's tokens are in `tests/verified_clients.rs`,
//! and a policy that decides on the client in
//! `tests/verified_client_policy.rs`.
//!
//! Mutants (ADR-0003), applied to what `Bearer::verify_with_peer` gives the
//! caller of a token, and seen to fail here:
//! - the client dropped (`None`): every test but the refusal's;
//! - `sub` in place of `client_id`: every test of a person's token;
//! - the principal's issuer in place of the token's: every test of a
//!   person's token, and by design not that of a client acting for itself,
//!   where the two are one;
//! - an empty or missing `client_id` let through as an empty id: the
//!   refusal's test, and `a_token_with_no_client_id_is_refused` in
//!   `tests/bearer.rs`.

use std::sync::Arc;

use serde_json::json;

use super::harness::{
    client, current_key, host, parts, sign, t0, user, Host, Settings, ISSUER, RESOURCES, UPSTREAM,
};
use crate::bearer::{Bearer, Refusal};
use crate::clock::ManualClock;
use crate::keys::MemorySigningKeyStore;
use crate::principal::VerifiedPrincipal;
use crate::resource::{check_resource, Challenges, ProtectedResource};

/// A resource with no required scope.
const RESOURCE: &str = RESOURCES[1];
const OTHER_UPSTREAM: &str = "https://other-idp.test";

async fn setup() -> (Host, Arc<MemorySigningKeyStore>) {
    let store = Arc::new(MemorySigningKeyStore::default());
    let h = host(
        store.clone(),
        Arc::new(ManualClock::new(t0())),
        Settings::default(),
    )
    .await;
    (h, store)
}

async fn verify(h: &Host, token: &str) -> VerifiedPrincipal {
    h.servers[1]
        .validator
        .verify(token, &h.clock)
        .await
        .unwrap()
}

/// The issuer and id of the caller's client, as text.
fn named(caller: &VerifiedPrincipal) -> Option<(&str, &str)> {
    caller
        .client()
        .map(|c| (c.issuer().as_str(), c.id().as_str()))
}

/// The principal's issuer is the person's upstream; the client's is
/// janiform, which issued the token.
#[tokio::test]
async fn a_persons_token_names_its_client_under_the_tokens_issuer() {
    let (h, _) = setup().await;
    let token = h.issue(&user("alice", "slack-agent", RESOURCE, &[])).await;
    let caller = verify(&h, &token).await;
    assert_eq!(
        (caller.subject.as_str(), caller.issuer.as_str()),
        ("alice", UPSTREAM)
    );
    assert_eq!(named(&caller), Some((ISSUER, "slack-agent")));
}

/// Each request carries its own token's client, in either order and at
/// once, and the callers differ only there.
#[tokio::test]
async fn two_clients_acting_for_one_person_are_told_apart() {
    let (h, _) = setup().await;
    let slack = h.issue(&user("alice", "slack-agent", RESOURCE, &[])).await;
    let desktop = h.issue(&user("alice", "desktop", RESOURCE, &[])).await;
    // The copy of the ring is from before the key was made, and a request
    // does not wait for another's reload (D28): bring the key in first.
    verify(&h, &slack).await;
    let (a, b) = tokio::join!(verify(&h, &slack), verify(&h, &desktop));
    assert_eq!(a.principal(), b.principal());
    assert_eq!(a.scopes(), b.scopes());
    assert_eq!(named(&a), Some((ISSUER, "slack-agent")));
    assert_eq!(named(&b), Some((ISSUER, "desktop")));
    assert_ne!(a, b);
    assert_eq!(a, verify(&h, &slack).await);
}

/// With no person, the client is the principal too.
#[tokio::test]
async fn a_client_acting_for_itself_names_itself() {
    let (h, _) = setup().await;
    let token = h.issue(&client("nightly-indexer", RESOURCE, &[])).await;
    let caller = verify(&h, &token).await;
    assert_eq!(
        (caller.subject.as_str(), caller.issuer.as_str()),
        ("nightly-indexer", ISSUER)
    );
    assert_eq!(named(&caller), Some((ISSUER, "nightly-indexer")));
}

/// One app serves people of two upstreams. It is one client, so a policy
/// that names it covers both.
#[tokio::test]
async fn people_of_two_upstreams_share_one_client() {
    let (h, store) = setup().await;
    let server = h.server();
    let checked = check_resource(RESOURCE).unwrap();
    // As `resource_server` builds it, but with a second upstream, which no
    // host can configure yet.
    let validator = Bearer::own(
        ISSUER,
        server.own_keys.clone(),
        vec![UPSTREAM.to_string(), OTHER_UPSTREAM.to_string()],
        server.scopes.clone(),
        server.max_remaining,
        &ProtectedResource::new(RESOURCE),
        Challenges::new(&checked.metadata_url, None),
    );
    let first = h.issue(&user("alice", "slack-agent", RESOURCE, &[])).await;
    let (header, mut claims) = parts(&first);
    claims["sub"] = json!("bob");
    claims["jf_idp"] = json!(OTHER_UPSTREAM);
    let second = sign(&header, &claims, &current_key(&*store).await);

    let alice = validator.verify(&first, &h.clock).await.unwrap();
    let bob = validator.verify(&second, &h.clock).await.unwrap();
    assert_eq!(alice.issuer.as_str(), UPSTREAM);
    assert_eq!(bob.issuer.as_str(), OTHER_UPSTREAM);
    assert_eq!(named(&alice), Some((ISSUER, "slack-agent")));
    assert_eq!(alice.client(), bob.client());
}

/// So a client's id is never empty, and a host can pass an empty one for a
/// session. The control is the same token with its `client_id`.
#[tokio::test]
async fn an_own_token_with_no_client_id_is_refused() {
    let (h, store) = setup().await;
    let issued = h.issue(&user("alice", "slack-agent", RESOURCE, &[])).await;
    let (header, claims) = parts(&issued);
    let key = current_key(&*store).await;
    assert_eq!(h.refusal(1, &sign(&header, &claims, &key)).await, None);
    let mut empty = claims.clone();
    empty["client_id"] = json!("");
    let mut missing = claims;
    missing.as_object_mut().unwrap().remove("client_id");
    for claims in [empty, missing] {
        assert_eq!(
            h.refusal(1, &sign(&header, &claims, &key)).await,
            Some(Refusal::ClientId),
            "{claims}"
        );
    }
}
