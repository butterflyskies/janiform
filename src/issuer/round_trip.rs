//! The round trip (ADR-0013; design invariants 2 and 24, and 3 for the
//! fields increment 1 can change): every token janiform issues is accepted
//! by its own validator, through the real layer of `resource_server`, for
//! its resource, with the principal ADR-0017 names, and refused with tag
//! `audience` for every other configured resource. Random subjects,
//! clients, scopes, resources and clock values.
//!
//! The expected principal is written out from the request: a user's is
//! `{ sub, the upstream issuer }`, a client's `{ client_id, janiform's
//! issuer }`. The scope model: the first resource requires `notes:read`,
//! which `notes:read`, `notes:write` and `admin` imply and `calendar:read`
//! does not, so a token passes there exactly when its scope list holds one
//! of the first three; otherwise it is answered 403.
//!
//! Mutants this test is meant to catch (ADR-0003). NOT YET RECORDED: none
//! has been applied and seen to fail; to be confirmed by the mutant run:
//! - the principal's issuer taken from `iss` for a user token;
//! - `jf_idp` copied into the principal instead of the configured value;
//! - `jf_idp` honoured in external mode (`tests/bearer_upstream_claim.rs`);
//! - the scope check reverted to an exact match (fails on `admin`);
//! - any non-empty scope taken as satisfying (fails on `calendar:read`).

use std::sync::Arc;

use http::StatusCode;
use proptest::prelude::*;
use proptest::test_runner::TestRunner;
use serde_json::json;

use super::harness::{
    client, current_key, host, parts, sign, t0, user, Settings, ISSUER, RESOURCES, UPSTREAM,
};
use super::ring_model::TestStore;
use crate::bearer::Refusal;
use crate::clock::ManualClock;
use crate::keys::{KeyState, MemorySigningKeyStore, SigningKey};

/// The declared scopes that imply the first resource's `notes:read`,
/// written out from the declaration in `harness::scopes`.
const IMPLY_REQUIRED: [&str; 3] = ["notes:read", "notes:write", "admin"];

#[derive(Debug, Clone)]
struct Case {
    user: Option<&'static str>,
    client_id: &'static str,
    resource: usize,
    scope: Vec<&'static str>,
    /// Seconds after `t0`.
    at: u64,
}

fn case() -> impl Strategy<Value = Case> {
    (
        prop::option::of(prop::sample::select(vec![
            "user-7f3a",
            "Ünïcødé",
            "desktop-mcp",
            "a b",
        ])),
        prop::sample::select(vec!["desktop-mcp", "nightly-indexer"]),
        0..RESOURCES.len(),
        prop::sample::subsequence(
            vec!["notes:read", "notes:write", "admin", "calendar:read"],
            0..=4,
        ),
        0u64..100_000_000,
    )
        .prop_map(|(user, client_id, resource, scope, at)| Case {
            user,
            client_id,
            resource,
            scope,
            at,
        })
}

async fn run(cases: Vec<Case>) -> Result<(), TestCaseError> {
    let clock = Arc::new(ManualClock::new(t0()));
    let h = host(
        Arc::new(MemorySigningKeyStore::default()),
        clock.clone(),
        Settings::default(),
    )
    .await;
    for c in cases {
        clock.advance(std::time::Duration::from_secs(c.at % 1_000));
        let resource = RESOURCES[c.resource];
        let req = match c.user {
            Some(subject) => user(subject, c.client_id, resource, &c.scope),
            None => client(c.client_id, resource, &c.scope),
        };
        let token = h.issue(&req).await;
        let principal = match c.user {
            Some(subject) => (subject.to_string(), UPSTREAM.to_string()),
            None => (c.client_id.to_string(), ISSUER.to_string()),
        };
        // Its own resource first: a new key reaches the validators' copy
        // through the unknown-`kid` reload, which only a token whose
        // unverified claims could pass there triggers (ADR-0008). At
        // another resource its audience fails that precheck.
        let order =
            std::iter::once(c.resource).chain((0..RESOURCES.len()).filter(|i| *i != c.resource));
        for i in order {
            let got = h.send(i, &token).await;
            if i != c.resource {
                prop_assert_eq!(got, Err(StatusCode::UNAUTHORIZED), "{:?} at {}", c, i);
                prop_assert_eq!(h.refusal(i, &token).await, Some(Refusal::Audience));
            } else if i == 0 && !c.scope.iter().any(|s| IMPLY_REQUIRED.contains(s)) {
                prop_assert_eq!(got, Err(StatusCode::FORBIDDEN), "{:?}", c);
                prop_assert_eq!(h.refusal(i, &token).await, Some(Refusal::Scope));
            } else {
                prop_assert_eq!(got, Ok(principal.clone()), "{:?}", c);
            }
        }
    }
    Ok(())
}

#[test]
fn every_issued_token_opens_its_resource_and_no_other() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut runner = TestRunner::new(ProptestConfig::with_cases(128));
    let result = runner.run(&prop::collection::vec(case(), 1..6), |cases| {
        rt.block_on(run(cases))
    });
    if let Err(err) = result {
        panic!("{err}");
    }
}

/// Design invariant 3, for the fields an issued token can carry in
/// increment 1: a token that differs from an issued one in exactly one of
/// them is refused, with ADR-0010's or ADR-0017's tag. Each runs beside
/// the unchanged token, accepted.
#[tokio::test]
async fn a_token_with_one_field_off_is_refused_with_that_checks_tag() {
    let store = Arc::new(MemorySigningKeyStore::default());
    let clock = Arc::new(ManualClock::new(t0()));
    let h = host(store.clone(), clock.clone(), Settings::default()).await;
    let token = h
        .issue(&user(
            "user-7f3a",
            "desktop-mcp",
            RESOURCES[1],
            &["notes:read"],
        ))
        .await;
    assert_eq!(
        h.send(1, &token).await,
        Ok(("user-7f3a".into(), UPSTREAM.into()))
    );
    let key = current_key(&*store).await;
    let (header, claims) = parts(&token);
    // Re-signed with the published key: only the one field differs.
    let resigned = |edit: &dyn Fn(&mut serde_json::Value, &mut serde_json::Value)| {
        let (mut h, mut c) = (header.clone(), claims.clone());
        edit(&mut h, &mut c);
        sign(&h, &c, &key)
    };
    let control = resigned(&|_, _| {});
    assert_eq!(
        h.refusal(1, &control).await,
        None,
        "the re-signed control passes"
    );
    let exp = claims["exp"].as_u64().unwrap();
    let cases: Vec<(&str, String, Refusal)> = vec![
        (
            "typ",
            resigned(&|h, _| h["typ"] = json!("JWT")),
            Refusal::Type,
        ),
        (
            "alg",
            resigned(&|h, _| h["alg"] = json!("HS256")),
            Refusal::Algorithm,
        ),
        (
            "kid",
            resigned(&|h, _| h["kid"] = json!("unpublished")),
            Refusal::NoKey,
        ),
        (
            "iss",
            resigned(&|_, c| c["iss"] = json!(UPSTREAM)),
            Refusal::Issuer,
        ),
        (
            "aud",
            resigned(&|_, c| c["aud"] = json!(RESOURCES[2])),
            Refusal::Audience,
        ),
        (
            "sub",
            resigned(&|_, c| c["sub"] = json!("")),
            Refusal::Subject,
        ),
        (
            "jf_idp",
            resigned(&|_, c| c["jf_idp"] = json!("https://other-idp.test")),
            Refusal::Upstream,
        ),
        (
            "jf_idp null",
            resigned(&|_, c| c["jf_idp"] = json!(null)),
            Refusal::Upstream,
        ),
    ];
    for (field, t, tag) in &cases {
        assert_eq!(h.refusal(1, t).await, Some(*tag), "{field}");
        assert_eq!(h.send(1, t).await, Err(StatusCode::UNAUTHORIZED), "{field}");
    }
    // A signature byte, and a key that was never published under the
    // published key's id.
    let mut bad_sig = control.clone().into_bytes();
    let last = bad_sig.len() - 2;
    bad_sig[last] = if bad_sig[last] == b'A' { b'B' } else { b'A' };
    let bad_sig = String::from_utf8(bad_sig).unwrap();
    assert_eq!(h.refusal(1, &bad_sig).await, Some(Refusal::Signature));
    let foreign = SigningKey::new([0x5A; 32], t0(), KeyState::Next);
    assert_eq!(
        h.refusal(1, &sign(&header, &claims, &foreign)).await,
        Some(Refusal::Signature)
    );
    // `exp` at the host clock is dead; one second later it is not.
    clock.set(t0() + std::time::Duration::from_secs(exp - super::harness::T0));
    assert_eq!(h.refusal(1, &control).await, Some(Refusal::Expired));
    clock.set(t0() + std::time::Duration::from_secs(exp - super::harness::T0 - 1));
    assert_eq!(h.refusal(1, &control).await, None);
}

/// The identity round trip (design, increment 1; ADR-0017): a user token
/// yields exactly the principal of the cookie session it came from, its
/// upstream issuer included, and a user whose `sub` equals a client id
/// stays distinct from that client.
#[tokio::test]
async fn a_user_token_names_the_sessions_principal_and_never_a_clients() {
    let clock = Arc::new(ManualClock::new(t0()));
    let h = host(
        Arc::new(MemorySigningKeyStore::default()),
        clock,
        Settings::default(),
    )
    .await;
    let session = crate::session::SessionRecord {
        id: crate::principal::SessionId::new("s-1"),
        subject: crate::principal::SubjectId::new("desktop-mcp"),
        issuer: crate::principal::IssuerId::new(UPSTREAM),
        expires_at: t0() + std::time::Duration::from_secs(3600),
    }
    .principal();
    let as_user = h
        .issue(&user("desktop-mcp", "desktop-mcp", RESOURCES[1], &[]))
        .await;
    let as_client = h.issue(&client("desktop-mcp", RESOURCES[1], &[])).await;
    let from_user = h.servers[1]
        .validator
        .verify(&as_user, &h.clock)
        .await
        .unwrap();
    let from_client = h.servers[1]
        .validator
        .verify(&as_client, &h.clock)
        .await
        .unwrap();
    assert_eq!(from_user.subject, session.subject);
    assert_eq!(from_user.issuer, session.issuer);
    assert_eq!(from_user.session, None);
    assert_eq!(from_client.subject.as_str(), "desktop-mcp");
    assert_eq!(from_client.issuer.as_str(), ISSUER);
    assert_ne!(from_user, from_client);
}

#[tokio::test]
async fn the_metadata_and_the_key_set_are_the_documented_values() {
    let store = Arc::new(TestStore::default());
    let clock = Arc::new(ManualClock::new(t0()));
    let h = host(store.clone(), clock, Settings::default()).await;
    assert_eq!(
        h.server().metadata(),
        json!({
            "issuer": ISSUER,
            "token_endpoint": format!("{ISSUER}/token"),
            "jwks_uri": format!("{ISSUER}/jwks"),
            "response_types_supported": [],
            "grant_types_supported": ["client_credentials"],
            "token_endpoint_auth_methods_supported": ["private_key_jwt"],
            "token_endpoint_auth_signing_alg_values_supported": ["EdDSA"],
            "scopes_supported": ["admin", "calendar:read", "notes:read", "notes:write"],
            "code_challenge_methods_supported": ["S256"],
            "authorization_response_iss_parameter_supported": true,
        })
    );
    // No key until the first issuance.
    assert_eq!(
        h.server().published_keys().await.unwrap(),
        json!({ "keys": [] })
    );
    h.issue(&client("nightly-indexer", RESOURCES[1], &[])).await;
    h.jf.rotate_signing_key(false).await.unwrap();
    let set = h.server().published_keys().await.unwrap();
    let keys = set["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 2, "the Current key and the Retired one");
    for k in keys {
        let mut members: Vec<_> = k.as_object().unwrap().keys().cloned().collect();
        members.sort();
        assert_eq!(members, ["alg", "crv", "kid", "kty", "use", "x"]);
    }
}

#[tokio::test]
async fn the_protected_resource_metadata_names_janiform_and_the_advertised_scopes() {
    use axum::body::Body;
    use http::Request;
    use tower::ServiceExt;
    let clock = Arc::new(ManualClock::new(t0()));
    let h = host(
        Arc::new(MemorySigningKeyStore::default()),
        clock,
        Settings::default(),
    )
    .await;
    let rs =
        h.jf.resource_server(&crate::ProtectedResource::new(RESOURCES[1]))
            .await
            .unwrap();
    let res = rs
        .metadata()
        .oneshot(
            Request::get("/.well-known/oauth-protected-resource/files")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let doc: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        doc,
        json!({
            "resource": RESOURCES[1],
            "authorization_servers": [ISSUER],
            "bearer_methods_supported": ["header"],
            "scopes_supported": ["notes:read"],
        })
    );
}

#[tokio::test]
async fn resource_server_refuses_a_resource_or_scope_the_server_does_not_know() {
    let clock = Arc::new(ManualClock::new(t0()));
    let h = host(
        Arc::new(MemorySigningKeyStore::default()),
        clock,
        Settings::default(),
    )
    .await;
    // Another path, a prefix of a configured resource, and a configured
    // resource with more after it: each is matched whole, so each is
    // unknown.
    for resource in [
        "https://app.test/elsewhere",
        "https://app.test/mc",
        "https://app.test/mcp/more",
    ] {
        let unknown =
            h.jf.resource_server(&crate::ProtectedResource::new(resource))
                .await;
        assert!(
            matches!(
                unknown.err(),
                Some(crate::OidcError::InvalidUrl {
                    field: "resource",
                    ..
                })
            ),
            "{resource} was taken for a configured resource"
        );
    }
    let undeclared =
        h.jf.resource_server(&crate::ProtectedResource::new(RESOURCES[1]).with_scope("files:read"))
            .await;
    assert!(matches!(
        undeclared.err(),
        Some(crate::OidcError::InvalidScope { .. })
    ));
}

/// D28, point 4: for janiform's own tokens, `exp − now ≤ access token
/// lifetime + 60 s`, whatever `exp` a token carries. At the bound it is
/// accepted; one second past it, refused with tag `lifetime`, whether the
/// token was signed with a far `exp` or the host clock has stepped back
/// since it was issued.
#[tokio::test]
async fn an_own_token_whose_exp_is_beyond_the_lifetime_and_60_s_is_refused() {
    let store = Arc::new(MemorySigningKeyStore::default());
    let clock = Arc::new(ManualClock::new(t0()));
    let h = host(store.clone(), clock.clone(), Settings::default()).await;
    let ttl = Settings::default().ttl;
    let token = h.issue(&client("nightly-indexer", RESOURCES[1], &[])).await;
    let key = current_key(&*store).await;
    let (header, claims) = parts(&token);
    let with_exp = |exp: u64| {
        let mut c = claims.clone();
        c["exp"] = json!(exp);
        sign(&header, &c, &key)
    };
    let now = super::harness::T0;
    let at_bound = with_exp(now + ttl + 60);
    let past_bound = with_exp(now + ttl + 61);
    assert_eq!(h.refusal(1, &at_bound).await, None);
    assert!(h.send(1, &at_bound).await.is_ok());
    assert_eq!(h.refusal(1, &past_bound).await, Some(Refusal::Lifetime));
    assert_eq!(h.send(1, &past_bound).await, Err(StatusCode::UNAUTHORIZED));
    // An issued token, `exp − iat` the lifetime: a wall clock stepped back
    // 60 s keeps it, 61 s refuses it.
    clock.set(t0() - std::time::Duration::from_secs(60));
    assert_eq!(h.refusal(1, &token).await, None);
    clock.set(t0() - std::time::Duration::from_secs(61));
    assert_eq!(h.refusal(1, &token).await, Some(Refusal::Lifetime));
}

/// A declared scope that does not imply the required one does not satisfy
/// it: a token granting only `calendar:read` is answered 403 at the
/// resource requiring `notes:read`, beside one granting `notes:write`,
/// which implies it, accepted. A check that took any non-empty scope as
/// satisfying would pass the first.
#[tokio::test]
async fn a_declared_scope_that_does_not_imply_the_required_one_is_refused() {
    let clock = Arc::new(ManualClock::new(t0()));
    let h = host(
        Arc::new(MemorySigningKeyStore::default()),
        clock,
        Settings::default(),
    )
    .await;
    let implies = h
        .issue(&client("nightly-indexer", RESOURCES[0], &["notes:write"]))
        .await;
    assert_eq!(
        h.send(0, &implies).await,
        Ok(("nightly-indexer".into(), ISSUER.into()))
    );
    let unrelated = h
        .issue(&client("nightly-indexer", RESOURCES[0], &["calendar:read"]))
        .await;
    assert_eq!(h.send(0, &unrelated).await, Err(StatusCode::FORBIDDEN));
    assert_eq!(h.refusal(0, &unrelated).await, Some(Refusal::Scope));
}
