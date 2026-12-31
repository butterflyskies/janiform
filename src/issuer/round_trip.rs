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
//! Mutants (ADR-0003), applied and seen to fail at `68f6198`, in runner
//! job `20261031T180716Z-taliesin-janiform-57-mutants-authorize-59ab938d`
//! (`scripts/mutants-authorize.sh`, `rt-*`):
//! - the principal's issuer taken from `iss` for a user token;
//! - `jf_idp` copied into the principal instead of the configured value;
//! - `jf_idp` honoured in external mode (`tests/bearer_upstream_claim.rs`);
//! - the scope check reverted to an exact match (fails on `admin`);
//! - any non-empty scope taken as satisfying (fails on `calendar:read`).
//!
//! And of an own token's `kid` and `alg` (invariant 34), in the same script
//! (`rt-own-*`), seen to fail in runner job
//! `20261228T234415Z-taliesin-jf261-r3-mutants-6003af5f`:
//! - any `alg` accepted;
//! - `Ed25519` refused;
//! - a missing `kid` taken as the ring's first key;
//! - the ring's copy reloaded, when due, before `alg` is read.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use http::StatusCode;
use proptest::prelude::*;
use proptest::test_runner::TestRunner;
use serde_json::json;

use super::harness::{
    client, current_key, host, host_selecting, parts, sign, t0, user, Host, Settings, ISSUER,
    RESOURCES, UPSTREAM,
};
use super::ring_model::{seeded, TestStore};
use crate::bearer::Refusal;
use crate::clock::ManualClock;
use crate::keys::{KeyState, MemorySigningKeyStore, SigningAlgorithm, SigningKey};
use crate::Actor;

/// Who rotates in these tests: the host, as a job (ADR-0020 D86).
const ROTATOR: Actor = Actor::Host("key-rotation-job");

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
    // A signature byte, and a key of the same algorithm that was never
    // published, under the published key's id.
    let mut bad_sig = control.clone().into_bytes();
    let last = bad_sig.len() - 2;
    bad_sig[last] = if bad_sig[last] == b'A' { b'B' } else { b'A' };
    let bad_sig = String::from_utf8(bad_sig).unwrap();
    assert_eq!(h.refusal(1, &bad_sig).await, Some(Refusal::Signature));
    let foreign = SigningKey::with_algorithm(key.algorithm(), [0x5A; 32], t0(), KeyState::Next);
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

/// Whether `/revoke` would take `token` as one of `desktop-mcp`'s own.
pub(super) async fn revocable(h: &Host, token: &str) -> bool {
    let s = h.server();
    crate::bearer::own_token_of(
        &s.own_keys,
        ISSUER,
        s.max_remaining,
        "desktop-mcp",
        token,
        &h.clock,
    )
    .await
    .is_some()
}

/// The `alg` names a token signed by an Ed25519 key of janiform's may have,
/// written out.
const OWN_ALGS: [&str; 2] = ["EdDSA", "Ed25519"];

/// The `alg` names that only janiform's keys of other algorithms accept,
/// written out.
const OTHER_KEYS_ALGS: [&str; 3] = ["ML-DSA-65", "ML-DSA-87", "RS256"];

/// The `kid` a token is re-signed with.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Kid {
    Own,
    Missing,
    Unknown,
}

/// An issued token's parts, its Ed25519 signing key, and the host that
/// issued it.
struct Issued {
    h: Host,
    clock: Arc<ManualClock>,
    store: Arc<TestStore>,
    header: serde_json::Value,
    claims: serde_json::Value,
    key: SigningKey,
}

impl Issued {
    async fn new() -> Self {
        let store = Arc::new(TestStore::default());
        let clock = Arc::new(ManualClock::new(t0()));
        let ed25519 = Some(SigningAlgorithm::Ed25519);
        let h = host_selecting(ed25519, store.clone(), clock.clone(), Settings::default()).await;
        let token = h
            .issue(&user("user-7f3a", "desktop-mcp", RESOURCES[1], &[]))
            .await;
        // The validator's copy takes the new key in now, so that its age
        // counts from here.
        assert_eq!(h.refusal(1, &token).await, None);
        let key = current_key(&*store).await;
        let (header, claims) = parts(&token);
        Self {
            h,
            clock,
            store,
            header,
            claims,
            key,
        }
    }

    /// The token re-signed by its own key under another `kid` and `alg`.
    fn resigned(&self, kid: Kid, alg: &serde_json::Value) -> String {
        let mut header = self.header.clone();
        header["alg"] = alg.clone();
        match kid {
            Kid::Own => {}
            Kid::Missing => {
                header.as_object_mut().unwrap().remove("kid");
            }
            Kid::Unknown => header["kid"] = json!("unpublished"),
        }
        sign(&header, &self.claims, &self.key)
    }

    fn loads(&self) -> usize {
        self.store.loads.load(Ordering::SeqCst)
    }
}

fn header_alg() -> impl Strategy<Value = serde_json::Value> {
    prop_oneof![
        4 => prop::sample::select(vec![
            "EdDSA", "Ed25519", "ML-DSA-65", "ML-DSA-87", "RS256", "ES256", "HS256", "none",
            "eddsa", "",
        ])
        .prop_map(|alg| json!(alg)),
        1 => "[A-Za-z0-9-]{1,10}".prop_map(|alg| json!(alg)),
        1 => prop::sample::select(vec![json!(null), json!(7), json!(["EdDSA"])]),
    ]
}

/// The key decides the algorithm, never the token (RFC 8725, section 3.1).
/// The model: a token with a good signature by the Current key passes
/// exactly when its `alg` is in [`OWN_ALGS`] and its `kid` is that key's,
/// and `/revoke` recognizes exactly the tokens that pass. An `alg` that no
/// key of janiform's accepts is refused before the `kid` is looked at, and
/// one that only another algorithm's key accepts, after it. With one key in
/// the ring a missing `kid` leaves no doubt which key signed, and is
/// refused all the same.
#[test]
fn an_own_token_passes_exactly_when_its_kid_and_alg_fit_its_key() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let kid = prop::sample::select(vec![Kid::Own, Kid::Missing, Kid::Unknown]);
    let mut runner = TestRunner::new(ProptestConfig::with_cases(128));
    let result = runner.run(&prop::collection::vec((kid, header_alg()), 1..8), |cases| {
        rt.block_on(async {
            let t = Issued::new().await;
            for (kid, alg) in cases {
                let own = alg.as_str().is_some_and(|a| OWN_ALGS.contains(&a));
                let others = alg.as_str().is_some_and(|a| OTHER_KEYS_ALGS.contains(&a));
                let expected = if !own && !others {
                    Some(Refusal::Algorithm)
                } else if kid != Kid::Own {
                    Some(Refusal::NoKey)
                } else if others {
                    Some(Refusal::Algorithm)
                } else {
                    None
                };
                let token = t.resigned(kid, &alg);
                let got = t.h.refusal(1, &token).await;
                prop_assert_eq!(got, expected, "{:?}, alg {}", kid, alg);
                prop_assert_eq!(
                    revocable(&t.h, &token).await,
                    expected.is_none(),
                    "/revoke: {:?}, alg {}",
                    kid,
                    alg
                );
            }
            Ok(())
        })
    });
    if let Err(err) = result {
        panic!("{err}");
    }
}

/// A token whose `alg` no key of janiform's accepts never reads the key
/// store: not for its unknown `kid`, and not when the copy's own reload is
/// due, from half the deadline on (150 s here). The unchanged token, sent
/// after it, shows whether that reload was due. Each way in has a host of
/// its own, since a reload by one would make the other's not yet due.
#[tokio::test]
async fn an_own_token_with_an_alg_no_key_accepts_never_reads_the_key_store() {
    for by_revoke in [false, true] {
        for kid in [Kid::Own, Kid::Unknown] {
            for age in [149, 150] {
                let t = Issued::new().await;
                t.clock.advance(std::time::Duration::from_secs(age));
                let loads = t.loads();
                let what = format!("by /revoke: {by_revoke}, {kid:?}, {age} s");
                for alg in [json!("HS256"), json!("ES256"), json!("other"), json!(null)] {
                    let token = t.resigned(kid, &alg);
                    if by_revoke {
                        assert!(!revocable(&t.h, &token).await, "{what}, alg {alg}");
                    } else {
                        let got = t.h.refusal(1, &token).await;
                        assert_eq!(got, Some(Refusal::Algorithm), "{what}, alg {alg}");
                    }
                    assert_eq!(t.loads(), loads, "{what}, alg {alg}");
                }
                let control = t.resigned(Kid::Own, &json!("EdDSA"));
                if by_revoke {
                    assert!(revocable(&t.h, &control).await, "{what}");
                } else {
                    assert_eq!(t.h.refusal(1, &control).await, None, "{what}");
                }
                assert_eq!(t.loads(), loads + usize::from(age >= 150), "{what}");
            }
        }
    }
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
    let id = crate::principal::SessionId::new("s-1");
    let session = crate::session::SessionRecord {
        digest: crate::session::SessionDigest::of(&id),
        subject: crate::principal::SubjectId::new("desktop-mcp"),
        issuer: crate::principal::IssuerId::new(UPSTREAM),
        expires_at: t0() + std::time::Duration::from_secs(3600),
        auth_time: None,
    }
    .principal(&id);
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

/// The signer hands `/jwks` the ring it only read, not just the rings it
/// writes (#45): another instance's first key reaches this instance's
/// published key set at its next issuance, with the clock unmoved, so not
/// by a refresh. A writes the first key; B, sharing the store, had already
/// published the empty ring, and issues without writing.
#[tokio::test]
async fn the_signers_read_publishes_another_instances_first_key() {
    use crate::keys::SigningKeyStore as _;
    let store = Arc::new(TestStore::default());
    let clock = Arc::new(ManualClock::new(t0()));
    let a = host(store.clone(), clock.clone(), Settings::default()).await;
    let b = host(store.clone(), clock, Settings::default()).await;
    assert_eq!(b.published_keys().await, json!({ "keys": [] }));
    a.issue(&client("nightly-indexer", RESOURCES[1], &[])).await;
    let written = store.inner.load().await.unwrap();
    assert_eq!(written.generation(), 1, "A wrote the first key");
    b.issue(&client("nightly-indexer", RESOURCES[1], &[])).await;
    assert_eq!(
        store.inner.load().await.unwrap().generation(),
        1,
        "B only read"
    );
    assert_eq!(b.published_keys().await, written.published());
}

/// A host rotation that finds another rotation already moved off its key
/// hands `/jwks` the ring that rotation wrote (#45). The other rotation is
/// written inside the host rotation's first read, so its compare-and-set
/// conflicts, and the ring it then reads no longer has the key Current.
#[tokio::test]
async fn a_host_rotation_already_moved_off_publishes_the_ring_that_moved() {
    use crate::keys::SigningKeyStore as _;
    let store = Arc::new(TestStore::default());
    let clock = Arc::new(ManualClock::new(t0()));
    let h = host(store.clone(), clock, Settings::default()).await;
    h.issue(&client("nightly-indexer", RESOURCES[1], &[])).await;
    let first = store.inner.load().await.unwrap();
    assert_eq!(h.published_keys().await, first.published());
    let from = first.current().unwrap().kid().to_string();
    let r = h.server().rotation();
    let moved = crate::keys::rotate_away(&first, &from, t0(), &r, seeded([7; 32]))
        .unwrap()
        .unwrap();
    let written = moved.clone();
    *store.after_load.lock().unwrap() = Some(Box::new(move |inner| inner.set(written)));
    let _ = h.jf.rotate_signing_key(&ROTATOR, false).await.unwrap();
    assert_eq!(
        store.inner.load().await.unwrap().generation(),
        moved.generation()
    );
    assert_ne!(moved.published(), first.published());
    assert_eq!(h.published_keys().await, moved.published());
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
            "authorization_endpoint": format!("{ISSUER}/authorize"),
            "token_endpoint": format!("{ISSUER}/token"),
            "revocation_endpoint": format!("{ISSUER}/revoke"),
            "jwks_uri": format!("{ISSUER}/jwks"),
            "response_types_supported": ["code"],
            "response_modes_supported": ["query"],
            "grant_types_supported": [
                "authorization_code",
                "client_credentials",
                "refresh_token",
            ],
            "token_endpoint_auth_methods_supported": ["private_key_jwt", "none"],
            "token_endpoint_auth_signing_alg_values_supported": ["EdDSA"],
            "revocation_endpoint_auth_methods_supported": ["private_key_jwt", "none"],
            "revocation_endpoint_auth_signing_alg_values_supported": ["EdDSA"],
            "scopes_supported": ["admin", "calendar:read", "notes:read", "notes:write"],
            "code_challenge_methods_supported": ["S256"],
            "authorization_response_iss_parameter_supported": true,
        })
    );
    // No key until the first issuance.
    assert_eq!(h.published_keys().await, json!({ "keys": [] }));
    h.issue(&client("nightly-indexer", RESOURCES[1], &[])).await;
    let _ = h.jf.rotate_signing_key(&ROTATOR, false).await.unwrap();
    // The clock has not moved, so the snapshot is not due a refresh: the
    // first key and the rotation reach it because the signer and the
    // host's rotation hand it the rings they wrote.
    let set = h.published_keys().await;
    let keys = set["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 2, "the Current key and the Retired one");
    for k in keys {
        let mut members: Vec<_> = k.as_object().unwrap().keys().cloned().collect();
        members.sort();
        assert_eq!(members, ["alg", "kid", "kty", "pub", "use"]);
    }
}

/// RFC 8414, section 3.2: a claim with zero elements is left out, so a host
/// that declares no scope publishes no `scopes_supported`, not `[]`. One
/// declared scope brings it back.
#[test]
fn the_metadata_leaves_out_scopes_supported_when_no_scope_is_declared() {
    let metadata = |declared: Vec<crate::Scope>| {
        crate::Janiform::new(
            crate::Config {
                provider: crate::ProviderConfig::new(
                    UPSTREAM,
                    "app",
                    "https://app.test/auth/callback",
                ),
                session_ttl: std::time::Duration::from_secs(3600),
            },
            Arc::new(crate::MemorySessionStore::default()),
            crate::AuditMode::DiagnosticOnly,
        )
        .unwrap()
        .with_authorization_server(
            crate::AuthorizationServerConfig::new(ISSUER, RESOURCES),
            crate::Scopes::new(declared, crate::DefaultScopes::None).unwrap(),
            crate::clients::Clients::default(),
            Arc::new(crate::grants::MemoryGrantStore::default()),
            Arc::new(MemorySigningKeyStore::default()),
        )
        .unwrap()
        .authorization_server
        .as_deref()
        .unwrap()
        .metadata()
    };
    let none = metadata(vec![]);
    assert!(none.get("scopes_supported").is_none(), "{none}");
    let one = metadata(vec![crate::Scope::new("notes:read", "Read your notes")]);
    assert_eq!(one["scopes_supported"], json!(["notes:read"]));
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
