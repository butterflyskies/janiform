//! Model-based test of issuance (ADR-0013, ADR-0017; design invariants 1,
//! 5 and the issuing half of 24): claims in, token out. Random requests
//! vary the holder (a user, with a configured upstream or not, or a
//! client), the subject (empty, ASCII, non-ASCII, equal to a client id),
//! the client id, the resource (configured, near misses), the scopes
//! (declared or not), the grant id and generation, and the host clock, to
//! the nanosecond. A model written from the design's Access tokens table
//! decides whether a token is issued and, when it is, writes out its exact
//! header and claims; the test decodes the token itself and compares.
//! Every token is also checked by the independent oracle (`oracle.rs`): it
//! parses the token itself, verifies its signature with `ring`'s Ed25519
//! against the published key set, and applies RFC 9068's rules as written
//! there. A copy
//! with one signature byte changed must fail the oracle, so the oracle is
//! seen to refuse.
//!
//! The model reads only the request and the clock it generated, never
//! janiform's functions; the one thing it takes from the store is the key
//! id of the Current key, read from the stored ring's keys.
//!
//! Mutants this test is meant to catch (ADR-0003). NOT YET RECORDED: none
//! has been applied and seen to fail; to be confirmed by the mutant run:
//! - `jf_idp` left off a user token, or put on a client token (D1);
//! - an unconfigured upstream accepted into `jf_idp`;
//! - `aud` written as a list;
//! - `exp` as `iat` plus the lifetime plus one second, or `iat` rounded up;
//! - the scope names expanded or reordered;
//! - an undeclared scope or an unconfigured resource issued.
//! - a refusal reported as another kind (the model names the kind it
//!   expects, in the order issuance checks).

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use base64::Engine as _;
use proptest::prelude::*;
use proptest::test_runner::TestRunner;
use serde_json::{json, Map, Value};

use super::oracle;
use super::ring_model::{seeded, server_selecting, TestStore};
use super::{Holder, IssueError, TokenRequest};
use crate::bearer::{Bearer, Refusal};
use crate::clock::{Clock, ManualClock};
use crate::keys::{KeyState, SigningAlgorithm, SigningKey, SigningKeyStore};
use crate::resource::{check_resource, Challenges, ProtectedResource};

const ISSUER: &str = "https://app.test/oauth";
const RESOURCE: &str = "https://app.test/mcp";
const UPSTREAM: &str = "https://idp.test";
/// The access token lifetime `server` configures.
const TTL: u64 = 60;

/// Seconds since the epoch of the pinned start time.
const T0: u64 = 2_000_000_000;

/// An instance that signs with Ed25519, which the oracle verifies with
/// `ring`.
fn server(store: Arc<TestStore>) -> super::AuthorizationServer {
    server_selecting(Some(SigningAlgorithm::Ed25519), store)
}

#[derive(Debug, Clone)]
struct Case {
    holder: Holder,
    client_id: String,
    resource: String,
    scope: Vec<String>,
    generation: u64,
    /// Nanoseconds after `T0`.
    at: u64,
}

fn subject() -> impl Strategy<Value = String> {
    prop::sample::select(vec![
        "",
        "u",
        "user-7f3a",
        "Ünïcødé",
        "desktop-mcp",
        "a b",
        "\"q\"",
    ])
    .prop_map(String::from)
}

fn holder() -> impl Strategy<Value = Holder> {
    prop_oneof![
        3 => (
            subject(),
            prop::sample::select(vec![UPSTREAM, UPSTREAM, "https://idp.test/", "https://other-idp.test", ISSUER]),
            prop::sample::select(vec!["g-1", "AAAAAAAAAAAAAAAAAAAAAA", ""]),
        )
            .prop_map(|(subject, upstream, grant)| Holder::User {
                subject,
                upstream: upstream.into(),
                grant: grant.into(),
            }),
        1 => Just(Holder::Client { expires_by: None }),
    ]
}

fn case() -> impl Strategy<Value = Case> {
    (
        holder(),
        prop::sample::select(vec!["desktop-mcp", "nightly-indexer", "", "user-7f3a"]),
        prop::sample::select(vec![
            RESOURCE,
            RESOURCE,
            "https://app.test/mcp/",
            "https://app.test/MCP",
            "https://app.test/other",
        ]),
        prop::collection::vec(
            prop::sample::select(vec!["notes:read", "notes:write", "admin", "undeclared"]),
            0..4,
        ),
        any::<u64>(),
        0u64..1_000_000_000_000_000,
    )
        .prop_map(
            |(holder, client_id, resource, scope, generation, at)| Case {
                holder,
                client_id: client_id.into(),
                resource: resource.into(),
                scope: scope.into_iter().map(String::from).collect(),
                generation,
                at,
            },
        )
}

/// Why the model expects no token: the first rule the request breaks, in
/// the order issuance checks them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refused {
    UnknownResource,
    UndeclaredScope,
    UnknownUpstream,
    EmptyIdentifier,
}

/// The kind of an issuance error, or `None` for one the model never
/// expects (a key store or clock failure).
fn kind(e: &IssueError) -> Option<Refused> {
    match e {
        IssueError::UnknownResource => Some(Refused::UnknownResource),
        IssueError::UndeclaredScope => Some(Refused::UndeclaredScope),
        IssueError::UnknownUpstream => Some(Refused::UnknownUpstream),
        IssueError::EmptyIdentifier => Some(Refused::EmptyIdentifier),
        IssueError::Keys(_) | IssueError::Clock | IssueError::Expired => None,
    }
}

/// What the model expects: a refusal of one kind, or exactly these claims
/// (with `jti` left out: it is random, and checked for its form).
fn expected(c: &Case) -> Result<Map<String, Value>, Refused> {
    if c.resource != RESOURCE {
        return Err(Refused::UnknownResource);
    }
    let declared = ["notes:read", "notes:write", "admin"];
    if c.scope.iter().any(|s| !declared.contains(&s.as_str())) {
        return Err(Refused::UndeclaredScope);
    }
    if c.client_id.is_empty() {
        return Err(Refused::EmptyIdentifier);
    }
    let iat = T0 + c.at / 1_000_000_000;
    let mut claims = json!({
        "iss": ISSUER,
        "aud": RESOURCE,
        "client_id": c.client_id,
        "scope": c.scope.join(" "),
        "iat": iat,
        "exp": iat + TTL,
        "jf_gen": c.generation,
    });
    match &c.holder {
        Holder::User {
            subject,
            upstream,
            grant,
        } => {
            if upstream != UPSTREAM {
                return Err(Refused::UnknownUpstream);
            }
            if subject.is_empty() || grant.is_empty() {
                return Err(Refused::EmptyIdentifier);
            }
            claims["sub"] = json!(subject);
            claims["jf_idp"] = json!(UPSTREAM);
            claims["jf_grant"] = json!(grant);
        }
        Holder::Client { .. } => claims["sub"] = json!(c.client_id),
    }
    match claims {
        Value::Object(m) => Ok(m),
        _ => unreachable!(),
    }
}

fn request(c: &Case) -> TokenRequest {
    TokenRequest {
        holder: c.holder.clone(),
        client_id: c.client_id.clone(),
        resource: c.resource.clone(),
        scope: c.scope.clone(),
        generation: c.generation,
    }
}

/// A segment of a compact JWS, decoded by the test itself.
fn segment(token: &str, i: usize) -> Value {
    let part = token.split('.').nth(i).unwrap();
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(part)
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

/// `token` with its first signature byte changed.
fn tampered(token: &str) -> String {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let (input, sig) = token.rsplit_once('.').unwrap();
    let mut sig = b64.decode(sig).unwrap();
    sig[0] ^= 0x01;
    format!("{input}.{}", b64.encode(sig))
}

async fn run(cases: Vec<Case>) -> Result<(), TestCaseError> {
    let store = Arc::new(TestStore::default());
    let clock = Arc::new(ManualClock::new(SystemTime::UNIX_EPOCH));
    let dyn_clock: Arc<dyn Clock> = clock.clone();
    let s = server(store.clone());
    let mut jtis = HashSet::new();
    for c in cases {
        clock.set(SystemTime::UNIX_EPOCH + Duration::from_secs(T0) + Duration::from_nanos(c.at));
        let want = expected(&c);
        let got = s.issue(&request(&c), &dyn_clock, dyn_clock.now()).await;
        let token = match (got, want) {
            (Err(e), Err(refused)) => {
                prop_assert_eq!(kind(&e), Some(refused), "{:?}: {:?}", c, e);
                continue;
            }
            (Ok(t), Ok(w)) => (t.token, w),
            (got, want) => {
                return Err(TestCaseError::fail(format!(
                    "{c:?}: got {got:?}, want {want:?}"
                )))
            }
        };
        let (token, mut want) = token;
        prop_assert_eq!(token.split('.').count(), 3);
        let ring = store.inner.load().await.unwrap();
        let current: Vec<_> = ring
            .keys()
            .iter()
            .filter(|k| matches!(k.state(), KeyState::Current { .. }))
            .map(|k| k.kid().to_string())
            .collect();
        prop_assert_eq!(current.len(), 1);
        prop_assert_eq!(
            segment(&token, 0),
            json!({ "alg": "EdDSA", "typ": "at+jwt", "kid": current[0] })
        );
        let mut claims = match segment(&token, 1) {
            Value::Object(m) => m,
            other => return Err(TestCaseError::fail(format!("claims {other}"))),
        };
        let jti = claims
            .remove("jti")
            .and_then(|j| j.as_str().map(String::from));
        prop_assert!(jti.is_some(), "no jti");
        let jti = jti.unwrap();
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&jti);
        prop_assert_eq!(raw.map(|r| r.len()).ok(), Some(16), "jti {}", jti);
        prop_assert!(jtis.insert(jti), "a jti issued twice");
        want.remove("jti");
        prop_assert_eq!(claims, want);

        let published = ring.published();
        let checked = oracle::verify(&token, &published, ISSUER, &current[0]);
        prop_assert!(checked.is_ok(), "oracle refused: {:?}", checked);
        prop_assert!(
            oracle::verify(&tampered(&token), &published, ISSUER, &current[0]).is_err(),
            "oracle accepted a changed signature"
        );
    }
    Ok(())
}

#[test]
fn issued_tokens_match_the_model_and_pass_the_oracle() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut runner = TestRunner::new(ProptestConfig::with_cases(512));
    let result = runner.run(&prop::collection::vec(case(), 1..6), |cases| {
        rt.block_on(run(cases))
    });
    if let Err(err) = result {
        panic!("{err}");
    }
}

/// A host clock that reads before 1970 gives no `iat`, so issuance is
/// refused as `Clock` rather than signing a token with a wrapped time.
#[tokio::test]
async fn a_host_clock_before_the_epoch_refuses_issuance_as_a_clock_error() {
    let store = Arc::new(TestStore::default());
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(
        SystemTime::UNIX_EPOCH - Duration::from_secs(1),
    ));
    let s = server(store);
    let req = TokenRequest {
        holder: Holder::Client { expires_by: None },
        client_id: "nightly-indexer".into(),
        resource: RESOURCE.into(),
        scope: vec![],
        generation: 0,
    };
    let got = s.issue(&req, &clock, clock.now()).await;
    assert!(matches!(got, Err(IssueError::Clock)), "{got:?}");
}

#[tokio::test]
async fn the_oracle_refuses_a_token_signed_by_an_unpublished_key_or_for_another_issuer() {
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(
        SystemTime::UNIX_EPOCH + Duration::from_secs(T0),
    ));
    let req = TokenRequest {
        holder: Holder::Client { expires_by: None },
        client_id: "nightly-indexer".into(),
        resource: RESOURCE.into(),
        scope: vec![],
        generation: 0,
    };
    for (algorithm, public) in [
        (SigningAlgorithm::Ed25519, "x"),
        (SigningAlgorithm::MlDsa65, "pub"),
        (SigningAlgorithm::MlDsa87, "pub"),
        (SigningAlgorithm::Rs256, "n"),
    ] {
        let store = Arc::new(TestStore::default());
        let s = server_selecting(Some(algorithm), store.clone());
        let token = s.issue(&req, &clock, clock.now()).await.unwrap().token;
        let ring = store.inner.load().await.unwrap();
        let kid = ring.current().unwrap().kid().to_string();
        let published = ring.published();
        let refusal = |token: &str, keys: &Value, issuer: &str, kid: &str| {
            oracle::verify(token, keys, issuer, kid).err()
        };
        assert_eq!(refusal(&token, &published, ISSUER, &kid), None);
        assert!(refusal(&token, &published, "https://app.test/other", &kid).is_some());
        assert!(refusal(&token, &published, ISSUER, "another-kid").is_some());
        let unverified = Some("signature does not verify".to_string());
        assert_eq!(
            refusal(&tampered(&token), &published, ISSUER, &kid),
            unverified,
            "{algorithm:?}"
        );
        // The same key id, published with another key's public half.
        let mut wrong = published.clone();
        let other =
            SigningKey::with_algorithm(algorithm, [9; 32], SystemTime::UNIX_EPOCH, KeyState::Next);
        wrong["keys"][0][public] = other.public_jwk()[public].clone();
        assert_eq!(
            refusal(&token, &wrong, ISSUER, &kid),
            unverified,
            "{algorithm:?}"
        );
    }
}

/// A signer paused after `load()` while other handles rotate (ADR-0014,
/// "a signing budget bounds staleness"): within the 30-second budget it
/// signs with the key it read, which was Current then and stays published
/// until the token's `exp`, so the token verifies through janiform's own
/// validator, reloaded from the store after lazy rotation has run, until
/// one second before `exp`, and is refused only as expired at it; past the
/// budget it reads the ring again and signs with the new Current key,
/// never the one dropped as compromised, and that token verifies too.
#[tokio::test]
async fn a_paused_signer_signs_from_its_snapshot_within_the_budget_and_rereads_past_it() {
    for rotations in [1usize, 2] {
        for (pause, compromised) in [(10u64, false), (31, true)] {
            let store = Arc::new(TestStore::default());
            let clock = Arc::new(ManualClock::new(
                SystemTime::UNIX_EPOCH + Duration::from_secs(T0),
            ));
            let dyn_clock: Arc<dyn Clock> = clock.clone();
            let s = server(store.clone());
            let other = Arc::new(server(store.clone()));
            let (first, _) = s.signing_ring(&dyn_clock).await.unwrap();
            let k1 = first.current().unwrap().kid().to_string();
            let paused_clock = clock.clone();
            *store.after_load.lock().unwrap() = Some(Box::new(move |inner| {
                // Another instance rotates while this signer is paused.
                let r = other.rotation();
                let mut ring = inner_ring(inner);
                paused_clock.advance(Duration::from_secs(pause));
                for i in 0..rotations {
                    let from = ring.current().unwrap().kid().to_string();
                    let (now, seed) = (paused_clock.now(), [40 + i as u8; 32]);
                    ring = if compromised {
                        let leaked: Vec<String> =
                            ring.keys().iter().map(|k| k.kid().to_string()).collect();
                        crate::keys::drop_compromised(&ring, &leaked, now, &r, seeded(seed))
                    } else {
                        crate::keys::rotate_away(&ring, &from, now, &r, seeded(seed))
                    }
                    .unwrap()
                    .unwrap();
                }
                inner.set(ring);
            }));
            let req = TokenRequest {
                holder: Holder::Client { expires_by: None },
                client_id: "nightly-indexer".into(),
                resource: RESOURCE.into(),
                scope: vec![],
                generation: 0,
            };
            let token = s
                .issue(&req, &dyn_clock, dyn_clock.now())
                .await
                .unwrap()
                .token;
            let kid = segment(&token, 0)["kid"].as_str().unwrap().to_string();
            let ring = store.inner.load().await.unwrap();
            let validator = validator(&s);
            assert_eq!(
                validator.verify(&token, &dyn_clock).await.err(),
                None,
                "rotations {rotations}, pause {pause}: refused when signed"
            );
            // Read again past the budget, the ring's key is younger than the
            // token's `iat`, which stays the issuance's start (#245).
            assert_eq!(segment(&token, 1)["iat"], json!(T0));
            let exp = segment(&token, 1)["exp"].as_u64().unwrap();
            let at_exp = SystemTime::UNIX_EPOCH + Duration::from_secs(exp);
            // One second before `exp`: lazy rotation has dropped every
            // Retired key whose window has passed, and the validator reads
            // the ring again from the store.
            clock.advance(
                (at_exp - Duration::from_secs(1))
                    .duration_since(clock.now())
                    .unwrap(),
            );
            s.signing_ring(&dyn_clock).await.unwrap();
            assert!(s.own_keys.load_now(&dyn_clock).await);
            assert_eq!(
                validator.verify(&token, &dyn_clock).await.err(),
                None,
                "rotations {rotations}, pause {pause}: refused before exp"
            );
            clock.advance(Duration::from_secs(1));
            assert_eq!(
                validator.verify(&token, &dyn_clock).await.err(),
                Some(Refusal::Expired),
                "rotations {rotations}, pause {pause}: at exp"
            );
            if pause <= 30 {
                assert_eq!(kid, k1, "within the budget the snapshot's key signs");
                let exp = segment(&token, 1)["exp"].as_u64().unwrap();
                let k1_now = ring.keys().iter().find(|k| k.kid() == k1).unwrap();
                match k1_now.state() {
                    KeyState::Retired { at } => {
                        let until =
                            at.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs() + TTL;
                        assert!(
                            exp <= until,
                            "published until {until}, token lives to {exp}"
                        );
                    }
                    other => panic!("{other:?}"),
                }
            } else {
                assert_ne!(kid, k1, "past the budget the ring is read again");
                assert_eq!(kid, ring.current().unwrap().kid());
            }
        }
    }
}

/// Janiform's own validator for `RESOURCE`, reading `s`'s key store
/// through `s`'s copy of the ring (D22), as `resource_server` builds it.
fn validator(s: &super::AuthorizationServer) -> Bearer {
    let checked = check_resource(RESOURCE).unwrap();
    Bearer::own(
        ISSUER,
        s.own_keys.clone(),
        vec![UPSTREAM.to_string()],
        s.scopes.clone(),
        s.max_remaining,
        &ProtectedResource::new(RESOURCE),
        Challenges::new(&checked.metadata_url, None),
    )
}

/// The ring a memory store holds, read synchronously: its `load` future is
/// ready at once.
pub(crate) fn inner_ring(inner: &crate::keys::MemorySigningKeyStore) -> crate::keys::KeyRing {
    let fut = inner.load();
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    let mut fut = std::pin::pin!(fut);
    match fut.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(r) => r.unwrap(),
        std::task::Poll::Pending => unreachable!("a memory store's load is ready at once"),
    }
}

use std::future::Future as _;

/// `expires_in` stays within 1 and the lifetime wherever the host clock
/// stands, set back since the token's `iat` or before the epoch, and there
/// is none from `exp` on (#234).
#[test]
fn expires_in_never_leaves_the_lifetime() {
    let epoch = SystemTime::UNIX_EPOCH;
    for (now, want) in [
        (epoch + Duration::from_secs(T0), Some(300)),
        (epoch + Duration::from_secs(T0 - 60), Some(300)),
        (epoch - Duration::from_secs(1), Some(300)),
        (epoch + Duration::new(T0 + 100, 1), Some(199)),
        (epoch + Duration::from_secs(T0 + 299), Some(1)),
        (epoch + Duration::new(T0 + 299, 999_999_999), Some(1)),
        (epoch + Duration::from_secs(T0 + 300), None),
        (epoch + Duration::from_secs(T0 + 900), None),
    ] {
        assert_eq!(super::expires_in(T0 + 300, 300, now), want, "{now:?}");
    }
}

/// A clock whose wall time moves on by `step` after every reading of it.
#[derive(Debug)]
struct Ticking {
    now: std::sync::Mutex<SystemTime>,
    step: Duration,
}

impl Clock for Ticking {
    fn now(&self) -> SystemTime {
        let mut now = self.now.lock().unwrap();
        let read = *now;
        *now += self.step;
        read
    }

    fn monotonic(&self) -> Duration {
        Duration::ZERO
    }
}

/// The check that a token has not expired and its `expires_in` rest on one
/// reading of the clock (#234, found by Syne): on a clock that moves
/// between any two readings, a token is refused once it has expired at that
/// reading, and is otherwise answered with the time left at it, never with
/// the 1 of a token that expired between a check and a later reading.
#[tokio::test]
async fn one_reading_decides_whether_a_token_is_answered_and_for_how_long() {
    for (step, want) in [
        (Duration::from_secs(TTL / 2), Some(TTL - TTL / 2)),
        (Duration::from_secs(TTL - 1), Some(1)),
        (Duration::from_secs(TTL) - Duration::from_nanos(1), Some(1)),
        (Duration::from_secs(TTL), None),
        (Duration::from_secs(TTL + 1), None),
    ] {
        let clock: Arc<dyn Clock> = Arc::new(Ticking {
            now: std::sync::Mutex::new(SystemTime::UNIX_EPOCH + Duration::from_secs(T0)),
            step,
        });
        let s = server(Arc::new(TestStore::default()));
        let from = SystemTime::UNIX_EPOCH + Duration::from_secs(T0);
        // The key is made first: making one reads the clock again.
        let still: Arc<dyn Clock> = Arc::new(ManualClock::new(from));
        s.signing_ring(&still).await.unwrap();
        let req = TokenRequest {
            holder: Holder::Client { expires_by: None },
            client_id: "nightly-indexer".into(),
            resource: RESOURCE.into(),
            scope: vec![],
            generation: 0,
        };
        let got = s.issue(&req, &clock, from).await;
        match want {
            Some(left) => assert_eq!(got.unwrap().expires_in, left, "{step:?}"),
            None => assert!(matches!(got, Err(IssueError::Expired)), "{step:?}: {got:?}"),
        }
    }
}

/// An issued token's `Debug` does not show it (AGENTS.md, section 5.3).
#[test]
fn an_issued_tokens_debug_does_not_show_it() {
    let issued = super::Issued {
        token: "not-for-logs".into(),
        expires_in: 300,
    };
    let shown = format!("{issued:?}");
    assert!(!shown.contains("not-for-logs"), "{shown}");
    assert!(shown.contains("<redacted>"), "{shown}");
}

/// `iat` is the reading the record's `live_until` was counted from, not one
/// taken as the ring is read (#245), and never later than the latter: a
/// clock set back meanwhile must not carry `exp` past the key's Retired
/// window (ADR-0014).
#[tokio::test]
async fn iat_is_the_reading_the_record_was_given_or_an_earlier_one() {
    let at = |secs| SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(at(T0)));
    let s = server(Arc::new(TestStore::default()));
    let req = TokenRequest {
        holder: Holder::Client { expires_by: None },
        client_id: "nightly-indexer".into(),
        resource: RESOURCE.into(),
        scope: vec![],
        generation: 0,
    };
    for (from, iat, left) in [
        (T0, T0, TTL),
        (T0 - 20, T0 - 20, TTL - 20),
        (T0 + 20, T0, TTL),
    ] {
        let issued = s.issue(&req, &clock, at(from)).await.unwrap();
        let claims = segment(&issued.token, 1);
        assert_eq!(claims["iat"], json!(iat), "from {from}");
        assert_eq!(claims["exp"], json!(iat + TTL), "from {from}");
        assert_eq!(issued.expires_in, left, "from {from}");
    }
}
