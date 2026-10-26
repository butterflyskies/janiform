//! Model-based test of bearer key selection and refetching (ADR-0010,
//! ADR-0008). The provider publishes a random key set: Ed25519, RSA and
//! P-256 keys, with and without key ids, a key id held by more than one
//! key, keys of one type side by side. Random steps send tokens, change
//! what the provider publishes and move the clock. After each step the
//! test compares both the answer and the number of key set fetches with a
//! plain model.
//!
//! The model first counts the cached keys that fit the token: the key with
//! its `kid` (or every key, with no `kid`) whose type is the type of the
//! header's algorithm. Only when exactly one fits does it ask whether that
//! key signed the token, under the algorithm in the header. When none or
//! several fit, it refetches only if the token names a `kid` that no cached
//! key holds, the token's unverified claims could pass, and the refetch
//! interval has passed since the last attempt; the fetched set then
//! replaces the cache and the count starts again. It never refetches for a
//! token with no `kid`, or for a `kid` the cache holds.
//!
//! Mutants seen to fail this test (ADR-0003):
//! - any key taken as fitting, whatever its type or use;
//! - the first fitting key taken when several fit;
//! - a refetch for a token with no `kid`;
//! - no refetch interval;
//! - no check of the unverified claims before a refetch.
//!
//! Deleting the `holds(&cached, kid)` check before a refetch is an
//! equivalent mutant here: `KeySet::refresh` repeats it under its lock and
//! returns without fetching, and the token is then refused for the same
//! reason. The test cannot tell the two apart, and does not try.

mod common;

use std::time::Duration;

use common::bearer::{rs_for, Rs, RESOURCE, T0, USER};
use common::fake_idp::{By, FakeIdp};
use common::keys::{compact, shared_ec, shared_rsa};
use http::StatusCode;
use proptest::prelude::*;
use proptest::test_runner::TestRunner;
use serde_json::{json, Value};

/// The private keys a published entry can be. 0 and 1 are the provider's
/// Ed25519 signing keys, 2 its foreign Ed25519 key, 3 the RSA key, 4 and 5
/// the P-256 keys.
const IDENTITIES: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Ed,
    Rsa,
    Ec,
}

fn kind(identity: usize) -> Kind {
    match identity {
        0..=2 => Kind::Ed,
        3 => Kind::Rsa,
        _ => Kind::Ec,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Alg {
    EdDsa,
    Rs256,
    Ps256,
    Es256,
}

impl Alg {
    fn name(self) -> &'static str {
        match self {
            Alg::EdDsa => "EdDSA",
            Alg::Rs256 => "RS256",
            Alg::Ps256 => "PS256",
            Alg::Es256 => "ES256",
        }
    }

    fn kind(self) -> Kind {
        match self {
            Alg::EdDsa => Kind::Ed,
            Alg::Rs256 | Alg::Ps256 => Kind::Rsa,
            Alg::Es256 => Kind::Ec,
        }
    }
}

/// One published key: which key, under which id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry {
    identity: usize,
    kid: Option<&'static str>,
}

#[derive(Debug, Clone)]
struct Token {
    signer: usize,
    /// The algorithm the signature was made with.
    signed: Alg,
    /// The algorithm the header names.
    header: Alg,
    kid: Option<&'static str>,
    /// Whether its claims pass (the right audience) or not.
    good_claims: bool,
}

#[derive(Debug, Clone)]
enum Step {
    Send(Token),
    Publish(Vec<Entry>),
    /// Moves the clock forward by this many seconds.
    Advance(u64),
}

const INTERVAL: u64 = 60;

fn entries() -> impl Strategy<Value = Vec<Entry>> {
    let entry = (
        0..IDENTITIES,
        prop::sample::select(vec![Some("a"), Some("b"), None]),
    )
        .prop_map(|(identity, kid)| Entry { identity, kid });
    prop::collection::vec(entry, 0..5)
}

fn token() -> impl Strategy<Value = Token> {
    (
        0..IDENTITIES,
        any::<bool>(),
        prop::option::weighted(
            0.15,
            prop::sample::select(vec![Alg::EdDsa, Alg::Rs256, Alg::Ps256, Alg::Es256]),
        ),
        prop::sample::select(vec![Some("a"), Some("a"), Some("b"), Some("c"), None]),
        prop::bool::weighted(0.9),
    )
        .prop_map(|(signer, pss, other, kid, good_claims)| {
            let signed = match kind(signer) {
                Kind::Ed => Alg::EdDsa,
                Kind::Rsa if pss => Alg::Ps256,
                Kind::Rsa => Alg::Rs256,
                Kind::Ec => Alg::Es256,
            };
            Token {
                signer,
                signed,
                header: other.unwrap_or(signed),
                kid,
                good_claims,
            }
        })
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        6 => token().prop_map(Step::Send),
        2 => entries().prop_map(Step::Publish),
        2 => prop::sample::select(vec![30u64, INTERVAL - 1, INTERVAL, INTERVAL + 1])
            .prop_map(Step::Advance),
    ]
}

/// The model's state: the cached set, what the provider publishes, when a
/// refetch was last attempted and how many there were.
struct Model {
    cached: Vec<Entry>,
    published: Vec<Entry>,
    now: u64,
    last: Option<u64>,
    fetches: usize,
}

impl Model {
    /// The cached entries that fit `t`, counted before any signature.
    fn fitting(&self, t: &Token) -> Vec<Entry> {
        self.cached
            .iter()
            .filter(|e| {
                t.kid.is_none_or(|k| e.kid == Some(k)) && kind(e.identity) == t.header.kind()
            })
            .copied()
            .collect()
    }

    /// Whether the one fitting key, if there is exactly one, verifies `t`.
    fn verifies(&self, t: &Token) -> Option<bool> {
        match self.fitting(t).as_slice() {
            [only] => Some(only.identity == t.signer && t.header == t.signed),
            _ => None,
        }
    }

    /// Whether `t` is accepted, updating the cache and the fetch count.
    fn send(&mut self, t: &Token) -> bool {
        if let Some(ok) = self.verifies(t) {
            return ok && t.good_claims;
        }
        let Some(kid) = t.kid else { return false };
        let held = self.cached.iter().any(|e| e.kid == Some(kid));
        if held || !t.good_claims {
            return false;
        }
        if self.last.is_some_and(|at| self.now - at < INTERVAL) {
            return false;
        }
        self.last = Some(self.now);
        self.fetches += 1;
        self.cached = self.published.clone();
        self.verifies(t) == Some(true)
    }
}

/// The JWK of `e`, under its id or none.
fn jwk(rs_idp: &FakeIdp, e: &Entry) -> Value {
    let mut jwk = match e.identity {
        0 | 1 => rs_idp.public_jwk(e.identity),
        2 => rs_idp.foreign_public_jwk(),
        3 => shared_rsa().jwk(),
        i => shared_ec(i - 4).jwk(),
    };
    let obj = jwk.as_object_mut().unwrap();
    match e.kid {
        Some(k) => {
            obj.insert("kid".into(), json!(k));
        }
        None => {
            obj.remove("kid");
        }
    }
    jwk
}

fn mint(rs: &Rs, t: &Token) -> String {
    let mut h = json!({ "alg": t.header.name(), "typ": "at+jwt" });
    if let Some(k) = t.kid {
        h["kid"] = json!(k);
    }
    let aud = if t.good_claims {
        RESOURCE
    } else {
        "https://other.test/mcp"
    };
    // Far from expiry, so moving the clock never expires it.
    let c = json!({
        "iss": rs.idp.issuer,
        "sub": USER,
        "aud": aud,
        "exp": T0 + 10_000_000,
        "iat": T0,
        "jti": "jti-1",
        "client_id": "mcp-client",
    });
    match (t.signer, t.signed) {
        (0 | 1, _) => rs.idp.mint(&h, &c, By::Key(t.signer)),
        (2, _) => rs.idp.mint(&h, &c, By::Foreign),
        (3, Alg::Ps256) => compact(&h, &c, |m| shared_rsa().ps256(m)),
        (3, _) => compact(&h, &c, |m| shared_rsa().rs256(m)),
        (i, _) => compact(&h, &c, |m| shared_ec(i - 4).es256(m)),
    }
}

async fn run(initial: Vec<Entry>, steps: Vec<Step>) -> Result<(), TestCaseError> {
    let idp = FakeIdp::start().await;
    idp.serve_only(initial.iter().map(|e| jwk(&idp, e)).collect());
    let rs = rs_for(idp, |p| p).await;
    let base = rs.idp.jwks_requests();
    let mut model = Model {
        cached: initial.clone(),
        published: initial,
        now: 0,
        last: None,
        fetches: 0,
    };
    for s in steps {
        match &s {
            Step::Send(t) => {
                let want = model.send(t);
                let got = rs.bearer(&mint(&rs, t)).await;
                match want {
                    true => prop_assert_eq!(got, Ok(rs.expected(USER)), "{:?}", s),
                    false => prop_assert_eq!(got, Err(StatusCode::UNAUTHORIZED), "{:?}", s),
                }
            }
            Step::Publish(set) => {
                rs.idp
                    .serve_only(set.iter().map(|e| jwk(&rs.idp, e)).collect());
                model.published = set.clone();
            }
            Step::Advance(secs) => {
                rs.clock.advance(Duration::from_secs(*secs));
                model.now += secs;
            }
        }
        prop_assert_eq!(
            rs.idp.jwks_requests() - base,
            model.fetches,
            "fetches after {:?}",
            s
        );
    }
    Ok(())
}

// Each case starts a provider and a resource server, so the case count is
// modest; each runs up to a dozen steps.
#[test]
fn key_selection_and_refetching_match_the_model() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut runner = TestRunner::new(ProptestConfig::with_cases(64));
    let result = runner.run(
        &(entries(), proptest::collection::vec(step(), 1..12)),
        |(initial, steps)| rt.block_on(run(initial, steps)),
    );
    if let Err(err) = result {
        panic!("{err}");
    }
}
