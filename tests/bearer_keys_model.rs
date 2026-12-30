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
//! Before any of that, the set's age is judged (D28). It counts from the
//! last fetch that succeeded, on a clock of its own that the wall clock's
//! steps back do not move. From the refresh age, any token fetches the set
//! again, on a stamp of its own that holds the next attempt back for an
//! interval and that any fetch that succeeds clears; at the deadline every
//! token is refused. Fetches may fail, which changes the stamps and nothing
//! else.
//!
//! Mutants seen to fail this test (ADR-0003):
//! - any key taken as fitting, whatever its type or use;
//! - the first fitting key taken when several fit;
//! - a refetch for a token with no `kid`;
//! - no refetch interval;
//! - no check of the unverified claims before a refetch;
//! - no refresh at the refresh age;
//! - no refusal past the deadline;
//! - a failed fetch renews the age;
//! - the age on the wall clock;
//! - one stamp for both kinds of attempt.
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
use janiform::Clock as _;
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
    /// Key set requests answer 500 while set.
    FailFetches(bool),
    /// Moves the clock, and the monotonic reading, forward by this many
    /// seconds.
    Advance(i64),
    /// Steps the wall clock back by this many seconds. The monotonic reading
    /// does not move.
    Rewind(i64),
}

const INTERVAL: i64 = 60;
const REFRESH: i64 = 300;
const DEADLINE: i64 = 900;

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
        1 => prop::bool::weighted(0.6).prop_map(Step::FailFetches),
        2 => prop::sample::select(vec![30, INTERVAL - 1, INTERVAL, INTERVAL + 1])
            .prop_map(Step::Advance),
        2 => prop::sample::select(vec![
            REFRESH - 1,
            REFRESH,
            DEADLINE - REFRESH,
            DEADLINE - 1,
            DEADLINE,
        ])
        .prop_map(Step::Advance),
        1 => prop::sample::select(vec![1, 30, REFRESH, DEADLINE]).prop_map(Step::Rewind),
    ]
}

/// The model's state: the cached set and when it was fetched, what the
/// provider publishes and whether it answers, both clocks, when a refetch of
/// each kind was last attempted and how many there were.
struct Model {
    cached: Vec<Entry>,
    published: Vec<Entry>,
    failing: bool,
    /// The wall clock, in seconds from the start; may go negative.
    now: i64,
    /// The monotonic reading.
    reading: i64,
    loaded: i64,
    last_refresh: Option<i64>,
    last_unknown: Option<i64>,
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

    /// Whether an attempt whose kind was last made at `last` may be made.
    fn may_attempt(&self, last: Option<i64>) -> bool {
        last.is_none_or(|at| self.now < at || self.now - at >= INTERVAL)
    }

    fn fetch(&mut self) {
        self.fetches += 1;
        if !self.failing {
            self.cached = self.published.clone();
            self.loaded = self.reading;
            self.last_refresh = None;
        }
    }

    /// Whether `t` is accepted, updating the cache and the fetch count.
    fn send(&mut self, t: &Token) -> bool {
        if self.reading - self.loaded >= REFRESH && self.may_attempt(self.last_refresh) {
            self.last_refresh = Some(self.now);
            self.fetch();
        }
        if self.reading - self.loaded >= DEADLINE {
            return false;
        }
        if let Some(ok) = self.verifies(t) {
            return ok && t.good_claims;
        }
        let Some(kid) = t.kid else { return false };
        let held = self.cached.iter().any(|e| e.kid == Some(kid));
        if held || !t.good_claims {
            return false;
        }
        if !self.may_attempt(self.last_unknown) {
            return false;
        }
        self.last_unknown = Some(self.now);
        self.fetch();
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
        failing: false,
        now: 0,
        reading: 0,
        loaded: 0,
        last_refresh: None,
        last_unknown: None,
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
            Step::FailFetches(fail) => {
                rs.idp.fail_jwks(*fail);
                model.failing = *fail;
            }
            Step::Advance(secs) => {
                rs.clock.advance(Duration::from_secs(secs.unsigned_abs()));
                model.now += secs;
                model.reading += secs;
            }
            Step::Rewind(secs) => {
                let back = Duration::from_secs(secs.unsigned_abs());
                rs.clock.set(rs.clock.now() - back);
                model.now -= secs;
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
// modest; each runs up to two dozen steps.
#[test]
fn key_selection_and_refetching_match_the_model() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut runner = TestRunner::new(ProptestConfig::with_cases(128));
    let result = runner.run(
        &(entries(), proptest::collection::vec(step(), 1..24)),
        |(initial, steps)| rt.block_on(run(initial, steps)),
    );
    if let Err(err) = result {
        panic!("{err}");
    }
}
