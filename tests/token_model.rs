//! The token endpoint for client credentials (#25 increment 2), as a model
//! test (ADR-0003): random token requests and clock steps against one host,
//! each answer compared with a small model computed from the registrations
//! in `common::token`, never from janiform.
//!
//! It holds these invariants of the design page ("Security invariants"):
//!
//! - **23**, client authentication. A client authenticates only by a
//!   `private_key_jwt` assertion (RFC 7523, section 2.2) signed with one of
//!   its own registered keys, with `iss` = `sub` = its id (RFC 7523,
//!   section 3, items 1 and 2), `aud` its issuer as the sole audience
//!   (draft-ietf-oauth-rfc7523bis-11, section 4: a one-member list is the
//!   same audience), `exp` after the host clock and no more than the
//!   maximum assertion lifetime after it (RFC 7523, section 3, item 4, and
//!   section 5, which leaves the maximum to the server), `nbf`, when
//!   present, not after the host clock (item 5), and a non-empty `jti`. An
//!   assertion that differs in one of these, is signed with another key,
//!   or comes with, or instead of, another method (RFC 6749, section 2.3:
//!   one method per request), is `invalid_client` (RFC 7523, section 3.2),
//!   401. A `jti` is accepted once per client until its assertion's `exp`
//!   (D21); a request that fails a later check has still used it. Only a
//!   client registered for client credentials gets a token
//!   (`unauthorized_client`), its `sub` is its id, and it carries no
//!   `jf_idp` (ADR-0017).
//! - **4**, audience. A token is issued for exactly one `resource`, one the
//!   server issues for and the client is allowed; none, several or another
//!   is `invalid_target` (RFC 8707, section 2; D7, D23), and the token's
//!   `aud` is that resource, verbatim.
//! - **6**, scope. Every requested name is declared and allowed to the
//!   client, directly or through the declared implications (ADR-0015), or
//!   the request is `invalid_scope` (D10); with no `scope` (or an empty
//!   one, which RFC 6749, section 3.2, reads as omitted) the grant is the
//!   names of the declared default that the client is allowed so (D9).
//!   The token and the response carry exactly the granted names,
//!   unexpanded (D8). The model follows the implications with its own
//!   table, [`IMPLIES`].
//! - **26**, transport. Every answer to a token request (a `POST`, the
//!   only method the model sends) carries `Cache-Control: no-store`
//!   (RFC 6749, section 5.1), and an error is a JSON object with `error`
//!   alone, no description (AGENTS.md section 5.3).
//!
//! The order of the checks is the model's: the request's shape
//! (`invalid_request`, then `unsupported_grant_type`), then client
//! authentication, then the grant, the resource and the scope, as the
//! design page numbers them ("Request flows, Client credentials"). Issued
//! tokens are checked by the increment 1 oracle (`ring`, no JWT crate),
//! and opened at the MCP resource through the real layer.
//!
//! Mutants this test is to fail under (ADR-0003), each applied as a
//! one-line edit, the tests run, and reverted, by
//! `scripts/mutants-token.sh`, which runs them all: `sh
//! scripts/mutants-token.sh` from the repository root (`DRY=1` shows
//! each edit without running cargo). Every line was KILLED in
//! job 20261030T061829Z-taliesin-janiform-42-r3-mutants-8341490a
//! at `286ca57` (26 mutants: 25 killed, 1 survived), except where a
//! line says otherwise; each names where it was last killed before that
//! (`7928bdf`, `0c7d1dd`, or new in that run):
//! - 23, `aud`: the list check `matches!(&list[..], [serde_json::Value::String(a)] if a == issuer)` became `list.iter().any(|v| v == issuer)` in `src/token.rs` (the issuer beside a second audience): KILLED (`7928bdf`);
//! - 23, replay: `Ok(AssertionUse::Replayed) => Err(bad(..))` became `Ok((id, client))`: KILLED (`7928bdf`);
//! - 23, `iss`: the `iss` = `sub` check became `if false`: KILLED (`7928bdf`);
//! - 23, lifetime: `left > MAX_ASSERTION_LIFETIME` became `>=` (an `exp` exactly the maximum ahead): KILLED (`7928bdf`);
//! - 23, one method: the `client_secret` check became `if false`: KILLED (`7928bdf`);
//! - 23, store: `MemoryGrantStore` keyed by `(String::new(), jti)` in `src/grants.rs` (also in `tests/grant_store.rs`): KILLED (`7928bdf`);
//! - 23, `typ`: `let t = t.strip_prefix("application/").unwrap_or(&t);` became `let t = t.as_str();`: KILLED (new);
//! - 4, several resources: `let [resource] = &p.resources[..]` became `p.resources.first()`: KILLED (`7928bdf`);
//! - 4, client resources: `|| !client.resources.contains(resource)` removed: KILLED (`7928bdf`);
//! - 6, default: `.filter(|s| scopes.satisfies(&allowed, &[s.as_str()]))` became `.filter(|_| true)`: SURVIVED at `286ca57`, since every client then was allowed the whole default (KILLED on `7928bdf` against the exact-name filter it had then); the default is now wider than `indexer`'s allowed set: KILLED at `b9fd35a` in job 20261030T064036Z-taliesin-taliesin-janiform-42-r3b-5bd334b4, which ran this one mutant, the edit `scripts/mutants-token.sh` makes, against this file, `tests/token_endpoint.rs` and `tests/grant_store.rs`: killed by this file (`the_models_corners_are_each_visited`, `token_requests_match_the_model`, cargo exit 101) and by `tests/token_endpoint.rs` (`an_empty_parameter_is_treated_as_omitted`, `no_scope_grants_only_the_default_names_the_client_is_allowed`, cargo exit 101);
//! - 6, requested: the client-allowed scope check became `if false`: KILLED (`7928bdf`, against the exact-name check it had then);
//! - 6, implications, requested: `if !scopes.satisfies(&allowed, &[name])` became `if !client.scopes.iter().any(|c| c == name)`, exact names: KILLED (new);
//! - 6, implications, default: `.filter(|s| scopes.satisfies(&allowed, &[s.as_str()]))` became `.filter(|s| client.scopes.contains(s))`: KILLED (new);
//! - 26, `Cache-Control: no-store` became `private`: KILLED (`7928bdf`).

mod common;

use std::collections::HashMap;
use std::time::Duration;

use axum::body::Body;
use http::{Request, StatusCode};
use janiform::AuditMode;
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, TestRunner};
use serde_json::json;

use common::token::{
    call, claims, header, host, known, oracle, parts, post_token, send, sign, stranger_key, Host,
    Known, ASSERTION_TYPE, DECLARED, DEFAULT, FILES, ISSUER, JWKS_PATH, MAX_ASSERTION_LIFETIME,
    MCP, T0, TTL, UNCONFIGURED,
};

/// How the request names its grant type.
#[derive(Debug, Clone, Copy)]
enum Grant {
    ClientCredentials,
    /// A grant this increment does not serve: `unsupported_grant_type`.
    AuthorizationCode,
    /// No `grant_type`: `invalid_request`.
    Missing,
    /// `grant_type` given twice: `invalid_request` (RFC 6749, section 3.2).
    Twice,
}

/// How the client authenticates.
#[derive(Debug, Clone, Copy)]
enum Auth {
    Assertion(Shape),
    /// Nothing but `client_id`, as a public client would.
    Nothing,
    /// `client_id` and `client_secret` instead of an assertion.
    SecretOnly,
    /// An otherwise correct assertion, and `client_secret` beside it.
    AssertionAndSecret,
    /// An otherwise correct assertion, and `Authorization: Basic` beside it.
    AssertionAndBasic,
}

/// The assertion, correct in one of several equivalent ways, or wrong in
/// exactly one.
#[derive(Debug, Clone, Copy)]
enum Shape {
    Valid(Valid),
    Bad(Bad),
}

/// Correct assertions that differ from the plain one.
#[derive(Debug, Clone, Copy)]
enum Valid {
    Plain,
    /// `aud` a one-member list holding the issuer.
    AudList,
    /// No `typ`: RFC 7523bis section 4 does not recommend refusing it.
    NoTyp,
    TypJwt,
    /// `typ` with the `application/` prefix, in mixed case: a media type
    /// is read without its prefix and in any case (RFC 7515, section
    /// 4.1.9).
    TypApplication,
    /// No `kid`: the client's only key is used.
    NoKid,
    /// The form also names the client in `client_id`.
    ClientIdParam,
    /// An `nbf` at the host clock.
    NbfNow,
}

/// One thing wrong with the assertion.
#[derive(Debug, Clone, Copy)]
enum Bad {
    AudOther,
    /// The issuer, then another audience: the issuer is not the sole
    /// audience.
    AudIssuerAndOther,
    /// Another audience, then the issuer.
    AudOtherAndIssuer,
    AudTokenEndpoint,
    AudMissing,
    AudNumber,
    IssOther,
    IssMissing,
    /// `iss` and `sub` name another registered client; signed with this
    /// client's key.
    BothOther,
    /// Signed with another registered client's key, under its `kid`.
    OtherClientsKey,
    /// Signed with an unregistered key, under this client's `kid`.
    UnregisteredKey,
    KidUnknown,
    ExpMissing,
    ExpString,
    JtiMissing,
    JtiEmpty,
    JtiNumber,
    NbfFuture,
    /// `nbf`, `kid` or `typ` given as `null`: present, so of the wrong type,
    /// not absent.
    NbfNull,
    KidNull,
    TypNull,
    AlgHs256,
    AlgNone,
    AlgEs256,
    TypAtJwt,
    Crit,
    SignatureByte,
    /// `iss` given twice in the claims, as raw JSON.
    IssTwice,
    NotAJwt,
    AssertionTypeWrong,
    AssertionTypeMissing,
    /// `client_id` in the form names another client.
    ClientIdOther,
}

/// Which `jti` the assertion carries.
#[derive(Debug, Clone, Copy)]
enum Jti {
    New,
    /// The `jti` of the last assertion this client's key signed.
    Reuse,
    /// The `jti` of the last assertion another key signed: the same `jti`
    /// of another client is another entry.
    Borrow,
}

#[derive(Debug, Clone)]
struct Req {
    /// Which client signs: an index into `known()`, or 4 for the stranger.
    signer: usize,
    grant: Grant,
    auth: Auth,
    jti: Jti,
    /// `exp` minus the host clock, for a correct assertion.
    exp_in: i64,
    /// Indices into [MCP, FILES, UNCONFIGURED].
    resources: Vec<usize>,
    scope: Option<Vec<&'static str>>,
}

#[derive(Debug, Clone)]
enum Op {
    Request(Req),
    Advance(u64),
    /// The last form whose assertion authenticated, sent again unchanged.
    Replay,
}

const TARGETS: [&str; 3] = [MCP, FILES, UNCONFIGURED];
const MAX: i64 = MAX_ASSERTION_LIFETIME as i64;

fn valid() -> impl Strategy<Value = Valid> {
    prop_oneof![
        4 => Just(Valid::Plain),
        1 => Just(Valid::AudList),
        1 => Just(Valid::NoTyp),
        1 => Just(Valid::TypJwt),
        1 => Just(Valid::TypApplication),
        1 => Just(Valid::NoKid),
        1 => Just(Valid::ClientIdParam),
        1 => Just(Valid::NbfNow),
    ]
}

fn bad() -> impl Strategy<Value = Bad> {
    prop::sample::select(vec![
        Bad::AudOther,
        Bad::AudIssuerAndOther,
        Bad::AudOtherAndIssuer,
        Bad::AudTokenEndpoint,
        Bad::AudMissing,
        Bad::AudNumber,
        Bad::IssOther,
        Bad::IssMissing,
        Bad::BothOther,
        Bad::OtherClientsKey,
        Bad::UnregisteredKey,
        Bad::KidUnknown,
        Bad::ExpMissing,
        Bad::ExpString,
        Bad::JtiMissing,
        Bad::JtiEmpty,
        Bad::JtiNumber,
        Bad::NbfFuture,
        Bad::NbfNull,
        Bad::KidNull,
        Bad::TypNull,
        Bad::AlgHs256,
        Bad::AlgNone,
        Bad::AlgEs256,
        Bad::TypAtJwt,
        Bad::Crit,
        Bad::SignatureByte,
        Bad::IssTwice,
        Bad::NotAJwt,
        Bad::AssertionTypeWrong,
        Bad::AssertionTypeMissing,
        Bad::ClientIdOther,
    ])
}

fn req() -> impl Strategy<Value = Req> {
    (
        prop_oneof![9 => 0usize..4, 1 => Just(4usize)],
        prop_oneof![
            12 => Just(Grant::ClientCredentials),
            1 => Just(Grant::AuthorizationCode),
            1 => Just(Grant::Missing),
            1 => Just(Grant::Twice),
        ],
        prop_oneof![
            10 => valid().prop_map(|v| Auth::Assertion(Shape::Valid(v))),
            4 => bad().prop_map(|b| Auth::Assertion(Shape::Bad(b))),
            1 => Just(Auth::Nothing),
            1 => Just(Auth::SecretOnly),
            1 => Just(Auth::AssertionAndSecret),
            1 => Just(Auth::AssertionAndBasic),
        ],
        prop_oneof![4 => Just(Jti::New), 2 => Just(Jti::Reuse), 1 => Just(Jti::Borrow)],
        prop_oneof![
            6 => Just(60i64),
            1 => prop::sample::select(vec![-60i64, -1, 0, 1, MAX - 1, MAX, MAX + 1, 3600]),
        ],
        prop_oneof![
            8 => (0usize..3).prop_map(|r| vec![r]),
            1 => Just(vec![]),
            1 => prop::collection::vec(0usize..3, 2..=3),
        ],
        prop::option::of(prop::sample::subsequence(
            vec![
                "notes:read",
                "notes:write",
                "admin",
                "calendar:read",
                "undeclared",
            ],
            0..=3,
        )),
    )
        .prop_map(|(signer, grant, auth, jti, exp_in, resources, scope)| Req {
            signer,
            grant,
            auth,
            jti,
            exp_in,
            resources,
            scope,
        })
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        10 => req().prop_map(Op::Request),
        2 => prop::sample::select(vec![1u64, 30, 59, 60, 61, 299, 300, 301]).prop_map(Op::Advance),
        1 => Just(Op::Replay),
    ]
}

/// What the model says one request gets.
#[derive(Debug, PartialEq)]
enum Expect {
    Error(StatusCode, &'static str),
    /// A token for this client and resource, with these scope names.
    Token {
        client: &'static str,
        resource: &'static str,
        scope: Vec<&'static str>,
    },
}

/// The model: the host clock, and each client's used `jti`s with their
/// `exp`.
struct Model {
    now: u64,
    used: HashMap<(String, String), u64>,
    /// The last `jti` each signer's key signed.
    last_jti: HashMap<usize, String>,
    /// Every signer and `jti`, in order.
    signed: Vec<(usize, String)>,
    next_jti: u64,
}

/// The request as sent, and whether its assertion, if any, would pass
/// client authentication on everything but its `jti`.
struct Built {
    form: Vec<(String, String)>,
    basic: bool,
    jti: String,
    exp: u64,
}

impl Model {
    fn jti(&mut self, r: &Req) -> String {
        let from = match r.jti {
            Jti::Reuse => self.last_jti.get(&r.signer).cloned(),
            Jti::Borrow => self
                .signed
                .iter()
                .rev()
                .find(|(s, _)| *s != r.signer)
                .map(|(_, j)| j.clone()),
            Jti::New => None,
        };
        match from {
            Some(j) => j,
            None => {
                self.next_jti += 1;
                format!("jti-{}", self.next_jti)
            }
        }
    }

    /// Builds the form for `r`.
    fn build(&mut self, k: &[Known], r: &Req) -> Built {
        let stranger = stranger_key();
        let (id, key) = match r.signer {
            4 => ("stranger", &stranger),
            i => (k[i].id, &k[i].key),
        };
        let other = &k[(r.signer + 1) % 4];
        let jti = self.jti(r);
        self.last_jti.insert(r.signer, jti.clone());
        self.signed.push((r.signer, jti.clone()));
        let exp = (self.now as i64 + r.exp_in).max(0) as u64;
        let mut h = header(key);
        let mut c = claims(id, &jti, self.now);
        c["exp"] = json!(exp);
        let mut signer = key;
        let mut client_id_param = None;
        let mut assertion_type = Some(ASSERTION_TYPE.to_string());
        let mut raw: Option<String> = None;
        let shape = match r.auth {
            Auth::Assertion(s) => s,
            _ => Shape::Valid(Valid::Plain),
        };
        match shape {
            Shape::Valid(v) => match v {
                Valid::Plain => {}
                Valid::AudList => c["aud"] = json!([ISSUER]),
                Valid::NoTyp => {
                    h.as_object_mut().unwrap().remove("typ");
                }
                Valid::TypJwt => h["typ"] = json!("JWT"),
                Valid::TypApplication => h["typ"] = json!("Application/Client-Authentication+JWT"),
                Valid::NoKid => {
                    h.as_object_mut().unwrap().remove("kid");
                }
                Valid::ClientIdParam => client_id_param = Some(id.to_string()),
                Valid::NbfNow => c["nbf"] = json!(self.now),
            },
            Shape::Bad(b) => match b {
                Bad::AudOther => c["aud"] = json!("https://other.test/oauth"),
                Bad::AudIssuerAndOther => c["aud"] = json!([ISSUER, "https://other.test"]),
                Bad::AudOtherAndIssuer => c["aud"] = json!(["https://other.test", ISSUER]),
                Bad::AudTokenEndpoint => c["aud"] = json!(format!("{ISSUER}/token")),
                Bad::AudMissing => {
                    c.as_object_mut().unwrap().remove("aud");
                }
                Bad::AudNumber => c["aud"] = json!(5),
                Bad::IssOther => c["iss"] = json!(other.id),
                Bad::IssMissing => {
                    c.as_object_mut().unwrap().remove("iss");
                }
                Bad::BothOther => {
                    c["iss"] = json!(other.id);
                    c["sub"] = json!(other.id);
                }
                Bad::OtherClientsKey => {
                    h = header(&other.key);
                    signer = &other.key;
                }
                Bad::UnregisteredKey => signer = &stranger,
                Bad::KidUnknown => h["kid"] = json!("no-such-kid"),
                Bad::ExpMissing => {
                    c.as_object_mut().unwrap().remove("exp");
                }
                Bad::ExpString => c["exp"] = json!(exp.to_string()),
                Bad::JtiMissing => {
                    c.as_object_mut().unwrap().remove("jti");
                }
                Bad::JtiEmpty => c["jti"] = json!(""),
                Bad::JtiNumber => c["jti"] = json!(7),
                Bad::NbfFuture => c["nbf"] = json!(self.now + 10),
                Bad::NbfNull => c["nbf"] = json!(null),
                Bad::KidNull => h["kid"] = json!(null),
                Bad::TypNull => h["typ"] = json!(null),
                Bad::AlgHs256 => h["alg"] = json!("HS256"),
                Bad::AlgNone => h["alg"] = json!("none"),
                Bad::AlgEs256 => h["alg"] = json!("ES256"),
                Bad::TypAtJwt => h["typ"] = json!("at+jwt"),
                Bad::Crit => h["crit"] = json!(["exp"]),
                Bad::SignatureByte | Bad::IssTwice | Bad::NotAJwt => {}
                Bad::AssertionTypeWrong => {
                    assertion_type =
                        Some("urn:ietf:params:oauth:client-assertion-type:saml2-bearer".into())
                }
                Bad::AssertionTypeMissing => assertion_type = None,
                Bad::ClientIdOther => client_id_param = Some(other.id.to_string()),
            },
        }
        let mut token = sign(&h, &c, signer);
        if let Shape::Bad(b) = shape {
            let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
            use base64::Engine as _;
            match b {
                Bad::SignatureByte => {
                    let (rest, sig) = token.rsplit_once('.').unwrap();
                    let mut sig = b64.decode(sig).unwrap();
                    sig[0] ^= 1;
                    token = format!("{rest}.{}", b64.encode(sig));
                }
                Bad::IssTwice => {
                    let text = c.to_string();
                    let doubled = format!("{{\"iss\":\"{}\",{}", other.id, &text[1..]);
                    let input = format!("{}.{}", b64.encode(h.to_string()), b64.encode(doubled));
                    token = format!("{input}.{}", b64.encode(signer.sign(input.as_bytes())));
                }
                Bad::NotAJwt => raw = Some("not-a-jwt".into()),
                _ => {}
            }
        }
        let mut form: Vec<(String, String)> = Vec::new();
        match r.grant {
            Grant::ClientCredentials => {
                form.push(("grant_type".into(), "client_credentials".into()))
            }
            Grant::AuthorizationCode => {
                form.push(("grant_type".into(), "authorization_code".into()))
            }
            Grant::Missing => {}
            Grant::Twice => {
                form.push(("grant_type".into(), "client_credentials".into()));
                form.push(("grant_type".into(), "client_credentials".into()));
            }
        }
        let with_assertion = matches!(
            r.auth,
            Auth::Assertion(_) | Auth::AssertionAndSecret | Auth::AssertionAndBasic
        );
        if with_assertion {
            if let Some(t) = &assertion_type {
                form.push(("client_assertion_type".into(), t.clone()));
            }
            form.push(("client_assertion".into(), raw.unwrap_or(token)));
            if let Some(cid) = client_id_param {
                form.push(("client_id".into(), cid));
            }
        } else {
            form.push(("client_id".into(), id.into()));
        }
        if matches!(r.auth, Auth::SecretOnly | Auth::AssertionAndSecret) {
            form.push(("client_secret".into(), "a-shared-secret".into()));
        }
        for i in &r.resources {
            form.push(("resource".into(), TARGETS[*i].into()));
        }
        if let Some(s) = &r.scope {
            form.push(("scope".into(), s.join(" ")));
        }
        Built {
            form,
            basic: matches!(r.auth, Auth::AssertionAndBasic),
            jti,
            exp,
        }
    }

    /// The answer the model expects for `r`, as `built`; records a `jti`
    /// that client authentication uses.
    fn expect(&mut self, k: &[Known], r: &Req, built: &Built) -> Expect {
        use Expect::Error;
        let bad_request = StatusCode::BAD_REQUEST;
        let unauthorized = StatusCode::UNAUTHORIZED;
        match r.grant {
            Grant::Missing | Grant::Twice => return Error(bad_request, "invalid_request"),
            Grant::AuthorizationCode => return Error(bad_request, "unsupported_grant_type"),
            Grant::ClientCredentials => {}
        }
        let Auth::Assertion(Shape::Valid(_)) = r.auth else {
            return Error(unauthorized, "invalid_client");
        };
        if r.signer == 4 {
            return Error(unauthorized, "invalid_client");
        }
        let client = &k[r.signer];
        let exp = built.exp;
        if exp <= self.now || exp - self.now > MAX_ASSERTION_LIFETIME {
            return Error(unauthorized, "invalid_client");
        }
        let key = (client.id.to_string(), built.jti.clone());
        if self.used.get(&key).is_some_and(|until| *until > self.now) {
            return Error(unauthorized, "invalid_client");
        }
        self.used.insert(key, exp);
        if !client.client_credentials {
            return Error(bad_request, "unauthorized_client");
        }
        let [only] = r.resources[..] else {
            return Error(bad_request, "invalid_target");
        };
        let resource = TARGETS[only];
        if !client.resources.contains(&resource) {
            // The unconfigured resource is allowed to no client either.
            return Error(bad_request, "invalid_target");
        }
        let allowed = closure(client.scopes);
        let scope: Vec<&'static str> = match &r.scope {
            Some(asked) if !asked.is_empty() => {
                if asked.iter().any(|s| !DECLARED.contains(s)) {
                    return Error(bad_request, "invalid_scope");
                }
                if asked.iter().any(|s| !allowed.contains(s)) {
                    return Error(bad_request, "invalid_scope");
                }
                asked.clone()
            }
            _ => DEFAULT
                .iter()
                .copied()
                .filter(|s| allowed.contains(s))
                .collect(),
        };
        Expect::Token {
            client: client.id,
            resource,
            scope,
        }
    }
}

/// The implications of `common::token::scopes`, written out: `admin`
/// implies `notes:write`, which implies `notes:read`.
const IMPLIES: [(&str, &str); 2] = [("admin", "notes:write"), ("notes:write", "notes:read")];

/// `names` with every name they imply, reached by following [`IMPLIES`]
/// until nothing new is added: the model's own closure, never
/// `Scopes::satisfies`.
fn closure(names: &[&'static str]) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = names.to_vec();
    loop {
        let more: Vec<&'static str> = IMPLIES
            .iter()
            .filter(|(from, to)| out.contains(from) && !out.contains(to))
            .map(|(_, to)| *to)
            .collect();
        if more.is_empty() {
            return out;
        }
        out.extend(more);
    }
}

fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v
}

async fn check(
    h: &Host,
    m: &Model,
    expect: &Expect,
    answer: &common::token::Answer,
) -> Result<(), TestCaseError> {
    prop_assert_eq!(
        answer.header("cache-control"),
        Some("no-store"),
        "invariant 26: every token answer is no-store"
    );
    match expect {
        Expect::Error(status, code) => {
            prop_assert_eq!(answer.status, *status, "{}", answer.text());
            prop_assert_eq!(answer.json(), json!({ "error": code }));
        }
        Expect::Token {
            client,
            resource,
            scope,
        } => {
            prop_assert_eq!(answer.status, StatusCode::OK, "{}", answer.text());
            let body = answer.json();
            prop_assert_eq!(&body["token_type"], &json!("Bearer"));
            prop_assert_eq!(&body["expires_in"], &json!(TTL));
            let want = sorted(scope.iter().map(|s| s.to_string()).collect());
            let said: Vec<String> = body["scope"]
                .as_str()
                .unwrap_or("-")
                .split(' ')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            prop_assert_eq!(sorted(said.clone()), want.clone(), "response scope");
            prop_assert_eq!(said.len(), want.len(), "no name twice");
            let token = body["access_token"].as_str().unwrap_or_default();
            let jwks = call(&h.router, "GET", JWKS_PATH).await.json();
            let kid = common::token::current_kid(&h.keys).await;
            let claims = oracle::verify(token, &jwks, ISSUER, &kid)
                .map_err(|e| TestCaseError::fail(format!("oracle: {e}")))?;
            prop_assert_eq!(&claims["aud"], &json!(resource), "invariant 4");
            prop_assert_eq!(&claims["sub"], &json!(client), "invariant 23");
            prop_assert_eq!(&claims["client_id"], &json!(client));
            prop_assert!(!claims.contains_key("jf_idp"), "invariant 23: no jf_idp");
            prop_assert!(!claims.contains_key("jf_grant"));
            prop_assert_eq!(&claims["iat"], &json!(m.now));
            prop_assert_eq!(&claims["exp"], &json!(m.now + TTL));
            let in_token: Vec<String> = claims["scope"]
                .as_str()
                .unwrap_or("-")
                .split(' ')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            prop_assert_eq!(sorted(in_token), want, "invariant 6");
            let (header, _) = parts(token);
            prop_assert_eq!(&header["typ"], &json!("at+jwt"));
            if *resource == MCP {
                let who = send(
                    &h.router,
                    Request::get("/mcp/whoami")
                        .header("authorization", format!("Bearer {token}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await;
                prop_assert_eq!(who.status, StatusCode::OK);
                prop_assert_eq!(who.text(), format!("{client}\n{ISSUER}"));
            }
        }
    }
    Ok(())
}

async fn run(ops: Vec<Op>) -> Result<(), TestCaseError> {
    let k = known();
    let h = host(&k, AuditMode::DiagnosticOnly).await;
    let mut m = Model {
        now: T0,
        used: HashMap::new(),
        last_jti: HashMap::new(),
        signed: Vec::new(),
        next_jti: 0,
    };
    let mut last: Option<Built> = None;
    for op in ops {
        match op {
            Op::Advance(s) => {
                h.clock.advance(Duration::from_secs(s));
                m.now += s;
            }
            Op::Replay => {
                let Some(b) = &last else { continue };
                let answer = post_token(&h.router, &b.form, &[]).await;
                // Its `jti` is held until its `exp`, and after that the
                // assertion has expired: a replay never succeeds.
                check(
                    &h,
                    &m,
                    &Expect::Error(StatusCode::UNAUTHORIZED, "invalid_client"),
                    &answer,
                )
                .await?;
            }
            Op::Request(r) => {
                let built = m.build(&k, &r);
                let used_before = m.used.len();
                let expect = m.expect(&k, &r, &built);
                let basic = [("authorization", "Basic aW5kZXhlcjpzZWNyZXQ=")];
                let extra: &[(&str, &str)] = if built.basic { &basic } else { &[] };
                let answer = post_token(&h.router, &built.form, extra).await;
                check(&h, &m, &expect, &answer).await?;
                if m.used.len() > used_before {
                    last = Some(built);
                }
            }
        }
    }
    Ok(())
}

#[test]
fn token_requests_match_the_model() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut runner = TestRunner::new(ProptestConfig {
        cases: 64,
        ..ProptestConfig::default()
    });
    runner
        .run(&prop::collection::vec(op(), 1..24), |ops| {
            rt.block_on(run(ops))
        })
        .unwrap();
}

/// The model's corners, each once, so a run of few cases cannot miss one:
/// the boundaries of `exp`, a replayed `jti` before and at its `exp`, the
/// same `jti` from two clients, a `typ` with the `application/` prefix,
/// a request with no `scope` from a client allowed less than the
/// declared default, and an audience list holding the issuer beside
/// another audience, in both orders.
#[test]
fn the_models_corners_are_each_visited() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let plain = |signer: usize, jti: Jti, exp_in: i64| {
        Op::Request(Req {
            signer,
            grant: Grant::ClientCredentials,
            auth: Auth::Assertion(Shape::Valid(Valid::Plain)),
            jti,
            exp_in,
            resources: vec![if signer == 3 { 1 } else { 0 }],
            scope: None,
        })
    };
    let ops = vec![
        plain(0, Jti::New, 0),
        plain(0, Jti::New, MAX + 1),
        plain(0, Jti::New, MAX),
        plain(0, Jti::Reuse, MAX),
        Op::Advance(MAX as u64 - 1),
        plain(0, Jti::Reuse, 60),
        Op::Advance(1),
        plain(0, Jti::Reuse, 60),
        plain(1, Jti::New, 1),
        // `indexer`'s live `jti`, now `keyless-id`'s too: another entry.
        plain(0, Jti::New, 60),
        plain(3, Jti::Borrow, 60),
        plain(3, Jti::New, 60),
        Op::Replay,
        // No `scope` from `indexer`, which is not allowed the default's
        // `calendar:read`: granted `notes:read` alone.
        plain(0, Jti::New, 60),
        // The issuer beside another audience, in either order: not the
        // sole audience, so `invalid_client`.
        Op::Request(Req {
            signer: 0,
            grant: Grant::ClientCredentials,
            auth: Auth::Assertion(Shape::Bad(Bad::AudIssuerAndOther)),
            jti: Jti::New,
            exp_in: 60,
            resources: vec![0],
            scope: None,
        }),
        Op::Request(Req {
            signer: 0,
            grant: Grant::ClientCredentials,
            auth: Auth::Assertion(Shape::Bad(Bad::AudOtherAndIssuer)),
            jti: Jti::New,
            exp_in: 60,
            resources: vec![0],
            scope: None,
        }),
        // A `typ` with the `application/` prefix, in mixed case, is accepted.
        Op::Request(Req {
            signer: 1,
            grant: Grant::ClientCredentials,
            auth: Auth::Assertion(Shape::Valid(Valid::TypApplication)),
            jti: Jti::New,
            exp_in: 60,
            resources: vec![0],
            scope: None,
        }),
    ];
    rt.block_on(run(ops)).unwrap();
}

/// A client allowed a scope is allowed every scope it implies (ADR-0015):
/// `reporter`, allowed `admin` and `calendar:read`, is granted
/// `notes:read` and `notes:write` when it asks for them, each name as
/// asked, and the whole default, `notes:read` and `calendar:read`, when it
/// asks for nothing. `indexer`,
/// allowed `notes:write` and `notes:read`, is still refused `admin`, which
/// implies them and is not implied by them. Matching names exactly, not
/// through the implications, fails the first three requests.
#[test]
fn a_scope_implied_by_an_allowed_one_is_granted() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let ask = |signer: usize, scope: Option<Vec<&'static str>>| {
        Op::Request(Req {
            signer,
            grant: Grant::ClientCredentials,
            auth: Auth::Assertion(Shape::Valid(Valid::Plain)),
            jti: Jti::New,
            exp_in: 60,
            resources: vec![0],
            scope,
        })
    };
    let ops = vec![
        ask(1, Some(vec!["notes:read"])),
        ask(1, Some(vec!["notes:write", "notes:read"])),
        ask(1, None),
        ask(0, Some(vec!["admin"])),
    ];
    rt.block_on(run(ops)).unwrap();
}
