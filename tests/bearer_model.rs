//! Model-based test of bearer validation (ADR-0010). Random access tokens,
//! each varying in issuer, audience, expiry, not-before, `typ`, forbidden
//! header members, signature, subject and JSON shape, are sent in random
//! ways at random instants, and what an unguarded observer route sees of
//! each request is checked against a plain model. The model decides from
//! the description a token was generated from, never through the code
//! under test.
//!
//! Properties:
//! - **Acceptance.** A request carries a principal exactly when it has one
//!   `Authorization: Bearer` header whose token is signed by the published
//!   key, names `typ` `at+jwt` (any case, or its media type) and no `crit`
//!   or `cty` member whatever its value, has a JSON object for its header
//!   and its claims with no member given twice, names the configured
//!   issuer exactly (whitespace, a trailing slash, a prefix, a case change
//!   or a longer string is another issuer), has the resource itself as its
//!   `aud` string or in its `aud` list of strings (a prefix of it, a longer
//!   URI, a trailing slash or a case change is another resource), names a
//!   non-empty string `sub`, is before `exp` and not before `nbf` on the
//!   host clock, to the nanosecond, names `iat` as a NumericDate (never
//!   compared with the clock), and names a non-empty `jti` and a
//!   non-empty `client_id`.
//! - **The principal.** It is that `sub` and the configured issuer, with no
//!   session, never a principal attached further out.
//! - **No fallback.** A refused bearer token with a live session cookie
//!   yields nothing; so does the cookie alone, and the token in the query
//!   string, under another scheme or in two headers.
//! - **Stripping.** No request reaches the observer with an
//!   `Authorization` header, whether its token was accepted or not.
//!
//! Mutants seen to fail this test (ADR-0003):
//! - no `typ` check; `>` for `>=` at `exp`; `<=` for `<` at `nbf`;
//! - no `aud` check; a single `aud` accepted when the resource starts with
//!   it; a listed `aud` accepted when it starts with the resource;
//! - `iss` compared after `trim()`;
//! - no `crit` or `cty` check; `crit` refused only as a non-empty list;
//! - a list or a member given twice read as an object;
//! - the `Authorization` header removed only when the token is accepted;
//! - no `iat`, `jti` or `client_id` check.

mod common;

use std::time::Duration;

use axum::body::Body;
use common::bearer::{expected, rs, Observed, Rs, RESOURCE, SERVICE, T0, USER};
use common::fake_idp::By;
use http::Request;
use janiform::{
    IssuerId, Principal, SessionDigest, SessionId, SessionRecord, SessionStore, SubjectId,
};
use proptest::prelude::*;
use proptest::test_runner::TestRunner;
use serde_json::{json, Value};
use tower::ServiceExt;

/// The issuer a token names.
#[derive(Debug, Clone, Copy)]
enum Iss {
    Right,
    /// The issuer with a change: see [`near_miss_issuer`].
    NearMiss(usize),
    Missing,
    NotAString,
}

const ISSUER_NEAR_MISSES: usize = 8;

fn near_miss_issuer(issuer: &str, i: usize) -> String {
    match i {
        0 => format!(" {issuer}"),
        1 => format!("{issuer} "),
        2 => format!("\t{issuer}"),
        3 => format!("{issuer}/"),
        4 => issuer.to_uppercase(),
        5 => issuer[..issuer.len() - 1].to_string(),
        6 => format!("{issuer}0"),
        _ => "http://wrong-issuer.test".to_string(),
    }
}

/// One `aud` entry.
#[derive(Debug, Clone, Copy, PartialEq)]
enum AudEntry {
    Resource,
    TrailingSlash,
    Upper,
    /// A strict prefix of the resource.
    Prefix,
    /// The resource as a strict prefix of it.
    Longer,
    Spaced,
    Other,
    NotAString,
}

fn aud_value(e: AudEntry) -> Value {
    match e {
        AudEntry::Resource => json!(RESOURCE),
        AudEntry::TrailingSlash => json!(format!("{RESOURCE}/")),
        AudEntry::Upper => json!(RESOURCE.to_uppercase()),
        AudEntry::Prefix => json!("https://mcp.test"),
        AudEntry::Longer => json!(format!("{RESOURCE}/tools")),
        AudEntry::Spaced => json!(format!(" {RESOURCE}")),
        AudEntry::Other => json!("https://other.test/mcp"),
        AudEntry::NotAString => json!(7),
    }
}

#[derive(Debug, Clone)]
enum Aud {
    Missing,
    One(AudEntry),
    List(Vec<AudEntry>),
}

/// A time claim, in half-seconds after T0, or a value that is not a time.
#[derive(Debug, Clone, Copy)]
enum Time {
    At(u64),
    NotANumber,
    Negative,
}

#[derive(Debug, Clone, Copy)]
enum Typ {
    AtJwt,
    MediaType,
    Upper,
    Jwt,
    Missing,
    Spaced,
}

/// A member the header must not carry, with the value it carries.
#[derive(Debug, Clone, Copy)]
enum Forbidden {
    None,
    Crit(usize),
    Cty(usize),
}

fn forbidden_value(i: usize) -> Value {
    [
        json!(null),
        json!([]),
        json!(["exp"]),
        json!(""),
        json!("JWT"),
    ][i % 5]
        .clone()
}

#[derive(Debug, Clone, Copy)]
enum Sig {
    Good,
    Foreign,
    AlgNone,
    Hs256WithPublicKey,
}

#[derive(Debug, Clone, Copy)]
enum Sub {
    User,
    Service,
    Empty,
    Missing,
    NotAString,
}

/// A required string claim (`jti`, `client_id`): present with a value, an
/// empty string, or missing.
#[derive(Debug, Clone, Copy)]
enum ReqStr {
    Present,
    Empty,
    Missing,
}

fn req_str() -> impl Strategy<Value = ReqStr> {
    prop_oneof![
        12 => Just(ReqStr::Present),
        1 => Just(ReqStr::Empty),
        1 => Just(ReqStr::Missing),
    ]
}

/// The JSON shape of the header and claims.
#[derive(Debug, Clone, Copy)]
enum Shape {
    Objects,
    /// The claims as a list of the values janiform reads, in order.
    ClaimsList,
    /// The header as a list of the values janiform reads, in order.
    HeaderList,
    ClaimsScalar,
    /// The claims with this member given a second time.
    ClaimsTwice(&'static str),
    /// The header with this member given a second time.
    HeaderTwice(&'static str),
}

/// How the request carries the token.
#[derive(Debug, Clone, Copy)]
enum Place {
    /// `Authorization: Bearer` with this many spaces.
    Bearer(usize),
    LowerCaseScheme,
    Query,
    Basic,
    Twice,
    /// The bearer header, and a live session cookie.
    BearerAndCookie,
    /// A live session cookie only.
    CookieOnly,
    /// The bearer header, through a router that attached a principal
    /// further out.
    Upstream,
}

#[derive(Debug, Clone)]
struct Step {
    iss: Iss,
    aud: Aud,
    exp: Option<Time>,
    nbf: Option<Time>,
    typ: Typ,
    forbidden: Forbidden,
    sig: Sig,
    sub: Sub,
    shape: Shape,
    place: Place,
    /// The clock, in half-seconds after T0.
    at: u64,
    /// Nanoseconds added to `at`: -1, 0 or +1.
    nudge: i8,
    /// `iat`: present and a NumericDate, or not (RFC 9068, section 2.2).
    /// Never compared with the clock (ADR-0010: no clock skew; `iat` is
    /// checked only as a NumericDate), so, unlike `exp` and `nbf`, its
    /// value never matters, only its shape.
    iat: Option<Time>,
    /// `jti`, required by RFC 9068, section 2.2.
    jti: ReqStr,
    /// `client_id`, required by RFC 9068, section 2.2.
    client_id: ReqStr,
}

fn time() -> impl Strategy<Value = Time> {
    prop_oneof![
        12 => (0..12u64).prop_map(Time::At),
        1 => Just(Time::NotANumber),
        1 => Just(Time::Negative),
    ]
}

fn aud_entry() -> impl Strategy<Value = AudEntry> {
    prop_oneof![
        6 => Just(AudEntry::Resource),
        1 => Just(AudEntry::TrailingSlash),
        1 => Just(AudEntry::Upper),
        1 => Just(AudEntry::Prefix),
        1 => Just(AudEntry::Longer),
        1 => Just(AudEntry::Spaced),
        1 => Just(AudEntry::Other),
        1 => Just(AudEntry::NotAString),
    ]
}

fn step() -> impl Strategy<Value = Step> {
    let iss = prop_oneof![
        10 => Just(Iss::Right),
        3 => (0..ISSUER_NEAR_MISSES).prop_map(Iss::NearMiss),
        1 => Just(Iss::Missing),
        1 => Just(Iss::NotAString),
    ];
    let aud = prop_oneof![
        1 => Just(Aud::Missing),
        4 => aud_entry().prop_map(Aud::One),
        5 => prop::collection::vec(aud_entry(), 0..4).prop_map(Aud::List),
    ];
    let typ = prop_oneof![
        10 => Just(Typ::AtJwt),
        1 => Just(Typ::MediaType),
        1 => Just(Typ::Upper),
        1 => Just(Typ::Jwt),
        1 => Just(Typ::Missing),
        1 => Just(Typ::Spaced),
    ];
    let forbidden = prop_oneof![
        12 => Just(Forbidden::None),
        1 => (0..5usize).prop_map(Forbidden::Crit),
        1 => (0..5usize).prop_map(Forbidden::Cty),
    ];
    let sig = prop_oneof![
        12 => Just(Sig::Good),
        1 => Just(Sig::Foreign),
        1 => Just(Sig::AlgNone),
        1 => Just(Sig::Hs256WithPublicKey),
    ];
    let sub = prop_oneof![
        8 => Just(Sub::User),
        4 => Just(Sub::Service),
        1 => Just(Sub::Empty),
        1 => Just(Sub::Missing),
        1 => Just(Sub::NotAString),
    ];
    let shape = prop_oneof![
        16 => Just(Shape::Objects),
        1 => Just(Shape::ClaimsList),
        1 => Just(Shape::HeaderList),
        1 => Just(Shape::ClaimsScalar),
        1 => prop::sample::select(vec!["sub", "aud", "jti", "iat", "client_id"])
            .prop_map(Shape::ClaimsTwice),
        1 => prop::sample::select(vec!["typ", "kid", "x5t"]).prop_map(Shape::HeaderTwice),
    ];
    let place = prop_oneof![
        8 => (1..4usize).prop_map(Place::Bearer),
        1 => Just(Place::LowerCaseScheme),
        1 => Just(Place::Query),
        1 => Just(Place::Basic),
        1 => Just(Place::Twice),
        2 => Just(Place::BearerAndCookie),
        1 => Just(Place::CookieOnly),
        2 => Just(Place::Upstream),
    ];
    (
        (
            iss,
            aud,
            prop::option::weighted(0.95, time()),
            prop::option::weighted(0.3, time()),
        ),
        (typ, forbidden, sig, sub, shape),
        (place, 0..12u64, -1i8..=1),
        (prop::option::weighted(0.95, time()), req_str(), req_str()),
    )
        .prop_map(
            |(
                (iss, aud, exp, nbf),
                (typ, forbidden, sig, sub, shape),
                (place, at, nudge),
                (iat, jti, client_id),
            )| Step {
                iss,
                aud,
                exp,
                nbf,
                typ,
                forbidden,
                sig,
                sub,
                shape,
                place,
                at,
                nudge,
                iat,
                jti,
                client_id,
            },
        )
}

/// Nanoseconds after T0 for `half` half-seconds and `nudge` nanoseconds.
fn nanos(half: u64, nudge: i8) -> i128 {
    i128::from(half) * 500_000_000 + i128::from(nudge)
}

/// The clock of step `s`, in nanoseconds after T0. The clock does not go
/// below T0.
fn now(s: &Step) -> i128 {
    nanos(s.at, s.nudge).max(0)
}

/// Whether the token described by `s` passes every check, by the model.
fn model_valid(s: &Step) -> Option<&'static str> {
    let now = now(s);
    let iss = matches!(s.iss, Iss::Right);
    let aud = match &s.aud {
        Aud::Missing => false,
        Aud::One(e) => *e == AudEntry::Resource,
        // A list must hold strings only, and the resource among them.
        Aud::List(all) => !all.contains(&AudEntry::NotAString) && all.contains(&AudEntry::Resource),
    };
    let exp = match s.exp {
        Some(Time::At(e)) => now < nanos(e, 0),
        _ => false,
    };
    let nbf = match s.nbf {
        None => true,
        Some(Time::At(n)) => now >= nanos(n, 0),
        Some(_) => false,
    };
    let typ = matches!(s.typ, Typ::AtJwt | Typ::MediaType | Typ::Upper);
    let header = matches!(s.forbidden, Forbidden::None);
    let sig = matches!(s.sig, Sig::Good);
    let shape = matches!(s.shape, Shape::Objects);
    let sub = match s.sub {
        Sub::User => Some(USER),
        Sub::Service => Some(SERVICE),
        _ => None,
    };
    // Present and a NumericDate (RFC 9068, section 2.2). Whatever it
    // names: `iat` is checked only as a NumericDate, never against the
    // clock (ADR-0010: no clock skew; iat is checked only as a
    // NumericDate).
    let iat = matches!(s.iat, Some(Time::At(_)));
    // Present and non-empty (RFC 9068, section 2.2).
    let jti = matches!(s.jti, ReqStr::Present);
    // Present and non-empty (RFC 9068, section 2.2).
    let client_id = matches!(s.client_id, ReqStr::Present);
    if iss && aud && exp && nbf && typ && header && sig && shape && iat && jti && client_id {
        sub
    } else {
        None
    }
}

/// The subject the observer should see the request carry, by the model.
fn model(s: &Step) -> Option<&'static str> {
    match s.place {
        Place::Bearer(_) | Place::LowerCaseScheme | Place::BearerAndCookie | Place::Upstream => {
            model_valid(s)
        }
        Place::Query | Place::Basic | Place::Twice | Place::CookieOnly => None,
    }
}

fn time_value(t: Time) -> Value {
    match t {
        // Half-seconds are exact in binary floating point.
        Time::At(h) => json!(T0 as f64 + h as f64 / 2.0),
        Time::NotANumber => json!("2000000600"),
        Time::Negative => json!(-1),
    }
}

fn token(rs: &Rs, s: &Step) -> String {
    let mut h = json!({ "alg": "EdDSA", "kid": rs.idp.signer_kid() });
    match s.typ {
        Typ::AtJwt => h["typ"] = json!("at+jwt"),
        Typ::MediaType => h["typ"] = json!("application/at+jwt"),
        Typ::Upper => h["typ"] = json!("AT+JWT"),
        Typ::Jwt => h["typ"] = json!("JWT"),
        Typ::Missing => {}
        Typ::Spaced => h["typ"] = json!("at+jwt "),
    }
    match s.forbidden {
        Forbidden::None => {}
        Forbidden::Crit(i) => h["crit"] = forbidden_value(i),
        Forbidden::Cty(i) => h["cty"] = forbidden_value(i),
    }
    let mut c = json!({});
    match s.iat {
        Some(t) => c["iat"] = time_value(t),
        None => {
            c.as_object_mut().unwrap().remove("iat");
        }
    }
    match s.jti {
        ReqStr::Present => c["jti"] = json!("j"),
        ReqStr::Empty => c["jti"] = json!(""),
        ReqStr::Missing => {
            c.as_object_mut().unwrap().remove("jti");
        }
    }
    match s.client_id {
        ReqStr::Present => c["client_id"] = json!("mcp-client"),
        ReqStr::Empty => c["client_id"] = json!(""),
        ReqStr::Missing => {
            c.as_object_mut().unwrap().remove("client_id");
        }
    }
    match s.iss {
        Iss::Right => c["iss"] = json!(rs.idp.issuer),
        Iss::NearMiss(i) => c["iss"] = json!(near_miss_issuer(&rs.idp.issuer, i)),
        Iss::Missing => {}
        Iss::NotAString => c["iss"] = json!(["not", "a", "string"]),
    }
    match &s.aud {
        Aud::Missing => {}
        Aud::One(e) => c["aud"] = aud_value(*e),
        Aud::List(all) => c["aud"] = Value::Array(all.iter().map(|e| aud_value(*e)).collect()),
    }
    if let Some(t) = s.exp {
        c["exp"] = time_value(t);
    }
    if let Some(t) = s.nbf {
        c["nbf"] = time_value(t);
    }
    match s.sub {
        Sub::User => c["sub"] = json!(USER),
        Sub::Service => c["sub"] = json!(SERVICE),
        Sub::Empty => c["sub"] = json!(""),
        Sub::Missing => {}
        Sub::NotAString => c["sub"] = json!(7),
    }
    let by = match s.sig {
        Sig::Good => By::Signer,
        Sig::Foreign => By::Foreign,
        Sig::AlgNone => {
            h["alg"] = json!("none");
            By::Unsigned
        }
        Sig::Hs256WithPublicKey => {
            h["alg"] = json!("HS256");
            By::Hmac(rs.idp.public_jwk(0).to_string().into_bytes())
        }
    };
    let field = |v: &Value, k: &str| v.get(k).cloned().unwrap_or(Value::Null);
    let twice = |v: &Value, k: &str| {
        let text = v.to_string();
        let again = format!(
            "{},{}:{}}}",
            text.strip_suffix('}').unwrap(),
            json!(k),
            field(v, k)
        );
        // A member that was absent is given twice all the same.
        if v.get(k).is_none() {
            format!(
                "{},{}:1,{}:1}}",
                text.strip_suffix('}').unwrap(),
                json!(k),
                json!(k)
            )
        } else {
            again
        }
    };
    let (header, claims) = match s.shape {
        Shape::Objects => (h.to_string(), c.to_string()),
        Shape::ClaimsList => (
            h.to_string(),
            json!(["iss", "sub", "aud", "exp", "nbf"].map(|k| field(&c, k))).to_string(),
        ),
        Shape::HeaderList => (
            json!(["alg", "typ", "kid"].map(|k| field(&h, k))).to_string(),
            c.to_string(),
        ),
        Shape::ClaimsScalar => (h.to_string(), json!("claims").to_string()),
        Shape::ClaimsTwice(k) => (h.to_string(), twice(&c, k)),
        Shape::HeaderTwice(k) => (twice(&h, k), c.to_string()),
    };
    use base64::Engine as _;
    let b64 = |t: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(t);
    rs.idp
        .sign_input(&format!("{}.{}", b64(&header), b64(&claims)), by)
}

/// The live session a cookie names, saved once.
const SESSION: &str = "live-session";

async fn send(rs: &Rs, s: &Step, t: &str) -> Observed {
    let cookie = format!("{}={SESSION}", janiform::SESSION_COOKIE);
    let mut path = "/observe".to_string();
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut router = rs.router.clone();
    match s.place {
        Place::Bearer(n) => headers.push((
            "authorization".into(),
            format!("Bearer{}{t}", " ".repeat(n)),
        )),
        Place::LowerCaseScheme => headers.push(("authorization".into(), format!("bearer {t}"))),
        Place::Query => path = format!("/observe?access_token={t}"),
        Place::Basic => headers.push(("authorization".into(), format!("Basic {t}"))),
        Place::Twice => {
            headers.push(("authorization".into(), format!("Bearer {t}")));
            headers.push(("authorization".into(), format!("Bearer {t}")));
        }
        Place::BearerAndCookie => {
            headers.push(("authorization".into(), format!("Bearer {t}")));
            headers.push(("cookie".into(), cookie));
        }
        Place::CookieOnly => headers.push(("cookie".into(), cookie)),
        Place::Upstream => {
            headers.push(("authorization".into(), format!("Bearer {t}")));
            router = router.layer(axum::Extension(forged()));
        }
    }
    let mut req = Request::get(&path);
    for (k, v) in &headers {
        req = req.header(k.as_str(), v.as_str());
    }
    let before = rs.observed.lock().unwrap().len();
    router
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let observed = rs.observed.lock().unwrap();
    assert_eq!(
        observed.len(),
        before + 1,
        "the observer served the request"
    );
    observed[before].clone()
}

/// A principal a layer further out attached; janiform's layer drops it.
fn forged() -> Principal {
    Principal {
        subject: SubjectId::new("forged"),
        issuer: IssuerId::new("http://forged.test"),
        session: Some(SessionId::new(SESSION)),
    }
}

async fn run(rs: &Rs, steps: Vec<Step>) -> Result<(), TestCaseError> {
    for s in steps {
        let t = token(rs, &s);
        let at = Duration::from_nanos(now(&s) as u64);
        rs.clock.set(common::bearer::t0() + at);
        let (principal, saw_authorization) = send(rs, &s, &t).await;
        let want = model(&s).map(|sub| expected(&rs.idp.issuer, sub));
        prop_assert_eq!(principal, want, "{:?}", s);
        prop_assert!(
            !saw_authorization,
            "Authorization reached the observer: {:?}",
            s
        );
    }
    Ok(())
}

// One provider and one resource server serve every case: nothing a step
// does changes them except the clock, which each step sets. Most fields of
// a generated token are correct, so most steps differ from an accepted
// token in one or two ways.
#[test]
fn bearer_validation_matches_the_model() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let rs = rt.block_on(async {
        let rs = rs().await;
        // A live session, for the steps that send its cookie: in bearer
        // mode it never authenticates.
        rs.sessions
            .save(
                SessionRecord {
                    digest: SessionDigest::of(&SessionId::new(SESSION)),
                    subject: SubjectId::new(USER),
                    issuer: IssuerId::new(&rs.idp.issuer),
                    expires_at: common::bearer::t0() + Duration::from_secs(1 << 30),
                    auth_time: None,
                },
                common::bearer::t0(),
            )
            .await
            .unwrap();
        rs
    });
    let mut runner = TestRunner::new(ProptestConfig::with_cases(512));
    let result = runner.run(&proptest::collection::vec(step(), 1..8), |steps| {
        rt.block_on(run(&rs, steps))
    });
    if let Err(err) = result {
        panic!("{err}");
    }
}
