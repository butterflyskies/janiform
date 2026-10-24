//! Model-based test of bearer validation (ADR-0010). Random access tokens,
//! each varying in issuer, audience, expiry, not-before, `typ`, signature,
//! subject and where the request carries it, are sent at random instants,
//! and each answer is checked against a plain model.
//!
//! Invariant: a request yields a principal exactly when it carries one
//! `Authorization: Bearer` token that is signed by a published key with an
//! asymmetric algorithm, has `typ` `at+jwt`, names the configured issuer,
//! has this resource among its audiences, is before `exp` and not before
//! `nbf` on the host clock, and names a non-empty `sub`. That principal is
//! the configured issuer and that `sub`, with no session. The model computes
//! the answer from the token's description, never through the code under
//! test.
//!
//! Mutants checked by hand against this test (ADR-0003):
//! - no `typ` check: fails on a `JWT` or missing `typ`.
//! - `>` for `>=` at `exp`: fails when the clock is exactly at `exp`.
//! - no `aud` check: fails on another audience.
//! - no `iss` check, no signature check, `<=` for `<` at `nbf`, two
//!   `Authorization` headers taken as one, an empty `sub` accepted: each
//!   fails.

mod common;

use std::time::Duration;

use common::bearer::{expected, rs, Rs, RESOURCE, SERVICE, T0, USER};
use common::fake_idp::By;
use http::StatusCode;
use proptest::prelude::*;
use proptest::test_runner::TestRunner;
use serde_json::{json, Value};

#[derive(Debug, Clone, Copy)]
enum Iss {
    Right,
    Wrong,
    Missing,
}

#[derive(Debug, Clone, Copy)]
enum Aud {
    Resource,
    ListWithResource,
    ListWithout,
    Other,
    Missing,
}

#[derive(Debug, Clone, Copy)]
enum Typ {
    AtJwt,
    MediaType,
    Upper,
    Jwt,
    Missing,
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
}

#[derive(Debug, Clone, Copy)]
enum Place {
    Bearer,
    LowerCaseScheme,
    Query,
    Basic,
    Twice,
}

#[derive(Debug, Clone)]
struct Step {
    iss: Iss,
    aud: Aud,
    /// Seconds after T0.
    exp: Option<u64>,
    nbf: Option<u64>,
    typ: Typ,
    sig: Sig,
    sub: Sub,
    place: Place,
    /// Where the clock is when the request is sent, in seconds after T0.
    at: u64,
}

fn step() -> impl Strategy<Value = Step> {
    let iss = prop_oneof![8 => Just(Iss::Right), 1 => Just(Iss::Wrong), 1 => Just(Iss::Missing)];
    let aud = prop_oneof![
        5 => Just(Aud::Resource),
        3 => Just(Aud::ListWithResource),
        1 => Just(Aud::ListWithout),
        1 => Just(Aud::Other),
        1 => Just(Aud::Missing),
    ];
    let typ = prop_oneof![
        6 => Just(Typ::AtJwt),
        1 => Just(Typ::MediaType),
        1 => Just(Typ::Upper),
        1 => Just(Typ::Jwt),
        1 => Just(Typ::Missing),
    ];
    let sig = prop_oneof![
        10 => Just(Sig::Good),
        1 => Just(Sig::Foreign),
        1 => Just(Sig::AlgNone),
        1 => Just(Sig::Hs256WithPublicKey),
    ];
    let sub = prop_oneof![
        6 => Just(Sub::User),
        3 => Just(Sub::Service),
        1 => Just(Sub::Empty),
        1 => Just(Sub::Missing),
    ];
    let place = prop_oneof![
        10 => Just(Place::Bearer),
        1 => Just(Place::LowerCaseScheme),
        1 => Just(Place::Query),
        1 => Just(Place::Basic),
        1 => Just(Place::Twice),
    ];
    // Small ranges, so the clock often lands exactly on exp or nbf.
    let t = || 0..8u64;
    (
        iss,
        aud,
        prop::option::weighted(0.95, 0..12u64),
        prop::option::weighted(0.3, t()),
        typ,
        sig,
        sub,
        place,
        t(),
    )
        .prop_map(|(iss, aud, exp, nbf, typ, sig, sub, place, at)| Step {
            iss,
            aud,
            exp,
            nbf,
            typ,
            sig,
            sub,
            place,
            at,
        })
}

/// The subject the model expects, or `None` for a refusal.
fn model(s: &Step) -> Option<&'static str> {
    let iss = matches!(s.iss, Iss::Right);
    let aud = matches!(s.aud, Aud::Resource | Aud::ListWithResource);
    let exp = s.exp.is_some_and(|exp| s.at < exp);
    let nbf = s.nbf.is_none_or(|nbf| s.at >= nbf);
    let typ = matches!(s.typ, Typ::AtJwt | Typ::MediaType | Typ::Upper);
    let sig = matches!(s.sig, Sig::Good);
    let place = matches!(s.place, Place::Bearer | Place::LowerCaseScheme);
    let sub = match s.sub {
        Sub::User => Some(USER),
        Sub::Service => Some(SERVICE),
        Sub::Empty | Sub::Missing => None,
    };
    (iss && aud && exp && nbf && typ && sig && place).then_some(sub)?
}

fn token(rs: &Rs, s: &Step) -> String {
    let mut h = rs.header();
    match s.typ {
        Typ::AtJwt => h["typ"] = json!("at+jwt"),
        Typ::MediaType => h["typ"] = json!("application/at+jwt"),
        Typ::Upper => h["typ"] = json!("AT+JWT"),
        Typ::Jwt => h["typ"] = json!("JWT"),
        Typ::Missing => {
            h.as_object_mut().unwrap().remove("typ");
        }
    }
    let mut c = json!({ "iat": T0, "jti": "j" });
    let set = |c: &mut Value, k: &str, v: Value| {
        c[k] = v;
    };
    match s.iss {
        Iss::Right => set(&mut c, "iss", json!(rs.idp.issuer)),
        Iss::Wrong => set(&mut c, "iss", json!("http://wrong-issuer.test")),
        Iss::Missing => {}
    }
    match s.aud {
        Aud::Resource => set(&mut c, "aud", json!(RESOURCE)),
        Aud::ListWithResource => set(&mut c, "aud", json!(["other", RESOURCE])),
        Aud::ListWithout => set(&mut c, "aud", json!(["other"])),
        Aud::Other => set(&mut c, "aud", json!("other")),
        Aud::Missing => {}
    }
    if let Some(exp) = s.exp {
        set(&mut c, "exp", json!(T0 + exp));
    }
    if let Some(nbf) = s.nbf {
        set(&mut c, "nbf", json!(T0 + nbf));
    }
    match s.sub {
        Sub::User => set(&mut c, "sub", json!(USER)),
        Sub::Service => {
            set(&mut c, "sub", json!(SERVICE));
            set(&mut c, "client_id", json!(SERVICE));
        }
        Sub::Empty => set(&mut c, "sub", json!("")),
        Sub::Missing => {}
    }
    match s.sig {
        Sig::Good => rs.idp.mint(&h, &c, By::Signer),
        Sig::Foreign => rs.idp.mint(&h, &c, By::Foreign),
        Sig::AlgNone => {
            h["alg"] = json!("none");
            rs.idp.mint(&h, &c, By::Unsigned)
        }
        Sig::Hs256WithPublicKey => {
            h["alg"] = json!("HS256");
            let key = rs.idp.public_jwk(0).to_string().into_bytes();
            rs.idp.mint(&h, &c, By::Hmac(key))
        }
    }
}

async fn run(rs: &Rs, steps: Vec<Step>) -> Result<(), TestCaseError> {
    for s in steps {
        let t = token(rs, &s);
        rs.clock
            .set(common::bearer::t0() + Duration::from_secs(s.at));
        let got = match s.place {
            Place::Bearer => rs.bearer(&t).await,
            Place::LowerCaseScheme => {
                rs.whoami(&[("authorization", &format!("bearer {t}"))])
                    .await
            }
            Place::Query => {
                let status = rs.send(&format!("/whoami?access_token={t}"), &[]).await;
                Err(status)
            }
            Place::Basic => rs.whoami(&[("authorization", &format!("Basic {t}"))]).await,
            Place::Twice => {
                let v = format!("Bearer {t}");
                rs.whoami(&[("authorization", &v), ("authorization", &v)])
                    .await
            }
        };
        let want = model(&s).map(|sub| expected(&rs.idp.issuer, sub));
        match want {
            Some(p) => prop_assert_eq!(got, Ok(p), "{:?}", s),
            None => prop_assert_eq!(got, Err(StatusCode::UNAUTHORIZED), "{:?}", s),
        }
    }
    Ok(())
}

// Each step verifies an EdDSA signature, which is slow in a debug build,
// so the case count is modest. Most fields of a generated token are
// correct, so most steps differ from an accepted token in one or two ways.
// One provider and one resource server serve every case: nothing a step
// does changes them except the clock, which each step sets.
#[test]
fn bearer_validation_matches_the_model() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let rs = rt.block_on(rs());
    let mut runner = TestRunner::new(ProptestConfig::with_cases(64));
    let result = runner.run(&proptest::collection::vec(step(), 1..8), |steps| {
        rt.block_on(run(&rs, steps))
    });
    if let Err(err) = result {
        panic!("{err}");
    }
}
