//! Model-based test of the bearer challenge (ADR-0011). Random requests,
//! with no credential, another scheme, two headers, or a token that may be
//! refused and may lack the required scope, are sent to the guarded
//! subtree and to a handler that takes the extractor, of a resource server
//! with and without a required scope. Each answer is compared with a plain
//! model that writes the expected status and `WWW-Authenticate` string out
//! from the description the request was generated from.
//!
//! Properties:
//! - **Served.** A request is served exactly when its one bearer token is
//!   valid and, if a scope is required, its `scope` claim is a string
//!   listing that scope as a whole word.
//! - **One challenge.** Every other request is answered with no body and
//!   exactly one `WWW-Authenticate` value: `Bearer`, then
//!   `resource_metadata` with the resource's metadata URL, then `scope`
//!   when one is required, then `error` (none for a request with no bearer
//!   token, `invalid_token` for a refused token, `insufficient_scope` for a
//!   valid token without the scope), each a quoted string.
//! - **Status.** 403 exactly for `insufficient_scope`, 401 otherwise.
//! - **One answer.** The guard and the extractor answer the same.
//!
//! Mutants seen to fail this test (ADR-0003):
//! - `invalid_token` given for a request with no token;
//! - the scope checked before the token's expiry;
//! - the scope claim matched as a substring;
//! - the `scope` parameter left out of the 401;
//! - the extractor answering a bare 401.

mod common;

use common::bearer::{rs_resource, Answer, Rs, METADATA_URL, SCOPE, T0};
use http::StatusCode;
use proptest::prelude::*;
use proptest::test_runner::TestRunner;
use serde_json::json;

/// What makes a token invalid, if anything.
#[derive(Debug, Clone, Copy)]
enum Defect {
    Expired,
    Audience,
    IdTokenType,
    NotAJwt,
}

/// The token's `scope` claim.
#[derive(Debug, Clone, Copy)]
enum ScopeClaim {
    Exact,
    AmongOthers,
    Prefix,
    Longer,
    Other,
    List,
    Missing,
}

#[derive(Debug, Clone, Copy)]
enum Auth {
    Nothing,
    OtherScheme,
    TwoHeaders,
    Token(Option<Defect>, ScopeClaim),
}

#[derive(Debug, Clone, Copy)]
struct Case {
    scoped: bool,
    auth: Auth,
    guarded: bool,
}

fn case() -> impl Strategy<Value = Case> {
    let defect = prop_oneof![
        3 => Just(None),
        1 => prop::sample::select(vec![
            Defect::Expired,
            Defect::Audience,
            Defect::IdTokenType,
            Defect::NotAJwt,
        ])
        .prop_map(Some),
    ];
    let scope = prop::sample::select(vec![
        ScopeClaim::Exact,
        ScopeClaim::AmongOthers,
        ScopeClaim::Prefix,
        ScopeClaim::Longer,
        ScopeClaim::Other,
        ScopeClaim::List,
        ScopeClaim::Missing,
    ]);
    let auth = prop_oneof![
        1 => Just(Auth::Nothing),
        1 => Just(Auth::OtherScheme),
        1 => Just(Auth::TwoHeaders),
        6 => (defect, scope).prop_map(|(d, s)| Auth::Token(d, s)),
    ];
    (any::<bool>(), auth, any::<bool>()).prop_map(|(scoped, auth, guarded)| Case {
        scoped,
        auth,
        guarded,
    })
}

/// The answer the model expects: `None` when the request is served.
fn model(c: &Case) -> Option<Answer> {
    let grants =
        |s: ScopeClaim| !c.scoped || matches!(s, ScopeClaim::Exact | ScopeClaim::AmongOthers);
    let error = match c.auth {
        Auth::Nothing | Auth::OtherScheme | Auth::TwoHeaders => None,
        Auth::Token(Some(_), _) => Some("invalid_token"),
        Auth::Token(None, s) if !grants(s) => Some("insufficient_scope"),
        Auth::Token(None, _) => return None,
    };
    let mut challenge = format!("Bearer resource_metadata=\"{METADATA_URL}\"");
    if c.scoped {
        challenge += &format!(", scope=\"{SCOPE}\"");
    }
    if let Some(e) = error {
        challenge += &format!(", error=\"{e}\"");
    }
    let status = match error {
        Some("insufficient_scope") => StatusCode::FORBIDDEN,
        _ => StatusCode::UNAUTHORIZED,
    };
    Some(Answer::refused(status, &challenge))
}

fn token(rs: &Rs, defect: Option<Defect>, scope: ScopeClaim) -> String {
    if matches!(defect, Some(Defect::NotAJwt)) {
        return "not-a-jwt".to_string();
    }
    rs.with(|h, c| {
        match scope {
            ScopeClaim::Exact => c["scope"] = json!(SCOPE),
            ScopeClaim::AmongOthers => c["scope"] = json!(format!("openid {SCOPE} email")),
            ScopeClaim::Prefix => c["scope"] = json!(&SCOPE[..SCOPE.len() - 1]),
            ScopeClaim::Longer => c["scope"] = json!(format!("{SCOPE}x")),
            ScopeClaim::Other => c["scope"] = json!("mcp"),
            ScopeClaim::List => c["scope"] = json!([SCOPE]),
            ScopeClaim::Missing => {
                c.as_object_mut().unwrap().remove("scope");
            }
        }
        match defect {
            Some(Defect::Expired) => c["exp"] = json!(T0),
            Some(Defect::Audience) => c["aud"] = json!("https://mcp.test/other"),
            Some(Defect::IdTokenType) => h["typ"] = json!("JWT"),
            Some(Defect::NotAJwt) | None => {}
        }
    })
}

async fn run(unscoped: &Rs, scoped: &Rs, c: Case) -> Result<(), TestCaseError> {
    let rs = if c.scoped { scoped } else { unscoped };
    let path = if c.guarded { "/mcp" } else { "/whoami" };
    let good = format!("Bearer {}", rs.good());
    let got = match c.auth {
        Auth::Nothing => rs.get(path, &[]).await,
        Auth::OtherScheme => {
            rs.get(path, &[("authorization", "Basic dXNlcjpwYXNz")])
                .await
        }
        Auth::TwoHeaders => {
            rs.get(path, &[("authorization", &good), ("authorization", &good)])
                .await
        }
        Auth::Token(d, s) => {
            let auth = format!("Bearer {}", token(rs, d, s));
            rs.get(path, &[("authorization", &auth)]).await
        }
    };
    match model(&c) {
        Some(expected) => prop_assert_eq!(got, expected, "{:?}", c),
        None => {
            prop_assert_eq!(got.status, StatusCode::OK, "{:?}", c);
            prop_assert!(got.challenges.is_empty(), "{:?}", c);
        }
    }
    Ok(())
}

#[test]
fn the_challenge_matches_the_model() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (unscoped, scoped) =
        rt.block_on(async { (rs_resource(None).await, rs_resource(Some(SCOPE)).await) });
    let mut runner = TestRunner::new(ProptestConfig::with_cases(512));
    let result = runner.run(&case(), |c| rt.block_on(run(&unscoped, &scoped, c)));
    if let Err(err) = result {
        panic!("{err}");
    }
}
