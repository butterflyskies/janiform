//! What a resource server answers a request it did not authenticate
//! (ADR-0011): the `WWW-Authenticate: Bearer` challenge naming its
//! metadata, with 401 for a missing or refused token and 403 for a valid
//! token that lacks the required scope. Each refusal is paired, in the same
//! test, with a token that is accepted, and each challenge is compared as
//! the exact header string, written out here rather than built by the code
//! under test.
//!
//! Mutants checked by hand (ADR-0003):
//! - the guard answers a bare 401, ignoring the challenge:
//!   `with_no_token_the_guard_and_the_extractor_name_the_metadata` fails.
//! - the scope checked before expiry: `an_expired_token_lacking_the_scope_is_401_not_403`
//!   fails.
//! - the scope claim matched as a substring: `a_valid_token_lacking_the_scope_is_answered_403`
//!   fails on `mcp:toolsx`.
//! - the scope check inside the refetch precheck:
//!   `a_token_lacking_the_scope_from_a_new_key_is_fetched_for_and_answered_403` fails.
//! - the cookie layer leaves an outer bearer layer's challenge:
//!   `the_cookie_layer_drops_a_challenge_set_further_out` fails.

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::routing::get;
use axum::Router;
use common::bearer::{rs, rs_resource, rs_scoped, Answer, Rs, METADATA_URL, SCOPE, T0, USER};
use http::{Request, StatusCode};
use janiform::{
    require_principal, AuditMode, Config, Janiform, MemorySessionStore, ProtectedResource,
    VerifiedPrincipal,
};
use serde_json::json;
use tower::ServiceExt;

/// The challenge with no scope and no error code.
const BARE: &str =
    "Bearer resource_metadata=\"https://mcp.test/.well-known/oauth-protected-resource/mcp\"";
/// The challenge for a refused token, with no scope required.
const INVALID: &str = "Bearer resource_metadata=\"https://mcp.test/.well-known/oauth-protected-resource/mcp\", error=\"invalid_token\"";
/// With [`SCOPE`] required: no token.
const SCOPED: &str = "Bearer resource_metadata=\"https://mcp.test/.well-known/oauth-protected-resource/mcp\", scope=\"mcp:tools\"";
/// With [`SCOPE`] required: a refused token.
const SCOPED_INVALID: &str = "Bearer resource_metadata=\"https://mcp.test/.well-known/oauth-protected-resource/mcp\", scope=\"mcp:tools\", error=\"invalid_token\"";
/// With [`SCOPE`] required: a valid token without it.
const INSUFFICIENT: &str = "Bearer resource_metadata=\"https://mcp.test/.well-known/oauth-protected-resource/mcp\", scope=\"mcp:tools\", error=\"insufficient_scope\"";

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

/// `GET path` with `Authorization: auth`, if any.
async fn get_with(rs: &Rs, path: &str, auth: Option<&str>) -> Answer {
    match auth {
        Some(a) => rs.get(path, &[("authorization", a)]).await,
        None => rs.get(path, &[]).await,
    }
}

/// Asserts that `auth` on the guarded `/mcp` and on the extractor's
/// `/whoami` is answered exactly `status` with `challenge`.
async fn assert_refused(rs: &Rs, auth: Option<&str>, status: StatusCode, challenge: &str) {
    for path in ["/mcp", "/whoami"] {
        assert_eq!(
            get_with(rs, path, auth).await,
            Answer::refused(status, challenge),
            "{path} {auth:?}"
        );
    }
}

/// Asserts that `auth` is served on both `/mcp` and `/whoami`.
async fn assert_served(rs: &Rs, auth: &str) {
    for path in ["/mcp", "/whoami"] {
        let got = get_with(rs, path, Some(auth)).await;
        assert_eq!(got.status, StatusCode::OK, "{path}");
        assert!(got.challenges.is_empty(), "{path}");
    }
}

#[test]
fn the_written_out_metadata_url_is_the_one_in_the_challenges() {
    assert!(BARE.contains(METADATA_URL));
    assert!(INSUFFICIENT.contains(METADATA_URL));
}

#[tokio::test]
async fn with_no_token_the_guard_and_the_extractor_name_the_metadata() {
    // RFC 6750, section 3.1: a request with no credential gets no error
    // code. The guard and the extractor answer the same (ADR-0009).
    let rs = rs().await;
    assert_refused(&rs, None, StatusCode::UNAUTHORIZED, BARE).await;
    assert_served(&rs, &bearer(&rs.good())).await;
}

#[tokio::test]
async fn another_scheme_or_an_ambiguous_header_carries_no_error_code() {
    let rs = rs().await;
    for auth in ["Basic dXNlcjpwYXNz", "DPoP abc", "Bearer", "Bearer a b"] {
        assert_refused(&rs, Some(auth), StatusCode::UNAUTHORIZED, BARE).await;
    }
    let good = bearer(&rs.good());
    let two = rs
        .get(
            "/mcp",
            &[("authorization", &good), ("authorization", &good)],
        )
        .await;
    assert_eq!(two, Answer::refused(StatusCode::UNAUTHORIZED, BARE));
    assert_served(&rs, &good).await;
}

#[tokio::test]
async fn a_refused_token_is_answered_401_invalid_token() {
    let rs = rs().await;
    let refused = [
        rs.with(|_, c| c["exp"] = json!(T0)),
        rs.with(|_, c| c["aud"] = json!("https://other.test/mcp")),
        rs.with(|_, c| c["iss"] = json!("http://wrong-issuer.test")),
        rs.with(|h, _| h["typ"] = json!("JWT")),
        "not-a-jwt".to_string(),
    ];
    for token in &refused {
        assert_refused(&rs, Some(&bearer(token)), StatusCode::UNAUTHORIZED, INVALID).await;
    }
    assert_served(&rs, &bearer(&rs.good())).await;
}

#[tokio::test]
async fn a_resource_server_with_its_metadata_merged_answers_the_same() {
    let rs = rs_resource(None).await;
    assert_refused(&rs, None, StatusCode::UNAUTHORIZED, BARE).await;
    let expired = rs.with(|_, c| c["exp"] = json!(T0));
    assert_refused(
        &rs,
        Some(&bearer(&expired)),
        StatusCode::UNAUTHORIZED,
        INVALID,
    )
    .await;
    // With no scope required, a token with any scope, or none, is served.
    for scope in [json!("other"), json!(null)] {
        let token = rs.with(|_, c| c["scope"] = scope.clone());
        assert_served(&rs, &bearer(&token)).await;
    }
}

#[tokio::test]
async fn with_a_required_scope_every_401_names_it() {
    let rs = rs_scoped().await;
    assert_refused(&rs, None, StatusCode::UNAUTHORIZED, SCOPED).await;
    let expired = rs.with(|_, c| {
        c["exp"] = json!(T0);
        c["scope"] = json!(SCOPE);
    });
    assert_refused(
        &rs,
        Some(&bearer(&expired)),
        StatusCode::UNAUTHORIZED,
        SCOPED_INVALID,
    )
    .await;
    let good = rs.with(|_, c| c["scope"] = json!(SCOPE));
    assert_served(&rs, &bearer(&good)).await;
}

#[tokio::test]
async fn a_valid_token_lacking_the_scope_is_answered_403() {
    let rs = rs_scoped().await;
    for granted in [
        "mcp:tools",
        "openid mcp:tools",
        "mcp:tools email",
        "a mcp:tools b",
    ] {
        let token = rs.with(|_, c| c["scope"] = json!(granted));
        assert_served(&rs, &bearer(&token)).await;
    }
    let lacking = [
        json!("mcp"),
        json!("mcp:tool"),
        json!("mcp:toolsx"),
        json!("MCP:TOOLS"),
        json!("openid,mcp:tools"),
        json!(""),
        json!(["mcp:tools"]),
        json!(null),
    ];
    for scope in lacking {
        let token = rs.with(|_, c| c["scope"] = scope.clone());
        assert_refused(
            &rs,
            Some(&bearer(&token)),
            StatusCode::FORBIDDEN,
            INSUFFICIENT,
        )
        .await;
    }
    let token = rs.with(|_, c| {
        c.as_object_mut().unwrap().remove("scope");
    });
    assert_refused(
        &rs,
        Some(&bearer(&token)),
        StatusCode::FORBIDDEN,
        INSUFFICIENT,
    )
    .await;
}

#[tokio::test]
async fn an_expired_token_lacking_the_scope_is_401_not_403() {
    // 403 says the token is valid in every other way, so the scope is
    // checked last.
    let rs = rs_scoped().await;
    let lacking = rs.with(|_, c| c["scope"] = json!("mcp"));
    assert_refused(
        &rs,
        Some(&bearer(&lacking)),
        StatusCode::FORBIDDEN,
        INSUFFICIENT,
    )
    .await;
    let expired = rs.with(|_, c| {
        c["scope"] = json!("mcp");
        c["exp"] = json!(T0);
    });
    assert_refused(
        &rs,
        Some(&bearer(&expired)),
        StatusCode::UNAUTHORIZED,
        SCOPED_INVALID,
    )
    .await;
}

#[tokio::test]
async fn a_token_lacking_the_scope_yields_no_principal_on_an_unguarded_route() {
    let rs = rs_scoped().await;
    let lacking = bearer(&rs.with(|_, c| c["scope"] = json!("mcp")));
    let granted = bearer(&rs.with(|_, c| c["scope"] = json!(SCOPE)));
    for auth in [&lacking, &granted] {
        assert_eq!(
            rs.send("/observe", &[("authorization", auth)]).await,
            StatusCode::OK
        );
    }
    assert_eq!(
        *rs.observed.lock().unwrap(),
        vec![(None, false), (Some(rs.expected(USER)), false)]
    );
}

#[tokio::test]
async fn a_token_lacking_the_scope_from_a_new_key_is_fetched_for_and_answered_403() {
    // The refetch precheck asks whether a token could be valid; the scope
    // does not make it invalid, so a new key is still fetched, and the
    // answer is the scope's.
    let rs = rs_scoped().await;
    let base = rs.idp.jwks_requests();
    rs.idp.rotate();
    let lacking = rs.with(|_, c| c["scope"] = json!("mcp"));
    assert_refused(
        &rs,
        Some(&bearer(&lacking)),
        StatusCode::FORBIDDEN,
        INSUFFICIENT,
    )
    .await;
    assert_eq!(rs.idp.jwks_requests(), base + 1, "one refetch");
    let granted = rs.with(|_, c| c["scope"] = json!(SCOPE));
    assert_served(&rs, &bearer(&granted)).await;
}

async fn whoami(_who: VerifiedPrincipal) -> &'static str {
    "ok"
}

#[tokio::test]
async fn the_cookie_layer_drops_a_challenge_set_further_out() {
    // Each principal layer owns the answer as it owns the VerifiedPrincipal: under
    // a cookie layer the refusal is the cookie mode's bare 401, whatever a
    // bearer layer further out decided.
    let rs = rs().await;
    let jf = Janiform::new(
        Config {
            provider: janiform::ProviderConfig::new(
                &rs.idp.issuer,
                common::fake_idp::CLIENT_ID,
                common::fake_idp::REDIRECT_URL,
            ),
            session_ttl: Duration::from_secs(3600),
        },
        Arc::new(MemorySessionStore::default()),
        AuditMode::DiagnosticOnly,
    )
    .unwrap();
    let inner = Router::new()
        .route("/whoami", get(whoami))
        .route_layer(require_principal())
        .layer(jf.layer());
    let outer = inner.clone().layer(
        jf.resource_server(&ProtectedResource::new(common::bearer::RESOURCE))
            .await
            .unwrap()
            .layer(),
    );
    let send = |router: Router| async move {
        let res = router
            .oneshot(Request::get("/whoami").body(Body::empty()).unwrap())
            .await
            .unwrap();
        (
            res.status(),
            res.headers()
                .get(http::header::WWW_AUTHENTICATE)
                .map(|v| v.to_str().unwrap().to_string()),
        )
    };
    assert_eq!(send(outer).await, (StatusCode::UNAUTHORIZED, None));
    // The control: the bearer layer alone answers with its challenge.
    let alone = Router::new()
        .route("/whoami", get(whoami))
        .route_layer(require_principal())
        .layer(
            jf.resource_server(&ProtectedResource::new(common::bearer::RESOURCE))
                .await
                .unwrap()
                .layer(),
        );
    assert_eq!(
        send(alone).await,
        (StatusCode::UNAUTHORIZED, Some(BARE.to_string()))
    );
}
