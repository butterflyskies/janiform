//! Protected resource metadata (RFC 9728; ADR-0011): a client that knows
//! only the resource's URL finds the metadata at both well-known locations,
//! and the metadata names the resource verbatim and the configured issuer
//! as its authorization server. The resource URI and the required scope
//! are checked when the resource server is built.
//!
//! Mutants checked by hand (ADR-0003):
//! - only the path-suffixed location routed:
//!   `a_client_with_no_token_finds_the_metadata_at_both_well_known_paths` fails.
//! - `offline_access` accepted as the scope:
//!   `a_bad_scope_is_refused_at_build` fails.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::bearer::{rs_resource, rs_scoped, Answer, METADATA_URL, RESOURCE, SCOPE};
use common::fake_idp::{FakeIdp, CLIENT_ID, REDIRECT_URL};
use http::StatusCode;
use janiform::{
    AuditMode, Config, Janiform, MemorySessionStore, OidcError, ProtectedResource, ProviderConfig,
    RESOURCE_METADATA_PATH,
};
use serde_json::{json, Value};

/// The `resource_metadata` URL in a challenge, read with a small parser of
/// its own: `resource_metadata="..."`.
fn resource_metadata(challenge: &str) -> String {
    let start = challenge
        .find("resource_metadata=\"")
        .expect("a resource_metadata parameter")
        + "resource_metadata=\"".len();
    let len = challenge[start..].find('"').expect("a closing quote");
    challenge[start..start + len].to_string()
}

/// The path of an `https://mcp.test` URL.
fn path_of(url: &str) -> &str {
    url.strip_prefix("https://mcp.test")
        .expect("a URL on the resource's host")
}

fn document(answer: &Answer) -> Value {
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.content_type.as_deref(), Some("application/json"));
    assert!(answer.challenges.is_empty());
    serde_json::from_slice(&answer.body).expect("a JSON document")
}

#[tokio::test]
async fn a_client_with_no_token_finds_the_metadata_at_both_well_known_paths() {
    let rs = rs_scoped().await;
    // A 2025-06-18 client follows the challenge.
    let refused = rs.get("/mcp", &[]).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    let url = resource_metadata(&refused.challenges[0]);
    assert_eq!(url, METADATA_URL);
    // A 2026-07-28 client may instead probe both well-known locations,
    // with no header at all.
    let expected = json!({
        "resource": RESOURCE,
        "authorization_servers": [rs.idp.issuer],
        "bearer_methods_supported": ["header"],
        "scopes_supported": [SCOPE],
    });
    for path in [
        path_of(&url),
        "/.well-known/oauth-protected-resource/mcp",
        "/.well-known/oauth-protected-resource",
    ] {
        assert_eq!(document(&rs.get(path, &[]).await), expected, "{path}");
    }
    assert_eq!(
        RESOURCE_METADATA_PATH,
        "/.well-known/oauth-protected-resource"
    );
    // The metadata is served beside a guard that refuses the same client,
    // and a client with a token is served too.
    assert_eq!(
        rs.get("/mcp", &[]).await.status,
        StatusCode::UNAUTHORIZED,
        "the guard still refuses"
    );
    let token = rs.with(|_, c| c["scope"] = json!(SCOPE));
    let auth = format!("Bearer {token}");
    assert_eq!(
        rs.send("/mcp", &[("authorization", &auth)]).await,
        StatusCode::OK
    );
    let with_token = rs
        .get(
            "/.well-known/oauth-protected-resource",
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(document(&with_token), expected);
}

#[tokio::test]
async fn without_a_scope_the_metadata_lists_none() {
    let rs = rs_resource(None).await;
    let expected = json!({
        "resource": RESOURCE,
        "authorization_servers": [rs.idp.issuer],
        "bearer_methods_supported": ["header"],
    });
    for path in [
        "/.well-known/oauth-protected-resource/mcp",
        "/.well-known/oauth-protected-resource",
    ] {
        assert_eq!(document(&rs.get(path, &[]).await), expected, "{path}");
    }
    // Neither a near miss of the path nor another method is metadata.
    for path in [
        "/.well-known/oauth-protected-resource/mc",
        "/.well-known/oauth-protected-resource/mcp/x",
        "/.well-known/oauth-authorization-server",
    ] {
        assert_eq!(
            rs.get(path, &[]).await.status,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
}

async fn janiform(idp: &FakeIdp) -> Janiform {
    Janiform::new(
        Config {
            provider: ProviderConfig::new(&idp.issuer, CLIENT_ID, REDIRECT_URL),
            session_ttl: Duration::from_secs(3600),
        },
        Arc::new(MemorySessionStore::default()),
        AuditMode::DiagnosticOnly,
    )
    .unwrap()
}

#[tokio::test]
async fn the_metadata_url_is_the_well_known_path_between_host_and_path() {
    let idp = FakeIdp::start().await;
    let jf = janiform(&idp).await;
    for (resource, url) in [
        (
            "https://mcp.example.com/mcp",
            "https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
        ),
        (
            "https://mcp.example.com",
            "https://mcp.example.com/.well-known/oauth-protected-resource",
        ),
        (
            "https://mcp.example.com:8443/server/mcp",
            "https://mcp.example.com:8443/.well-known/oauth-protected-resource/server/mcp",
        ),
    ] {
        let rs = jf
            .resource_server(&ProtectedResource::new(resource))
            .await
            .unwrap();
        assert_eq!(rs.metadata_url(), url, "{resource}");
    }
}

#[tokio::test]
async fn a_bad_resource_is_refused_at_build() {
    let idp = FakeIdp::start().await;
    let jf = janiform(&idp).await;
    assert!(jf
        .resource_server(&ProtectedResource::new(RESOURCE))
        .await
        .is_ok());
    for bad in [
        "https://mcp.test/mcp#frag",
        "https://mcp.test/mcp?tenant=a",
        "https://user@mcp.test/mcp",
        "urn:example:mcp",
        "/mcp",
    ] {
        let err = jf.resource_server(&ProtectedResource::new(bad)).await.err();
        assert!(
            matches!(
                err,
                Some(OidcError::InvalidUrl {
                    field: "resource",
                    ..
                })
            ),
            "{bad}: {err:?}"
        );
    }
}

#[tokio::test]
async fn a_bad_scope_is_refused_at_build() {
    let idp = FakeIdp::start().await;
    let jf = janiform(&idp).await;
    let with = |scope: &str| ProtectedResource::new(RESOURCE).with_scope(scope);
    assert!(jf.resource_server(&with(SCOPE)).await.is_ok());
    // A refresh token is not a resource requirement, so `offline_access`
    // is never listed.
    for bad in ["offline_access", "", "a b", "a\"b", "a\\b"] {
        let err = jf.resource_server(&with(bad)).await.err();
        assert!(
            matches!(err, Some(OidcError::InvalidScope { .. })),
            "{bad:?}: {err:?}"
        );
    }
}
