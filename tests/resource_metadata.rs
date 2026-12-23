//! Protected resource metadata (RFC 9728; ADR-0011): a client that knows
//! only the resource's URL finds the metadata at the well-known URL formed
//! from it, also named by the 401's challenge: the well-known path followed
//! by the resource's path, or the well-known path alone for a resource
//! named by a bare origin, and nowhere else. The metadata names the
//! resource verbatim and the configured issuer as its authorization
//! server. The resource URI and the required scope are checked when the
//! resource server is built.
//!
//! Mutants checked by hand (ADR-0003):
//! - the root routed for a path resource too:
//!   `a_client_with_no_token_finds_a_path_resources_metadata_at_its_suffixed_path`
//!   fails, and `path_resources_on_one_origin_merge_and_each_serves_its_own_document`
//!   panics on the overlap.
//! - only the root routed:
//!   `a_client_with_no_token_finds_a_path_resources_metadata_at_its_suffixed_path` fails.
//! - `offline_access` accepted as the scope:
//!   `a_bad_scope_is_refused_at_build` fails.

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::routing::get;
use axum::Router;
use common::bearer::{rs_resource, rs_scoped, Answer, METADATA_URL, RESOURCE, SCOPE};
use common::fake_idp::{FakeIdp, CLIENT_ID, REDIRECT_URL};
use http::{Request, StatusCode};
use janiform::{
    require_principal, AuditMode, Config, Janiform, MemorySessionStore, OidcError,
    ProtectedResource, ProviderConfig, RESOURCE_METADATA_PATH,
};
use serde_json::{json, Value};
use tower::ServiceExt;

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
async fn a_client_with_no_token_finds_a_path_resources_metadata_at_its_suffixed_path() {
    let rs = rs_scoped().await;
    // A client follows the challenge, which names the suffixed URL.
    let refused = rs.get("/mcp", &[]).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    let url = resource_metadata(&refused.challenges[0]);
    assert_eq!(url, METADATA_URL);
    // Or it forms the well-known URL from the resource itself (RFC 9728,
    // section 3.1), with no header at all.
    let expected = json!({
        "resource": RESOURCE,
        "authorization_servers": [rs.idp.issuer],
        "bearer_methods_supported": ["header"],
        "scopes_supported": [SCOPE],
    });
    for path in [path_of(&url), "/.well-known/oauth-protected-resource/mcp"] {
        assert_eq!(document(&rs.get(path, &[]).await), expected, "{path}");
    }
    // The root is the metadata of a bare-origin resource, and this one has
    // a path: the root is not its metadata.
    assert_eq!(
        rs.get(RESOURCE_METADATA_PATH, &[]).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        RESOURCE_METADATA_PATH,
        "/.well-known/oauth-protected-resource"
    );
    // The metadata is served beside a guard that refuses the same client,
    // and a client with a token is served too.
    let token = rs.with(|_, c| c["scope"] = json!(SCOPE));
    let auth = format!("Bearer {token}");
    assert_eq!(
        rs.send("/mcp", &[("authorization", &auth)]).await,
        StatusCode::OK
    );
    let with_token = rs.get(path_of(&url), &[("authorization", &auth)]).await;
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
    assert_eq!(
        document(
            &rs.get("/.well-known/oauth-protected-resource/mcp", &[])
                .await
        ),
        expected
    );
    // Neither the root, nor a near miss of the path, nor another
    // well-known document is this resource's metadata.
    for path in [
        "/.well-known/oauth-protected-resource",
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

/// `GET path` on `router`: the status and, for a 200, the JSON document.
async fn fetch(router: &Router, path: &str) -> (StatusCode, Option<Value>) {
    let res = router
        .clone()
        .oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let doc = (status == StatusCode::OK).then(|| serde_json::from_slice(&body).unwrap());
    (status, doc)
}

/// The document janiform should serve for `resource` with no scope,
/// written out.
fn doc_for(idp: &FakeIdp, resource: &str) -> Value {
    json!({
        "resource": resource,
        "authorization_servers": [idp.issuer],
        "bearer_methods_supported": ["header"],
    })
}

#[tokio::test]
async fn a_bare_origin_resource_is_served_at_the_root() {
    let idp = FakeIdp::start().await;
    let jf = janiform(&idp).await;
    let origin = jf
        .resource_server(&ProtectedResource::new("https://mcp.test"))
        .await
        .unwrap();
    assert_eq!(
        origin.metadata_url(),
        "https://mcp.test/.well-known/oauth-protected-resource"
    );
    let router = origin.metadata();
    assert_eq!(
        fetch(&router, "/.well-known/oauth-protected-resource").await,
        (StatusCode::OK, Some(doc_for(&idp, "https://mcp.test")))
    );
    assert_eq!(
        fetch(&router, "/.well-known/oauth-protected-resource/mcp").await,
        (StatusCode::NOT_FOUND, None)
    );
    // Its challenge names the root.
    let guarded = Router::new()
        .route("/", get(|| async { "ok" }))
        .route_layer(require_principal())
        .layer(origin.layer());
    let res = guarded
        .oneshot(Request::get("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        res.headers().get(http::header::WWW_AUTHENTICATE).unwrap(),
        "Bearer resource_metadata=\"https://mcp.test/.well-known/oauth-protected-resource\""
    );
}

#[tokio::test]
async fn a_bare_origin_with_or_without_its_slash_is_served_at_the_root() {
    // The slash that ends a bare origin is removed before the well-known
    // path is inserted (RFC 9728, section 3.1); the document keeps the
    // URI as written.
    let idp = FakeIdp::start().await;
    let jf = janiform(&idp).await;
    for origin in ["https://mcp.test/", "https://mcp.test"] {
        let rs = jf
            .resource_server(&ProtectedResource::new(origin))
            .await
            .unwrap();
        assert_eq!(
            rs.metadata_url(),
            "https://mcp.test/.well-known/oauth-protected-resource"
        );
        assert_eq!(
            fetch(&rs.metadata(), "/.well-known/oauth-protected-resource").await,
            (StatusCode::OK, Some(doc_for(&idp, origin))),
            "{origin}"
        );
    }
}

#[tokio::test]
async fn a_path_ending_in_a_slash_is_kept_and_served_at_its_own_well_known_path() {
    // `/mcp/` and `/mcp` are distinct resources (RFC 9728, section 3.3), so a
    // trailing slash is kept: the document is served at the well-known path
    // with the same slash, publishes the URI as written, and the path without
    // the slash is not this resource's.
    let idp = FakeIdp::start().await;
    let jf = janiform(&idp).await;
    let resource = "https://mcp.test/mcp/";
    let rs = jf
        .resource_server(&ProtectedResource::new(resource))
        .await
        .unwrap();
    assert_eq!(
        rs.metadata_url(),
        "https://mcp.test/.well-known/oauth-protected-resource/mcp/"
    );
    assert_eq!(
        fetch(&rs.metadata(), "/.well-known/oauth-protected-resource/mcp/").await,
        (StatusCode::OK, Some(doc_for(&idp, resource)))
    );
    assert_eq!(
        fetch(&rs.metadata(), "/.well-known/oauth-protected-resource/mcp").await,
        (StatusCode::NOT_FOUND, None)
    );
}

#[tokio::test]
async fn path_resources_on_one_origin_merge_and_each_serves_its_own_document() {
    // Each path resource is served only at its suffixed path, so the
    // metadata routers of several of them, with a bare-origin resource
    // beside them, merge into one router without overlapping.
    let idp = FakeIdp::start().await;
    let jf = janiform(&idp).await;
    let mut router = Router::new();
    for resource in [
        "https://mcp.test/mcp",
        "https://mcp.test/tools",
        "https://mcp.test",
    ] {
        let rs = jf
            .resource_server(&ProtectedResource::new(resource))
            .await
            .unwrap();
        router = router.merge(rs.metadata());
    }
    for (path, resource) in [
        (
            "/.well-known/oauth-protected-resource/mcp",
            "https://mcp.test/mcp",
        ),
        (
            "/.well-known/oauth-protected-resource/tools",
            "https://mcp.test/tools",
        ),
        ("/.well-known/oauth-protected-resource", "https://mcp.test"),
    ] {
        assert_eq!(
            fetch(&router, path).await,
            (StatusCode::OK, Some(doc_for(&idp, resource))),
            "{path}"
        );
    }
    assert_eq!(
        fetch(&router, "/.well-known/oauth-protected-resource/other").await,
        (StatusCode::NOT_FOUND, None)
    );
    // Without the bare-origin resource, the root is no one's metadata.
    let mut paths_only = Router::new();
    for resource in ["https://mcp.test/mcp", "https://mcp.test/tools"] {
        let rs = jf
            .resource_server(&ProtectedResource::new(resource))
            .await
            .unwrap();
        paths_only = paths_only.merge(rs.metadata());
    }
    assert_eq!(
        fetch(&paths_only, "/.well-known/oauth-protected-resource").await,
        (StatusCode::NOT_FOUND, None)
    );
    assert_eq!(
        fetch(&paths_only, "/.well-known/oauth-protected-resource/tools").await,
        (
            StatusCode::OK,
            Some(doc_for(&idp, "https://mcp.test/tools"))
        )
    );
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
    // Loopback hosts in each form, over http and https.
    for ok in [
        "http://localhost:8080/mcp",
        "http://127.0.0.1:8080/mcp",
        "http://[::1]:8080/mcp",
        "https://localhost/mcp",
    ] {
        assert!(
            jf.resource_server(&ProtectedResource::new(ok))
                .await
                .is_ok(),
            "{ok}"
        );
    }
    for bad in [
        "https://mcp.test/mcp#frag",
        "https://mcp.test/mcp?tenant=a",
        "https://user@mcp.test/mcp",
        // The parser drops these characters; `aud` would keep them.
        "https://mcp.test/mcp ",
        " https://mcp.test/mcp",
        "https://mcp.test/mcp\n",
        "https://mcp.test/m\tcp",
        // A `"` in the host would end the challenge's quoted string.
        "https://x\",error=\"y/mcp",
        // http only for a loopback host; its https twin is accepted below.
        "http://mcp.test/mcp",
        "http://localhost.example.com/mcp",
        // axum would read these segments as route syntax.
        "https://mcp.test/:mcp",
        "https://mcp.test/*mcp",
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
