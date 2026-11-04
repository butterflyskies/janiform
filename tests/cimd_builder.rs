//! CIMD through the public builder (#25 increment 4): a host that calls
//! [`Janiform::with_client_metadata_documents`] gets the product's
//! transport (`Setup::new`, `HttpTransport::new`), not the `cfg(test)`
//! fake the whole-flow tests in `src/cimd/flow.rs` use. Every request
//! here is answered before any I/O, so no network is needed:
//! `https://127.0.0.1/app` is refused by the `client_id` check's IP
//! literal rule (D59, D64), and `/token` never fetches (D63).
//!
//! What the product's transport refuses (plain `http`, loopback by name or
//! literal) and the bounds it is built with are read back in-crate, in
//! `src/cimd.rs`; they are not observable through the public API.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::Router;
use http::{header, Request, StatusCode};
use janiform::{
    AuditMode, AuthorizationServerConfig, Client, ClientMetadataDocuments, Clients, Config,
    ConfigError, DefaultScopes, Janiform, MemoryGrantStore, MemorySessionStore,
    MemorySigningKeyStore, ProviderConfig, Scope, Scopes,
};
use tower::ServiceExt;

#[path = "common/trace.rs"]
mod trace;

const ISSUER: &str = "https://app.test/oauth";
const MCP: &str = "https://app.test/mcp";
const CB: &str = "https://client.example/cb";
const METADATA: &str = "/.well-known/oauth-authorization-server/oauth";

/// A handle with no authorization server yet.
fn bare() -> Janiform {
    let provider = ProviderConfig::new("https://idp.test", "app", "https://app.test/auth/callback");
    Janiform::new(
        Config {
            provider,
            session_ttl: Duration::from_secs(3600),
        },
        Arc::new(MemorySessionStore::default()),
        AuditMode::DiagnosticOnly,
    )
    .unwrap()
}

/// `jf` with an authorization server for `resources`, declaring
/// `notes:read` only, its client `web` allowed the first resource.
fn with_server<const N: usize>(jf: Janiform, resources: [&str; N]) -> Janiform {
    let first = resources[0];
    jf.with_authorization_server(
        AuthorizationServerConfig::new(ISSUER, resources),
        Scopes::new(
            [Scope::new("notes:read", "Read your notes").advertised()],
            DefaultScopes::Some(vec!["notes:read".into()]),
        )
        .unwrap(),
        Clients::new([Client::public("web", ["https://web.example/cb"])
            .scopes(["notes:read"])
            .resources([first])])
        .unwrap(),
        Arc::new(MemoryGrantStore::default()),
        Arc::new(MemorySigningKeyStore::default()),
    )
    .unwrap()
}

/// The ceiling the tests give: `notes:read` on the MCP resource.
fn ceiling() -> ClientMetadataDocuments {
    ClientMetadataDocuments::new()
        .scopes(["notes:read"])
        .resources([MCP])
}

/// A host with the authorization server, and CIMD on through the public
/// builder when `cimd` is set.
fn router(cimd: bool) -> Router {
    let jf = with_server(bare(), [MCP]);
    let jf = if cimd {
        jf.with_client_metadata_documents(ceiling()).unwrap()
    } else {
        jf
    };
    jf.compose(Router::new()).unwrap()
}

struct Answer {
    status: StatusCode,
    location: Option<String>,
    body: String,
}

async fn send(router: &Router, req: Request<Body>) -> Answer {
    let res = router.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let location = res
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    Answer {
        status,
        location,
        body: String::from_utf8_lossy(&body).into_owned(),
    }
}

fn query(pairs: &[(&str, &str)]) -> String {
    let mut s = openidconnect::url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        s.append_pair(k, v);
    }
    s.finish()
}

async fn authorize(router: &Router, client_id: &str) -> Answer {
    let q = query(&[
        ("client_id", client_id),
        ("redirect_uri", CB),
        ("response_type", "code"),
        (
            "code_challenge",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        ),
        ("code_challenge_method", "S256"),
        ("resource", MCP),
        ("state", "st-1"),
    ]);
    let req = Request::get(format!("/oauth/authorize?{q}"))
        .body(Body::empty())
        .unwrap();
    send(router, req).await
}

/// `/token`'s `error` for a code grant by `client_id` with a code that was
/// never issued.
async fn token_error(router: &Router, client_id: &str) -> String {
    let form = query(&[
        ("grant_type", "authorization_code"),
        ("client_id", client_id),
        ("code", "no-such-code"),
        ("redirect_uri", CB),
        (
            "code_verifier",
            "v000000000000000000000000000000000000000000",
        ),
        ("resource", MCP),
    ]);
    let req = Request::post("/oauth/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(form))
        .unwrap();
    let a = send(router, req).await;
    let v: serde_json::Value =
        serde_json::from_str(&a.body).unwrap_or_else(|_| panic!("not JSON: {}", a.body));
    v["error"].as_str().unwrap_or_default().to_string()
}

#[tokio::test]
async fn the_public_builder_turns_cimd_on_and_refuses_a_loopback_literal_unfetched() {
    let all = trace::CollectAll::default();
    let _guard = trace::install_all(&all);
    let on = router(true);

    // On: the metadata says so (invariant 41).
    let req = Request::get(METADATA).body(Body::empty()).unwrap();
    let m: serde_json::Value = serde_json::from_str(&send(&on, req).await.body).unwrap();
    assert_eq!(m["client_id_metadata_document_supported"], true, "{m}");

    // A loopback literal: janiform's error page, never a redirect, refused
    // by the id check before anything is fetched.
    let a = authorize(&on, "https://127.0.0.1/app").await;
    assert_eq!((a.status, a.location), (StatusCode::BAD_REQUEST, None));
    assert_eq!(
        all.last_reason("authorize: unknown client, not a client metadata document URL")
            .as_deref(),
        Some("client_id_address")
    );
    assert!(
        all.with_message("client metadata document fetched")
            .is_empty(),
        "nothing fetched"
    );

    // `/token` takes a valid URL id as a public client and fails on the
    // code; the loopback literal is no client at all.
    assert_eq!(
        token_error(&on, "https://meta.example/app").await,
        "invalid_grant"
    );
    assert_eq!(
        token_error(&on, "https://127.0.0.1/app").await,
        "invalid_client"
    );

    // Control, CIMD off: no flag, and the valid URL id is no client.
    let off = router(false);
    let req = Request::get(METADATA).body(Body::empty()).unwrap();
    let m: serde_json::Value = serde_json::from_str(&send(&off, req).await.body).unwrap();
    assert!(
        m.get("client_id_metadata_document_supported").is_none(),
        "{m}"
    );
    assert_eq!(
        token_error(&off, "https://meta.example/app").await,
        "invalid_client"
    );
}

#[test]
fn the_ceiling_is_checked_against_the_server_compose_is_given() {
    let files = "https://app.test/files";
    let resource_of = |err: Option<ConfigError>| match err {
        Some(ConfigError::ClientResource { client, resource }) => (client, resource),
        other => panic!("{other:?}"),
    };
    // CIMD first, then a server that does not issue for the ceiling's
    // resource: refused at compose.
    let jf = with_server(
        bare().with_client_metadata_documents(ceiling()).unwrap(),
        [files],
    );
    assert_eq!(
        resource_of(jf.compose(Router::new()).err()),
        ("client metadata documents".to_string(), MCP.to_string())
    );
    // A server, CIMD, then the server given again without the resource:
    // the second server is the one checked.
    let jf = with_server(
        with_server(bare(), [MCP])
            .with_client_metadata_documents(ceiling())
            .unwrap(),
        [files],
    );
    assert_eq!(
        resource_of(jf.compose(Router::new()).err()),
        ("client metadata documents".to_string(), MCP.to_string())
    );
    // Controls: CIMD first, then a server that does issue for it; and the
    // usual order.
    let jf = with_server(
        bare().with_client_metadata_documents(ceiling()).unwrap(),
        [MCP],
    );
    assert!(jf.compose(Router::new()).is_ok());
    let jf = with_server(bare(), [MCP])
        .with_client_metadata_documents(ceiling())
        .unwrap();
    assert!(jf.compose(Router::new()).is_ok());
}

#[test]
fn a_zero_document_size_cap_is_refused() {
    // Zero would refuse every document; the builder says so.
    let err = with_server(bare(), [MCP])
        .with_client_metadata_documents(ceiling().max_document_bytes(0))
        .err();
    assert_eq!(
        err,
        Some(ConfigError::ZeroSizeCap {
            setting: "max_document_bytes"
        })
    );
    // The message names the setting and says what it must be, as the
    // other zero settings' messages do.
    assert_eq!(
        err.unwrap().to_string(),
        "max_document_bytes must be greater than zero"
    );
    for (e, want) in [
        (
            ConfigError::ZeroDuration {
                setting: "access_token_ttl",
            },
            "access_token_ttl must be greater than zero",
        ),
        (
            ConfigError::ZeroIssuanceLimit {
                setting: "issuance_rate",
            },
            "issuance_rate must be greater than zero",
        ),
    ] {
        assert_eq!(e.to_string(), want);
    }
    // Control: one byte is a cap, if a useless one.
    assert!(with_server(bare(), [MCP])
        .with_client_metadata_documents(ceiling().max_document_bytes(1))
        .is_ok());
}
