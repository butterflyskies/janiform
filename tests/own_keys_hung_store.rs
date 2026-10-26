//! Past the own key ring's deadline (D28), a request is refused while the
//! copy is past it, and does not wait behind a reload of the copy that
//! another request already started: a key store whose `load` never
//! completes must not hold every bearer request open.
//!
//! Brought in from Gwydion's repro for review 2740 (the hung-store P3,
//! found by the Safety and Security lenses). His single-request case, in
//! which the one request past the deadline runs the hung load itself, is
//! not here: bounding that wait needs a timer, which janiform's
//! dependencies do not carry (AGENTS.md 5.5), and is an open question.
//! What is pinned is the rest of the fail-closed rule: while one request's
//! reload hangs, every other request past the deadline is refused at once.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::get;
use axum::Router;
use base64::Engine as _;
use janiform::{
    require_principal, AuditMode, AuthorizationServerConfig, BoxFut, CompareAndSet, Config,
    DefaultScopes, Janiform, KeyRing, KeyStoreError, ManualClock, MemorySessionStore,
    MemorySigningKeyStore, ProtectedResource, ProviderConfig, Scopes, SigningKeyStore,
};
use tokio::sync::Notify;
use tower::ServiceExt as _;

/// A memory store whose `load`, once `hang` is set, never completes, and
/// says when a load has started hanging.
#[derive(Default)]
struct HangingStore {
    inner: MemorySigningKeyStore,
    hang: AtomicBool,
    hanging: Notify,
}

impl SigningKeyStore for HangingStore {
    fn load(&self) -> BoxFut<'_, Result<KeyRing, KeyStoreError>> {
        if self.hang.load(Ordering::SeqCst) {
            self.hanging.notify_one();
            Box::pin(std::future::pending())
        } else {
            self.inner.load()
        }
    }
    fn replace(
        &self,
        expected_generation: u64,
        ring: KeyRing,
    ) -> BoxFut<'_, Result<CompareAndSet, KeyStoreError>> {
        self.inner.replace(expected_generation, ring)
    }
}

const RESOURCE: &str = "https://app.test/mcp";

/// A router over janiform's own resource server whose copy of the ring is
/// past the 300 s default deadline, and its store.
async fn router(hang: bool) -> (Router, Arc<HangingStore>) {
    let clock = Arc::new(ManualClock::new(
        SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000),
    ));
    let store = Arc::new(HangingStore::default());
    let jf = Janiform::new(
        Config {
            provider: ProviderConfig::new(
                "https://idp.test",
                "app",
                "https://app.test/auth/callback",
            ),
            session_ttl: Duration::from_secs(3600),
        },
        Arc::new(MemorySessionStore::default()),
        AuditMode::DiagnosticOnly,
    )
    .unwrap()
    .with_clock(clock.clone())
    .with_authorization_server(
        AuthorizationServerConfig::new("https://app.test/oauth", [RESOURCE]),
        Scopes::new([], DefaultScopes::None).unwrap(),
        store.clone(),
    )
    .unwrap();
    // The construction-time load succeeds (empty ring, generation 0).
    let rs = jf
        .resource_server(&ProtectedResource::new(RESOURCE))
        .await
        .unwrap();
    // Past the 300 s default deadline.
    clock.advance(Duration::from_secs(301));
    store.hang.store(hang, Ordering::SeqCst);
    let router = Router::new()
        .route("/whoami", get(|| async { "ok" }))
        .route_layer(require_principal())
        .layer(rs.layer());
    (router, store)
}

fn token() -> String {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    format!(
        "{}.{}.{}",
        b64.encode(r#"{"alg":"EdDSA","typ":"at+jwt","kid":"x"}"#),
        b64.encode("{}"),
        b64.encode([0u8; 64])
    )
}

async fn send(r: Router) -> StatusCode {
    r.oneshot(
        Request::get("/whoami")
            .header("authorization", format!("Bearer {}", token()))
            .body(Body::empty())
            .unwrap(),
    )
    .await
    .unwrap()
    .status()
}

#[tokio::test]
async fn control_past_deadline_refuses_with_401() {
    let (r, _) = router(false).await;
    let got = tokio::time::timeout(Duration::from_secs(2), send(r)).await;
    assert_eq!(got.ok(), Some(StatusCode::UNAUTHORIZED));
}

#[tokio::test]
async fn past_the_deadline_a_request_is_refused_while_another_requests_reload_hangs() {
    let (r, store) = router(true).await;
    // The first request runs the reload, which never completes.
    let first = tokio::spawn(send(r.clone()));
    store.hanging.notified().await;
    let got = tokio::time::timeout(Duration::from_secs(2), send(r)).await;
    assert_eq!(
        got.ok(),
        Some(StatusCode::UNAUTHORIZED),
        "past the deadline the request waited behind the hung reload instead of being refused"
    );
    first.abort();
}
