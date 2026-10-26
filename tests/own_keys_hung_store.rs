//! A request does not wait behind a reload of the own key ring's copy that
//! another request already started, so a key store whose `load` never
//! completes cannot hold every bearer request open. Past the deadline
//! (D28) the request is refused while the copy is past it. Within the
//! deadline, a token whose `kid` the copy lacks is refused rather than
//! waiting for the reload in progress to finish.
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
    router_aged(hang, Duration::from_secs(301)).await
}

/// A router over janiform's own resource server whose copy of the ring is
/// `age` old, and its store.
async fn router_aged(hang: bool, age: Duration) -> (Router, Arc<HangingStore>) {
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
    clock.advance(age);
    store.hang.store(hang, Ordering::SeqCst);
    let router = Router::new()
        .route("/whoami", get(|| async { "ok" }))
        .route_layer(require_principal())
        .layer(rs.layer());
    (router, store)
}

/// A token naming key id `x` with `claims`, and a zero signature.
fn token_with(claims: &str) -> String {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    format!(
        "{}.{}.{}",
        b64.encode(r#"{"alg":"EdDSA","typ":"at+jwt","kid":"x"}"#),
        b64.encode(claims),
        b64.encode([0u8; 64])
    )
}

fn token() -> String {
    token_with("{}")
}

/// A token whose unverified claims pass, so its unknown `kid` reloads the
/// copy: the authorization server's issuer, the resource as audience, an
/// `exp` inside the lifetime and a subject.
fn unknown_kid_token() -> String {
    let now = 2_000_000_000 + 160;
    token_with(&format!(
        r#"{{"iss":"https://app.test/oauth","aud":["{RESOURCE}"],"exp":{},"sub":"u"}}"#,
        now + 60
    ))
}

async fn send(r: Router) -> StatusCode {
    send_token(r, token()).await
}

async fn send_token(r: Router, token: String) -> StatusCode {
    r.oneshot(
        Request::get("/whoami")
            .header("authorization", format!("Bearer {token}"))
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

/// Within the deadline, from half of it, the first request's periodic
/// reload hangs. A second request verifies against the copy it has; its
/// token names a key id the copy lacks and its claims pass, so it would
/// reload for that key. It is refused at once rather than waiting behind
/// the hung reload, which would keep it waiting past the deadline too.
#[tokio::test]
async fn within_the_deadline_an_unknown_kid_is_refused_while_another_requests_reload_hangs() {
    // 160 s: past half the 300 s deadline, so a reload is due, and within it.
    let (r, store) = router_aged(true, Duration::from_secs(160)).await;
    let first = tokio::spawn(send(r.clone()));
    store.hanging.notified().await;
    let got =
        tokio::time::timeout(Duration::from_secs(2), send_token(r, unknown_kid_token())).await;
    assert_eq!(
        got.ok(),
        Some(StatusCode::UNAUTHORIZED),
        "the unknown-kid request waited behind the hung reload instead of being refused"
    );
    first.abort();
}

#[tokio::test]
async fn control_within_deadline_an_unknown_kid_is_refused_with_401() {
    let (r, _) = router_aged(false, Duration::from_secs(160)).await;
    let got =
        tokio::time::timeout(Duration::from_secs(2), send_token(r, unknown_kid_token())).await;
    assert_eq!(got.ok(), Some(StatusCode::UNAUTHORIZED));
}
