//! A request does not wait behind a reload of the own key ring's copy that
//! another request already started, so a key store whose `load` never
//! completes cannot hold every bearer request open. Past the deadline
//! (D28) the request is refused while the copy is past it. Within the
//! deadline, a token whose `kid` the copy lacks is refused rather than
//! waiting for the reload in progress to finish.
//!
//! Brought in from reproductions. Their single-request case, in which the
//! one request past the deadline runs the hung load itself, is not here:
//! bounding that wait needs a timer, which janiform's dependencies do not
//! carry (AGENTS.md 5.5), and is an open question. What is pinned is the
//! rest: while one request's reload hangs, every other request is answered
//! at once, refused past the deadline, and refused within it when its
//! token names a key the copy lacks.
//!
//! One test pins the cost of that: a valid token signed by a key the copy
//! lacks, arriving while another request's reload for that key runs, is
//! refused, and verifies once the reload has finished.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::get;
use axum::Router;
use base64::Engine as _;
use ed25519_dalek::Signer as _;
use janiform::{
    require_principal, AuditMode, AuthorizationServerConfig, BoxFut, CompareAndSet, Config,
    DefaultScopes, Janiform, KeyRing, KeyStoreError, ManualClock, MemorySessionStore,
    MemorySigningKeyStore, ProtectedResource, ProviderConfig, Scopes, SigningKeyStore,
};
use serde_json::json;
use tokio::sync::Notify;
use tower::ServiceExt as _;

/// A memory store whose `load`, once `hang` is set, does not complete
/// until `release` is notified, and says when a load has started hanging.
/// A test that never notifies `release` has a store whose load hangs.
#[derive(Default)]
struct HangingStore {
    inner: MemorySigningKeyStore,
    hang: AtomicBool,
    hanging: Notify,
    release: Notify,
}

impl SigningKeyStore for HangingStore {
    fn load(&self) -> BoxFut<'_, Result<KeyRing, KeyStoreError>> {
        if self.hang.load(Ordering::SeqCst) {
            self.hanging.notify_one();
            Box::pin(async move {
                self.release.notified().await;
                self.inner.load().await
            })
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
        janiform::Clients::new([]).unwrap(),
        Arc::new(janiform::MemoryGrantStore::default()),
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

/// Refreshes `jf`'s revocation list once and stops its refresher: a list
/// never refreshed refuses every bearer request.
async fn refresh_once(jf: &Janiform) {
    let task = tokio::spawn(jf.revocation_refresher().unwrap().run());
    jf.revocations_ready().await.unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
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
/// `exp` inside the lifetime, a subject, an `iat`, a `jti` and a
/// `client_id`.
fn unknown_kid_token() -> String {
    let now = 2_000_000_000 + 160;
    token_with(&format!(
        r#"{{"iss":"https://app.test/oauth","aud":["{RESOURCE}"],"exp":{},"sub":"u","iat":{},"jti":"jti-1","client_id":"mcp-client"}}"#,
        now + 60,
        2_000_000_000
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
    tokio::time::timeout(Duration::from_secs(2), store.hanging.notified())
        .await
        .expect("the first request never started its reload");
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
    tokio::time::timeout(Duration::from_secs(2), store.hanging.notified())
        .await
        .expect("the first request never started its reload");
    let got =
        tokio::time::timeout(Duration::from_secs(2), send_token(r, unknown_kid_token())).await;
    assert_eq!(
        got.ok(),
        Some(StatusCode::UNAUTHORIZED),
        "the unknown-kid request waited behind the hung reload instead of being refused"
    );
    first.abort();
}

/// Control for the test above: `unknown_kid_token` does reach the
/// unknown-`kid` load, so its 401 there is the refusal of a request that
/// would reload, not of a token whose claims fail first. At 10 s no
/// periodic reload is due, so a load that starts is the unknown-`kid`
/// one. The same token without `iat`, `jti` and `client_id` is refused
/// before any load starts.
#[tokio::test]
async fn control_the_unknown_kid_token_reaches_a_key_load() {
    let (r, store) = router_aged(true, Duration::from_secs(10)).await;
    let lacking = token_with(&format!(
        r#"{{"iss":"https://app.test/oauth","aud":["{RESOURCE}"],"exp":{},"sub":"u"}}"#,
        2_000_000_000 + 220
    ));
    let got = tokio::time::timeout(Duration::from_secs(2), send_token(r.clone(), lacking)).await;
    assert_eq!(got.ok(), Some(StatusCode::UNAUTHORIZED));
    assert!(
        tokio::time::timeout(Duration::from_millis(100), store.hanging.notified())
            .await
            .is_err(),
        "a token without iat, jti and client_id started a key load"
    );
    let request = tokio::spawn(send_token(r, unknown_kid_token()));
    tokio::time::timeout(Duration::from_secs(2), store.hanging.notified())
        .await
        .expect("the unknown-kid token never started a key load");
    request.abort();
}

#[tokio::test]
async fn control_within_deadline_an_unknown_kid_is_refused_with_401() {
    let (r, _) = router_aged(false, Duration::from_secs(160)).await;
    let got =
        tokio::time::timeout(Duration::from_secs(2), send_token(r, unknown_kid_token())).await;
    assert_eq!(got.ok(), Some(StatusCode::UNAUTHORIZED));
}

const ISSUER: &str = "https://app.test/oauth";
const UPSTREAM: &str = "https://idp.test";
const T0: u64 = 2_000_000_000;

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn time(secs: u64) -> serde_json::Value {
    json!({ "secs_since_epoch": secs, "nanos_since_epoch": 0 })
}

/// A ring of one Current key with seed `b`.
fn ring_of(generation: u64, b: u8) -> KeyRing {
    serde_json::from_value(json!({
        "generation": generation,
        "keys": [{ "seed": b64(&[b; 32]), "created_at": time(T0 - 60),
                   "state": { "state": "current", "since": time(T0 - 60) } }],
    }))
    .unwrap()
}

/// A valid token for `sub`, signed with seed `b`.
fn signed(b: u8, sub: &str) -> String {
    let kid = ring_of(1, b).keys()[0].kid().to_string();
    let header = json!({ "alg": "EdDSA", "typ": "at+jwt", "kid": kid });
    let claims = json!({
        "iss": ISSUER, "sub": sub, "aud": RESOURCE, "client_id": "app-client",
        "scope": "", "iat": T0, "exp": T0 + 300, "jti": "AAAAAAAAAAAAAAAAAAAAAA",
        "jf_gen": 0, "jf_idp": UPSTREAM,
    });
    let input = format!(
        "{}.{}",
        b64(header.to_string().as_bytes()),
        b64(claims.to_string().as_bytes())
    );
    let sig = ed25519_dalek::SigningKey::from_bytes(&[b; 32]).sign(input.as_bytes());
    format!("{input}.{}", b64(&sig.to_bytes()))
}

/// This instance's copy holds generation 7 (seed 1), loaded now; another
/// instance has then written generation 8, whose only key (seed 4) is new
/// and Current, with no publish lead (a compromise rotation, or a host
/// rotation with no Next key). The rotation is written straight to the
/// store, since increment 1 issues nothing and `rotate_signing_key` makes
/// a seed the test cannot sign with.
async fn after_another_instance_rotated() -> (Router, Arc<HangingStore>) {
    let store = Arc::new(HangingStore::default());
    store.inner.replace(0, ring_of(7, 1)).await.unwrap();
    let clock = Arc::new(ManualClock::new(
        SystemTime::UNIX_EPOCH + Duration::from_secs(T0),
    ));
    let jf = Janiform::new(
        Config {
            provider: ProviderConfig::new(UPSTREAM, "app", "https://app.test/auth/callback"),
            session_ttl: Duration::from_secs(3600),
        },
        Arc::new(MemorySessionStore::default()),
        AuditMode::DiagnosticOnly,
    )
    .unwrap()
    .with_clock(clock)
    .with_authorization_server(
        AuthorizationServerConfig::new(ISSUER, [RESOURCE]),
        Scopes::new([], DefaultScopes::None).unwrap(),
        janiform::Clients::new([]).unwrap(),
        Arc::new(janiform::MemoryGrantStore::default()),
        store.clone(),
    )
    .unwrap();
    refresh_once(&jf).await;
    let rs = jf
        .resource_server(&ProtectedResource::new(RESOURCE))
        .await
        .unwrap();
    let router = Router::new()
        .route("/whoami", get(|| async { "ok" }))
        .route_layer(require_principal())
        .layer(rs.layer());
    assert_eq!(
        send_token(router.clone(), signed(1, "u")).await,
        StatusCode::OK,
        "control: a token signed by the copy's key verifies"
    );
    assert!(matches!(
        store.inner.replace(7, ring_of(8, 4)).await.unwrap(),
        CompareAndSet::Replaced
    ));
    (router, store)
}

/// Pins a documented cost, not a wish (ADR-0014, Consequences; the
/// `own_keys` module doc). The first token signed by the new key reloads
/// the copy, and that load is held. A second valid token signed by the
/// same key, arriving while the reload runs, is refused with 401: no
/// request waits behind another's reload, so a hung store cannot hold it
/// open. Once the reload has finished, the first request and the same
/// second token both verify.
#[tokio::test]
async fn a_valid_new_key_token_is_refused_while_another_requests_reload_for_it_runs() {
    let (r, store) = after_another_instance_rotated().await;
    store.hang.store(true, Ordering::SeqCst);
    let first = tokio::spawn(send_token(r.clone(), signed(4, "alice")));
    tokio::time::timeout(Duration::from_secs(2), store.hanging.notified())
        .await
        .expect("the first request never started its reload");
    store.hang.store(false, Ordering::SeqCst);
    let during = tokio::time::timeout(
        Duration::from_secs(2),
        send_token(r.clone(), signed(4, "bob")),
    )
    .await;
    assert_eq!(
        during.ok(),
        Some(StatusCode::UNAUTHORIZED),
        "the token was not refused at once while another request's reload ran"
    );
    store.release.notify_one();
    let first = tokio::time::timeout(Duration::from_secs(2), first)
        .await
        .expect("the first request never finished")
        .unwrap();
    assert_eq!(
        first,
        StatusCode::OK,
        "the reload did not bring the new key in"
    );
    let after = tokio::time::timeout(Duration::from_secs(2), send_token(r, signed(4, "bob"))).await;
    assert_eq!(after.ok(), Some(StatusCode::OK));
}
