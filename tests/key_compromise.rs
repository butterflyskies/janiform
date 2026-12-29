//! A compromise rotation (`rotate_signing_key(true)`, ADR-0014) leaves no
//! key that was in the ring when it ran able to sign a token janiform's own
//! validator accepts. A store compromise yields every seed in the ring
//! (design page, "Store compromise"), so the Next key leaked with the
//! Current one, and promoting it would hand signing to a key the attacker
//! holds.
//!
//! Brought in from a reproduction, with its assertions unchanged; the
//! control that a token forged with the Next key is accepted before the
//! rotation was added here, so that the refusal after it is the rotation's
//! doing.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::body::Body;
use axum::routing::get;
use axum::Router;
use base64::Engine as _;
use ed25519_dalek::Signer as _;
use http::{Request, StatusCode};
use janiform::{
    require_principal, AuditMode, AuthorizationServerConfig, Config, DefaultScopes, Janiform,
    KeyRing, KeyState, ManualClock, MemorySessionStore, MemorySigningKeyStore, ProtectedResource,
    ProviderConfig, Scopes, SigningKeyStore, VerifiedPrincipal,
};
use serde_json::json;
use tower::ServiceExt as _;

const UPSTREAM: &str = "https://idp.test";
const ISSUER: &str = "https://app.test/oauth";
const RESOURCE: &str = "https://app.test/mcp";
const T0: u64 = 2_000_000_000;

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn time(secs: u64) -> serde_json::Value {
    json!({ "secs_since_epoch": secs, "nanos_since_epoch": 0 })
}

/// Seed 1 Current, seed 2 Next, seed 3 Retired a minute ago: the ring an
/// attacker who read the key store (or the signer's memory) holds whole.
fn leaked_ring() -> KeyRing {
    let seed = |b: u8| b64(&[b; 32]);
    serde_json::from_value(json!({
        "generation": 7,
        "keys": [
            { "seed": seed(1), "created_at": time(T0 - 3 * 3600),
              "state": { "state": "current", "since": time(T0 - 3 * 3600) } },
            { "seed": seed(2), "created_at": time(T0 - 1800),
              "state": { "state": "next" } },
            { "seed": seed(3), "created_at": time(T0 - 9 * 3600),
              "state": { "state": "retired", "at": time(T0 - 60) } },
        ],
    }))
    .unwrap()
}

/// The kid janiform gives the key with seed `b`, read through the public API.
fn kid_of(b: u8) -> String {
    let ring: KeyRing = serde_json::from_value(json!({
        "generation": 1,
        "keys": [{ "seed": b64(&[b; 32]), "created_at": time(T0),
                   "state": { "state": "current", "since": time(T0) } }],
    }))
    .unwrap();
    ring.keys()[0].kid().to_string()
}

/// A user token for `sub`, signed by the attacker with seed `b`.
fn forged(b: u8, sub: &str) -> String {
    let header = json!({ "alg": "EdDSA", "typ": "at+jwt", "kid": kid_of(b) });
    let claims = json!({
        "iss": ISSUER, "sub": sub, "aud": RESOURCE, "client_id": "attacker",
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

async fn who(p: VerifiedPrincipal) -> String {
    p.subject.as_str().to_string()
}

async fn status(router: &Router, token: &str) -> StatusCode {
    let req = Request::get("/who")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    router.clone().oneshot(req).await.unwrap().status()
}

/// The host has rotated with `compromised`; returns the store and a router
/// guarded by janiform's own resource server. Before the rotation, a token
/// forged with the Next or the Retired key is accepted: both are published.
async fn after_compromise_rotation() -> (Arc<MemorySigningKeyStore>, Router) {
    let store = Arc::new(MemorySigningKeyStore::default());
    store.replace(0, leaked_ring()).await.unwrap();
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
    // One refresh of the revocation list, then none: a list never
    // refreshed refuses every bearer request.
    let refresher = tokio::spawn(jf.revocation_refresher().unwrap().run());
    jf.revocations_ready().await.unwrap();
    refresher.abort();
    assert!(refresher.await.unwrap_err().is_cancelled());
    let rs = jf
        .resource_server(&ProtectedResource::new(RESOURCE))
        .await
        .unwrap();
    let router = Router::new()
        .route("/who", get(who))
        .route_layer(require_principal())
        .layer(rs.layer());
    assert_eq!(
        status(&router, &forged(2, "victim")).await,
        StatusCode::OK,
        "control: before the rotation the Next key verifies"
    );
    assert_eq!(
        status(&router, &forged(3, "victim")).await,
        StatusCode::OK,
        "control: before the rotation the Retired key verifies"
    );
    let _ = jf
        .rotate_signing_key(&janiform::Actor::Host("incident-response"), true)
        .await
        .unwrap();
    (store, router)
}

#[tokio::test]
async fn a_compromise_rotation_does_not_promote_a_key_from_the_same_ring() {
    let (store, router) = after_compromise_rotation().await;
    let ring = store.load().await.unwrap();
    let current = ring
        .keys()
        .iter()
        .find(|k| matches!(k.state(), KeyState::Current { .. }))
        .unwrap();
    // Sanity: the compromised Current key (seed 1) is gone.
    assert!(ring.keys().iter().all(|k| k.kid() != kid_of(1)));
    // The leaked Next key (seed 2) must not become Current.
    assert_ne!(current.kid(), kid_of(2), "the leaked Next key now signs");
    // And a token the attacker signs with it is refused.
    assert_eq!(
        status(&router, &forged(2, "victim")).await,
        StatusCode::UNAUTHORIZED,
        "a token forged with the leaked Next key is accepted"
    );
}

/// The Retired key (seed 3) leaked with the others and is still inside its
/// window, so kept in the ring it would verify whatever the attacker signs
/// with it (#291).
#[tokio::test]
async fn a_compromise_rotation_leaves_no_retired_key_that_can_forge() {
    let (store, router) = after_compromise_rotation().await;
    assert_eq!(
        status(&router, &forged(3, "victim")).await,
        StatusCode::UNAUTHORIZED,
        "a token forged with the leaked Retired key is accepted"
    );
    let ring = store.load().await.unwrap();
    assert_eq!(ring.keys().len(), 1, "only the new key is left: {ring:?}");
}
