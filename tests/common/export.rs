//! Backup export and import from a host's side (ADR-0023): a source host
//! whose stores hold one of everything an export carries, made through
//! the handle's own flows; target hosts on memory or SQLite stores, with
//! the source's configuration and clock; a read of all four of a target's
//! stores; and an edit of an export's bytes that keeps its header true.
//!
//! The source's two signing keys are made from seeds chosen here, so a
//! test searches an export for each seed's base64url computed here, never
//! by janiform.

#![allow(dead_code)] // each test binary uses a different part of this

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::routing::get;
use axum::Router;
use base64::Engine as _;
use http::{header, Request};
use janiform::{
    Actor, AuditMode, Clock, GrantExport, GrantStore, IssuerId, KeyRing, MemoryGrantStore,
    MemoryPolicyStore, MemorySessionStore, MemorySigningKeyStore, PolicyStore, PolicyStoreError,
    SessionRecord, SessionStore, SigningKeyStore, SubjectId, VerifiedPrincipal, SESSION_COOKIE,
};
use serde_json::{json, Value};
use tower::ServiceExt;

use super::authorize::{
    code_for, host, redeem_form, session, verifier, AsHost, Browser, Opts, Req, Sessions, Upstream,
    BOB, CONFIDENTIAL_ID, CONFIDENTIAL_REDIRECT,
};
use super::policy;
use super::refresh::{
    clients, refresh, refresh_form, revoke, revoked_answer, setup, tokens, web_grant,
    with_assertion, Setup, Tokens, WEB, WEB_CB,
};
use super::token::{post_token, Answer};

/// Who exports and imports in these tests: the host, as a job (ADR-0020
/// D86).
pub const JOB: Actor = Actor::Host("backup-job");

/// The seeds of the source's two signing keys: invented, no real key.
pub const SEED_A: [u8; 32] = [0x11; 32];
pub const SEED_B: [u8; 32] = [0x22; 32];
/// A third seed, for a ring written to a target.
pub const SEED_C: [u8; 32] = [0x33; 32];

/// The source's policy set: anyone may read.
pub const SOURCE_POLICY: &str = r#"permit(principal, action == Action::"read", resource);"#;
/// A target's policy set before an import replaces it: nothing allowed.
pub const TARGET_POLICY: &str = r#"forbid(principal, action, resource);"#;

/// `bytes` as base64url without padding, computed here.
pub fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// A `SystemTime` as serde writes it, for a ring given as JSON.
fn serde_time(t: SystemTime) -> Value {
    let d = t.duration_since(UNIX_EPOCH).unwrap();
    json!({ "secs_since_epoch": d.as_secs(), "nanos_since_epoch": d.subsec_nanos() })
}

/// A ring of one Current key made from `current` and, when given, a Next
/// key made from `next`, at generation 1, both made at `at`: read through
/// the ring's own deserialization, the only public way to give one seeds.
pub fn ring(at: SystemTime, current: [u8; 32], next: Option<[u8; 32]>) -> KeyRing {
    let mut keys = vec![json!({
        "seed": b64(&current),
        "created_at": serde_time(at),
        "state": { "state": "current", "since": serde_time(at) },
    })];
    if let Some(next) = next {
        keys.push(json!({
            "seed": b64(&next),
            "created_at": serde_time(at),
            "state": { "state": "next" },
        }));
    }
    serde_json::from_value(json!({ "generation": 1, "keys": keys })).unwrap()
}

/// A source host on memory stores, with one of everything an export
/// carries, each made through the handle's flows.
pub struct Source {
    /// The provider, the host and Alice's browser.
    pub s: Setup,
    pub keys: Arc<MemorySigningKeyStore>,
    pub policies: Arc<MemoryPolicyStore>,
    /// The tokens of a grant whose refresh token rotated once: its refresh
    /// token is current and unused, its access token signed by the key
    /// that is Retired once the ring rotates.
    pub kept: Tokens,
    /// An access token revoked at `/revoke`, and its `jti`.
    pub revoked: String,
    pub revoked_jti: String,
    /// Alice's session cookie, and Bob's.
    pub cookie: String,
    pub bob_cookie: String,
}

/// The `jti` of the client assertion `indexer-web` used at the source,
/// which every store opened again must refuse to see twice.
pub const ASSERTION_JTI: &str = "export-assertion-jti-1";

/// The source: a ring of [`SEED_A`] Current and [`SEED_B`] Next, then,
/// through the handle, a consent remembered, a grant whose refresh token
/// rotated, a grant whose access token was revoked at `/revoke`, a code
/// taken (its tombstone) and a live one, a code `indexer-web` redeemed
/// with a client assertion ([`ASSERTION_JTI`], its used assertion), Bob's
/// grant and sessions revoked as a subject, Alice's and Bob's sessions, the
/// ring rotated (B Current, A Retired), and a policy set.
pub async fn source(audit: AuditMode) -> Source {
    let start = SystemTime::now();
    let keys = Arc::new(MemorySigningKeyStore::default());
    keys.replace(0, ring(start, SEED_A, Some(SEED_B)))
        .await
        .unwrap();
    let policies = Arc::new(MemoryPolicyStore::new(policy::policies(SOURCE_POLICY)));
    let mut s = setup(Opts {
        audit,
        start: Some(start),
        keys: Some(keys.clone()),
        policies: Some(policies.clone()),
        ..Opts::default()
    })
    .await;
    let cookie = s.b.cookies[SESSION_COOKIE].clone();
    let first = web_grant(&mut s, 1).await;
    let kept = tokens(&refresh(&s.h.router, WEB, &first.refresh).await);
    let second = web_grant(&mut s, 2).await;
    revoked_answer(&revoke(&s.h.router, WEB, &second.access).await);
    code_for(
        &s.h,
        &mut s.b,
        &Req::new(WEB, WEB_CB, &verifier(3)).scope("notes:read"),
    )
    .await;
    let v = verifier(5);
    let code = code_for(
        &s.h,
        &mut s.b,
        &Req::new(CONFIDENTIAL_ID, CONFIDENTIAL_REDIRECT, &v).scope("notes:read"),
    )
    .await;
    let redeem = redeem_form(
        CONFIDENTIAL_ID,
        &code,
        Some(CONFIDENTIAL_REDIRECT),
        Some(&v),
        None,
    );
    tokens(
        &post_token(
            &s.h.router,
            &with_assertion(redeem, ASSERTION_JTI, unix_secs(&s.h)),
            &[],
        )
        .await,
    );
    let bob_cookie = session(&s.h, BOB, None).await;
    let mut bob = Browser::with_session(&bob_cookie);
    std::mem::swap(&mut s.b, &mut bob);
    web_grant(&mut s, 4).await;
    std::mem::swap(&mut s.b, &mut bob);
    s.h.jf
        .revoke_subject(&JOB, &IssuerId::new(&s.h.upstream), &SubjectId::new(BOB))
        .await
        .unwrap();
    let rotated = s.h.jf.rotate_signing_key(&JOB, false).await.unwrap();
    assert!(rotated.audit.is_none_or(|written| written.is_ok()));
    let revoked_jti = jti(&second.access);
    Source {
        s,
        keys,
        policies,
        kept,
        revoked: second.access,
        revoked_jti,
        cookie,
        bob_cookie,
    }
}

/// `h`'s clock, in seconds since the epoch.
fn unix_secs(h: &AsHost) -> u64 {
    h.clock.now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// A refresh at `h` by `indexer-web` of a token no store holds,
/// authenticated by an assertion with `jti`: `invalid_client` when `h`
/// has seen `jti`, `invalid_grant` once the assertion is accepted.
pub async fn assertion_refresh(h: &AsHost, jti: &str) -> Answer {
    let form = with_assertion(
        refresh_form(CONFIDENTIAL_ID, "unknown", None, None),
        jti,
        unix_secs(h),
    );
    post_token(&h.router, &form, &[]).await
}

/// The `jti` of an access token, read from its payload here.
pub fn jti(token: &str) -> String {
    let payload = token.split('.').nth(1).unwrap();
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .unwrap();
    let claims: Value = serde_json::from_slice(&bytes).unwrap();
    claims["jti"].as_str().unwrap().to_string()
}

/// The four stores of a target host.
pub struct Stores {
    pub grants: Arc<dyn GrantStore>,
    pub keys: Arc<dyn SigningKeyStore>,
    pub sessions: Arc<dyn SessionStore>,
    pub policies: Arc<dyn PolicyStore>,
}

/// Empty memory stores, the policy store holding [`TARGET_POLICY`].
pub fn memory_stores() -> Stores {
    Stores {
        grants: Arc::new(MemoryGrantStore::default()),
        keys: Arc::new(MemorySigningKeyStore::default()),
        sessions: Arc::new(MemorySessionStore::default()),
        policies: Arc::new(MemoryPolicyStore::new(policy::policies(TARGET_POLICY))),
    }
}

/// A target host on `stores`: the source's configuration, provider and
/// clock, with `audit`.
pub struct Target {
    pub h: AsHost,
    pub keys: Arc<dyn SigningKeyStore>,
    pub sessions: Arc<dyn SessionStore>,
    pub policies: Arc<dyn PolicyStore>,
}

pub async fn target(src: &Source, stores: Stores, audit: AuditMode) -> Target {
    let h = host(
        Upstream::Fake(&src.s.idp),
        Opts {
            audit,
            clients: Some(clients()),
            grants: Some(stores.grants),
            keys: Some(stores.keys.clone()),
            sessions: Some(Arc::new(Sessions::over(stores.sessions.clone()))),
            policies: Some(stores.policies.clone()),
            clock: Some(src.s.h.clock.clone()),
            ..Opts::default()
        },
    )
    .await;
    Target {
        h,
        keys: stores.keys,
        sessions: stores.sessions,
        policies: stores.policies,
    }
}

/// What a target's four stores hold at its clock's `now`.
#[derive(Debug, PartialEq)]
pub struct State {
    pub grants: GrantExport,
    pub ring: KeyRing,
    pub sessions: Vec<SessionRecord>,
    /// The policy and schema sources, `None` for a store that holds none.
    pub policies: Option<(String, String)>,
}

impl State {
    /// Whether the grant, key and session stores hold nothing.
    pub fn is_empty(&self) -> bool {
        self.grants.is_empty() && self.ring == KeyRing::default() && self.sessions.is_empty()
    }
}

/// Reads all four of `t`'s stores.
pub async fn state(t: &Target) -> State {
    let now = t.h.clock.now();
    let policies = match t.policies.current().await {
        Ok(p) => Some((p.policy_source().to_string(), p.schema_source().to_string())),
        Err(PolicyStoreError::Empty) => None,
        Err(err) => panic!("the policy store failed: {err}"),
    };
    State {
        grants: t.h.grants.export(now).await.unwrap(),
        ring: t.keys.load().await.unwrap(),
        sessions: t.sessions.export(now).await.unwrap(),
        policies,
    }
}

/// Whose session the cookie `id` signs in, at `h`'s principal layer.
pub async fn signs_in(h: &AsHost, id: &str) -> Option<String> {
    let app = Router::new()
        .route(
            "/me",
            get(|who: VerifiedPrincipal| async move { who.subject.as_str().to_string() }),
        )
        .layer(h.jf.layer());
    let res = app
        .oneshot(
            Request::get("/me")
                .header(header::COOKIE, format!("{SESSION_COOKIE}={id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    if !res.status().is_success() {
        return None;
    }
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    Some(String::from_utf8(body.to_vec()).unwrap())
}

/// The header and the body of encoded export `bytes`.
pub fn split(bytes: &[u8]) -> (Value, &[u8]) {
    let nl = bytes.iter().position(|b| *b == b'\n').unwrap();
    (
        serde_json::from_slice(&bytes[..nl]).unwrap(),
        &bytes[nl + 1..],
    )
}

/// `bytes` with its header and body edited by `edit`, and the header's
/// length and SHA-256 computed again here, so only the edit is refused.
pub fn rewrite(bytes: &[u8], edit: impl FnOnce(&mut Value, &mut Value)) -> Vec<u8> {
    let (mut header, body) = split(bytes);
    let mut body: Value = serde_json::from_slice(body).unwrap();
    edit(&mut header, &mut body);
    let body = serde_json::to_vec(&body).unwrap();
    header["body_length"] = json!(body.len());
    header["body_sha256"] = json!(b64(&sha256_bytes(&body)));
    let mut out = serde_json::to_vec(&header).unwrap();
    out.push(b'\n');
    out.extend_from_slice(&body);
    out
}

/// SHA-256 of `bytes`, with `ring`, never janiform's code.
pub fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .try_into()
        .unwrap()
}

/// Every value of the source an error or a log line must not hold
/// (invariant 54): each seed, every digest and id its grant and session
/// stores hold, the revoked token's `jti` and [`ASSERTION_JTI`], each as
/// text.
pub async fn needles(src: &Source) -> Vec<String> {
    let now = src.s.h.clock.now();
    let g = src.s.h.grants.export(now).await.unwrap();
    let mut out = vec![
        b64(&SEED_A),
        b64(&SEED_B),
        src.revoked_jti.clone(),
        ASSERTION_JTI.to_string(),
        src.cookie.clone(),
        src.bob_cookie.clone(),
        "alice".to_string(),
        "bob".to_string(),
        src.s.h.upstream.clone(),
    ];
    for c in &g.codes {
        out.push(b64(c.digest.as_bytes()));
        out.push(c.code_challenge.clone());
    }
    for t in &g.tombstones {
        out.push(b64(t.digest.as_bytes()));
        out.push(t.grant.as_str().to_string());
    }
    for r in &g.grants {
        out.push(r.id.as_str().to_string());
        for t in &r.refresh {
            out.push(b64(t.digest.as_bytes()));
        }
    }
    for s in &g.subjects {
        out.push(b64(s.digest.as_bytes()));
    }
    for c in &g.consents {
        out.push(b64(c.digest.as_bytes()));
    }
    assert!(!g.assertions.is_empty(), "the source used an assertion");
    for a in &g.assertions {
        out.push(b64(a.digest.as_bytes()));
    }
    for s in src.s.h.sessions.export(now).await.unwrap() {
        out.push(b64(s.digest.as_bytes()));
    }
    out
}

/// `text` holds none of `needles`.
pub fn assert_holds_none(what: &str, text: &str, needles: &[String]) {
    for n in needles {
        assert!(!text.contains(n.as_str()), "{what} holds {n:?}: {text}");
    }
}

#[cfg(feature = "sqlite")]
pub mod sqlite {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use janiform::{SqliteConfig, SqliteStore};

    use super::Stores;

    /// A directory of its own, removed when dropped.
    pub struct Scratch(pub PathBuf);

    impl Scratch {
        pub fn new() -> Self {
            let dir =
                std::env::temp_dir().join(format!("jf-export-{:016x}", rand::random::<u64>()));
            std::fs::create_dir(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// The four stores of a new SQLite file in `dir`, and the open file.
    pub async fn sqlite_stores(dir: &Scratch) -> (SqliteStore, Stores) {
        sqlite_stores_at(&dir.0.join(format!("{:016x}.db", rand::random::<u64>()))).await
    }

    /// The four stores of the SQLite file at `file`, made if it is not
    /// there, and the open file.
    pub async fn sqlite_stores_at(file: &Path) -> (SqliteStore, Stores) {
        let store = SqliteConfig::new(file).open().await.unwrap();
        let stores = Stores {
            grants: Arc::new(store.grant_store()),
            keys: Arc::new(store.signing_key_store()),
            sessions: Arc::new(store.session_store()),
            policies: Arc::new(store.policy_store()),
        };
        (store, stores)
    }
}
