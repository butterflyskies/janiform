//! A host app wired to a Dex provider, and a minimal browser to drive it.
#![allow(dead_code)] // each test binary uses a different part of this

pub mod audit;
pub mod authorize;
pub mod bearer;
pub mod dex;
pub mod export;
pub mod fake_idp;
pub mod keys;
pub mod policy;
pub mod refresh;
pub mod rs256;
pub mod sentinel;
pub mod token;
pub mod trace;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::body::Body;
use axum::routing::get;
use axum::Router;
use http::{header, Method, Request, Response, StatusCode};
use janiform::{
    AuditMode, BoxFut, Config, Janiform, ManualClock, MemorySessionStore, ProviderConfig,
    SessionDigest, SessionRecord, SessionStore, StoreError, VerifiedPrincipal,
};
use tower::ServiceExt;

use dex::{Dex, APP_SECRET, CLIENT_ID, REDIRECT_URL};

pub const SESSION_TTL: Duration = Duration::from_secs(3600);

/// A host app: janiform's routes under `/auth`, its layer over everything,
/// and one protected route, `/whoami`, that answers with the caller's
/// subject.
pub struct App {
    pub router: Router,
    pub store: Arc<Store>,
    pub clock: Arc<ManualClock>,
}

/// The host's session store: in memory, counting loads and saves, and able
/// to fail saves, loads and revocations with [`sentinel::session_error`].
#[derive(Default)]
pub struct Store {
    inner: MemorySessionStore,
    loads: AtomicUsize,
    saves: AtomicUsize,
    fail_saves: AtomicBool,
    fail_loads: AtomicBool,
    fail_revokes: AtomicBool,
}

impl Store {
    /// How many times a session has been looked up, failed lookups included.
    pub fn loads(&self) -> usize {
        self.loads.load(Ordering::SeqCst)
    }

    /// How many sessions have been saved.
    pub fn saves(&self) -> usize {
        self.saves.load(Ordering::SeqCst)
    }

    /// Makes every later save fail.
    pub fn fail_saves(&self) {
        self.fail_saves.store(true, Ordering::SeqCst);
    }

    /// Makes every later load fail.
    pub fn fail_loads(&self) {
        self.fail_loads.store(true, Ordering::SeqCst);
    }

    /// Makes every later revocation fail.
    pub fn fail_revokes(&self) {
        self.fail_revokes.store(true, Ordering::SeqCst);
    }
}

impl SessionStore for Store {
    fn load(&self, digest: SessionDigest) -> BoxFut<'_, Result<Option<SessionRecord>, StoreError>> {
        self.loads.fetch_add(1, Ordering::SeqCst);
        if self.fail_loads.load(Ordering::SeqCst) {
            return Box::pin(async { Err(sentinel::session_error()) });
        }
        self.inner.load(digest)
    }

    fn sessions_of<'a>(
        &'a self,
        issuer: &'a janiform::IssuerId,
        subject: &'a janiform::SubjectId,
    ) -> BoxFut<'a, Result<Vec<SessionDigest>, StoreError>> {
        self.inner.sessions_of(issuer, subject)
    }

    fn save(&self, rec: SessionRecord, now: SystemTime) -> BoxFut<'_, Result<(), StoreError>> {
        if self.fail_saves.load(Ordering::SeqCst) {
            return Box::pin(async { Err(sentinel::session_error()) });
        }
        self.saves.fetch_add(1, Ordering::SeqCst);
        self.inner.save(rec, now)
    }

    fn revoke(&self, digest: SessionDigest) -> BoxFut<'_, Result<(), StoreError>> {
        if self.fail_revokes.load(Ordering::SeqCst) {
            return Box::pin(async { Err(sentinel::session_error()) });
        }
        self.inner.revoke(digest)
    }

    fn export(
        &self,
        now: std::time::SystemTime,
    ) -> BoxFut<'_, Result<Vec<SessionRecord>, StoreError>> {
        self.inner.export(now)
    }

    fn import(
        &self,
        sessions: Vec<SessionRecord>,
        now: std::time::SystemTime,
    ) -> BoxFut<'_, Result<janiform::StoreImport, StoreError>> {
        self.inner.import(sessions, now)
    }
}

async fn whoami(who: VerifiedPrincipal) -> String {
    who.subject.as_str().to_string()
}

pub async fn app(dex: &Dex) -> App {
    app_with(ProviderConfig::new(&dex.issuer, CLIENT_ID, REDIRECT_URL).with_secret(APP_SECRET))
        .await
}

/// The host app wired to any provider.
pub async fn app_with(provider: ProviderConfig) -> App {
    app_audited(provider, AuditMode::DiagnosticOnly).await
}

/// The host app wired to any provider, with the given audit mode.
pub async fn app_audited(provider: ProviderConfig, audit: AuditMode) -> App {
    let store = Arc::new(Store::default());
    // The clock starts at the real time because providers stamp their ID
    // tokens with the real time; tests only move it forward.
    let clock = Arc::new(ManualClock::new(SystemTime::now()));
    let jf = Janiform::new(
        Config {
            provider,
            session_ttl: SESSION_TTL,
        },
        store.clone(),
        audit,
    )
    .unwrap()
    .with_clock(clock.clone());
    let router = Router::new()
        .route("/whoami", get(whoami))
        .nest("/auth", jf.routes().await.expect("routes"))
        .layer(jf.layer());
    App {
        router,
        store,
        clock,
    }
}

/// A browser: a cookie jar and the last callback it was sent to.
#[derive(Default, Clone)]
pub struct Browser {
    pub cookies: HashMap<String, String>,
    pub last_callback: Option<String>,
}

impl Browser {
    pub async fn send(&mut self, app: &App, method: Method, path: &str) -> Response<Body> {
        self.send_with(app, method, path, &[], &[]).await
    }

    /// Sends a request with extra `headers`, leaving out the cookies named in
    /// `withhold` (as a browser does with a SameSite=Lax cookie on a
    /// cross-site POST). The response's Set-Cookie headers still apply to
    /// the whole jar.
    pub async fn send_with(
        &mut self,
        app: &App,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        withhold: &[&str],
    ) -> Response<Body> {
        let mut req = Request::builder().method(method).uri(path);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let sent: Vec<String> = self
            .cookies
            .iter()
            .filter(|(k, _)| !withhold.contains(&k.as_str()))
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        if !sent.is_empty() {
            req = req.header(header::COOKIE, sent.join("; "));
        }
        let resp = app
            .router
            .clone()
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        for set in resp.headers().get_all(header::SET_COOKIE) {
            let set = set.to_str().unwrap();
            let (pair, attrs) = set.split_once(';').unwrap_or((set, ""));
            let (name, value) = pair.split_once('=').unwrap();
            if attrs.contains("Max-Age=0") {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.to_string(), value.to_string());
            }
        }
        resp
    }

    pub async fn get(&mut self, app: &App, path: &str) -> Response<Body> {
        self.send(app, Method::GET, path).await
    }

    /// Starts a login and returns the provider authorization URL.
    pub async fn start_login(&mut self, app: &App) -> String {
        let resp = self.get(app, "/auth/login").await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        location(&resp)
    }

    /// Signs in as `email` all the way through, and returns the callback's
    /// status.
    pub async fn login(&mut self, app: &App, dex: &Dex, email: &str) -> StatusCode {
        let authorize = self.start_login(app).await;
        let callback = dex.sign_in(&authorize, email).await;
        self.last_callback = Some(callback.clone());
        self.get(app, &callback).await.status()
    }

    pub async fn logout(&mut self, app: &App) -> StatusCode {
        self.send(app, Method::POST, "/auth/logout").await.status()
    }

    /// `/whoami`: the subject the protected handler saw, or the status.
    pub async fn whoami(&mut self, app: &App) -> Result<String, StatusCode> {
        let resp = self.get(app, "/whoami").await;
        if resp.status() != StatusCode::OK {
            return Err(resp.status());
        }
        let body = axum::body::to_bytes(resp.into_body(), 1 << 16)
            .await
            .unwrap();
        Ok(String::from_utf8(body.to_vec()).unwrap())
    }
}

pub fn location(resp: &Response<Body>) -> String {
    resp.headers()
        .get(header::LOCATION)
        .expect("Location header")
        .to_str()
        .unwrap()
        .to_string()
}
