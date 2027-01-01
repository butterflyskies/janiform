//! A host that is its own authorization server with a real upstream login
//! (#25 increment 3): janiform's sign-in routes under `/auth` on a
//! controlled provider or Dex, its authorization server composed in front
//! of the app, pre-registered public clients, and a browser that keeps
//! cookies. Also the client side of the code flow: PKCE verifiers and
//! challenges, authorization requests, the consent form and code
//! redemption.
//!
//! Every value a test expects is written out here or computed here
//! (`ring` for SHA-256), never read back from janiform.

#![allow(dead_code)] // each test binary uses a different part of this

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use axum::body::Body;
use axum::routing::get;
use axum::Router;
use base64::Engine as _;
use http::{header, Request};
use janiform::{
    require_principal, AuditMode, AuthorizationServerConfig, BoxFut, Client, ClientId, Clients,
    Clock, CodePut, CodeRecord, CodeTake, Config, ConsentRenderer, GrantActivation, GrantId,
    GrantStore, GrantStoreError, InstanceId, IssuanceCharge, IssuanceLimit, IssuanceShare,
    IssuerId, Janiform, ManualClock, MemoryGrantStore, MemorySessionStore, MemorySigningKeyStore,
    PendingStore, PolicyStore, ProtectedResource, ProviderConfig, SessionDigest, SessionId,
    SessionRecord, SessionStore, SigningKeyStore, StoreError, SubjectId, TokenDigest,
    VerifiedPrincipal, AUTHORIZE_COOKIE, SESSION_COOKIE,
};
use openidconnect::url::{form_urlencoded, Url};

use super::audit::Gate;
use super::token::{jwks, scopes, Answer, ClientKey, FILES, ISSUER, MCP, RESOURCES, TTL};

/// The app's origin, the issuer's and the redirect URL's.
pub const ORIGIN: &str = "https://app.test";
/// The sign-in callback, on the issuer's origin (`__Host-` cookies).
pub const REDIRECT_URL: &str = "https://app.test/auth/callback";
/// Janiform's own sign-in route, where the host mounts it.
pub const LOGIN_PATH: &str = "/auth/login";
/// The authorization endpoint and the consent route, as paths.
pub const AUTHORIZE_PATH: &str = "/oauth/authorize";
pub const CONSENT_PATH: &str = "/oauth/consent";
/// The pending authorization's lifetime, `LOGIN_TTL` (D6), written out.
pub const PENDING_TTL: u64 = 600;
/// The authorization code's default lifetime (D6), written out.
pub const CODE_TTL: u64 = 120;

/// Who a test signs in as.
pub const ALICE: &str = "alice";
pub const BOB: &str = "bob";

/// A public client registered with redirect URIs, as the tests know it.
pub struct PublicClient {
    pub id: &'static str,
    pub redirect_uris: &'static [&'static str],
    pub scopes: &'static [&'static str],
    pub resources: &'static [&'static str],
}

/// The host's clients for the code flow, written out:
///
/// - `desktop`, public: redirect URIs on the two loopback IP literals
///   (any port, D16); every declared scope; both resources.
/// - `web`, public: `https://client.test/cb` and `http://localhost:8080/cb`
///   (`localhost` by name: exact, D16); `notes:read` and `calendar:read`;
///   the MCP resource.
/// - `bare`, public: `https://bare.test/cb`, and nothing else allowed.
///
/// And `indexer-web`, confidential (`private_key_jwt`, key `w1`), with
/// redirect URI `https://indexer.test/cb`, `notes:read`, the MCP resource.
pub const DESKTOP: PublicClient = PublicClient {
    id: "desktop",
    redirect_uris: &["http://127.0.0.1/callback", "http://[::1]/callback"],
    scopes: &["notes:read", "notes:write", "admin", "calendar:read"],
    resources: &[MCP, FILES],
};
pub const WEB: PublicClient = PublicClient {
    id: "web",
    redirect_uris: &["https://client.test/cb", "http://localhost:8080/cb"],
    scopes: &["notes:read", "calendar:read"],
    resources: &[MCP],
};
pub const BARE: PublicClient = PublicClient {
    id: "bare",
    redirect_uris: &["https://bare.test/cb"],
    scopes: &[],
    resources: &[],
};
pub const CONFIDENTIAL_ID: &str = "indexer-web";
pub const CONFIDENTIAL_REDIRECT: &str = "https://indexer.test/cb";

pub fn confidential_key() -> ClientKey {
    ClientKey::new(7, Some("w1"))
}

/// The registrations above.
pub fn clients() -> Clients {
    let public = [DESKTOP, WEB].map(|c| {
        Client::public(c.id, c.redirect_uris.iter().copied())
            .scopes(c.scopes.iter().copied())
            .resources(c.resources.iter().copied())
    });
    let mut all: Vec<Client> = public.into();
    all.push(Client::public(BARE.id, BARE.redirect_uris.iter().copied()));
    all.push(
        Client::private_key_jwt(CONFIDENTIAL_ID, jwks(&[&confidential_key()]))
            .redirect_uris([CONFIDENTIAL_REDIRECT])
            .scopes(["notes:read"])
            .resources([MCP]),
    );
    Clients::new(all).unwrap()
}

/// The upstream provider of a host.
pub enum Upstream<'a> {
    Fake(&'a super::fake_idp::FakeIdp),
    Dex(&'a super::dex::Dex),
}

impl Upstream<'_> {
    fn provider(&self) -> ProviderConfig {
        match self {
            Upstream::Fake(idp) => {
                ProviderConfig::new(&idp.issuer, super::fake_idp::CLIENT_ID, REDIRECT_URL)
                    .with_secret(super::fake_idp::APP_SECRET)
            }
            Upstream::Dex(dex) => {
                ProviderConfig::new(&dex.issuer, super::dex::CLIENT_ID, REDIRECT_URL)
                    .with_secret(super::dex::APP_SECRET)
            }
        }
    }

    pub fn issuer(&self) -> String {
        match self {
            Upstream::Fake(idp) => idp.issuer.clone(),
            Upstream::Dex(dex) => dex.issuer.clone(),
        }
    }
}

/// How a host is built; [`Opts::default`] is the plain host.
pub struct Opts {
    pub audit: AuditMode,
    pub grants: Option<Arc<dyn GrantStore>>,
    pub max_auth_age: Option<Duration>,
    pub renderer: Option<Arc<dyn ConsentRenderer>>,
    /// The clients, [`clients`] when `None`.
    pub clients: Option<Clients>,
    /// Where the host clock starts, the real time when `None`. An earlier
    /// start leaves room to move the clock forward before a provider's
    /// ID token, stamped with the real time, expires.
    pub start: Option<SystemTime>,
    /// The issuance limit (D35), the defaults when `None`.
    pub issuance: Option<Issuance>,
    /// The signing key store, a `MemorySigningKeyStore` when `None`.
    pub keys: Option<Arc<dyn SigningKeyStore>>,
    /// The scope declaration, [`scopes`] when `None`.
    pub scopes: Option<janiform::Scopes>,
    /// The resources the server issues for, `RESOURCES` when `None`. The
    /// guarded `/mcp/whoami` is mounted only when they include the MCP
    /// resource.
    pub resources: Option<Vec<&'static str>>,
    /// The pending store, the handle's default when `None`; two hosts
    /// given one share pending logins and authorizations (ADR-0024).
    pub pending: Option<Arc<dyn PendingStore>>,
    /// The session store, a new one when `None`; two hosts given one see
    /// each other's sessions.
    pub sessions: Option<Arc<Sessions>>,
    /// The host clock, a new one at `start` when `None`.
    pub clock: Option<Arc<ManualClock>>,
    /// The policy store, none when `None`.
    pub policies: Option<Arc<dyn PolicyStore>>,
}

/// An issuance limit a host sets (D35): the rate a second, the capacity,
/// and each client's share as numerator and denominator.
#[derive(Debug, Clone, Copy)]
pub struct Issuance {
    pub rate: u32,
    pub capacity: u32,
    pub share: (u32, u32),
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            audit: AuditMode::DiagnosticOnly,
            grants: None,
            max_auth_age: None,
            renderer: None,
            clients: None,
            start: None,
            issuance: None,
            keys: None,
            scopes: None,
            resources: None,
            pending: None,
            sessions: None,
            clock: None,
            policies: None,
        }
    }
}

/// One host: the composed router and what the tests reach behind it.
pub struct AsHost {
    pub router: Router,
    pub jf: Arc<Janiform>,
    pub clock: Arc<ManualClock>,
    pub sessions: Arc<Sessions>,
    pub grants: Arc<dyn GrantStore>,
    /// The upstream issuer, every session principal's issuer.
    pub upstream: String,
}

/// The host, its clock at the real time, since providers stamp ID tokens
/// with it; tests only move it forward.
pub async fn host(upstream: Upstream<'_>, opts: Opts) -> AsHost {
    let clock = opts
        .clock
        .unwrap_or_else(|| Arc::new(ManualClock::new(opts.start.unwrap_or_else(SystemTime::now))));
    let sessions = opts.sessions.unwrap_or_default();
    let grants = opts
        .grants
        .unwrap_or_else(|| Arc::new(MemoryGrantStore::default()));
    let resources = opts.resources.unwrap_or_else(|| RESOURCES.to_vec());
    let mut server = AuthorizationServerConfig::new(ISSUER, resources.iter().copied())
        .with_access_token_ttl(Duration::from_secs(TTL));
    if let Some(age) = opts.max_auth_age {
        server = server.with_max_auth_age(age);
    }
    if let Some(l) = opts.issuance {
        server = server
            .with_issuance_rate(l.rate)
            .with_issuance_capacity(l.capacity)
            .with_client_share(l.share.0, l.share.1);
    }
    let mut jf = Janiform::new(
        Config {
            provider: upstream.provider(),
            session_ttl: Duration::from_secs(86_400),
        },
        sessions.clone(),
        opts.audit,
    )
    .unwrap()
    .with_clock(clock.clone())
    .with_authorization_server(
        server,
        opts.scopes.unwrap_or_else(scopes),
        opts.clients.unwrap_or_else(clients),
        grants.clone(),
        opts.keys
            .unwrap_or_else(|| Arc::new(MemorySigningKeyStore::default())),
    )
    .unwrap();
    if let Some(r) = opts.renderer {
        jf = jf.with_consent_renderer(r);
    }
    if let Some(p) = opts.pending {
        jf = jf.with_pending_store(p);
    }
    if let Some(p) = opts.policies {
        jf = jf.with_policies(p);
    }
    super::token::refresh_once(&jf).await;
    let mut app = Router::new()
        .route("/app", get(|| async { "app" }))
        .nest("/auth", jf.routes().await.expect("routes"));
    if resources.contains(&MCP) {
        let rs = jf
            .resource_server(&ProtectedResource::new(MCP))
            .await
            .unwrap();
        let mcp = Router::new()
            .route("/mcp/whoami", get(whoami))
            .route_layer(require_principal())
            .layer(rs.layer());
        app = app.merge(rs.metadata()).merge(mcp);
    }
    let app = app.layer(jf.layer());
    let router = jf.compose(app).unwrap();
    AsHost {
        router,
        jf: Arc::new(jf),
        clock,
        sessions,
        grants,
        upstream: upstream.issuer(),
    }
}

async fn whoami(who: VerifiedPrincipal) -> String {
    format!("{}\n{}", who.subject.as_str(), who.issuer.as_str())
}

/// The host's session store: a memory one unless [`Sessions::over`] names
/// another, keeping every record saved, and able to fail loads, exports, and
/// the question whether it holds workspaces, with
/// [`super::sentinel::session_error`].
pub struct Sessions {
    inner: Arc<dyn SessionStore>,
    saved: Mutex<Vec<SessionRecord>>,
    fail_loads: AtomicBool,
    fail_exports: AtomicBool,
    fail_holds_workspaces: AtomicBool,
}

impl Default for Sessions {
    fn default() -> Self {
        Self::over(Arc::new(MemorySessionStore::default()))
    }
}

impl Sessions {
    /// Over `inner`: a SQL store, for a host on one.
    pub fn over(inner: Arc<dyn SessionStore>) -> Self {
        Self {
            inner,
            saved: Mutex::default(),
            fail_loads: AtomicBool::new(false),
            fail_exports: AtomicBool::new(false),
            fail_holds_workspaces: AtomicBool::new(false),
        }
    }

    /// Makes every later load fail.
    pub fn fail_loads(&self) {
        self.fail_loads.store(true, Ordering::SeqCst);
    }

    /// Makes every later export fail.
    pub fn fail_exports(&self) {
        self.fail_exports.store(true, Ordering::SeqCst);
    }

    /// Makes every later `holds_workspaces` fail.
    pub fn fail_holds_workspaces(&self) {
        self.fail_holds_workspaces.store(true, Ordering::SeqCst);
    }

    /// Every record saved so far, in order.
    pub fn saved(&self) -> Vec<SessionRecord> {
        self.saved.lock().unwrap().clone()
    }
}

impl SessionStore for Sessions {
    fn load(&self, digest: SessionDigest) -> BoxFut<'_, Result<Option<SessionRecord>, StoreError>> {
        if self.fail_loads.load(Ordering::SeqCst) {
            return Box::pin(async { Err(super::sentinel::session_error()) });
        }
        self.inner.load(digest)
    }

    fn sessions_of<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
    ) -> BoxFut<'a, Result<Vec<SessionDigest>, StoreError>> {
        self.inner.sessions_of(issuer, subject)
    }

    fn save(&self, rec: SessionRecord, now: SystemTime) -> BoxFut<'_, Result<(), StoreError>> {
        self.saved.lock().unwrap().push(rec.clone());
        self.inner.save(rec, now)
    }

    fn revoke(&self, digest: SessionDigest) -> BoxFut<'_, Result<(), StoreError>> {
        self.inner.revoke(digest)
    }

    fn export(&self, now: SystemTime) -> BoxFut<'_, Result<Vec<SessionRecord>, StoreError>> {
        if self.fail_exports.load(Ordering::SeqCst) {
            return Box::pin(async { Err(super::sentinel::session_error()) });
        }
        self.inner.export(now)
    }

    fn import(
        &self,
        sessions: Vec<SessionRecord>,
        now: SystemTime,
    ) -> BoxFut<'_, Result<janiform::StoreImport, StoreError>> {
        self.inner.import(sessions, now)
    }

    fn holds_workspaces(&self) -> BoxFut<'_, Result<bool, StoreError>> {
        if self.fail_holds_workspaces.load(Ordering::SeqCst) {
            return Box::pin(async { Err(super::sentinel::session_error()) });
        }
        self.inner.holds_workspaces()
    }
}

/// A live session of `subject` (issuer: the host's upstream), with
/// `auth_time`, saved in the host's store; returns the cookie's value.
pub async fn session(h: &AsHost, subject: &str, auth_time: Option<SystemTime>) -> String {
    let id = format!("session-of-{subject}-{}", rand::random::<u64>());
    h.sessions
        .save(
            SessionRecord {
                digest: SessionDigest::of(&SessionId::new(id.clone())),
                subject: SubjectId::new(subject),
                issuer: IssuerId::new(&h.upstream),
                expires_at: h.clock.now() + Duration::from_secs(86_400),
                auth_time,
            },
            h.clock.now(),
        )
        .await
        .unwrap();
    id
}

/// A browser: a cookie jar over the host's router.
#[derive(Default, Clone)]
pub struct Browser {
    pub cookies: BTreeMap<String, String>,
}

impl Browser {
    /// A browser holding the session cookie `session`.
    pub fn with_session(session: &str) -> Self {
        let mut b = Self::default();
        b.cookies
            .insert(SESSION_COOKIE.to_string(), session.to_string());
        b
    }

    /// Sends `method path` with `headers`, the jar's cookies, and `form` as
    /// a form body when given; applies the answer's `Set-Cookie`.
    pub async fn send(
        &mut self,
        router: &Router,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        form: Option<&[(&str, &str)]>,
    ) -> Answer {
        let mut req = Request::builder().method(method).uri(path);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        if !self.cookies.is_empty() {
            let jar: Vec<String> = self
                .cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            req = req.header(header::COOKIE, jar.join("; "));
        }
        let body = match form {
            Some(pairs) => {
                req = req.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
                let mut s = form_urlencoded::Serializer::new(String::new());
                for (k, v) in pairs {
                    s.append_pair(k, v);
                }
                Body::from(s.finish())
            }
            None => Body::empty(),
        };
        let answer = super::token::send(router, req.body(body).unwrap()).await;
        for set in answer.headers.get_all(header::SET_COOKIE) {
            let set = set.to_str().unwrap();
            let (pair, attrs) = set.split_once(';').unwrap_or((set, ""));
            let (name, value) = pair.split_once('=').unwrap();
            if attrs.contains("Max-Age=0") {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.to_string(), value.to_string());
            }
        }
        answer
    }

    pub async fn get(&mut self, router: &Router, path: &str) -> Answer {
        self.send(router, "GET", path, &[], None).await
    }

    /// The pending authorization's cookie, which is also the form token.
    pub fn authorize_cookie(&self) -> Option<String> {
        self.cookies.get(AUTHORIZE_COOKIE).cloned()
    }

    /// `POST {issuer}/consent` from the issuer's origin with `decision` and
    /// the form token equal to this browser's cookie.
    pub async fn consent(&mut self, router: &Router, decision: &str) -> Answer {
        let token = self.authorize_cookie().unwrap_or_default();
        self.consent_with(router, decision, &token, Some(ORIGIN))
            .await
    }

    /// `POST {issuer}/consent` with any form token and `Origin`.
    pub async fn consent_with(
        &mut self,
        router: &Router,
        decision: &str,
        token: &str,
        origin: Option<&str>,
    ) -> Answer {
        let headers: Vec<(&str, &str)> = origin.map(|o| vec![("origin", o)]).unwrap_or_default();
        self.send(
            router,
            "POST",
            CONSENT_PATH,
            &headers,
            Some(&[("decision", decision), ("token", token)]),
        )
        .await
    }
}

/// A PKCE verifier of 43 characters of RFC 7636's alphabet, from `seed`.
pub fn verifier(seed: u64) -> String {
    format!("v{seed:0>42}")
}

/// `BASE64URL(SHA256(verifier))` (RFC 7636, section 4.2), computed with
/// `ring`.
pub fn challenge(verifier: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha256(verifier))
}

/// SHA-256 of `s`, with `ring`.
pub fn sha256(s: &str) -> [u8; 32] {
    ring::digest::digest(&ring::digest::SHA256, s.as_bytes())
        .as_ref()
        .try_into()
        .unwrap()
}

/// An authorization request. [`Req::new`] makes a correct one.
#[derive(Debug, Clone)]
pub struct Req {
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub response_type: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub resources: Vec<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    /// Further parameters, sent as given.
    pub extra: Vec<(String, String)>,
}

impl Req {
    /// A correct request of `client` to `redirect_uri` for [`MCP`], with
    /// the challenge of `verifier`, no `scope` and state `st-1`.
    pub fn new(client: &str, redirect_uri: &str, verifier: &str) -> Self {
        Self {
            client_id: Some(client.into()),
            redirect_uri: Some(redirect_uri.into()),
            response_type: Some("code".into()),
            code_challenge: Some(challenge(verifier)),
            code_challenge_method: Some("S256".into()),
            resources: vec![MCP.into()],
            scope: None,
            state: Some("st-1".into()),
            extra: Vec::new(),
        }
    }

    pub fn scope(mut self, scope: &str) -> Self {
        self.scope = Some(scope.into());
        self
    }

    /// `GET {issuer}/authorize?…` for this request.
    pub fn path(&self) -> String {
        let mut s = form_urlencoded::Serializer::new(String::new());
        let one = [
            ("client_id", &self.client_id),
            ("redirect_uri", &self.redirect_uri),
            ("response_type", &self.response_type),
            ("code_challenge", &self.code_challenge),
            ("code_challenge_method", &self.code_challenge_method),
            ("scope", &self.scope),
            ("state", &self.state),
        ];
        for (k, v) in one {
            if let Some(v) = v {
                s.append_pair(k, v);
            }
        }
        for r in &self.resources {
            s.append_pair("resource", r);
        }
        for (k, v) in &self.extra {
            s.append_pair(k, v);
        }
        format!("{AUTHORIZE_PATH}?{}", s.finish())
    }
}

/// The `Location` of an answer, if any.
pub fn location(a: &Answer) -> Option<String> {
    a.header("location").map(str::to_string)
}

/// Whether `loc` names janiform's consent route, as a path or a URL.
pub fn is_consent_route(loc: &str) -> bool {
    loc == CONSENT_PATH || loc == format!("{ISSUER}/consent")
}

/// A redirect to a client, split into the URI before its query and the
/// query's parameters.
pub fn split(loc: &str) -> (String, Vec<(String, String)>) {
    let url = Url::parse(loc).unwrap_or_else(|e| panic!("not a URL: {loc}: {e}"));
    let mut base = url.clone();
    base.set_query(None);
    base.set_fragment(None);
    let params = url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    (base.to_string(), params)
}

/// The value of `name` among `params`, when it is given exactly once.
pub fn param<'a>(params: &'a [(String, String)], name: &str) -> Option<&'a str> {
    let mut it = params.iter().filter(|(k, _)| k == name);
    match (it.next(), it.next()) {
        (Some((_, v)), None) => Some(v.as_str()),
        _ => None,
    }
}

/// With a live session in `b`, runs `req` through `/authorize` and the
/// consent page and allows it; returns the redirect to the client. When a
/// remembered consent covers `req` (D13), /authorize answers 200 with a
/// page whose script posts the consent answer (D42: a code never comes
/// from a `GET`); the browser's post, `decision=allow` with the token from
/// the page, is sent here, and its redirect returned.
pub async fn allow(h: &AsHost, b: &mut Browser, req: &Req) -> String {
    let a = b.get(&h.router, &req.path()).await;
    if a.status == 200 {
        let token = b.authorize_cookie().expect("a pending authorization");
        assert_auto_post(&a, &token);
        let a = b.consent(&h.router, "allow").await;
        assert!(a.status.is_redirection(), "consent answered {}", a.status);
        return location(&a).expect("a redirect from the consent answer");
    }
    assert!(
        a.status.is_redirection(),
        "/authorize answered {} {}",
        a.status,
        a.text()
    );
    let to = location(&a).expect("a redirect from /authorize");
    assert!(is_consent_route(&to), "/authorize sent the browser to {to}");
    let page = b.get(&h.router, CONSENT_PATH).await;
    assert_eq!(page.status, 200, "the consent page: {}", page.text());
    let a = b.consent(&h.router, "allow").await;
    assert!(a.status.is_redirection(), "consent answered {}", a.status);
    location(&a).expect("a redirect from the consent answer")
}

/// `a` is the page that answers a remembered consent (D13, D42): 200, no
/// `Location` and no code anywhere, a form that posts `decision=allow` and
/// `token` to the consent route, submitted by one inline script the policy
/// allows by hash or nonce and nothing else, under the consent page's
/// headers.
pub fn assert_auto_post(a: &Answer, token: &str) {
    assert_eq!(a.status, 200, "{}", a.text());
    assert!(a.header("location").is_none(), "no redirect from a GET");
    let page = a.text();
    assert!(!page.contains("code="), "no code in the page");
    for want in [
        "method=\"post\"".to_string(),
        format!("action=\"{ISSUER}/consent\""),
        "name=\"decision\" value=\"allow\"".to_string(),
        format!("name=\"token\" value=\"{token}\""),
        "<script".to_string(),
    ] {
        assert!(page.contains(&want), "{want} in {page}");
    }
    let csp = a.header("content-security-policy").unwrap_or_default();
    assert!(csp.contains("frame-ancestors 'none'"), "CSP: {csp}");
    let script_src = csp
        .split(';')
        .map(str::trim)
        .find_map(|d| d.strip_prefix("script-src "))
        .unwrap_or_else(|| panic!("a script-src in {csp}"));
    assert!(
        script_src
            .split(' ')
            .all(|s| s.starts_with("'sha256-") || s.starts_with("'nonce-")),
        "only a hash or nonce allows the script: {csp}"
    );
    assert!(!csp.contains("unsafe-inline"), "{csp}");
    // The one script, and what allows it: its hash, computed here with
    // `ring`, or the nonce it carries.
    assert_eq!(page.matches("<script").count(), 1, "one script");
    let open = page.find("<script").unwrap();
    let tag_end = open + page[open..].find('>').unwrap();
    let body_end = tag_end + page[tag_end..].find("</script>").unwrap();
    let tag = &page[open..tag_end];
    let script = &page[tag_end + 1..body_end];
    let hash = base64::engine::general_purpose::STANDARD.encode(sha256(script));
    let by_hash = script_src
        .split(' ')
        .any(|s| s == format!("'sha256-{hash}'"));
    let by_nonce = script_src.split(' ').any(|s| {
        s.strip_prefix("'nonce-")
            .and_then(|n| n.strip_suffix('\''))
            .is_some_and(|n| tag.contains(&format!("nonce=\"{n}\"")))
    });
    assert!(by_hash || by_nonce, "the policy allows {script:?}: {csp}");
    assert_eq!(a.header("x-frame-options"), Some("DENY"));
    assert_eq!(a.header("cache-control"), Some("no-store"));
    assert_eq!(a.header("referrer-policy"), Some("same-origin"));
}

/// The code of a redirect to a client.
pub fn code_of(loc: &str) -> String {
    let (_, params) = split(loc);
    param(&params, "code")
        .unwrap_or_else(|| panic!("no code in {loc}"))
        .to_string()
}

/// With a live session in `b`, a code for `req`.
pub async fn code_for(h: &AsHost, b: &mut Browser, req: &Req) -> String {
    code_of(&allow(h, b, req).await)
}

/// The form of an authorization code redemption by a public client.
pub fn redeem_form(
    client: &str,
    code: &str,
    redirect_uri: Option<&str>,
    verifier: Option<&str>,
    resource: Option<&str>,
) -> Vec<(String, String)> {
    let mut f = vec![
        ("grant_type".into(), "authorization_code".into()),
        ("client_id".into(), client.into()),
        ("code".into(), code.into()),
    ];
    if let Some(r) = redirect_uri {
        f.push(("redirect_uri".into(), r.into()));
    }
    if let Some(v) = verifier {
        f.push(("code_verifier".into(), v.into()));
    }
    if let Some(r) = resource {
        f.push(("resource".into(), r.into()));
    }
    f
}

/// What a recording grant store was asked, in order.
#[derive(Debug, Clone)]
pub enum Call {
    PutCode(CodeRecord, CodePut),
    TakeCode(TokenDigest, GrantId, CodeTake),
    Activate(GrantId, GrantActivation),
    Revoke(GrantId),
    PutConsent(String, String, String, Vec<String>),
    /// The scopes added, not the consent they made.
    AddConsentScopes(String, String, String, Vec<String>),
}

/// A memory grant store that records the code, grant and consent calls it
/// answers, and can hold the first redemption that wins a code after
/// `take_code` returns, until the test releases it (the replay race,
/// ADR-0012, Consequences), or the next consent read after it has read,
/// so a revocation can commit before the write that follows it (#74).
#[derive(Default)]
pub struct Recording {
    pub inner: MemoryGrantStore,
    calls: Mutex<Vec<Call>>,
    hold: Mutex<Option<Arc<Gate>>>,
    hold_consent: Mutex<Option<Arc<Gate>>>,
}

impl Recording {
    pub fn new(inner: MemoryGrantStore) -> Arc<Self> {
        Arc::new(Self {
            inner,
            ..Self::default()
        })
    }

    pub fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }

    /// The next `take_code` that answers `Fresh` waits on `gate` before it
    /// returns.
    pub fn hold_next_fresh_take(&self, gate: Arc<Gate>) {
        *self.hold.lock().unwrap() = Some(gate);
    }

    /// The next `consent` waits on `gate` once it has read, before it
    /// returns what it read.
    pub fn hold_next_consent_read(&self, gate: Arc<Gate>) {
        *self.hold_consent.lock().unwrap() = Some(gate);
    }

    fn push(&self, c: Call) {
        self.calls.lock().unwrap().push(c);
    }
}

impl GrantStore for Recording {
    fn use_assertion<'a>(
        &'a self,
        client: &'a ClientId,
        jti: &'a str,
        exp: SystemTime,
        now: SystemTime,
    ) -> BoxFut<'a, Result<janiform::AssertionUse, GrantStoreError>> {
        self.inner.use_assertion(client, jti, exp, now)
    }

    fn charge_issuance<'a>(
        &'a self,
        share: &'a IssuanceShare,
        limit: &'a IssuanceLimit,
        instance: &'a InstanceId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<IssuanceCharge, GrantStoreError>> {
        self.inner.charge_issuance(share, limit, instance, now)
    }

    fn put_code(
        &self,
        code: CodeRecord,
        now: SystemTime,
    ) -> BoxFut<'_, Result<CodePut, GrantStoreError>> {
        Box::pin(async move {
            let got = self.inner.put_code(code.clone(), now).await?;
            self.push(Call::PutCode(code, got));
            Ok(got)
        })
    }

    fn take_code<'a>(
        &'a self,
        digest: &'a TokenDigest,
        grant: &'a GrantId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<CodeTake, GrantStoreError>> {
        Box::pin(async move {
            let got = self.inner.take_code(digest, grant, now).await?;
            self.push(Call::TakeCode(*digest, grant.clone(), got.clone()));
            if matches!(got, CodeTake::Fresh { .. }) {
                let gate = self.hold.lock().unwrap().take();
                if let Some(gate) = gate {
                    gate.enter_and_wait().await;
                }
            }
            Ok(got)
        })
    }

    fn activate_grant<'a>(
        &'a self,
        grant: &'a GrantId,
        refresh: Option<janiform::RefreshIssue>,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<GrantActivation, GrantStoreError>> {
        Box::pin(async move {
            let got = self
                .inner
                .activate_grant(grant, refresh, live_until)
                .await?;
            self.push(Call::Activate(grant.clone(), got));
            Ok(got)
        })
    }

    fn revoke_grant<'a>(
        &'a self,
        grant: &'a GrantId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<Option<janiform::Revocation>, GrantStoreError>> {
        Box::pin(async move {
            let entry = self.inner.revoke_grant(grant, now).await?;
            self.push(Call::Revoke(grant.clone()));
            Ok(entry)
        })
    }

    fn consent<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
    ) -> BoxFut<'a, Result<Option<Vec<String>>, GrantStoreError>> {
        Box::pin(async move {
            let got = self
                .inner
                .consent(issuer, subject, client, resource)
                .await?;
            let gate = self.hold_consent.lock().unwrap().take();
            if let Some(gate) = gate {
                gate.enter_and_wait().await;
            }
            Ok(got)
        })
    }

    fn put_consent<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
        scope: &'a [String],
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        Box::pin(async move {
            self.inner
                .put_consent(issuer, subject, client, resource, scope)
                .await?;
            self.push(Call::PutConsent(
                subject.as_str().into(),
                client.as_str().into(),
                resource.into(),
                scope.to_vec(),
            ));
            Ok(())
        })
    }

    fn add_consent_scopes<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
        scope: &'a [String],
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        Box::pin(async move {
            self.inner
                .add_consent_scopes(issuer, subject, client, resource, scope)
                .await?;
            self.push(Call::AddConsentScopes(
                subject.as_str().into(),
                client.as_str().into(),
                resource.into(),
                scope.to_vec(),
            ));
            Ok(())
        })
    }

    fn revoke_consent<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        self.inner.revoke_consent(issuer, subject, client, resource)
    }

    crate::delegate_refresh_ops!(inner);

    fn export(
        &self,
        now: SystemTime,
    ) -> BoxFut<'_, Result<janiform::GrantExport, GrantStoreError>> {
        self.inner.export(now)
    }

    fn import(
        &self,
        export: janiform::GrantExport,
        now: SystemTime,
    ) -> BoxFut<'_, Result<janiform::StoreImport, GrantStoreError>> {
        self.inner.import(export, now)
    }
}

/// The `Bearer` answer of the MCP resource for `token`: its subject and
/// issuer, or the status.
pub async fn whoami_with(h: &AsHost, token: &str) -> Result<(String, String), u16> {
    let a = super::token::send(
        &h.router,
        Request::get("/mcp/whoami")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    if a.status != 200 {
        return Err(a.status.as_u16());
    }
    let text = a.text();
    let (sub, iss) = text.split_once('\n').unwrap();
    Ok((sub.to_string(), iss.to_string()))
}

/// Follows an upstream sign-in from `loc`, the `Location` /authorize
/// answered: janiform's own login route, or the provider's authorization
/// endpoint (D39; `tests/authorize_location.rs`). Signs in
/// at the provider with `sign_in`, sends the callback, and returns the
/// callback's answer.
pub async fn through_upstream<F, Fut>(h: &AsHost, b: &mut Browser, loc: &str, sign_in: F) -> Answer
where
    F: FnOnce(String) -> Fut,
    Fut: std::future::Future<Output = String>,
{
    let at_provider = if loc == LOGIN_PATH || loc.starts_with(&format!("{LOGIN_PATH}?")) {
        let a = b.get(&h.router, loc).await;
        location(&a).expect("/login redirects to the provider")
    } else {
        assert!(
            loc.starts_with(&h.upstream),
            "/authorize sent the browser neither to sign-in nor to the provider: {loc}"
        );
        loc.to_string()
    };
    let callback = sign_in(at_provider).await;
    b.get(&h.router, &callback).await
}

/// Whether `loc` is a redirect to one of `client`'s registered URIs, or,
/// for a loopback IP literal, to it on another port (D16).
pub fn registered(client: &PublicClient, loc: &str) -> bool {
    let Ok(url) = Url::parse(loc) else {
        return false;
    };
    client.redirect_uris.iter().any(|r| {
        let reg = Url::parse(r).unwrap();
        let loopback = matches!(reg.host_str(), Some("127.0.0.1") | Some("[::1]"));
        url.scheme() == reg.scheme()
            && url.host_str() == reg.host_str()
            && url.path() == reg.path()
            && url.fragment().is_none()
            && (loopback || url.port() == reg.port())
    })
}

/// The session id of a cookie value, for a store read.
pub fn sid(v: &str) -> SessionId {
    SessionId::new(v)
}
