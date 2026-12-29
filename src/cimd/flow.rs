//! Invariants 36 to 42: the whole code flow with a CIMD client, through
//! the composed router, over the fake transport (D70; in `src/`, as
//! `src/issuer/harness.rs` is, since `tests/` cannot reach the seam).
//!
//! A host with janiform's authorization server at `https://app.test/oauth`,
//! a live session planted in its store (D18, so no upstream login runs),
//! and a browser that keeps cookies. Every value a test expects is written
//! out here, never read back from janiform; PKCE challenges are computed
//! with `ring`, not the code under test.
//!
//! Each test that expects a refusal also shows the fetch it expects made,
//! or a control that succeeds, so a server that refused every CIMD id
//! without fetching could not pass it.
//!
//! Mutant to record once the flow is built (ADR-0003, tier 1, invariant
//! 37): `remembered` and `remember` applied to a CIMD client, so a planted
//! consent skips the page (`a_planted_consent_is_ignored_for_a_cimd_client`).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use axum::body::Body;
use axum::Router;
use base64::Engine as _;
use http::{header, HeaderMap, Request, StatusCode};
use openidconnect::url::form_urlencoded;
use tower::ServiceExt;

use super::fake::{document, FakeTransport};
use super::transport::FetchError;
use super::ClientMetadataDocuments;
use crate::clients::{Client, Clients};
use crate::clock::{Clock, ManualClock};
use crate::config::{AuthorizationServerConfig, Config, ConfigError, ProviderConfig};
use crate::consent::{ClientRegistration, ConsentRenderer, ConsentView};
use crate::grants::{GrantStore, MemoryGrantStore};
use crate::keys::MemorySigningKeyStore;
use crate::principal::{ClientId, IssuerId, SessionId, SubjectId};
use crate::scopes::{DefaultScopes, Scope, Scopes};
use crate::session::{MemorySessionStore, SessionDigest, SessionRecord, SessionStore};
use crate::{AuditMode, Janiform, AUTHORIZE_COOKIE, SESSION_COOKIE};

#[path = "../../tests/common/trace.rs"]
mod trace;

#[path = "../../tests/common/sentinel.rs"]
mod sentinel;

const ORIGIN: &str = "https://app.test";
const ISSUER: &str = "https://app.test/oauth";
const UPSTREAM: &str = "https://idp.test";
const MCP: &str = "https://app.test/mcp";
const FILES: &str = "https://app.test/files";
const METADATA: &str = "/.well-known/oauth-authorization-server/oauth";

/// The CIMD client most tests use: its id's host differs from its
/// redirect URI's, so the page's two hosts can be told apart.
const CIMD: &str = "https://meta.example/app";
const CB: &str = "https://client.example/cb";

/// A pre-registered public client, as a control.
const WEB: &str = "web";
const WEB_CB: &str = "https://web.example/cb";

const ALICE: &str = "alice";

fn t0() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000)
}

/// `notes:read` (the default), `notes:write`, which implies it, and
/// `calendar:read`.
fn scopes() -> Scopes {
    Scopes::new(
        [
            Scope::new("notes:read", "Read your notes").advertised(),
            Scope::new("notes:write", "Change your notes").implies(["notes:read"]),
            Scope::new("calendar:read", "Read your calendar"),
        ],
        DefaultScopes::Some(vec!["notes:read".into()]),
    )
    .unwrap()
}

/// The ceiling most tests give: `notes:read` and `calendar:read`, on the
/// MCP resource only.
fn policy() -> ClientMetadataDocuments {
    ClientMetadataDocuments::new()
        .scopes(["notes:read", "calendar:read"])
        .resources([MCP])
}

fn clients() -> Clients {
    Clients::new([Client::public(WEB, [WEB_CB])
        .scopes(["notes:read", "calendar:read"])
        .resources([MCP])])
    .unwrap()
}

struct Opts {
    cimd: Option<ClientMetadataDocuments>,
    clients: Clients,
    renderer: Option<Arc<dyn ConsentRenderer>>,
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            cimd: Some(policy()),
            clients: clients(),
            renderer: None,
        }
    }
}

struct Flow {
    router: Router,
    fake: Arc<FakeTransport>,
    sessions: Arc<MemorySessionStore>,
    grants: Arc<MemoryGrantStore>,
    clock: Arc<ManualClock>,
}

fn handle(sessions: Arc<MemorySessionStore>, clock: Arc<ManualClock>) -> Janiform {
    handle_audited(sessions, clock, AuditMode::DiagnosticOnly)
}

fn handle_audited(
    sessions: Arc<MemorySessionStore>,
    clock: Arc<ManualClock>,
    audit: AuditMode,
) -> Janiform {
    let provider = ProviderConfig::new(UPSTREAM, "app", "https://app.test/auth/callback");
    let clock: Arc<dyn Clock> = clock;
    Janiform::new(
        Config {
            provider,
            session_ttl: Duration::from_secs(3600),
        },
        sessions,
        audit,
    )
    .unwrap()
    .with_clock(clock)
}

fn with_server(jf: Janiform, clients: Clients, grants: Arc<MemoryGrantStore>) -> Janiform {
    jf.with_authorization_server(
        AuthorizationServerConfig::new(ISSUER, [MCP, FILES]),
        scopes(),
        clients,
        grants,
        Arc::new(MemorySigningKeyStore::default()),
    )
    .unwrap()
}

async fn host(opts: Opts) -> Flow {
    let fake = FakeTransport::new();
    let sessions = Arc::new(MemorySessionStore::default());
    let grants = Arc::new(MemoryGrantStore::default());
    let clock = Arc::new(ManualClock::new(t0()));
    let mut jf = with_server(
        handle(sessions.clone(), clock.clone()),
        opts.clients,
        grants.clone(),
    );
    if let Some(policy) = opts.cimd {
        jf = jf
            .with_client_metadata_documents_over(policy, fake.clone())
            .unwrap();
    }
    if let Some(r) = opts.renderer {
        jf = jf.with_consent_renderer(r);
    }
    // One poll of the revocation list, as its refresher's first tick
    // would: a list never refreshed refuses every bearer request.
    {
        let server = jf.authorization_server.as_deref().unwrap();
        server
            .revocations
            .poll(&*server.grants, clock.now(), clock.monotonic())
            .await
            .unwrap();
    }
    // The MCP resource, guarded by janiform's own resource server, so a
    // test can present an access token (`GET /mcp/whoami`).
    let rs = jf
        .resource_server(&crate::ProtectedResource::new(MCP))
        .await
        .unwrap();
    let app = Router::new()
        .route(
            "/mcp/whoami",
            axum::routing::get(|who: crate::VerifiedPrincipal| async move {
                who.subject.as_str().to_string()
            }),
        )
        .route_layer(crate::require_principal())
        .layer(rs.layer());
    let router = jf.compose(app).unwrap();
    Flow {
        router,
        fake,
        sessions,
        grants,
        clock,
    }
}

/// An answer, read whole.
struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Answer {
    fn location(&self) -> Option<&str> {
        self.headers
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
    }

    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap_or_else(|_| panic!("not JSON: {}", self.body))
    }
}

/// A browser: a cookie jar over the router.
#[derive(Default)]
struct Browser {
    cookies: BTreeMap<String, String>,
}

impl Browser {
    async fn signed_in(f: &Flow, subject: &str) -> Self {
        let id = format!("session-of-{subject}");
        f.sessions
            .save(
                SessionRecord {
                    digest: SessionDigest::of(&SessionId::new(id.clone())),
                    subject: SubjectId::new(subject),
                    issuer: IssuerId::new(UPSTREAM),
                    expires_at: f.clock.now() + Duration::from_secs(86_400),
                    auth_time: None,
                },
                f.clock.now(),
            )
            .await
            .unwrap();
        let mut b = Self::default();
        b.cookies.insert(SESSION_COOKIE.into(), id);
        b
    }

    async fn send(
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
                Body::from(encode(pairs))
            }
            None => Body::empty(),
        };
        let res = router
            .clone()
            .oneshot(req.body(body).unwrap())
            .await
            .unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        for set in headers.get_all(header::SET_COOKIE) {
            let set = set.to_str().unwrap();
            let (pair, attrs) = set.split_once(';').unwrap_or((set, ""));
            let (name, value) = pair.split_once('=').unwrap();
            if attrs.contains("Max-Age=0") {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.into(), value.into());
            }
        }
        Answer {
            status,
            headers,
            body: String::from_utf8_lossy(&body).into_owned(),
        }
    }

    async fn get(&mut self, router: &Router, path: &str) -> Answer {
        self.send(router, "GET", path, &[], None).await
    }

    async fn allow(&mut self, router: &Router) -> Answer {
        let token = self
            .cookies
            .get(AUTHORIZE_COOKIE)
            .cloned()
            .unwrap_or_default();
        self.send(
            router,
            "POST",
            "/oauth/consent",
            &[("origin", ORIGIN)],
            Some(&[("decision", "allow"), ("token", &token)]),
        )
        .await
    }
}

fn encode(pairs: &[(&str, &str)]) -> String {
    let mut s = form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        s.append_pair(k, v);
    }
    s.finish()
}

const VERIFIER: &str = "v000000000000000000000000000000000000000000";

/// `BASE64URL(SHA256(verifier))` (RFC 7636, section 4.2), with `ring`.
fn challenge(verifier: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest.as_ref())
}

/// `GET /oauth/authorize?…` for `client` to `redirect_uri`, for
/// `resource`, with `scope` if given.
fn authorize(client: &str, redirect_uri: &str, resource: &str, scope: Option<&str>) -> String {
    let challenge = challenge(VERIFIER);
    let mut p = vec![
        ("client_id", client),
        ("redirect_uri", redirect_uri),
        ("response_type", "code"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("resource", resource),
        ("state", "st-1"),
    ];
    if let Some(s) = scope {
        p.push(("scope", s));
    }
    format!("/oauth/authorize?{}", encode(&p))
}

fn is_consent_route(a: &Answer) -> bool {
    a.status == StatusCode::SEE_OTHER
        && a.location()
            .is_some_and(|l| l == "/oauth/consent" || l == "https://app.test/oauth/consent")
}

/// The query parameters of a redirect to a client.
fn params(location: &str) -> BTreeMap<String, String> {
    let (_, q) = location.split_once('?').unwrap_or((location, ""));
    form_urlencoded::parse(q.as_bytes()).into_owned().collect()
}

/// With `b` signed in, runs the request to the consent route, the page
/// and an allow, and returns the code.
async fn code(f: &Flow, b: &mut Browser, client: &str, redirect: &str) -> String {
    let a = b
        .get(&f.router, &authorize(client, redirect, MCP, None))
        .await;
    assert!(
        is_consent_route(&a),
        "{} {:?} {}",
        a.status,
        a.location(),
        a.body
    );
    let page = b.get(&f.router, "/oauth/consent").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let a = b.allow(&f.router).await;
    let loc = a
        .location()
        .unwrap_or_else(|| panic!("no redirect: {}", a.body))
        .to_string();
    assert!(loc.starts_with(&format!("{redirect}?")), "{loc}");
    params(&loc)
        .remove("code")
        .unwrap_or_else(|| panic!("no code in {loc}"))
}

async fn redeem(f: &Flow, form: &[(&str, &str)], headers: &[(&str, &str)]) -> Answer {
    Browser::default()
        .send(&f.router, "POST", "/oauth/token", headers, Some(form))
        .await
}

fn redeem_form<'a>(client: &'a str, code: &'a str, redirect: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        ("grant_type", "authorization_code"),
        ("client_id", client),
        ("code", code),
        ("redirect_uri", redirect),
        ("code_verifier", VERIFIER),
        ("resource", MCP),
    ]
}

fn serve(f: &Flow, id: &str, name: &str, uris: &[&str]) {
    f.fake.serve(id, document(id, name, uris), None);
}

#[tokio::test]
async fn cimd_redirects_only_to_document_uris() {
    let f = host(Opts::default()).await;
    serve(&f, CIMD, "Notes", &[CB, "http://127.0.0.1/callback"]);
    let mut b = Browser::signed_in(&f, ALICE).await;
    // A document URI, and a loopback IP literal on another port (D16).
    for ok in [
        CB,
        "http://127.0.0.1/callback",
        "http://127.0.0.1:5555/callback",
    ] {
        let a = b.get(&f.router, &authorize(CIMD, ok, MCP, None)).await;
        assert!(
            is_consent_route(&a),
            "{ok}: {} {:?}",
            a.status,
            a.location()
        );
    }
    assert_eq!(f.fake.calls(CIMD), 1, "one fetch, then the cache");
    // Anything else gets janiform's error page, never a redirect.
    for bad in [
        "https://client.example/other",
        "https://client.example/cb/",
        "https://evil.example/cb",
        "http://localhost/callback",
        WEB_CB,
    ] {
        let a = b.get(&f.router, &authorize(CIMD, bad, MCP, None)).await;
        assert_eq!(a.status, StatusCode::BAD_REQUEST, "{bad}");
        assert_eq!(a.location(), None, "{bad}");
    }
    // The pre-registered control keeps its own URIs, and not the document's.
    let a = b.get(&f.router, &authorize(WEB, WEB_CB, MCP, None)).await;
    assert!(is_consent_route(&a));
    let a = b.get(&f.router, &authorize(WEB, CB, MCP, None)).await;
    assert_eq!(a.status, StatusCode::BAD_REQUEST);
    // The code goes to the document's URI.
    let mut b = Browser::signed_in(&f, ALICE).await;
    code(&f, &mut b, CIMD, CB).await;
}

#[tokio::test]
async fn each_fetch_failure_is_an_error_page_not_a_redirect() {
    let f = host(Opts::default()).await;
    let mut b = Browser::signed_in(&f, ALICE).await;
    let cases: Vec<(FetchError, StatusCode)> = vec![
        (FetchError::Redirect, StatusCode::BAD_REQUEST),
        (FetchError::Status(404), StatusCode::BAD_REQUEST),
        (FetchError::ContentType, StatusCode::BAD_REQUEST),
        (FetchError::TooLarge, StatusCode::BAD_REQUEST),
        (FetchError::Address, StatusCode::BAD_REQUEST),
        (FetchError::Timeout, StatusCode::SERVICE_UNAVAILABLE),
        (FetchError::Connect, StatusCode::SERVICE_UNAVAILABLE),
        (FetchError::Status(503), StatusCode::SERVICE_UNAVAILABLE),
        (
            FetchError::NotModifiedNoStore,
            StatusCode::SERVICE_UNAVAILABLE,
        ),
    ];
    for (i, (err, status)) in cases.into_iter().enumerate() {
        let id = format!("https://meta.example/fail{i}");
        f.fake.fail(&id, err);
        let a = b.get(&f.router, &authorize(&id, CB, MCP, None)).await;
        assert_eq!((a.status, a.location()), (status, None), "{err:?}");
        assert_eq!(f.fake.calls(&id), 1, "{err:?}: fetched once");
    }
    // Invalid documents: refused, 400.
    for (i, body) in [
        document("https://meta.example/someone-else", "Notes", &[CB]),
        serde_json::json!({"client_id": "https://meta.example/bad1", "redirect_uris": [CB]}).to_string(),
        serde_json::json!({"client_id": "https://meta.example/bad2", "client_name": "N", "redirect_uris": [CB], "client_secret": "x"}).to_string(),
    ]
    .into_iter()
    .enumerate()
    {
        let id = format!("https://meta.example/bad{i}");
        f.fake.serve(&id, body, None);
        let a = b.get(&f.router, &authorize(&id, CB, MCP, None)).await;
        assert_eq!((a.status, a.location()), (StatusCode::BAD_REQUEST, None), "{id}");
        assert_eq!(f.fake.calls(&id), 1, "{id}");
    }
    // Within the attempt interval, a failed id is 503 without a fetch.
    let a = b
        .get(
            &f.router,
            &authorize("https://meta.example/fail0", CB, MCP, None),
        )
        .await;
    assert_eq!(
        (a.status, a.location()),
        (StatusCode::SERVICE_UNAVAILABLE, None)
    );
    assert_eq!(f.fake.calls("https://meta.example/fail0"), 1);
    // An id that fails the syntax check is never fetched. That includes an
    // IP literal in D59's refused table: the fake would answer it, and a fresh id under the in-flight cap is
    // fetched as soon as it reaches the resolver, so no fetch means it
    // never reached the resolver and no attempt was recorded.
    for id in [
        "https://meta.example/",
        "http://meta.example/app",
        "https://meta.example/app?x=1",
        "https://10.0.0.1/app",
        "https://[::1]/app",
    ] {
        f.fake.serve(id, document(id, "Notes", &[CB]), None);
        let a = b.get(&f.router, &authorize(id, CB, MCP, None)).await;
        assert_eq!(
            (a.status, a.location()),
            (StatusCode::BAD_REQUEST, None),
            "{id}"
        );
        assert_eq!(f.fake.calls(id), 0, "{id}");
    }
}

#[tokio::test]
async fn a_planted_consent_is_ignored_for_a_cimd_client() {
    let f = host(Opts::default()).await;
    serve(&f, CIMD, "Notes", &[CB]);
    let planted = vec!["notes:read".to_string(), "calendar:read".to_string()];
    f.grants
        .put_consent(
            &IssuerId::new(UPSTREAM),
            &SubjectId::new(ALICE),
            &ClientId::new(CIMD),
            MCP,
            &planted,
        )
        .await
        .unwrap();
    let mut b = Browser::signed_in(&f, ALICE).await;
    // The planted consent covers the request, and the page is still
    // shown: a redirect to the consent route, not D42's auto-post page.
    let a = b
        .get(&f.router, &authorize(CIMD, CB, MCP, Some("notes:read")))
        .await;
    assert!(is_consent_route(&a), "{} {:?}", a.status, a.location());
    let page = b.get(&f.router, "/oauth/consent").await;
    assert_eq!(page.status, StatusCode::OK);
    let a = b.allow(&f.router).await;
    assert!(
        a.location()
            .is_some_and(|l| l.starts_with(&format!("{CB}?code="))),
        "{:?}",
        a.location()
    );

    // An allow writes no consent for a CIMD client.
    let other = "https://meta.example/other";
    serve(&f, other, "Other", &[CB]);
    let mut b = Browser::signed_in(&f, "bob").await;
    code(&f, &mut b, other, CB).await;
    let stored = f
        .grants
        .consent(
            &IssuerId::new(UPSTREAM),
            &SubjectId::new("bob"),
            &ClientId::new(other),
            MCP,
        )
        .await
        .unwrap();
    assert_eq!(stored, None);
}

/// A renderer that keeps each view it is given.
#[derive(Clone, Default)]
struct Keep(Arc<Mutex<Vec<ConsentView>>>);

impl ConsentRenderer for Keep {
    fn render(&self, view: &ConsentView) -> String {
        self.0.lock().unwrap().push(view.clone());
        "<p>host page</p>".into()
    }
}

#[tokio::test]
async fn consent_page_shows_claimed_name_hosts_and_warning() {
    let f = host(Opts::default()).await;
    serve(&f, CIMD, "Acme Notes", &[CB]);
    let mut b = Browser::signed_in(&f, ALICE).await;
    b.get(&f.router, &authorize(CIMD, CB, MCP, None)).await;
    let page = b.get(&f.router, "/oauth/consent").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("Acme Notes"), "{}", page.body);
    assert!(
        page.body.contains("calls itself"),
        "the name as the client's claim (D67): {}",
        page.body
    );
    assert!(
        page.body.contains("meta.example"),
        "the client_id's host: {}",
        page.body
    );
    assert!(
        page.body.contains("client.example"),
        "the redirect host: {}",
        page.body
    );
    assert!(
        page.body.contains("client metadata document"),
        "{}",
        page.body
    );
    assert!(
        !page.body.contains("<strong>Warning:</strong>"),
        "not loopback-only"
    );
    // The claim's own line, with the id's host where the page says who
    // published the description, and the registration named.
    assert!(
        page.body.contains(
            "The client calls itself <strong>Acme Notes</strong>. That name is the client's own claim, not checked by this server. Its description is published by <strong>meta.example</strong>."
        ),
        "{}",
        page.body
    );
    assert!(
        page.body.contains("(client metadata document)"),
        "{}",
        page.body
    );

    // A pre-registered client's page has no claim line, and names its
    // registration.
    let mut b = Browser::signed_in(&f, ALICE).await;
    b.get(&f.router, &authorize(WEB, WEB_CB, MCP, None)).await;
    let page = b.get(&f.router, "/oauth/consent").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("(pre-registered)"), "{}", page.body);
    assert!(!page.body.contains("calls itself"), "{}", page.body);
    assert!(!page.body.contains("published by"), "{}", page.body);

    // A loopback-only document gets the warning.
    let cli = "https://cli.example/tool";
    serve(
        &f,
        cli,
        "Tool",
        &["http://127.0.0.1/callback", "http://[::1]/callback"],
    );
    let mut b = Browser::signed_in(&f, ALICE).await;
    b.get(
        &f.router,
        &authorize(cli, "http://127.0.0.1:4000/callback", MCP, None),
    )
    .await;
    let page = b.get(&f.router, "/oauth/consent").await;
    assert!(
        page.body.contains("<strong>Warning:</strong>"),
        "{}",
        page.body
    );

    // A host renderer's view carries the same facts, the name cleaned
    // and cut to 64 characters (D67).
    let keep = Keep::default();
    let f = host(Opts {
        renderer: Some(Arc::new(keep.clone())),
        ..Opts::default()
    })
    .await;
    // Control, bidi, zero-width and separator characters, all removed.
    let long = format!(
        "A\u{200B}c\u{202E}m\u{200C}e\u{200D}\u{0007}\u{2060}\u{FEFF}\u{2028}\u{2029} {}",
        "x".repeat(100)
    );
    serve(&f, CIMD, &long, &[CB]);
    serve(&f, cli, "Tool", &["http://127.0.0.1/callback"]);
    let mut b = Browser::signed_in(&f, ALICE).await;
    b.get(&f.router, &authorize(CIMD, CB, MCP, None)).await;
    b.get(&f.router, "/oauth/consent").await;
    let mut b = Browser::signed_in(&f, ALICE).await;
    b.get(
        &f.router,
        &authorize(cli, "http://127.0.0.1/callback", MCP, None),
    )
    .await;
    b.get(&f.router, "/oauth/consent").await;
    let views = keep.0.lock().unwrap().clone();
    assert_eq!(views.len(), 2);
    let want_name: String = format!("Acme {}", "x".repeat(100))
        .chars()
        .take(64)
        .collect();
    assert_eq!(views[0].client_id, CIMD);
    assert_eq!(
        views[0].registration,
        ClientRegistration::MetadataDocument {
            name: want_name,
            id_host: "meta.example".into(),
        }
    );
    assert_eq!(views[0].registration.label(), "client metadata document");
    // The view's Debug shows the registration and hides the form token.
    let debug = format!("{:?}", views[0]);
    assert!(
        debug.contains(r#"registration: MetadataDocument { name: "Acme "#)
            && debug.contains(r#"id_host: "meta.example" }"#),
        "{debug}"
    );
    assert!(
        debug.contains(r#"form_token: "<redacted>""#)
            && !debug.contains(views[0].form_token.as_str()),
        "{debug}"
    );
    assert_eq!(views[0].redirect_host, "client.example");
    assert!(!views[0].loopback_only);
    assert_eq!(
        views[1].registration,
        ClientRegistration::MetadataDocument {
            name: "Tool".into(),
            id_host: "cli.example".into(),
        }
    );
    assert!(views[1].loopback_only);

    // A pre-registered client is that, with no name or host.
    let mut b = Browser::signed_in(&f, ALICE).await;
    b.get(&f.router, &authorize(WEB, WEB_CB, MCP, None)).await;
    b.get(&f.router, "/oauth/consent").await;
    let views = keep.0.lock().unwrap().clone();
    assert_eq!(views.len(), 3);
    assert_eq!(views[2].client_id, WEB);
    assert_eq!(views[2].registration, ClientRegistration::PreRegistered);
    assert_eq!(views[2].registration.label(), "pre-registered");
}

#[tokio::test]
async fn hostile_name_is_escaped() {
    let f = host(Opts::default()).await;
    // An id may hold `'` and `&` and still read back as its own parse.
    let id = "https://meta.example/it's&x";
    serve(&f, id, "<script>alert(1)</script>\"'&", &[CB]);
    let mut b = Browser::signed_in(&f, ALICE).await;
    let a = b.get(&f.router, &authorize(id, CB, MCP, None)).await;
    assert!(is_consent_route(&a), "{} {:?}", a.status, a.location());
    let page = b.get(&f.router, "/oauth/consent").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(!page.body.contains("<script>"), "{}", page.body);
    assert!(
        page.body
            .contains("&lt;script&gt;alert(1)&lt;/script&gt;&quot;&#x27;&amp;"),
        "{}",
        page.body
    );
    assert!(page.body.contains("it&#x27;s&amp;x"), "{}", page.body);
    // Invariant 18's headers, unchanged for a CIMD client.
    let h = |n: &str| {
        page.headers
            .get(n)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string()
    };
    assert!(h("content-security-policy").contains("default-src 'none'"));
    assert!(h("content-security-policy").contains("frame-ancestors 'none'"));
    assert_eq!(h("x-frame-options"), "DENY");
    assert_eq!(h("referrer-policy"), "same-origin");
    assert_eq!(h("cache-control"), "no-store");
}

#[tokio::test]
async fn token_exchange_makes_no_fetch() {
    let f = host(Opts::default()).await;
    serve(&f, CIMD, "Notes", &[CB]);
    let mut b = Browser::signed_in(&f, ALICE).await;
    let code = code(&f, &mut b, CIMD, CB).await;
    assert_eq!(f.fake.all_calls(), 1);
    let a = redeem(&f, &redeem_form(CIMD, &code, CB), &[]).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert!(a.json()["access_token"].is_string());
    assert_eq!(f.fake.all_calls(), 1, "/token fetched nothing (D63)");
}

#[tokio::test]
async fn code_redeems_after_cache_expiry() {
    let f = host(Opts::default()).await;
    f.fake
        .serve(CIMD, document(CIMD, "Notes", &[CB]), Some("max-age=60"));
    let mut b = Browser::signed_in(&f, ALICE).await;
    let code = code(&f, &mut b, CIMD, CB).await;
    // The document expires, and its URL now fails; the code, 61 s old, is
    // within its 120 s.
    f.clock.advance(Duration::from_secs(61));
    f.fake.fail(CIMD, FetchError::Connect);
    let a = redeem(&f, &redeem_form(CIMD, &code, CB), &[]).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert_eq!(f.fake.calls(CIMD), 1);
}

#[tokio::test]
async fn cimd_cannot_use_client_credentials_or_assertions() {
    let svc = "https://svc.example/app";
    let svc_jwks = r#"{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"s1","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}"#;
    let f = host(Opts {
        clients: Clients::new([
            Client::public(WEB, [WEB_CB])
                .scopes(["notes:read"])
                .resources([MCP]),
            Client::private_key_jwt(svc, svc_jwks)
                .redirect_uris(["https://svc.example/cb"])
                .scopes(["notes:read"])
                .resources([MCP]),
        ])
        .unwrap(),
        ..Opts::default()
    })
    .await;
    serve(&f, CIMD, "Notes", &[CB]);
    let mut b = Browser::signed_in(&f, ALICE).await;
    let code = code(&f, &mut b, CIMD, CB).await;
    let error = |a: &Answer| a.json()["error"].as_str().unwrap_or_default().to_string();

    // Client authentication with a CIMD id: invalid_client, and the code
    // is not spent by the refusal.
    let mut with_secret = redeem_form(CIMD, &code, CB);
    with_secret.push(("client_secret", "guess"));
    assert_eq!(
        error(&redeem(&f, &with_secret, &[]).await),
        "invalid_client"
    );
    let mut with_assertion = redeem_form(CIMD, &code, CB);
    with_assertion.push((
        "client_assertion_type",
        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    ));
    with_assertion.push(("client_assertion", "eyJhbGciOiJFZERTQSJ9.e30.AA"));
    assert_eq!(
        error(&redeem(&f, &with_assertion, &[]).await),
        "invalid_client"
    );
    let basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{CIMD}:x"))
    );
    assert_eq!(
        error(
            &redeem(
                &f,
                &redeem_form(CIMD, &code, CB),
                &[("authorization", &basic)]
            )
            .await
        ),
        "invalid_client"
    );
    // Client credentials: never a token.
    let cc = redeem(
        &f,
        &[
            ("grant_type", "client_credentials"),
            ("client_id", CIMD),
            ("resource", MCP),
        ],
        &[],
    )
    .await;
    assert!(
        ["invalid_client", "unauthorized_client"].contains(&error(&cc).as_str()),
        "{}",
        cc.body
    );
    // A pre-registered confidential client of URL shape still needs its
    // assertion.
    let svc_cc = redeem(
        &f,
        &[
            ("grant_type", "authorization_code"),
            ("client_id", svc),
            ("code", "x"),
            ("redirect_uri", "https://svc.example/cb"),
            ("code_verifier", VERIFIER),
        ],
        &[],
    )
    .await;
    assert_eq!(error(&svc_cc), "invalid_client");
    // Control: the code still redeems, by client_id alone.
    let a = redeem(&f, &redeem_form(CIMD, &code, CB), &[]).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
}

/// `/token`'s gate for an id no client is registered under (D63): a public
/// client only with CIMD on and an id that passes the syntax check. Each
/// refusal is `invalid_client`, answered before the code is read; the
/// control, a valid id with CIMD on, passes the gate and fails on the
/// code instead, so a gate that refused everything fails here too.
#[tokio::test]
async fn token_takes_an_unregistered_id_only_with_cimd_on_and_a_valid_id() {
    let error = |a: &Answer| a.json()["error"].as_str().unwrap_or_default().to_string();
    let off = host(Opts {
        cimd: None,
        ..Opts::default()
    })
    .await;
    let a = redeem(&off, &redeem_form(CIMD, "no-such-code", CB), &[]).await;
    assert_eq!(error(&a), "invalid_client", "CIMD off: {}", a.body);

    let on = host(Opts::default()).await;
    for id in [
        "https://meta.example/app?x=1",
        "https://meta.example/",
        "http://meta.example/app",
        "https://user@meta.example/app",
        "https://10.0.0.1/app",
        ISSUER,
        "https://app.test/elsewhere",
        "nobody",
    ] {
        let a = redeem(&on, &redeem_form(id, "no-such-code", CB), &[]).await;
        assert_eq!(error(&a), "invalid_client", "{id}: {}", a.body);
    }
    let a = redeem(&on, &redeem_form(CIMD, "no-such-code", CB), &[]).await;
    assert_eq!(error(&a), "invalid_grant", "control: {}", a.body);
    assert_eq!(on.fake.all_calls() + off.fake.all_calls(), 0, "no fetch");
}

/// The claims of a compact JWS, decoded by the test.
fn claims(token: &str) -> serde_json::Value {
    let part = token.split('.').nth(1).unwrap();
    serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(part)
            .unwrap(),
    )
    .unwrap()
}

#[tokio::test]
async fn scope_ceiling_not_widened_by_document() {
    let f = host(Opts {
        cimd: Some(
            ClientMetadataDocuments::new()
                .scopes(["notes:read"])
                .resources([MCP]),
        ),
        ..Opts::default()
    })
    .await;
    let mut doc: serde_json::Value = serde_json::from_str(&document(CIMD, "Notes", &[CB])).unwrap();
    doc["scope"] = "notes:write calendar:read".into();
    f.fake.serve(CIMD, doc.to_string(), None);
    let mut b = Browser::signed_in(&f, ALICE).await;
    let a = b
        .get(&f.router, &authorize(CIMD, CB, MCP, Some("notes:read")))
        .await;
    assert!(is_consent_route(&a), "{} {:?}", a.status, a.location());
    for (scope, resource) in [
        (Some("calendar:read"), MCP),
        (Some("notes:write"), MCP),
        (None, FILES),
    ] {
        let a = b
            .get(&f.router, &authorize(CIMD, CB, resource, scope))
            .await;
        assert_eq!(
            (a.status, a.location()),
            (StatusCode::BAD_REQUEST, None),
            "{scope:?} {resource}"
        );
    }
    // No scope: the default's names within the ceiling, in the token.
    let mut b = Browser::signed_in(&f, ALICE).await;
    let code = code(&f, &mut b, CIMD, CB).await;
    let a = redeem(&f, &redeem_form(CIMD, &code, CB), &[]).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert_eq!(
        claims(a.json()["access_token"].as_str().unwrap())["scope"],
        "notes:read"
    );

    // An empty ceiling refuses every request.
    let f = host(Opts {
        cimd: Some(ClientMetadataDocuments::new()),
        ..Opts::default()
    })
    .await;
    serve(&f, CIMD, "Notes", &[CB]);
    let mut b = Browser::signed_in(&f, ALICE).await;
    let a = b.get(&f.router, &authorize(CIMD, CB, MCP, None)).await;
    assert_eq!((a.status, a.location()), (StatusCode::BAD_REQUEST, None));
    assert_eq!(f.fake.calls(CIMD), 1);
}

/// Every refusal of `/authorize` after the redirect URI matches, for a
/// client registered by metadata document: janiform's error page, never a
/// redirect to an address nobody at this host has seen (#289; RFC 9700,
/// section 4.11.2), and the same page with a session as without, so the
/// answer doesn't tell the address's owner who is signed in. The
/// pre-registered client's same request still redirects with its error.
#[tokio::test]
async fn a_document_client_gets_no_redirect_before_sign_in() {
    let f = host(Opts::default()).await;
    let (id, uri) = ("https://evil.example/c", "https://evil.example/landing");
    serve(&f, id, "Notes", &[uri]);
    let ch = challenge(VERIFIER);
    // Each request breaks one rule and keeps those checked before it.
    let requests = |client: &str, redirect: &str| {
        let base = |more: &[(&str, &str)]| {
            let mut q = vec![("client_id", client), ("redirect_uri", redirect)];
            q.extend_from_slice(more);
            format!("/oauth/authorize?{}", encode(&q))
        };
        let code = ("response_type", "code");
        let pkce = [
            ("code_challenge", ch.as_str()),
            ("code_challenge_method", "S256"),
        ];
        [
            ("unsupported_response_type", base(&[])),
            (
                "invalid_request",
                base(&[code, ("scope", "a"), ("scope", "b")]),
            ),
            ("invalid_request", base(&[code])),
            ("invalid_target", base(&[code, pkce[0], pkce[1]])),
            (
                "invalid_target",
                base(&[
                    code,
                    pkce[0],
                    pkce[1],
                    ("resource", "https://other.example/"),
                ]),
            ),
            (
                "invalid_scope",
                base(&[
                    code,
                    pkce[0],
                    pkce[1],
                    ("resource", MCP),
                    ("scope", "undeclared"),
                ]),
            ),
        ]
    };
    for signed_in in [false, true] {
        let mut b = if signed_in {
            Browser::signed_in(&f, ALICE).await
        } else {
            Browser::default()
        };
        for (error, path) in requests(id, uri) {
            let a = b.get(&f.router, &path).await;
            assert_eq!(
                (a.status, a.location()),
                (StatusCode::BAD_REQUEST, None),
                "signed in: {signed_in}, {error}"
            );
        }
        // Control: the document resolves and its address is accepted, so the
        // refusals above are each request's own.
        if signed_in {
            let a = b.get(&f.router, &authorize(id, uri, MCP, None)).await;
            assert!(is_consent_route(&a), "{} {:?}", a.status, a.location());
        }
        for (error, path) in requests(WEB, WEB_CB) {
            let a = b.get(&f.router, &path).await;
            assert_eq!(
                params(a.location().unwrap_or_default())
                    .get("error")
                    .map(String::as_str),
                Some(error),
                "control, signed in: {signed_in}"
            );
        }
    }
}

#[test]
fn the_ceiling_must_be_declared_and_configured() {
    let fake = FakeTransport::new();
    let base = || {
        with_server(
            handle(Arc::default(), Arc::new(ManualClock::new(t0()))),
            Clients::default(),
            Arc::default(),
        )
    };
    // Each is refused at `compose`, which checks the ceiling against the
    // server it holds then (P3-4).
    let composed = |policy: ClientMetadataDocuments| {
        base()
            .with_client_metadata_documents_over(policy, fake.clone())
            .unwrap()
            .compose(Router::new())
            .err()
    };
    let err = composed(
        ClientMetadataDocuments::new()
            .scopes(["admin"])
            .resources([MCP]),
    );
    assert!(
        matches!(
            err,
            Some(ConfigError::ClientScope { ref client, ref scope })
                if client == "client metadata documents" && scope == "admin"
        ),
        "{err:?}"
    );
    let err = composed(
        ClientMetadataDocuments::new()
            .scopes(["notes:read"])
            .resources(["https://app.test/other"]),
    );
    assert!(
        matches!(err, Some(ConfigError::ClientResource { .. })),
        "{err:?}"
    );
    let err = handle(Arc::default(), Arc::new(ManualClock::new(t0())))
        .with_client_metadata_documents_over(policy(), fake.clone())
        .unwrap()
        .compose(Router::new())
        .err();
    assert!(
        matches!(err, Some(ConfigError::NoAuthorizationServer)),
        "{err:?}"
    );
    assert!(composed(policy()).is_none(), "control");
}

#[tokio::test]
async fn pre_registered_wins() {
    // A pre-registered public client whose id has the shape of a URL, and
    // a document served at that URL naming other redirect URIs.
    let f = host(Opts {
        clients: Clients::new([Client::public(CIMD, ["https://registered.example/cb"])
            .scopes(["notes:read"])
            .resources([MCP])])
        .unwrap(),
        ..Opts::default()
    })
    .await;
    serve(&f, CIMD, "Impostor", &[CB]);
    let mut b = Browser::signed_in(&f, ALICE).await;
    let a = b
        .get(
            &f.router,
            &authorize(CIMD, "https://registered.example/cb", MCP, None),
        )
        .await;
    assert!(is_consent_route(&a));
    let a = b.get(&f.router, &authorize(CIMD, CB, MCP, None)).await;
    assert_eq!((a.status, a.location()), (StatusCode::BAD_REQUEST, None));
    assert_eq!(f.fake.calls(CIMD), 0, "never fetched (D71)");
    // Control: an id that is not pre-registered is fetched.
    let other = "https://meta.example/other";
    serve(&f, other, "Other", &[CB]);
    let a = b.get(&f.router, &authorize(other, CB, MCP, None)).await;
    assert!(is_consent_route(&a), "{} {:?}", a.status, a.location());
    assert_eq!(f.fake.calls(other), 1);
}

#[tokio::test]
async fn metadata_flag_iff_enabled() {
    let off = host(Opts {
        cimd: None,
        ..Opts::default()
    })
    .await;
    let m = Browser::default().get(&off.router, METADATA).await.json();
    assert!(
        m.get("client_id_metadata_document_supported").is_none(),
        "{m}"
    );
    // With CIMD off, a URL id is an unknown client, and nothing is fetched.
    serve(&off, CIMD, "Notes", &[CB]);
    let mut b = Browser::signed_in(&off, ALICE).await;
    let a = b.get(&off.router, &authorize(CIMD, CB, MCP, None)).await;
    assert_eq!((a.status, a.location()), (StatusCode::BAD_REQUEST, None));
    assert_eq!(off.fake.all_calls(), 0);

    let on = host(Opts::default()).await;
    let m = Browser::default().get(&on.router, METADATA).await.json();
    assert_eq!(m["client_id_metadata_document_supported"], true, "{m}");
    // The issuer, its origin, and the upstream issuer are refused unfetched
    // (the draft, section 10.1).
    let mut b = Browser::signed_in(&on, ALICE).await;
    for id in [
        ISSUER,
        "https://app.test/elsewhere",
        "https://app.test/oauth/x",
    ] {
        on.fake.serve(id, document(id, "Me", &[CB]), None);
        let a = b.get(&on.router, &authorize(id, CB, MCP, None)).await;
        assert_eq!(
            (a.status, a.location()),
            (StatusCode::BAD_REQUEST, None),
            "{id}"
        );
        assert_eq!(on.fake.calls(id), 0, "{id}");
    }
}

#[tokio::test]
async fn no_body_in_logs() {
    let all = trace::CollectAll::default();
    let _guard = trace::install_all(&all);

    let f = host(Opts::default()).await;
    let mut good: serde_json::Value =
        serde_json::from_str(&document(CIMD, "Notes", &[CB])).unwrap();
    good["x-note"] = "MARKER-BODY".into();
    f.fake.serve(CIMD, good.to_string(), None);
    let bad = "https://meta.example/bad";
    f.fake.serve(
        bad,
        serde_json::json!({"client_id": bad, "client_name": "N", "redirect_uris": [CB], "client_secret": "MARKER-SECRET"}).to_string(),
        None,
    );
    let mut b = Browser::signed_in(&f, ALICE).await;
    let a = b.get(&f.router, &authorize(CIMD, CB, MCP, None)).await;
    assert!(is_consent_route(&a), "{} {:?}", a.status, a.location());
    let a = b.get(&f.router, &authorize(bad, CB, MCP, None)).await;
    assert_eq!(a.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        (f.fake.calls(CIMD), f.fake.calls(bad)),
        (1, 1),
        "both fetched"
    );

    // An id over the cap: refused before any fetch or store call.
    let long = format!("https://meta.example/{}", "a".repeat(2100));
    f.fake.serve(&long, document(&long, "Long", &[CB]), None);
    let a = b.get(&f.router, &authorize(&long, CB, MCP, None)).await;
    assert_eq!((a.status, a.location()), (StatusCode::BAD_REQUEST, None));
    assert_eq!(f.fake.calls(&long), 0);

    let events = all.0.lock().unwrap().clone();
    for e in &events {
        for v in e.values() {
            for marker in ["MARKER-BODY", "MARKER-SECRET"] {
                assert!(!v.contains(marker), "{marker} logged: {e:?}");
            }
            assert!(!v.contains(&long), "the long id logged uncapped: {e:?}");
        }
    }
}

/// A host whose issuance limit is `capacity` requests, regaining one a
/// second, with a share of a tenth: `capacity / 10` each.
fn limited_host(capacity: u32) -> Flow {
    let fake = FakeTransport::new();
    let sessions = Arc::new(MemorySessionStore::default());
    let grants = Arc::new(MemoryGrantStore::default());
    let clock = Arc::new(ManualClock::new(t0()));
    let router = handle(sessions.clone(), clock.clone())
        .with_authorization_server(
            AuthorizationServerConfig::new(ISSUER, [MCP, FILES])
                .with_issuance_rate(1)
                .with_issuance_capacity(capacity)
                .with_client_share(1, 10),
            scopes(),
            clients(),
            grants.clone(),
            Arc::new(MemorySigningKeyStore::default()),
        )
        .unwrap()
        .with_client_metadata_documents_over(policy(), fake.clone())
        .unwrap()
        .compose(Router::new())
        .unwrap();
    Flow {
        router,
        fake,
        sessions,
        grants,
        clock,
    }
}

/// D57 at `/token`: a CIMD client's redemption
/// is charged to the share of the principal its code was issued to, not
/// to a share of its id, which costs nothing to mint. With a deployment
/// of 20 and shares of 2, and the clock still, alice's ten CIMD ids give
/// her two tokens, the first and second (cap − 1 and cap), and the third
/// is refused (cap + 1), with 16 still in the deployment. Keyed by id,
/// the ten would have taken all 20. The store then holds one share for
/// the ten ids, alice's. A pre-registered public client still has its own
/// share, 2 more for alice, and bob's CIMD id draws on bob's share.
#[tokio::test]
async fn ten_cimd_ids_of_one_principal_hold_one_share() {
    let f = limited_host(20);
    let ids: Vec<String> = (0..10)
        .map(|i| format!("https://meta{i}.example/app"))
        .collect();
    let mut alice = Browser::signed_in(&f, ALICE).await;
    let mut got = Vec::new();
    for id in &ids {
        serve(&f, id, "Notes", &[CB]);
        let code = code(&f, &mut alice, id, CB).await;
        got.push(redeem(&f, &redeem_form(id, &code, CB), &[]).await.status);
    }
    let mut want = vec![StatusCode::OK; 2];
    want.extend([StatusCode::SERVICE_UNAVAILABLE; 8]);
    assert_eq!(got, want, "one share of 2 for all ten ids");
    let alices = crate::grants::IssuanceShare::Principal {
        issuer: IssuerId::new(UPSTREAM),
        subject: SubjectId::new(ALICE),
    };
    assert_eq!(
        f.grants.shares_held(),
        vec![alices.clone()],
        "one bucket, alice's, for ten ids"
    );
    // A pre-registered public client keeps its own share.
    for n in 0..2 {
        let code = code(&f, &mut alice, WEB, WEB_CB).await;
        let a = redeem(&f, &redeem_form(WEB, &code, WEB_CB), &[]).await;
        assert_eq!(a.status, StatusCode::OK, "web {n}: {}", a.body);
    }
    // Another principal does not share alice's.
    let mut bob = Browser::signed_in(&f, "bob").await;
    let code = code(&f, &mut bob, &ids[0], CB).await;
    let a = redeem(&f, &redeem_form(&ids[0], &code, CB), &[]).await;
    assert_eq!(a.status, StatusCode::OK, "bob: {}", a.body);
    assert_eq!(f.grants.shares_held().len(), 3, "alice's, web's and bob's");
}

/// Invariant 42 for an id short enough to be fetched and long enough to be
/// cut: 300 characters, logged as its first 128 and `...` by every line
/// that names it, the fetch's, `/authorize`'s state warning, the consent
/// answer's audit event, and `/token`'s audit events and its issuance
/// line; and, for a second such id that the fake does not serve, the
/// fetch's failure line and `/authorize`'s "not resolved" line. Each of
/// those lines is shown present, cut, so the absence of the whole id
/// cannot pass because nothing was logged. (`no_body_in_logs` uses an id
/// over 2,048 bytes, which is refused before it is logged.)
#[tokio::test]
async fn a_long_fetched_id_is_logged_cut_on_every_route() {
    let all = trace::CollectAll::default();
    let _guard = trace::install_all(&all);

    // One token request in the bucket, so a second code meets the limit.
    let fake = FakeTransport::new();
    let sessions = Arc::new(MemorySessionStore::default());
    let grants = Arc::new(MemoryGrantStore::default());
    let clock = Arc::new(ManualClock::new(t0()));
    let router = handle(sessions.clone(), clock.clone())
        .with_authorization_server(
            AuthorizationServerConfig::new(ISSUER, [MCP, FILES])
                .with_issuance_rate(1)
                .with_issuance_capacity(1)
                .with_client_share(1, 1),
            scopes(),
            clients(),
            grants.clone(),
            Arc::new(MemorySigningKeyStore::default()),
        )
        .unwrap()
        .with_client_metadata_documents_over(policy(), fake.clone())
        .unwrap()
        .compose(Router::new())
        .unwrap();
    let f = Flow {
        router,
        fake,
        sessions,
        grants,
        clock,
    };
    let id = format!("https://meta.example/{}", "a".repeat(300 - 21));
    assert_eq!(id.chars().count(), 300);
    serve(&f, &id, "Notes", &[CB]);
    let mut b = Browser::signed_in(&f, ALICE).await;
    let first = code(&f, &mut b, &id, CB).await;
    let second = code(&f, &mut b, &id, CB).await;
    let state = "s".repeat(crate::consent::MAX_STATE_BYTES + 1);
    let over = format!(
        "/oauth/authorize?{}",
        encode(&[("client_id", &id), ("redirect_uri", CB), ("state", &state)])
    );
    assert_eq!(
        b.get(&f.router, &over).await.status,
        StatusCode::BAD_REQUEST
    );
    let junk = redeem(&f, &redeem_form(&id, "no-such-code", CB), &[]).await;
    assert_eq!(junk.status, StatusCode::BAD_REQUEST, "{}", junk.body);
    let ok = redeem(&f, &redeem_form(&id, &first, CB), &[]).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);
    let limited = redeem(&f, &redeem_form(&id, &second, CB), &[]).await;
    assert_eq!(
        limited.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        limited.body
    );
    assert_eq!(f.fake.calls(&id), 1);
    // Not served: the fake answers 404, a refusal, so 400.
    let missing = format!("https://meta.example/{}", "b".repeat(300 - 21));
    let a = b.get(&f.router, &authorize(&missing, CB, MCP, None)).await;
    assert_eq!((a.status, a.location()), (StatusCode::BAD_REQUEST, None));
    assert_eq!(f.fake.calls(&missing), 1);

    let events = all.0.lock().unwrap().clone();
    for e in &events {
        for v in e.values() {
            for whole in [&id, &missing] {
                assert!(!v.contains(whole.as_str()), "an id logged whole: {e:?}");
            }
        }
    }
    let field = |e: &trace::Event, k: &str| e.get(k).cloned().unwrap_or_default();
    let named = |what: &str, pick: &dyn Fn(&trace::Event) -> bool, key: &str, of: &str| {
        let cut = format!("{}...", &of[..128]);
        let route: Vec<&trace::Event> = events.iter().filter(|e| pick(e)).collect();
        assert!(
            route.iter().any(|e| field(e, key) == cut),
            "{what}: no line with the id cut in {key}; {} of {} events are this route's, the first: {:?}",
            route.len(),
            events.len(),
            &route[..route.len().min(2)]
        );
    };
    let message = |m: &'static str| move |e: &trace::Event| field(e, "message") == m;
    let audit = |point: &'static str, outcome: &'static str| {
        move |e: &trace::Event| {
            field(e, "target") == "janiform::audit"
                && field(e, "point") == point
                && field(e, "outcome") == outcome
        }
    };
    let fetched = |outcome: &'static str| {
        move |e: &trace::Event| {
            field(e, "message") == "client metadata document fetched"
                && field(e, "outcome") == outcome
        }
    };
    named("the fetch, ok", &fetched("ok"), "client_id", &id);
    named(
        "the state warning",
        &message("authorize: state over MAX_STATE_BYTES"),
        "client_id",
        &id,
    );
    named(
        "the consent answer",
        &audit("authorize", "ok"),
        "client",
        &id,
    );
    named(
        "/token, refused",
        &audit("token", "rejected"),
        "client",
        &id,
    );
    named("/token, issued", &audit("token", "ok"), "client", &id);
    named(
        "/token, refused before a person is known",
        &audit("token", "rejected"),
        "subject",
        &id,
    );
    named(
        "/token, over the limit",
        &message("issuance limit reached"),
        "client",
        &id,
    );
    named(
        "the fetch, failed",
        &fetched("fetch_status"),
        "client_id",
        &missing,
    );
    named(
        "/authorize, not resolved",
        &message("authorize: client metadata document not resolved"),
        "client_id",
        &missing,
    );
}

/// An audit sink that keeps every record and never fails.
#[derive(Default)]
struct Records(Mutex<Vec<crate::AuditRecord>>);

impl crate::AuditSink for Records {
    fn write(&self, rec: crate::AuditRecord) -> crate::BoxFut<'_, Result<(), crate::AuditError>> {
        self.0.lock().unwrap().push(rec);
        Box::pin(async { Ok(()) })
    }
}

struct Proceed;

impl crate::OnAuditFailure for Proceed {
    fn decide(&self, _: crate::AuditPoint, _: &crate::AuditError) -> crate::OnFail {
        crate::OnFail::Proceed
    }
}

/// D69: a log line cuts the id, an audit record keeps it whole. The long
/// id's flow under `AuditMode::Required`: the consent answer's record and
/// both of `/token`'s, refused and issued, carry the 300 characters.
#[tokio::test]
async fn a_long_fetched_id_is_audited_whole() {
    let sink = Arc::new(Records::default());
    let fake = FakeTransport::new();
    let sessions = Arc::new(MemorySessionStore::default());
    let grants = Arc::new(MemoryGrantStore::default());
    let clock = Arc::new(ManualClock::new(t0()));
    let audit = AuditMode::Required {
        sink: sink.clone(),
        on_fail: Arc::new(Proceed),
    };
    let router = with_server(
        handle_audited(sessions.clone(), clock.clone(), audit),
        clients(),
        grants.clone(),
    )
    .with_client_metadata_documents_over(policy(), fake.clone())
    .unwrap()
    .compose(Router::new())
    .unwrap();
    let f = Flow {
        router,
        fake,
        sessions,
        grants,
        clock,
    };
    let id = format!("https://meta.example/{}", "a".repeat(300 - 21));
    serve(&f, &id, "Notes", &[CB]);
    let mut b = Browser::signed_in(&f, ALICE).await;
    let code = code(&f, &mut b, &id, CB).await;
    let junk = redeem(&f, &redeem_form(&id, "no-such-code", CB), &[]).await;
    assert_eq!(junk.status, StatusCode::BAD_REQUEST, "{}", junk.body);
    let ok = redeem(&f, &redeem_form(&id, &code, CB), &[]).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);

    use crate::{AuditOutcome, AuditPoint};
    let records = sink.0.lock().unwrap().clone();
    let whole = Some(ClientId::new(id.as_str()));
    for (point, outcome) in [
        (AuditPoint::Authorize, AuditOutcome::Ok),
        (AuditPoint::Token, AuditOutcome::Rejected),
        (AuditPoint::Token, AuditOutcome::Ok),
    ] {
        let rec = records
            .iter()
            .find(|r| r.point == point && r.outcome == outcome)
            .unwrap_or_else(|| panic!("no {point:?} {outcome:?} record of {}", records.len()));
        assert_eq!(rec.client_id, whole, "{point:?} {outcome:?}");
    }
}

// ----- Increment 5: a CIMD client's refresh (invariants 48 and 49; D74
// and D75, proposed) -----

/// A valid document for `id` that lists the refresh grant beside the
/// authorization code grant, written out.
fn refresh_document(id: &str, name: &str, redirect_uris: &[&str]) -> String {
    serde_json::json!({
        "client_id": id,
        "client_name": name,
        "redirect_uris": redirect_uris,
        "grant_types": ["authorization_code", "refresh_token"],
    })
    .to_string()
}

fn refresh_form<'a>(client: &'a str, token: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        ("grant_type", "refresh_token"),
        ("client_id", client),
        ("refresh_token", token),
    ]
}

/// The refresh token of a 200, which must carry one.
fn refresh_token_of(a: &Answer) -> String {
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    a.json()["refresh_token"]
        .as_str()
        .unwrap_or_else(|| panic!("no refresh token: {}", a.body))
        .to_string()
}

/// A CIMD client's refresh makes no outbound request: one fetch, at
/// `/authorize`, for the sign-in, the redemption and two refreshes (D63,
/// D74).
#[tokio::test]
async fn a_cimd_refresh_makes_no_fetch() {
    // Invariant 49 (D74).
    let f = host(Opts::default()).await;
    f.fake
        .serve(CIMD, refresh_document(CIMD, "Notes", &[CB]), None);
    let mut b = Browser::signed_in(&f, ALICE).await;
    let code = code(&f, &mut b, CIMD, CB).await;
    let first = refresh_token_of(&redeem(&f, &redeem_form(CIMD, &code, CB), &[]).await);
    let second = refresh_token_of(&redeem(&f, &refresh_form(CIMD, &first), &[]).await);
    assert_ne!(first, second, "it rotates (D11)");
    refresh_token_of(&redeem(&f, &refresh_form(CIMD, &second), &[]).await);
    assert_eq!(f.fake.all_calls(), 1, "/token fetched nothing");
}

/// A CIMD client gets a refresh token only when the document validated at
/// its `/authorize` listed `refresh_token` in `grant_types`: one that
/// lists it does, one that does not gets an access token alone.
#[tokio::test]
async fn a_cimd_client_gets_a_refresh_token_only_where_its_document_lists_the_grant() {
    // Invariant 49 (D74).
    let f = host(Opts::default()).await;
    let lists = "https://meta.example/lists";
    let silent = "https://meta.example/silent";
    f.fake
        .serve(lists, refresh_document(lists, "Lists", &[CB]), None);
    serve(&f, silent, "Silent", &[CB]);
    let mut b = Browser::signed_in(&f, ALICE).await;
    let code_l = code(&f, &mut b, lists, CB).await;
    refresh_token_of(&redeem(&f, &redeem_form(lists, &code_l, CB), &[]).await);
    let code_s = code(&f, &mut b, silent, CB).await;
    let a = redeem(&f, &redeem_form(silent, &code_s, CB), &[]).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert!(a.json()["access_token"].is_string());
    assert!(a.json().get("refresh_token").is_none(), "{}", a.body);
}

/// When a later `/authorize` fetches the id's document and refuses it
/// because its `client_id` is not the id fetched, every grant of that id
/// is revoked, Alice's and Bob's: neither refreshes again, and neither's
/// access token opens the resource. A pre-registered client's grant of
/// Alice's, made beside them, is left as it was: its access token opens
/// the resource and its refresh token rotates.
#[tokio::test]
async fn a_later_document_naming_another_client_id_revokes_every_grant_of_that_id() {
    // Invariant 49 (D74).
    let f = host(Opts {
        clients: Clients::new([Client::public(WEB, [WEB_CB])
            .scopes(["notes:read", "calendar:read"])
            .resources([MCP])
            .refresh_token()])
        .unwrap(),
        ..Opts::default()
    })
    .await;
    f.fake.serve(
        CIMD,
        refresh_document(CIMD, "Notes", &[CB]),
        Some("max-age=60"),
    );
    let mut alice = Browser::signed_in(&f, ALICE).await;
    let mut bob = Browser::signed_in(&f, "bob").await;
    let grant = |a: &Answer| {
        let access = a.json()["access_token"]
            .as_str()
            .unwrap_or_else(|| panic!("no access token: {}", a.body))
            .to_string();
        (access, refresh_token_of(a))
    };
    let code_a = code(&f, &mut alice, CIMD, CB).await;
    let alices = grant(&redeem(&f, &redeem_form(CIMD, &code_a, CB), &[]).await);
    let code_b = code(&f, &mut bob, CIMD, CB).await;
    let bobs = grant(&redeem(&f, &redeem_form(CIMD, &code_b, CB), &[]).await);
    let code_w = code(&f, &mut alice, WEB, WEB_CB).await;
    let webs = grant(&redeem(&f, &redeem_form(WEB, &code_w, WEB_CB), &[]).await);
    let opens = |token: String| {
        let router = f.router.clone();
        async move {
            Browser::default()
                .send(
                    &router,
                    "GET",
                    "/mcp/whoami",
                    &[("authorization", &format!("Bearer {token}"))],
                    None,
                )
                .await
                .status
        }
    };
    // Controls: every access token opens the resource before.
    for (access, _) in [&alices, &bobs, &webs] {
        assert_eq!(opens(access.clone()).await, StatusCode::OK);
    }
    // The cached document expires, and the URL now names another id.
    f.clock.advance(Duration::from_secs(61));
    f.fake.serve(
        CIMD,
        refresh_document("https://meta.example/other", "Notes", &[CB]),
        None,
    );
    let a = alice.get(&f.router, &authorize(CIMD, CB, MCP, None)).await;
    assert_eq!(a.status, StatusCode::BAD_REQUEST, "{}", a.body);
    assert!(a.location().is_none(), "an error page, never a redirect");
    assert_eq!(f.fake.calls(CIMD), 2, "the later sign-in fetched");
    for (access, refresh) in [&alices, &bobs] {
        assert_eq!(
            opens(access.clone()).await,
            StatusCode::UNAUTHORIZED,
            "the revoked grant's access token is refused"
        );
        let r = redeem(&f, &refresh_form(CIMD, refresh), &[]).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
        assert_eq!(r.json()["error"], "invalid_grant");
    }
    // The pre-registered client's grant is left as it was.
    assert_eq!(opens(webs.0.clone()).await, StatusCode::OK);
    refresh_token_of(&redeem(&f, &refresh_form(WEB, &webs.1), &[]).await);
}

/// A CIMD client's refresh is charged to the share of the principal its
/// grant is of, never to a share of its id (D57, D75). With shares of 2,
/// the redemption and one refresh take Alice's; the next refresh answers
/// 503 with `Retry-After`, its token unspent, and refreshes once the
/// share has regained a charge. The store holds one share, Alice's.
#[tokio::test]
async fn a_cimd_refresh_is_charged_to_its_principals_share() {
    // Invariant 48 (D75).
    let f = limited_host(20);
    f.fake
        .serve(CIMD, refresh_document(CIMD, "Notes", &[CB]), None);
    let mut alice = Browser::signed_in(&f, ALICE).await;
    let code = code(&f, &mut alice, CIMD, CB).await;
    let first = refresh_token_of(&redeem(&f, &redeem_form(CIMD, &code, CB), &[]).await);
    let second = refresh_token_of(&redeem(&f, &refresh_form(CIMD, &first), &[]).await);
    let over = redeem(&f, &refresh_form(CIMD, &second), &[]).await;
    assert_eq!(
        over.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        over.body
    );
    assert!(over.headers.contains_key(header::RETRY_AFTER));
    let alices = crate::grants::IssuanceShare::Principal {
        issuer: IssuerId::new(UPSTREAM),
        subject: SubjectId::new(ALICE),
    };
    assert_eq!(f.grants.shares_held(), vec![alices]);
    f.clock.advance(Duration::from_secs(10));
    refresh_token_of(&redeem(&f, &refresh_form(CIMD, &second), &[]).await);
}

/// The grants of an id whose document now names another `client_id` are
/// revoked by the time `/authorize` answers its error page: read from the
/// store with no other request between, the grant is revoked and its
/// entry written (D74, "before the error page is answered"). A revocation
/// put off to a later request, such as the next refresh or the next
/// bearer request, fails here. janiform has no runtime to defer work onto
/// after an answer, so a revocation later in the same handler cannot be
/// written and is not tested.
#[tokio::test]
async fn a_changed_client_id_has_revoked_its_grants_when_the_error_page_is_answered() {
    // Invariant 49 (D74).
    let f = host(Opts::default()).await;
    f.fake.serve(
        CIMD,
        refresh_document(CIMD, "Notes", &[CB]),
        Some("max-age=60"),
    );
    let mut alice = Browser::signed_in(&f, ALICE).await;
    let code = code(&f, &mut alice, CIMD, CB).await;
    let refresh = refresh_token_of(&redeem(&f, &redeem_form(CIMD, &code, CB), &[]).await);
    let digest = crate::grants::TokenDigest::of(&refresh);
    // The control: live before.
    let before = f.grants.refresh(&digest).await.unwrap().unwrap();
    assert!(!before.revoked);
    f.clock.advance(Duration::from_secs(61));
    f.fake.serve(
        CIMD,
        refresh_document("https://meta.example/other", "Notes", &[CB]),
        None,
    );
    let a = alice.get(&f.router, &authorize(CIMD, CB, MCP, None)).await;
    assert_eq!(a.status, StatusCode::BAD_REQUEST, "{}", a.body);
    // No request between the page and these reads.
    // A store may forget a revoked grant: then its token is unknown.
    let after = f.grants.refresh(&digest).await.unwrap();
    assert!(
        after.as_ref().is_none_or(|v| v.revoked),
        "revoked before the page was answered: {after:?}"
    );
    let entries = f
        .grants
        .revocations_since(None, f.clock.now())
        .await
        .unwrap()
        .entries;
    assert!(
        entries
            .iter()
            .any(|e| matches!(e, crate::grants::Revocation::Grant { grant, .. } if *grant == before.grant)),
        "its grant entry is written: {entries:?}"
    );
}

/// Only a document naming another `client_id` ends an id's grants (D74):
/// a fetch that fails, a fetch held off by the attempt interval, and a
/// document refused for another reason each answer their error page and
/// leave the grant live, with no entry written. The control at the end:
/// the document naming another id revokes it. Mutant: D74's trigger made
/// unconditional, so every resolve error revokes.
#[tokio::test]
async fn only_a_changed_client_id_revokes_an_ids_grants() {
    // Invariant 49 (D74).
    let f = host(Opts::default()).await;
    f.fake.serve(
        CIMD,
        refresh_document(CIMD, "Notes", &[CB]),
        Some("max-age=60"),
    );
    let mut alice = Browser::signed_in(&f, ALICE).await;
    let code = code(&f, &mut alice, CIMD, CB).await;
    let refresh = refresh_token_of(&redeem(&f, &redeem_form(CIMD, &code, CB), &[]).await);
    let digest = crate::grants::TokenDigest::of(&refresh);
    let live = |why: &'static str| {
        let f = &f;
        async move {
            let view = f.grants.refresh(&digest).await.unwrap();
            assert!(
                view.as_ref().is_some_and(|v| !v.revoked),
                "{why}: the grant is live: {view:?}"
            );
            let entries = f
                .grants
                .revocations_since(None, f.clock.now())
                .await
                .unwrap()
                .entries;
            assert!(entries.is_empty(), "{why}: nothing written: {entries:?}");
        }
    };
    // The cached document expires; the next fetch fails with a 500.
    f.clock.advance(Duration::from_secs(61));
    f.fake.fail(CIMD, FetchError::Status(500));
    let a = alice.get(&f.router, &authorize(CIMD, CB, MCP, None)).await;
    assert_eq!(a.status, StatusCode::SERVICE_UNAVAILABLE, "{}", a.body);
    live("a fetch that failed").await;
    // Within the attempt interval: no fetch, `Throttled`.
    let calls = f.fake.calls(CIMD);
    let a = alice.get(&f.router, &authorize(CIMD, CB, MCP, None)).await;
    assert_eq!(a.status, StatusCode::SERVICE_UNAVAILABLE, "{}", a.body);
    assert_eq!(
        f.fake.calls(CIMD),
        calls,
        "held off by the attempt interval"
    );
    live("a throttled fetch").await;
    // Past it: a document that is not JSON.
    f.clock
        .advance(super::ATTEMPT_INTERVAL + Duration::from_secs(1));
    f.fake.serve(CIMD, "not a document", None);
    let a = alice.get(&f.router, &authorize(CIMD, CB, MCP, None)).await;
    assert_eq!(a.status, StatusCode::BAD_REQUEST, "{}", a.body);
    assert_eq!(f.fake.calls(CIMD), calls + 1, "the document was fetched");
    live("a document refused as not JSON").await;
    // The control: a document naming another id revokes the grant.
    f.clock
        .advance(super::ATTEMPT_INTERVAL + Duration::from_secs(1));
    f.fake.serve(
        CIMD,
        refresh_document("https://meta.example/other", "Notes", &[CB]),
        None,
    );
    let a = alice.get(&f.router, &authorize(CIMD, CB, MCP, None)).await;
    assert_eq!(a.status, StatusCode::BAD_REQUEST, "{}", a.body);
    let after = f.grants.refresh(&digest).await.unwrap();
    assert!(
        after.as_ref().is_none_or(|v| v.revoked),
        "the control revoked: {after:?}"
    );
}

/// D74's revocation is audited as `revoke_subject`'s is (D27): under
/// `AuditMode::Required`, the page that revokes an id's grants writes one
/// `Revoke` record, `Ok`, naming the client by its whole id. None is
/// written before the document changes.
#[tokio::test]
async fn a_changed_client_id_writes_a_revoke_record() {
    // Invariant 49 (D74); D27.
    use crate::{AuditOutcome, AuditPoint};
    let sink = Arc::new(Records::default());
    let fake = FakeTransport::new();
    let sessions = Arc::new(MemorySessionStore::default());
    let grants = Arc::new(MemoryGrantStore::default());
    let clock = Arc::new(ManualClock::new(t0()));
    let audit = AuditMode::Required {
        sink: sink.clone(),
        on_fail: Arc::new(Proceed),
    };
    let router = with_server(
        handle_audited(sessions.clone(), clock.clone(), audit),
        clients(),
        grants.clone(),
    )
    .with_client_metadata_documents_over(policy(), fake.clone())
    .unwrap()
    .compose(Router::new())
    .unwrap();
    let f = Flow {
        router,
        fake,
        sessions,
        grants,
        clock,
    };
    let revokes = || -> Vec<crate::AuditRecord> {
        sink.0
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.point == AuditPoint::Revoke)
            .cloned()
            .collect()
    };
    f.fake.serve(
        CIMD,
        refresh_document(CIMD, "Notes", &[CB]),
        Some("max-age=60"),
    );
    let mut alice = Browser::signed_in(&f, ALICE).await;
    let code = code(&f, &mut alice, CIMD, CB).await;
    refresh_token_of(&redeem(&f, &redeem_form(CIMD, &code, CB), &[]).await);
    // The control: nothing revoked, nothing recorded.
    assert_eq!(revokes(), []);
    f.clock.advance(Duration::from_secs(61));
    f.fake.serve(
        CIMD,
        refresh_document("https://meta.example/other", "Notes", &[CB]),
        None,
    );
    let a = alice.get(&f.router, &authorize(CIMD, CB, MCP, None)).await;
    assert_eq!(a.status, StatusCode::BAD_REQUEST, "{}", a.body);
    let got = revokes();
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].outcome, AuditOutcome::Ok);
    assert_eq!(got[0].client_id, Some(ClientId::new(CIMD)));
}

/// A sink that keeps every record and refuses each `Revoke` one with an
/// error carrying the sentinel (#173).
#[derive(Default)]
struct RefusesRevoke(Mutex<Vec<crate::AuditRecord>>);

impl crate::AuditSink for RefusesRevoke {
    fn write(&self, rec: crate::AuditRecord) -> crate::BoxFut<'_, Result<(), crate::AuditError>> {
        let refused = rec.point == crate::AuditPoint::Revoke;
        self.0.lock().unwrap().push(rec);
        Box::pin(async move {
            if refused {
                Err(sentinel::audit_error())
            } else {
                Ok(())
            }
        })
    }
}

/// A host's `Reject` with a status no other answer here gives.
struct RejectTeapot;

impl crate::OnAuditFailure for RejectTeapot {
    fn decide(&self, _: crate::AuditPoint, _: &crate::AuditError) -> crate::OnFail {
        crate::OnFail::Reject(StatusCode::IM_A_TEAPOT)
    }
}

/// D74's record refused under `OnFail::Reject`: the page that revokes an
/// id's grants answers the host's `Reject` status in place of its error
/// page, and the revocation stands, since a failed write undoes nothing
/// (D27). A handler that dropped the host's answer would show the 400.
/// The sink's error carries an invented sentinel (#173): its text reaches
/// no event, and the static event names the operation. The rest of
/// #173's paths are in `tests/store_error_logs.rs`.
#[tokio::test]
async fn a_changed_client_ids_refused_revoke_record_answers_the_hosts_reject() {
    // Invariant 49 (D74); D27.
    let all = trace::CollectAll::default();
    let _guard = trace::install_all(&all);
    let sink = Arc::new(RefusesRevoke::default());
    let fake = FakeTransport::new();
    let sessions = Arc::new(MemorySessionStore::default());
    let grants = Arc::new(MemoryGrantStore::default());
    let clock = Arc::new(ManualClock::new(t0()));
    let audit = AuditMode::Required {
        sink: sink.clone(),
        on_fail: Arc::new(RejectTeapot),
    };
    let router = with_server(
        handle_audited(sessions.clone(), clock.clone(), audit),
        clients(),
        grants.clone(),
    )
    .with_client_metadata_documents_over(policy(), fake.clone())
    .unwrap()
    .compose(Router::new())
    .unwrap();
    let f = Flow {
        router,
        fake,
        sessions,
        grants,
        clock,
    };
    f.fake.serve(
        CIMD,
        refresh_document(CIMD, "Notes", &[CB]),
        Some("max-age=60"),
    );
    let mut alice = Browser::signed_in(&f, ALICE).await;
    let code = code(&f, &mut alice, CIMD, CB).await;
    let refresh = refresh_token_of(&redeem(&f, &redeem_form(CIMD, &code, CB), &[]).await);
    let digest = crate::grants::TokenDigest::of(&refresh);
    // The control: the grant is live, and no Revoke record was asked for.
    let before = f.grants.refresh(&digest).await.unwrap().unwrap();
    assert!(!before.revoked);
    let revokes = || {
        sink.0
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.point == crate::AuditPoint::Revoke)
            .count()
    };
    assert_eq!(revokes(), 0);
    f.clock.advance(Duration::from_secs(61));
    f.fake.serve(
        CIMD,
        refresh_document("https://meta.example/other", "Notes", &[CB]),
        None,
    );
    let a = alice.get(&f.router, &authorize(CIMD, CB, MCP, None)).await;
    assert_eq!(a.status, StatusCode::IM_A_TEAPOT, "{}", a.body);
    assert_eq!(revokes(), 1, "the Revoke record was written and refused");
    let after = f.grants.refresh(&digest).await.unwrap();
    assert!(
        after.as_ref().is_none_or(|v| v.revoked),
        "a refused record undoes no revocation: {after:?}"
    );
    sentinel::assert_clean("a response header", &format!("{:?}", a.headers));
    sentinel::assert_clean("the response body", &a.body);
    let events = all.0.lock().unwrap().clone();
    sentinel::assert_no_sentinel(&events);
    sentinel::assert_static_event(&events, "WARN", "audit write failed", "write");
}

/// `/revoke` of an access token forgets, in the same step, the entries
/// dead at its host clock's `now` (D12a; invariant 46): a token revoked
/// at T0 is held, dead, past its `exp` + 60 s until the next revocation
/// at T0 + 361 s, which leaves the list holding that one entry alone. A
/// `/revoke` that read another time for its add would keep both.
#[tokio::test]
async fn revoking_an_access_token_forgets_the_entries_dead_at_its_now() {
    // Invariant 46 (D12a), on the instance that revokes.
    let fake = FakeTransport::new();
    let sessions = Arc::new(MemorySessionStore::default());
    let grants = Arc::new(MemoryGrantStore::default());
    let clock = Arc::new(ManualClock::new(t0()));
    let jf = with_server(
        handle(sessions.clone(), clock.clone()),
        clients(),
        grants.clone(),
    )
    .with_client_metadata_documents_over(policy(), fake.clone())
    .unwrap();
    let server = jf.authorization_server.clone().unwrap();
    let f = Flow {
        router: jf.compose(Router::new()).unwrap(),
        fake,
        sessions,
        grants,
        clock,
    };
    f.fake.serve(
        CIMD,
        refresh_document(CIMD, "Notes", &[CB]),
        Some("max-age=60"),
    );
    let revoke = |token: String| {
        let f = &f;
        async move {
            let form = [("client_id", CIMD), ("token", token.as_str())];
            let a = Browser::default()
                .send(&f.router, "POST", "/oauth/revoke", &[], Some(&form))
                .await;
            assert_eq!(a.status, StatusCode::OK, "{}", a.body);
        }
    };
    let access_of = |a: &Answer| {
        assert_eq!(a.status, StatusCode::OK, "{}", a.body);
        a.json()["access_token"].as_str().unwrap().to_string()
    };
    let mut alice = Browser::signed_in(&f, ALICE).await;
    let code = code(&f, &mut alice, CIMD, CB).await;
    let first = redeem(&f, &redeem_form(CIMD, &code, CB), &[]).await;
    let refresh = refresh_token_of(&first);
    assert_eq!(server.revocations.held_len(), 0);
    // Issued at T0 with the default 300 s lifetime: its entry is kept
    // until T0 + 360 s.
    revoke(access_of(&first)).await;
    assert_eq!(server.revocations.held_len(), 1, "the first token's entry");
    f.clock.advance(Duration::from_secs(361));
    let second = redeem(&f, &refresh_form(CIMD, &refresh), &[]).await;
    assert_eq!(
        server.revocations.held_len(),
        1,
        "the control: nothing between has forgotten the dead entry"
    );
    revoke(access_of(&second)).await;
    assert_eq!(
        server.revocations.held_len(),
        1,
        "the second token's entry alone: the first, dead at this now, is forgotten"
    );
    assert_eq!(server.revocations.len_at(f.clock.now()), 1);
}

/// D74's revocation over a grant store that fails it (#165), with an error
/// whose text, `Debug` and source chain carry an invented sentinel: the
/// page is the 500 error page, the `janiform::audit` event is the `Error`
/// one tagged `grant_store`, and the store's text reaches no event, while
/// the static event names the operation. The rest of #165's paths are in
/// `tests/store_error_logs.rs`.
#[tokio::test]
async fn a_failed_client_revocation_is_logged_without_the_stores_text() {
    let all = trace::CollectAll::default();
    let _guard = trace::install_all(&all);
    let fake = FakeTransport::new();
    let sessions = Arc::new(MemorySessionStore::default());
    let grants = Arc::new(sentinel::SentinelGrantStore::default());
    let clock = Arc::new(ManualClock::new(t0()));
    let router = handle(sessions.clone(), clock.clone())
        .with_authorization_server(
            AuthorizationServerConfig::new(ISSUER, [MCP, FILES]),
            scopes(),
            clients(),
            grants.clone(),
            Arc::new(MemorySigningKeyStore::default()),
        )
        .unwrap()
        .with_client_metadata_documents_over(policy(), fake.clone())
        .unwrap()
        .compose(Router::new())
        .unwrap();
    let id = "session-of-alice";
    sessions
        .save(
            SessionRecord {
                digest: SessionDigest::of(&SessionId::new(id)),
                subject: SubjectId::new(ALICE),
                issuer: IssuerId::new(UPSTREAM),
                expires_at: clock.now() + Duration::from_secs(86_400),
                auth_time: None,
            },
            clock.now(),
        )
        .await
        .unwrap();
    let mut alice = Browser::default();
    alice.cookies.insert(SESSION_COOKIE.into(), id.into());
    grants.fail("revoke_client");
    // A document that names another id than the one it was fetched from.
    fake.serve(
        CIMD,
        refresh_document("https://meta.example/other", "Notes", &[CB]),
        None,
    );

    let a = alice.get(&router, &authorize(CIMD, CB, MCP, None)).await;

    assert_eq!(a.status, StatusCode::INTERNAL_SERVER_ERROR, "{}", a.body);
    assert_eq!(a.location(), None);
    assert_eq!(grants.failed("revoke_client"), 1);
    sentinel::assert_clean("a response header", &format!("{:?}", a.headers));
    sentinel::assert_clean("the response body", &a.body);
    let events = all.0.lock().unwrap().clone();
    sentinel::assert_no_sentinel(&events);
    sentinel::assert_static_event(
        &events,
        "WARN",
        "grant store failed revoking the grants of a client whose document changed",
        "revoke_client",
    );
    let audited: Vec<_> = events
        .iter()
        .filter(|e| e["target"] == "janiform::audit")
        .map(|e| {
            (
                e["point"].as_str(),
                e["outcome"].as_str(),
                e.get("reason").map(String::as_str),
            )
        })
        .collect();
    assert_eq!(audited, [("revoke", "error", Some("grant_store"))]);
}
