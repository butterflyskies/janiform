//! A host store's error never reaches janiform's logs (#165). Each test
//! makes one host session or grant store operation fail with an error
//! whose `Display`, `Debug` and source chain carry an invented sentinel
//! (`common::sentinel`), drives the route that calls it, and captures
//! every event of every target. It asserts that:
//!
//! - the static event naming the failed operation fired, at its level, so
//!   no test passes because nothing ran or nothing was logged;
//! - the sentinel is in no field of any event, `Debug`-recorded ones
//!   included;
//! - the sentinel is in no response header or body and no audit record,
//!   and the status, the reason tags, the cookies and the order of the
//!   audit records are what they were.
//!
//! The paths: session save (callback), revoke (logout) and load (the
//! principal layer, and `/authorize`); grant `use_assertion`,
//! `charge_issuance` and `issue_service` (client credentials), `take_code`,
//! `revoke_grant` on a reused code, `activate_grant`, and the best-effort
//! `revoke_grant` of a grant that issued nothing (code redemption),
//! `refresh`, `revoke_grant` on a reused refresh token and
//! `rotate_refresh` (refresh), `refresh`, `revoke_grant` and
//! `revoke_token` (revocation endpoint), `consent` at `/authorize`,
//! `put_code`, and the best-effort `consent` and `add_consent_scopes` of
//! a remembered consent (consent answer), and `revocations_since` (the
//! revocation list's refresher). `revoke_client`, behind a CIMD document
//! that changed, is tested in-crate in `src/cimd/flow.rs`, since only the
//! crate reaches the fake transport.
//!
//! Mutants (ADR-0003), each seen to fail on the sentinel: `error = %err`
//! put back in the revoke log of `logout`
//! (`a_failed_session_revoke_is_logged_without_the_stores_text`); the
//! error chain put back in `store_failure`, the mapper `src/token.rs`
//! shares between code redemption, refresh and revocation
//! (`a_failed_code_take_is_logged_without_the_stores_text`,
//! `a_failed_revoke_of_a_reused_code_is_logged_without_the_stores_text`,
//! `a_failed_refresh_read_is_logged_without_the_stores_text`,
//! `a_failed_revoke_of_a_reused_refresh_token_is_logged_without_the_stores_text`
//! and the three `*_at_revocation_*` tests).

mod common;

use std::sync::Arc;

use axum::body::Body;
use common::audit::{required, Decide, Sink};
use common::authorize::{
    allow, code_for, code_of, is_consent_route, location, redeem_form, verifier, Opts, Req,
    CONFIDENTIAL_ID, CONFIDENTIAL_REDIRECT, CONSENT_PATH,
};
use common::fake_idp::{FakeIdp, APP_SECRET, CLIENT_ID, REDIRECT_URL};
use common::refresh::{refresh, revoke, setup, tokens, web_grant, Setup, WEB, WEB_CB};
use common::sentinel::{
    assert_clean, assert_no_sentinel, assert_static_event, Event, SentinelGrantStore,
};
use common::token::{assertion, form, host_on, known, post_token, t0, Answer, MCP, T0};
use common::trace::{install_all, CollectAll};
use common::{app_audited, App, Browser};
use http::StatusCode;
use janiform::{
    AuditMode, AuditOutcome, AuditPoint, GrantStore, ManualClock, MemorySigningKeyStore, OnFail,
    ProviderConfig, SESSION_COOKIE,
};

use AuditOutcome::{Error, Ok};
use AuditPoint::{Authorize, Callback, Login, Logout, Token};

type Summary = Vec<(AuditPoint, AuditOutcome, Option<&'static str>)>;

/// What a test captures: every event of every target, and every audit
/// record, under required delivery to an acknowledging sink.
struct Capture {
    all: CollectAll,
    sink: Arc<Sink>,
    _guard: tracing::subscriber::DefaultGuard,
}

impl Capture {
    fn new() -> Self {
        let all = CollectAll::default();
        let guard = install_all(&all);
        Self {
            all,
            sink: Sink::acking(),
            _guard: guard,
        }
    }

    fn audit(&self) -> AuditMode {
        required(&self.sink, &Decide::new(OnFail::Proceed))
    }

    fn events(&self) -> Vec<Event> {
        self.all.0.lock().unwrap().clone()
    }

    /// The audit records written since the first `from`.
    fn since(&self, from: usize) -> Summary {
        self.sink.summary()[from..].to_vec()
    }

    fn written(&self) -> usize {
        self.sink.records().len()
    }

    /// The static event fired, and the sentinel reached no event and no
    /// audit record.
    fn logged(&self, level: &str, message: &str, operation: &str) {
        let events = self.events();
        assert_no_sentinel(&events);
        assert_static_event(&events, level, message, operation);
        assert_clean("an audit record", &format!("{:?}", self.sink.records()));
    }
}

/// The sentinel is in no header and not in the body of `a`.
fn answer_clean(a: &Answer) {
    assert_clean("a response header", &format!("{:?}", a.headers));
    assert_clean("a response body", &a.text());
}

/// A response of the sign-in routes, read whole.
async fn read(resp: http::Response<Body>) -> Answer {
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    Answer {
        status,
        headers,
        body,
    }
}

/// Whether `a` sets or clears the cookie `name`.
fn touches(a: &Answer, name: &str) -> bool {
    a.headers
        .get_all(http::header::SET_COOKIE)
        .iter()
        .any(|v| v.to_str().unwrap().starts_with(&format!("{name}=")))
}

// Session store.

async fn sign_in_app(c: &Capture) -> (FakeIdp, App) {
    let idp = FakeIdp::start().await;
    let provider =
        ProviderConfig::new(&idp.issuer, CLIENT_ID, REDIRECT_URL).with_secret(APP_SECRET);
    let app = app_audited(provider, c.audit()).await;
    (idp, app)
}

async fn signed_in(idp: &FakeIdp, app: &App) -> Browser {
    let mut b = Browser::default();
    let authorize = b.start_login(app).await;
    let callback = idp.sign_in(&authorize).await;
    assert_eq!(b.get(app, &callback).await.status(), StatusCode::SEE_OTHER);
    b
}

#[tokio::test]
async fn a_failed_session_save_is_logged_without_the_stores_text() {
    let c = Capture::new();
    let (idp, app) = sign_in_app(&c).await;
    app.store.fail_saves();

    let mut b = Browser::default();
    let authorize = b.start_login(&app).await;
    let callback = idp.sign_in(&authorize).await;
    let a = read(b.get(&app, &callback).await).await;

    assert_eq!(a.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(a.body.is_empty(), "{}", a.text());
    assert!(!touches(&a, SESSION_COOKIE));
    assert!(!b.cookies.contains_key(SESSION_COOKIE));
    assert_eq!(
        c.sink.summary(),
        vec![
            (Login, Ok, None),
            (Callback, Ok, None),
            (Callback, Error, Some("session_store")),
        ]
    );
    answer_clean(&a);
    c.logged("WARN", "session store save failed", "save");
}

#[tokio::test]
async fn a_failed_session_revoke_is_logged_without_the_stores_text() {
    let c = Capture::new();
    let (idp, app) = sign_in_app(&c).await;
    let mut b = signed_in(&idp, &app).await;
    app.store.fail_revokes();

    let a = read(b.send(&app, http::Method::POST, "/auth/logout").await).await;

    // Not signed out: the session cookie is left as it was.
    assert_eq!(a.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(a.body.is_empty(), "{}", a.text());
    assert!(!touches(&a, SESSION_COOKIE));
    assert!(b.cookies.contains_key(SESSION_COOKIE));
    assert_eq!(
        c.sink.summary(),
        vec![
            (Login, Ok, None),
            (Callback, Ok, None),
            (Logout, Error, Some("session_store")),
        ]
    );
    answer_clean(&a);
    c.logged("WARN", "session store revoke failed", "revoke");
}

#[tokio::test]
async fn a_failed_session_load_at_the_layer_is_logged_without_the_stores_text() {
    let c = Capture::new();
    let (idp, app) = sign_in_app(&c).await;
    let mut b = signed_in(&idp, &app).await;
    assert!(b.whoami(&app).await.is_ok(), "the control: signed in");
    app.store.fail_loads();

    let a = read(b.get(&app, "/whoami").await).await;

    // No principal: the extractor's bare 401, as with no session.
    assert_eq!(a.status, StatusCode::UNAUTHORIZED);
    assert!(!touches(&a, SESSION_COOKIE));
    assert_eq!(
        c.sink.summary(),
        vec![(Login, Ok, None), (Callback, Ok, None)]
    );
    answer_clean(&a);
    c.logged(
        "WARN",
        "session store load failed; no principal attached",
        "load",
    );
}

#[tokio::test]
async fn a_failed_session_load_at_authorize_is_logged_without_the_stores_text() {
    let c = Capture::new();
    let mut s = setup(Opts {
        audit: c.audit(),
        ..Opts::default()
    })
    .await;
    let req = Req::new(WEB, WEB_CB, &verifier(1)).scope("notes:read");
    // The control: a browser with no session cookie is sent to sign in.
    let from = c.written();
    let control = common::authorize::Browser::default()
        .get(&s.h.router, &req.path())
        .await;
    let control_audit = c.since(from);
    s.h.sessions.fail_loads();

    let from = c.written();
    let a = s.b.get(&s.h.router, &req.path()).await;

    // A store error is no session: the same answer as the control's.
    assert_eq!(a.status, control.status, "{}", a.text());
    let path = |l: Option<String>| l.map(|l| l.split('?').next().unwrap().to_string());
    assert_eq!(path(location(&a)), path(location(&control)));
    assert_eq!(c.since(from), control_audit);
    assert!(s.b.cookies.contains_key(SESSION_COOKIE));
    answer_clean(&a);
    c.logged("DEBUG", "session store load failed", "load");
}

// Grant store, client credentials.

async fn credentials_host(c: &Capture) -> (Arc<SentinelGrantStore>, axum::Router) {
    let store = Arc::new(SentinelGrantStore::default());
    let h = host_on(
        &known(),
        c.audit(),
        Arc::new(ManualClock::new(t0())),
        Arc::new(MemorySigningKeyStore::default()),
        store.clone() as Arc<dyn GrantStore>,
    )
    .await;
    (store, h.router)
}

async fn client_credentials(router: &axum::Router) -> Answer {
    let k = &known()[0];
    post_token(router, &form(&assertion(k, "jti-1", T0), MCP, None), &[]).await
}

/// A failure before the request is allowed: 500 with no body, and one
/// `Token` record, `Error` `grant_store`.
async fn fails_before_the_write(op: &'static str) {
    let c = Capture::new();
    let (store, router) = credentials_host(&c).await;
    store.fail(op);

    let a = client_credentials(&router).await;

    assert_eq!(a.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(a.body.is_empty(), "{}", a.text());
    assert_eq!(store.failed(op), 1);
    assert_eq!(c.sink.summary(), vec![(Token, Error, Some("grant_store"))]);
    answer_clean(&a);
    c.logged("WARN", "grant store failed", op);
}

#[tokio::test]
async fn a_failed_assertion_use_is_logged_without_the_stores_text() {
    fails_before_the_write("use_assertion").await;
}

#[tokio::test]
async fn a_failed_issuance_charge_is_logged_without_the_stores_text() {
    fails_before_the_write("charge_issuance").await;
}

#[tokio::test]
async fn a_failed_service_issue_is_logged_without_the_stores_text() {
    let c = Capture::new();
    let (store, router) = credentials_host(&c).await;
    store.fail("issue_service");

    let a = client_credentials(&router).await;

    assert_eq!(a.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(a.body.is_empty(), "{}", a.text());
    assert_eq!(store.failed("issue_service"), 1);
    assert_eq!(
        c.sink.summary(),
        vec![(Token, Ok, None), (Token, Error, Some("grant_store"))]
    );
    answer_clean(&a);
    c.logged("WARN", "grant store failed", "issue_service");
}

// Grant store, the code flow and refresh.

async fn flow(c: &Capture) -> (Arc<SentinelGrantStore>, Setup) {
    let store = Arc::new(SentinelGrantStore::default());
    let s = setup(Opts {
        audit: c.audit(),
        grants: Some(store.clone() as Arc<dyn GrantStore>),
        ..Opts::default()
    })
    .await;
    (store, s)
}

/// `web`'s code for `notes:read`, from the verifier of `seed`.
async fn web_code(s: &mut Setup, seed: u64) -> String {
    let req = Req::new(WEB, WEB_CB, &verifier(seed)).scope("notes:read");
    code_for(&s.h, &mut s.b, &req).await
}

async fn redeem(s: &Setup, code: &str, seed: u64) -> Answer {
    post_token(
        &s.h.router,
        &redeem_form(WEB, code, Some(WEB_CB), Some(&verifier(seed)), None),
        &[],
    )
    .await
}

/// A 500 with no body and no token.
fn store_500(a: &Answer) {
    assert_eq!(a.status, StatusCode::INTERNAL_SERVER_ERROR, "{}", a.text());
    assert!(a.body.is_empty(), "{}", a.text());
}

#[tokio::test]
async fn a_failed_code_take_is_logged_without_the_stores_text() {
    let c = Capture::new();
    let (store, mut s) = flow(&c).await;
    let code = web_code(&mut s, 1).await;
    store.fail("take_code");

    let from = c.written();
    let a = redeem(&s, &code, 1).await;

    store_500(&a);
    assert_eq!(store.failed("take_code"), 1);
    assert_eq!(c.since(from), vec![(Token, Error, Some("grant_store"))]);
    answer_clean(&a);
    c.logged("WARN", "grant store failed", "take_code");
}

#[tokio::test]
async fn a_failed_revoke_of_a_reused_code_is_logged_without_the_stores_text() {
    let c = Capture::new();
    let (store, mut s) = flow(&c).await;
    let code = web_code(&mut s, 1).await;
    tokens(&redeem(&s, &code, 1).await);
    store.fail("revoke_grant");

    let from = c.written();
    let a = redeem(&s, &code, 1).await;

    store_500(&a);
    assert_eq!(store.failed("revoke_grant"), 1);
    assert_eq!(c.since(from), vec![(Token, Error, Some("grant_store"))]);
    answer_clean(&a);
    c.logged("WARN", "grant store failed", "revoke_grant");
}

#[tokio::test]
async fn a_failed_grant_activation_is_logged_without_the_stores_text() {
    let c = Capture::new();
    let (store, mut s) = flow(&c).await;
    let code = web_code(&mut s, 1).await;
    store.fail("activate_grant");

    let from = c.written();
    let a = redeem(&s, &code, 1).await;

    store_500(&a);
    assert_eq!(store.failed("activate_grant"), 1);
    assert_eq!(
        c.since(from),
        vec![(Token, Ok, None), (Token, Error, Some("grant_store"))]
    );
    answer_clean(&a);
    c.logged("WARN", "grant store failed", "activate_grant");
}

/// The best-effort revocation of a grant that will issue nothing: a
/// refused redemption answers its refusal whether or not the revocation
/// stored.
#[tokio::test]
async fn a_failed_abandon_is_logged_without_the_stores_text() {
    let c = Capture::new();
    let (store, mut s) = flow(&c).await;
    // The control: the same refusal over a working store.
    let code = web_code(&mut s, 1).await;
    let from = c.written();
    let control = redeem(&s, &code, 2).await;
    let control_audit = c.since(from);
    assert_eq!(
        control.status,
        StatusCode::BAD_REQUEST,
        "{}",
        control.text()
    );
    let code = web_code(&mut s, 3).await;
    store.fail("revoke_grant");

    let from = c.written();
    let a = redeem(&s, &code, 4).await;

    assert_eq!(store.failed("revoke_grant"), 1);
    assert_eq!((a.status, a.json()), (control.status, control.json()));
    assert_eq!(c.since(from), control_audit);
    answer_clean(&a);
    c.logged(
        "WARN",
        "grant store failed revoking a grant that issued nothing; it stops counting at its expiry (D47)",
        "revoke_grant",
    );
}

#[tokio::test]
async fn a_failed_refresh_read_is_logged_without_the_stores_text() {
    let c = Capture::new();
    let (store, mut s) = flow(&c).await;
    let t = web_grant(&mut s, 1).await;
    store.fail("refresh");

    let from = c.written();
    let a = refresh(&s.h.router, WEB, &t.refresh).await;

    store_500(&a);
    assert_eq!(store.failed("refresh"), 1);
    assert_eq!(c.since(from), vec![(Token, Error, Some("grant_store"))]);
    answer_clean(&a);
    c.logged("WARN", "grant store failed", "refresh");
}

#[tokio::test]
async fn a_failed_revoke_of_a_reused_refresh_token_is_logged_without_the_stores_text() {
    let c = Capture::new();
    let (store, mut s) = flow(&c).await;
    let t = web_grant(&mut s, 1).await;
    tokens(&refresh(&s.h.router, WEB, &t.refresh).await);
    store.fail("revoke_grant");

    let from = c.written();
    let a = refresh(&s.h.router, WEB, &t.refresh).await;

    store_500(&a);
    assert_eq!(store.failed("revoke_grant"), 1);
    assert_eq!(c.since(from), vec![(Token, Error, Some("grant_store"))]);
    answer_clean(&a);
    c.logged("WARN", "grant store failed", "revoke_grant");
}

#[tokio::test]
async fn a_failed_refresh_rotation_is_logged_without_the_stores_text() {
    let c = Capture::new();
    let (store, mut s) = flow(&c).await;
    let t = web_grant(&mut s, 1).await;
    store.fail("rotate_refresh");

    let from = c.written();
    let a = refresh(&s.h.router, WEB, &t.refresh).await;

    store_500(&a);
    assert_eq!(store.failed("rotate_refresh"), 1);
    assert_eq!(
        c.since(from),
        vec![(Token, Ok, None), (Token, Error, Some("grant_store"))]
    );
    answer_clean(&a);
    c.logged("WARN", "grant store failed", "rotate_refresh");
}

// Grant store, the revocation endpoint.

/// A revocation of `token` that fails at `op`: 500 with no body, and one
/// `Revoke` record, `Error` `grant_store`.
async fn revocation_fails(op: &'static str, access: bool) {
    let c = Capture::new();
    let (store, mut s) = flow(&c).await;
    let t = web_grant(&mut s, 1).await;
    store.fail(op);

    let from = c.written();
    let token = if access { &t.access } else { &t.refresh };
    let a = revoke(&s.h.router, WEB, token).await;

    store_500(&a);
    assert_eq!(store.failed(op), 1);
    assert_eq!(
        c.since(from),
        vec![(AuditPoint::Revoke, Error, Some("grant_store"))]
    );
    answer_clean(&a);
    c.logged("WARN", "grant store failed", op);
}

#[tokio::test]
async fn a_failed_refresh_read_at_revocation_is_logged_without_the_stores_text() {
    revocation_fails("refresh", false).await;
}

#[tokio::test]
async fn a_failed_grant_revoke_at_revocation_is_logged_without_the_stores_text() {
    revocation_fails("revoke_grant", false).await;
}

#[tokio::test]
async fn a_failed_token_revoke_at_revocation_is_logged_without_the_stores_text() {
    revocation_fails("revoke_token", true).await;
}

// Grant store, `/authorize` and the consent answer.

#[tokio::test]
async fn a_failed_put_code_is_logged_without_the_stores_text() {
    let c = Capture::new();
    let (store, mut s) = flow(&c).await;
    store.fail("put_code");
    let req = Req::new(WEB, WEB_CB, &verifier(1)).scope("notes:read");

    let from = c.written();
    let to = allow(&s.h, &mut s.b, &req).await;

    // The client is told `server_error`, and given no code.
    assert!(to.starts_with(WEB_CB), "{to}");
    assert!(to.contains("error=server_error"), "{to}");
    assert!(!to.contains("code="), "{to}");
    assert_eq!(store.failed("put_code"), 1);
    assert_eq!(
        c.since(from),
        vec![
            (Authorize, Ok, None),
            (Authorize, Error, Some("grant_store"))
        ]
    );
    assert_clean("the redirect", &to);
    c.logged("WARN", "grant store failed storing a code", "put_code");
}

/// A confidential client's request at `/authorize`, from the verifier of
/// `seed`.
fn confidential(seed: u64) -> Req {
    Req::new(CONFIDENTIAL_ID, CONFIDENTIAL_REDIRECT, &verifier(seed)).scope("notes:read")
}

#[tokio::test]
async fn a_failed_consent_read_at_authorize_is_logged_without_the_stores_text() {
    let c = Capture::new();
    let (store, mut s) = flow(&c).await;
    // The control: no consent is remembered, so the page is shown.
    let mut control_browser = s.b.clone();
    let from = c.written();
    let control = control_browser
        .get(&s.h.router, &confidential(1).path())
        .await;
    let control_audit = c.since(from);
    assert!(
        location(&control).is_some_and(|l| is_consent_route(&l)),
        "{}",
        control.status
    );
    store.fail("consent");

    let from = c.written();
    let a = s.b.get(&s.h.router, &confidential(2).path()).await;

    // A failed read remembers nothing: the page is shown.
    assert_eq!(a.status, control.status);
    assert_eq!(location(&a), location(&control));
    assert_eq!(c.since(from), control_audit);
    assert_eq!(store.failed("consent"), 1);
    answer_clean(&a);
    c.logged("WARN", "grant store failed reading a consent", "consent");
}

/// A confidential client's consent, allowed on its page, after `op` was
/// made to fail: the code is handed out, since remembering the consent is
/// best effort.
async fn remembering_fails(op: &'static str, message: &str) {
    let c = Capture::new();
    let (store, mut s) = flow(&c).await;
    let a = s.b.get(&s.h.router, &confidential(1).path()).await;
    assert!(location(&a).is_some_and(|l| is_consent_route(&l)));
    let page = s.b.get(&s.h.router, CONSENT_PATH).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    store.fail(op);

    let from = c.written();
    let a = s.b.consent(&s.h.router, "allow").await;

    assert!(a.status.is_redirection(), "{}", a.status);
    let to = location(&a).unwrap();
    assert!(to.starts_with(CONFIDENTIAL_REDIRECT), "{to}");
    code_of(&to);
    assert_eq!(store.failed(op), 1);
    assert_eq!(c.since(from), vec![(Authorize, Ok, None)]);
    answer_clean(&a);
    c.logged("WARN", message, op);
}

#[tokio::test]
async fn a_failed_consent_read_when_remembering_is_logged_without_the_stores_text() {
    remembering_fails("consent", "grant store failed reading a consent").await;
}

#[tokio::test]
async fn a_failed_consent_write_is_logged_without_the_stores_text() {
    remembering_fails(
        "add_consent_scopes",
        "grant store failed remembering a consent",
    )
    .await;
}

// Grant store, the revocation list's refresher.

#[tokio::test]
async fn a_failed_revocation_poll_is_logged_without_the_stores_text() {
    let c = Capture::new();
    let store = Arc::new(SentinelGrantStore::default());
    let h = host_on(
        &known(),
        AuditMode::DiagnosticOnly,
        Arc::new(ManualClock::new(t0())),
        Arc::new(MemorySigningKeyStore::default()),
        store.clone() as Arc<dyn GrantStore>,
    )
    .await;
    store.fail("revocations_since");

    // The refresher's first tick polls at once; its task runs on this
    // thread, under this test's subscriber.
    let task = tokio::spawn(h.jf.revocation_refresher().unwrap().run());
    let message = "the revocation list's poll failed; the next tick tries again";
    for _ in 0..1_000 {
        if !c.all.with_message(message).is_empty() {
            break;
        }
        tokio::task::yield_now().await;
    }
    task.abort();

    assert!(store.failed("revocations_since") >= 1);
    c.logged("WARN", message, "revocations_since");
}
