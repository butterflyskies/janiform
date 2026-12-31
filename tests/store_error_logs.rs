//! A host backend's error never reaches janiform's logs (#165, #173).
//! Each test makes one host session, grant, signing key or policy store
//! operation, or one audit sink write, fail with an error whose
//! `Display`, `Debug` and source chain carry an invented sentinel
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
//! a remembered consent (consent answer), `revocations_since` (the
//! revocation list's refresher), and `revoke_subject` (the host's own
//! revocation, whose only event is its `janiform::audit` one). The signing
//! key store's `load` and `replace` at the host's own rotation, whose only
//! event is its `janiform::audit` one too.
//! `revoke_client`, behind a CIMD document that changed, is tested
//! in-crate in `src/cimd/flow.rs`, since only the crate reaches the fake
//! transport.
//!
//! The audit sink's `write` (#173): at login (`src/oidc.rs`), at the
//! consent answer (`src/consent.rs`), at the token endpoint
//! (`src/token.rs`), and at a check, for an Allow it withholds and for a
//! check that ends in an error (`src/check.rs`). The `Revoke` record of a
//! CIMD client whose document changed is tested in `src/cimd/flow.rs`.
//! The signing key store's `load` and `replace` at issuance, its `load`
//! for the validators' copy of the ring and for the published key set.
//! The policy store's `current` at a check.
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
//! and the three `*_at_revocation_*` tests); `error =
//! %error_chain(&err)` added to the `janiform::audit` event of
//! `Janiform::revoke_subject`'s failed store call
//! (`a_failed_subject_revocation_is_logged_without_the_stores_text`);
//! the same added to `Janiform::rotate_signing_key`'s
//! (`a_failed_rotation_is_logged_without_the_stores_text`);
//! `error = %err` put back in the audit write log of `src/oidc.rs`
//! (`a_failed_audit_write_at_login_is_logged_without_the_sinks_text`);
//! `error = %err` added to the audit write log of `write_act` in
//! `src/audit.rs`, and that log removed
//! (`a_failed_audit_write_of_a_revocation_or_rotation_is_logged_without_the_sinks_text`
//! and
//! `a_failed_audit_write_of_an_end_of_sessions_export_or_import_is_logged_without_the_sinks_text`);
//! the error chain put back in the issuance failure log of `src/token.rs`
//! (`a_failed_key_load_at_issuance_is_logged_without_the_stores_text` and
//! `a_failed_key_replace_at_issuance_is_logged_without_the_stores_text`);
//! `error = %err` put back in the policy store log of `src/check.rs`
//! (`a_failed_policy_read_is_logged_without_the_stores_text`); and
//! `error = %err` put back in the `Revoke` audit write log of
//! `src/consent.rs`
//! (`a_changed_client_ids_refused_revoke_record_answers_the_hosts_reject`
//! in `src/cimd/flow.rs`).

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use common::audit::{required, Decide, Sink};
use common::authorize::{
    allow, code_for, code_of, is_consent_route, location, redeem_form, verifier, Opts, Req,
    CONFIDENTIAL_ID, CONFIDENTIAL_REDIRECT, CONSENT_PATH,
};
use common::fake_idp::{FakeIdp, APP_SECRET, CLIENT_ID, REDIRECT_URL};
use common::policy::{caller, folder, janiform_audited, policies};
use common::refresh::{refresh, revoke, setup, tokens, web_grant, Setup, WEB, WEB_CB};
use common::sentinel::{
    assert_clean, assert_no_sentinel, assert_static_event, Event, SentinelGrantStore,
    SentinelKeyStore, SentinelPolicyStore,
};
use common::token::{
    assertion, call, form, host_on, known, post_token, router_on, router_on_clock, send, t0,
    Answer, ISSUER, JWKS_PATH, MCP, T0,
};
use common::trace::{install_all, CollectAll};
use common::{app_audited, App, Browser};
use http::{Request, StatusCode};
use janiform::{
    Actor, AuditMode, AuditOutcome, AuditPoint, CheckError, Checked, Config, Decision,
    EndSessionsError, ExportError, ExportScope, Facts, GrantStore, ImportError, IssuerId, Janiform,
    ManualClock, MemoryGrantStore, MemorySigningKeyStore, OnFail, PolicyStore, ProviderConfig,
    RevokeError, Rotated, SessionDigest, SessionId, SessionRecord, SessionStore, SigningKeyError,
    SigningKeyStore, SubjectId, SESSION_COOKIE,
};

use AuditOutcome::{Error, Ok};
use AuditPoint::{Authorize, Callback, Check, Login, Logout, Token};

type Summary = Vec<(AuditPoint, AuditOutcome, Option<&'static str>)>;

/// What a test captures: every event of every target, and every audit
/// record, under required delivery to a sink that acknowledges every
/// write, or fails those at chosen points with the sentinel.
struct Capture {
    all: CollectAll,
    sink: Arc<Sink>,
    _guard: tracing::subscriber::DefaultGuard,
}

impl Capture {
    fn new() -> Self {
        Self::with(Sink::acking())
    }

    /// A capture whose sink fails every write at `points` with
    /// [`common::sentinel::audit_error`]; the host's answer to each is
    /// `Proceed`.
    fn failing_at(points: &[AuditPoint]) -> Self {
        Self::with(Sink::failing_at(points))
    }

    fn with(sink: Arc<Sink>) -> Self {
        let all = CollectAll::default();
        let guard = install_all(&all);
        Self {
            all,
            sink,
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
    c.logged(
        "WARN",
        "session store load failed; the person counts as signed out",
        "load",
    );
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

// Grant store, the host's own revocation.

/// `revoke_subject` hands the store's error to the host, whose own it
/// is, and logs only its `janiform::audit` event, which names no
/// operation: that event is checked in place of a static one.
#[tokio::test]
async fn a_failed_subject_revocation_is_logged_without_the_stores_text() {
    let c = Capture::new();
    let store = Arc::new(SentinelGrantStore::default());
    let h = host_on(
        &known(),
        c.audit(),
        Arc::new(ManualClock::new(t0())),
        Arc::new(MemorySigningKeyStore::default()),
        store.clone() as Arc<dyn GrantStore>,
    )
    .await;
    store.fail("revoke_subject");

    let got =
        h.jf.revoke_subject(
            &Actor::Host("deprovisioning-job"),
            &IssuerId::new(ISSUER),
            &SubjectId::new(known()[0].id),
        )
        .await;

    assert!(matches!(got, Err(RevokeError::Store(_))), "{got:?}");
    assert_eq!(store.failed("revoke_subject"), 1);
    assert_eq!(
        c.sink.summary(),
        vec![(AuditPoint::Revoke, Error, Some("grant_store"))]
    );
    assert_clean("an audit record", &format!("{:?}", c.sink.records()));
    let events = c.events();
    assert_no_sentinel(&events);
    let audited: Vec<_> = events
        .iter()
        .filter(|e| e["target"] == "janiform::audit")
        .map(|e| {
            (
                e["level"].as_str(),
                e["point"].as_str(),
                e["outcome"].as_str(),
                e.get("reason").map(String::as_str),
            )
        })
        .collect();
    assert_eq!(audited, [("ERROR", "revoke", "error", Some("grant_store"))]);
    // The event names the act and the actor, as the record would (D86).
    let actor: Vec<_> = events
        .iter()
        .filter(|e| e["target"] == "janiform::audit")
        .map(|e| {
            (
                e.get("act").map(String::as_str),
                e.get("actor_subject").map(String::as_str),
                e.get("actor_issuer").map(String::as_str),
                e.get("actor_host").map(String::as_str),
                e.get("actor_evidence").map(String::as_str),
            )
        })
        .collect();
    assert_eq!(
        actor,
        [(
            Some("revoke_subject"),
            None,
            None,
            Some("deprovisioning-job"),
            Some("asserted")
        )]
    );
}

/// `rotate_signing_key` hands the store's error to the host too, and logs
/// only its `janiform::audit` event, whether the store fails the read or
/// the write: the reason, the act, the actor and `compromised`.
#[tokio::test]
async fn a_failed_rotation_is_logged_without_the_stores_text() {
    for (op, compromised) in [("load", false), ("replace", true)] {
        let c = Capture::new();
        let keys = Arc::new(SentinelKeyStore::default());
        keys.replace(0, common::keys::one_key_ring()).await.unwrap();
        let jf = common::token::handle_on(c.audit(), keys.clone());
        keys.fail(op);

        let got = jf
            .rotate_signing_key(&Actor::Host("key-rotation-job"), compromised)
            .await;

        assert!(matches!(got, Err(SigningKeyError::Store(_))), "{got:?}");
        assert_eq!(keys.failed(op), 1);
        assert_clean("an audit record", &format!("{:?}", c.sink.records()));
        let events = c.events();
        assert_no_sentinel(&events);
        let expected: Event = [
            ("target", "janiform::audit"),
            ("level", "ERROR"),
            ("point", "rotate_signing_key"),
            ("outcome", "error"),
            ("reason", "key_store"),
            ("act", "rotate_signing_key"),
            ("actor_host", "key-rotation-job"),
            ("actor_evidence", "asserted"),
            ("compromised", if compromised { "true" } else { "false" }),
        ]
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .into();
        assert_eq!(events, [expected], "{op}");
    }
}

// The audit sink.

/// The one refused write of a host's own act, at `point`, was logged, and
/// the sentinel reached nothing.
fn assert_lost(c: &Capture, point: &str, store_fails: bool) {
    c.logged("WARN", "audit write failed", "write");
    let lost = c.all.with_message("audit write failed");
    assert_eq!(lost.len(), 1, "{point}, store_fails {store_fails}");
    assert_eq!(lost[0]["point"], point);
}

/// The record of a host's own act that the sink refuses is logged whether
/// the act happened or its store failed. In the second case the host gets
/// the store's error, so the log is the only sign of the lost record.
#[tokio::test]
async fn a_failed_audit_write_of_a_revocation_or_rotation_is_logged_without_the_sinks_text() {
    let actor = Actor::Host("deprovisioning-job");
    for store_fails in [false, true] {
        let c = Capture::failing_at(&[AuditPoint::Revoke]);
        let store = Arc::new(SentinelGrantStore::default());
        let h = host_on(
            &known(),
            c.audit(),
            Arc::new(ManualClock::new(t0())),
            Arc::new(MemorySigningKeyStore::default()),
            store.clone() as Arc<dyn GrantStore>,
        )
        .await;
        if store_fails {
            store.fail("revoke_subject");
        }
        let got =
            h.jf.revoke_subject(
                &actor,
                &IssuerId::new(ISSUER),
                &SubjectId::new(known()[0].id),
            )
            .await;
        match got {
            Err(RevokeError::Store(_)) => assert!(store_fails),
            Err(RevokeError::AuditUnacknowledged(_)) => assert!(!store_fails),
            got => panic!("{got:?}"),
        }
        assert_lost(&c, "Revoke", store_fails);
    }
    for store_fails in [false, true] {
        let c = Capture::failing_at(&[AuditPoint::RotateSigningKey]);
        let keys = Arc::new(SentinelKeyStore::default());
        keys.replace(0, common::keys::one_key_ring()).await.unwrap();
        let jf = common::token::handle_on(c.audit(), keys.clone());
        if store_fails {
            keys.fail("replace");
        }
        match jf.rotate_signing_key(&actor, false).await {
            Err(SigningKeyError::Store(_)) => assert!(store_fails),
            Result::Ok(Rotated {
                audit: Some(Err(_)),
            }) => assert!(!store_fails),
            got => panic!("{got:?}"),
        }
        assert_lost(&c, "RotateSigningKey", store_fails);
    }
}

/// As above, for the acts that need no more than a session store or a key
/// store to fail.
#[tokio::test]
async fn a_failed_audit_write_of_an_end_of_sessions_export_or_import_is_logged_without_the_sinks_text(
) {
    let actor = Actor::Host("deprovisioning-job");
    for store_fails in [false, true] {
        let c = Capture::failing_at(&[AuditPoint::EndSessions]);
        let store = Arc::new(common::Store::default());
        let (issuer, subject) = (IssuerId::new(ISSUER), SubjectId::new("indexer"));
        store
            .save(
                SessionRecord {
                    digest: SessionDigest::of(&SessionId::new("not-a-real-session-id")),
                    subject: subject.clone(),
                    issuer: issuer.clone(),
                    expires_at: t0() + Duration::from_secs(3600),
                    auth_time: None,
                },
                t0(),
            )
            .await
            .unwrap();
        let jf = Janiform::new(
            Config {
                provider: ProviderConfig::new(ISSUER, "app", "https://app.test/callback"),
                session_ttl: Duration::from_secs(3600),
            },
            store.clone(),
            c.audit(),
        )
        .unwrap()
        .with_clock(Arc::new(ManualClock::new(t0())));
        if store_fails {
            store.fail_revokes();
        }
        match jf.end_sessions(&actor, &issuer, &subject).await {
            Err(EndSessionsError::Store { .. }) => assert!(store_fails),
            Err(EndSessionsError::AuditUnacknowledged { ended, .. }) => {
                assert!(!store_fails);
                assert_eq!(ended, 1);
            }
            got => panic!("{got:?}"),
        }
        assert_lost(&c, "EndSessions", store_fails);
    }
    for store_fails in [false, true] {
        let c = Capture::failing_at(&[AuditPoint::Export]);
        let keys = Arc::new(SentinelKeyStore::default());
        let jf = common::token::handle_on(c.audit(), keys.clone());
        if store_fails {
            keys.fail("load");
        }
        match jf.export(&actor, ExportScope::default()).await {
            Err(ExportError::KeyStore(_)) => assert!(store_fails),
            Err(ExportError::AuditUnacknowledged(_)) => assert!(!store_fails),
            got => panic!("{:?}", got.map(|_| ())),
        }
        assert_lost(&c, "Export", store_fails);
    }
    for store_fails in [false, true] {
        let c = Capture::failing_at(&[AuditPoint::Import]);
        let keys = Arc::new(SentinelKeyStore::default());
        let jf = common::token::handle_on(c.audit(), keys.clone());
        let export = jf.export(&actor, ExportScope::default()).await.unwrap();
        if store_fails {
            keys.fail("load");
        }
        match jf.import(&actor, export).await {
            Err(ImportError::KeyStore(_)) => assert!(store_fails),
            Err(ImportError::AuditUnacknowledged { .. }) => assert!(!store_fails),
            got => panic!("{:?}", got.map(|_| ())),
        }
        assert_lost(&c, "Import", store_fails);
    }
}

/// A sign-in whose `Login` record the sink refuses, under `Proceed`,
/// signs in as one whose record was acknowledged.
#[tokio::test]
async fn a_failed_audit_write_at_login_is_logged_without_the_sinks_text() {
    let c = Capture::failing_at(&[Login]);
    let (idp, app) = sign_in_app(&c).await;

    let mut b = signed_in(&idp, &app).await;

    assert_eq!(b.whoami(&app).await, Result::Ok("fake-user".to_string()));
    assert_eq!(
        c.sink.summary(),
        vec![(Login, Ok, None), (Callback, Ok, None)]
    );
    c.logged("WARN", "audit write failed", "write");
    assert_eq!(
        c.all.with_message("audit write failed")[0]["point"],
        "Login"
    );
}

/// A consent answer whose `Authorize` record the sink refuses, under
/// `Proceed`, hands out the code.
#[tokio::test]
async fn a_failed_audit_write_at_the_consent_answer_is_logged_without_the_sinks_text() {
    let c = Capture::failing_at(&[Authorize]);
    let (_, mut s) = flow(&c).await;
    let req = Req::new(WEB, WEB_CB, &verifier(1)).scope("notes:read");

    let from = c.written();
    let to = allow(&s.h, &mut s.b, &req).await;

    assert!(to.starts_with(WEB_CB), "{to}");
    code_of(&to);
    assert_eq!(c.since(from), vec![(Authorize, Ok, None)]);
    assert_clean("the redirect", &to);
    c.logged("WARN", "audit write failed", "write");
    assert_eq!(
        c.all.with_message("audit write failed")[0]["point"],
        "Authorize"
    );
}

/// A client credentials request whose `Token` record the sink refuses,
/// under `Proceed`, is issued its token.
#[tokio::test]
async fn a_failed_audit_write_at_the_token_endpoint_is_logged_without_the_sinks_text() {
    let c = Capture::failing_at(&[Token]);
    let (_, router) = credentials_host(&c).await;

    let a = client_credentials(&router).await;

    assert_eq!(a.status, StatusCode::OK, "{}", a.text());
    assert!(a.json()["access_token"].is_string(), "{}", a.text());
    assert_eq!(c.sink.summary(), vec![(Token, Ok, None)]);
    answer_clean(&a);
    c.logged("WARN", "audit write failed", "write");
    assert_eq!(
        c.all.with_message("audit write failed")[0]["point"],
        "Token"
    );
}

/// The policies `alice` may read under, in a store that fails nothing yet.
fn alice_reads() -> Arc<SentinelPolicyStore> {
    Arc::new(SentinelPolicyStore::new(policies(
        r#"permit(principal, action, resource) when { principal.subject == "alice" };"#,
    )))
}

/// `alice` reading folder `f1` at `jf`, with no facts.
async fn alice_reads_f1(jf: &Janiform) -> Result<Checked, CheckError> {
    jf.check(
        &caller("alice").await,
        &common::policy::read(),
        &folder("f1"),
        &Facts::new(),
    )
    .await
}

/// An Allow whose record the sink refuses is withheld, as
/// `CheckError::AuditUnacknowledged`.
#[tokio::test]
async fn a_failed_audit_write_of_an_allow_is_logged_without_the_sinks_text() {
    let c = Capture::failing_at(&[Check]);
    let jf = janiform_audited(Some(alice_reads() as Arc<dyn PolicyStore>), c.audit());

    let got = alice_reads_f1(&jf).await;

    assert!(
        matches!(
            got,
            Err(CheckError::AuditUnacknowledged {
                decision: Decision::Allow,
                ..
            })
        ),
        "{got:?}"
    );
    assert_eq!(c.sink.summary(), vec![(Check, Ok, None)]);
    c.logged("WARN", "audit write failed", "write");
    let warned = c.all.with_message("audit write failed");
    assert_eq!(
        (warned[0]["point"].as_str(), warned[0]["withheld"].as_str()),
        ("Check", "true")
    );
}

/// A check that ends in an error, here for want of a policy store, whose
/// record the sink refuses, returns that error.
#[tokio::test]
async fn a_failed_audit_write_of_a_failed_check_is_logged_without_the_sinks_text() {
    let c = Capture::failing_at(&[Check]);
    let jf = janiform_audited(None, c.audit());

    let got = alice_reads_f1(&jf).await;

    assert!(matches!(got, Err(CheckError::NotConfigured)), "{got:?}");
    assert_eq!(
        c.sink.summary(),
        vec![(Check, Error, Some("not_configured"))]
    );
    c.logged("WARN", "audit write failed", "write");
    assert_eq!(
        c.all.with_message("audit write failed")[0]["point"],
        "Check"
    );
}

// Signing key store.

/// A client credentials host on `keys`, built while they work.
async fn key_host(c: &Capture, keys: &Arc<SentinelKeyStore>) -> axum::Router {
    router_on(
        &known(),
        c.audit(),
        keys.clone() as Arc<dyn SigningKeyStore>,
        Arc::new(MemoryGrantStore::default()),
    )
    .await
}

/// Issuance that fails at `op` after the request was allowed: 500 with no
/// body, and a second `Token` record, `Error` `key_store`.
async fn issuance_fails(op: &'static str) {
    let c = Capture::new();
    let keys = Arc::new(SentinelKeyStore::default());
    let router = key_host(&c, &keys).await;
    keys.fail(op);

    let a = client_credentials(&router).await;

    assert_eq!(a.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(a.body.is_empty(), "{}", a.text());
    assert_eq!(keys.failed(op), 1);
    assert_eq!(
        c.sink.summary(),
        vec![(Token, Ok, None), (Token, Error, Some("key_store"))]
    );
    answer_clean(&a);
    c.logged("WARN", "signing key store failed", op);
}

#[tokio::test]
async fn a_failed_key_load_at_issuance_is_logged_without_the_stores_text() {
    issuance_fails("load").await;
}

/// The ring is empty until the first issuance writes its first key.
#[tokio::test]
async fn a_failed_key_replace_at_issuance_is_logged_without_the_stores_text() {
    issuance_fails("replace").await;
}

/// A token signed by a key the validators' copy of the ring lacks reloads
/// the copy; a reload that fails refuses the token, as for a key the
/// store does not hold either.
#[tokio::test]
async fn a_failed_key_load_for_the_validators_copy_is_logged_without_the_stores_text() {
    let c = Capture::new();
    let keys = Arc::new(SentinelKeyStore::default());
    let router = key_host(&c, &keys).await;
    // Signed by the first key, written after the copy was loaded.
    let issued = client_credentials(&router).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.text());
    let token = issued.json()["access_token"].as_str().unwrap().to_string();
    keys.fail("load");

    let a = send(
        &router,
        Request::get("/mcp/whoami")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;

    assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{}", a.text());
    assert!(a.body.is_empty(), "{}", a.text());
    assert_eq!(keys.failed("load"), 1);
    answer_clean(&a);
    c.logged("WARN", "signing key store load failed", "load");
}

/// A refresh of the published key set that fails serves the set it has.
#[tokio::test]
async fn a_failed_key_load_for_the_key_set_is_logged_without_the_stores_text() {
    let c = Capture::new();
    let keys = Arc::new(SentinelKeyStore::default());
    let clock = Arc::new(ManualClock::new(t0()));
    let router = router_on_clock(
        &known(),
        keys.clone() as Arc<dyn SigningKeyStore>,
        clock.clone(),
    )
    .await;
    let before = call(&router, "GET", JWKS_PATH).await;
    assert_eq!(before.status, StatusCode::OK, "{}", before.text());
    keys.fail("load");
    // A refresh interval later.
    clock.advance(std::time::Duration::from_secs(60));

    let a = call(&router, "GET", JWKS_PATH).await;

    assert_eq!(a.status, StatusCode::OK, "{}", a.text());
    assert_eq!(a.json(), before.json());
    assert_eq!(keys.failed("load"), 1);
    answer_clean(&a);
    c.logged("WARN", "key set could not be refreshed", "load");
}

// Policy store.

#[tokio::test]
async fn a_failed_policy_read_is_logged_without_the_stores_text() {
    let c = Capture::new();
    let store = alice_reads();
    let jf = janiform_audited(Some(store.clone() as Arc<dyn PolicyStore>), c.audit());
    store.fail("current");

    let got = alice_reads_f1(&jf).await;

    assert!(matches!(got, Err(CheckError::PolicyStore(_))), "{got:?}");
    assert_eq!(store.failed("current"), 1);
    assert_eq!(c.sink.summary(), vec![(Check, Error, Some("policy_store"))]);
    c.logged("WARN", "policy store failed; no decision", "current");
}
