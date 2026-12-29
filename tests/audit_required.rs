//! Required audit delivery: every login, callback and logout outcome is
//! written to the host's sink, and a failed write goes to the host's
//! failure policy, whose decision holds.
//!
//! The controlled provider drives most cases; one login runs against Dex.

mod common;

use std::time::Duration;

use common::audit::{required, Decide, Gate, Sink};
use common::fake_idp::{FakeIdp, APP_SECRET, CLIENT_ID, REDIRECT_URL, SUBJECT};
use common::{app_audited, App, Browser};
use http::{Method, StatusCode};
use janiform::{
    AuditMode, AuditOutcome, AuditPoint, IssuerId, OnFail, ProviderConfig, SubjectId, LOGIN_COOKIE,
    SESSION_COOKIE,
};

use AuditOutcome::{Error, Ok, Rejected};
use AuditPoint::{Callback, Login, Logout};

async fn setup(audit: AuditMode) -> (FakeIdp, App) {
    let idp = FakeIdp::start().await;
    let provider =
        ProviderConfig::new(&idp.issuer, CLIENT_ID, REDIRECT_URL).with_secret(APP_SECRET);
    let app = app_audited(provider, audit).await;
    (idp, app)
}

/// Starts a login and signs in at the provider; the callback path.
async fn to_callback(idp: &FakeIdp, app: &App, b: &mut Browser) -> String {
    let authorize = b.start_login(app).await;
    idp.sign_in(&authorize).await
}

#[tokio::test]
async fn an_acking_sink_gets_one_record_per_audit_point() {
    let sink = Sink::acking();
    let on_fail = Decide::new(OnFail::Proceed);
    let (idp, app) = setup(required(&sink, &on_fail)).await;

    let mut b = Browser::default();
    let callback = to_callback(&idp, &app, &mut b).await;
    let mut replayer = b.clone();
    assert_eq!(b.get(&app, &callback).await.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        replayer.get(&app, &callback).await.status(),
        StatusCode::BAD_REQUEST
    );
    let mut stranger = Browser::default();
    assert_eq!(stranger.logout(&app).await, StatusCode::SEE_OTHER);
    let forged = b
        .send_with(
            &app,
            Method::POST,
            "/auth/logout",
            &[("origin", "https://evil.app.test")],
            &[],
        )
        .await;
    assert_eq!(forged.status(), StatusCode::FORBIDDEN);
    let session = b.cookies[SESSION_COOKIE].clone();
    assert_eq!(b.logout(&app).await, StatusCode::SEE_OTHER);

    assert_eq!(
        sink.summary(),
        vec![
            (Login, Ok, None),
            (Callback, Ok, None),
            (Callback, Rejected, Some("unknown_state")),
            (Logout, Rejected, Some("no_session")),
            (Logout, Rejected, Some("cross_origin")),
            (Logout, Ok, None),
        ]
    );
    let records = sink.records();
    let who = |i: usize| (records[i].subject.clone(), records[i].issuer.clone());
    let alice = (
        Some(SubjectId::new(SUBJECT)),
        Some(IssuerId::new(idp.issuer.clone())),
    );
    assert_eq!(who(0), (None, None), "login knows no caller");
    assert_eq!(who(1), alice);
    assert_eq!(who(2), (None, None));
    assert_eq!(who(5), alice);
    for rec in &records {
        assert!(!format!("{rec:?}").contains(&session), "{rec:?}");
    }
    assert!(on_fail.asked().is_empty());
}

#[tokio::test]
async fn every_record_is_stamped_by_the_host_clock() {
    let sink = Sink::acking();
    let on_fail = Decide::new(OnFail::Proceed);
    let (idp, app) = setup(required(&sink, &on_fail)).await;
    // Off the system time, so a record stamped with it cannot match.
    app.clock.advance(Duration::from_millis(1234));
    let pinned = janiform::Clock::now(app.clock.as_ref());

    let mut b = Browser::default();
    let callback = to_callback(&idp, &app, &mut b).await;
    assert_eq!(b.get(&app, &callback).await.status(), StatusCode::SEE_OTHER);
    assert_eq!(b.logout(&app).await, StatusCode::SEE_OTHER);

    let records = sink.records();
    assert_eq!(records.len(), 3);
    for rec in &records {
        assert_eq!(rec.at, pinned, "{rec:?}");
    }
}

#[tokio::test]
async fn a_login_through_dex_is_delivered() {
    use common::dex::{subject, Dex, USERS};
    let dex = Dex::start().await;
    let sink = Sink::acking();
    let on_fail = Decide::new(OnFail::Proceed);
    let provider = ProviderConfig::new(
        &dex.issuer,
        common::dex::CLIENT_ID,
        common::dex::REDIRECT_URL,
    )
    .with_secret(common::dex::APP_SECRET);
    let app = app_audited(provider, required(&sink, &on_fail)).await;

    let mut b = Browser::default();
    assert_eq!(b.login(&app, &dex, USERS[0]).await, StatusCode::SEE_OTHER);
    assert_eq!(b.whoami(&app).await, Result::Ok(subject(USERS[0])));
    assert_eq!(
        sink.summary(),
        vec![(Login, Ok, None), (Callback, Ok, None)]
    );
    let rec = &sink.records()[1];
    assert_eq!(rec.subject, Some(SubjectId::new(subject(USERS[0]))));
    assert_eq!(rec.issuer, Some(IssuerId::new(dex.issuer.clone())));
}

#[tokio::test]
async fn a_failed_login_write_that_may_proceed_starts_the_login() {
    let sink = Sink::failing_at(&[Login]);
    let on_fail = Decide::new(OnFail::Proceed);
    let (_idp, app) = setup(required(&sink, &on_fail)).await;
    let mut b = Browser::default();
    let resp = b.get(&app, "/auth/login").await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(b.cookies.contains_key(janiform::LOGIN_COOKIE));
    assert_eq!(on_fail.asked(), vec![Login]);
}

#[tokio::test]
async fn a_rejected_login_write_answers_with_the_host_status_and_no_cookie() {
    let sink = Sink::failing_at(&[Login]);
    let on_fail = Decide::new(OnFail::Reject(StatusCode::SERVICE_UNAVAILABLE));
    let (_idp, app) = setup(required(&sink, &on_fail)).await;
    let mut b = Browser::default();
    let resp = b.get(&app, "/auth/login").await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(resp.headers().get(http::header::SET_COOKIE).is_none());
    assert!(b.cookies.is_empty());
    assert_eq!(sink.summary(), vec![(Login, Ok, None)]);
}

/// Whether `resp` clears the cookie `name`.
fn clears(resp: &http::Response<axum::body::Body>, name: &str) -> bool {
    resp.headers()
        .get_all(http::header::SET_COOKIE)
        .iter()
        .any(|v| {
            let v = v.to_str().unwrap();
            v.starts_with(&format!("{name}=;")) && v.contains("Max-Age=0")
        })
}

/// Whether `resp` sets the cookie `name` to a value.
fn sets(resp: &http::Response<axum::body::Body>, name: &str) -> bool {
    resp.headers()
        .get_all(http::header::SET_COOKIE)
        .iter()
        .any(|v| {
            let v = v.to_str().unwrap();
            v.starts_with(&format!("{name}=")) && !v.contains("Max-Age=0")
        })
}

#[tokio::test]
async fn a_session_save_failure_after_an_acked_write_adds_a_second_record() {
    let sink = Sink::acking();
    let on_fail = Decide::new(OnFail::Proceed);
    let (idp, app) = setup(required(&sink, &on_fail)).await;
    app.store.fail_saves();

    let mut b = Browser::default();
    let callback = to_callback(&idp, &app, &mut b).await;
    let resp = b.get(&app, &callback).await;
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!sets(&resp, SESSION_COOKIE));
    assert_eq!(
        sink.summary(),
        vec![
            (Login, Ok, None),
            (Callback, Ok, None),
            (Callback, Error, Some("session_store")),
        ]
    );
    let records = sink.records();
    assert_eq!(records[2].subject, Some(SubjectId::new(SUBJECT)));
    assert_eq!(records[2].issuer, Some(IssuerId::new(idp.issuer.clone())));
}

#[tokio::test]
async fn a_failed_callback_write_that_may_proceed_completes_the_login() {
    let sink = Sink::failing();
    let on_fail = Decide::new(OnFail::Proceed);
    let (idp, app) = setup(required(&sink, &on_fail)).await;

    let mut b = Browser::default();
    let callback = to_callback(&idp, &app, &mut b).await;
    let resp = b.get(&app, &callback).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(sets(&resp, SESSION_COOKIE));
    assert_eq!(b.whoami(&app).await, Result::Ok(SUBJECT.to_string()));
    assert_eq!(app.store.saves(), 1);
    assert_eq!(on_fail.asked(), vec![Login, Callback]);
}

#[tokio::test]
async fn a_rejected_callback_write_saves_no_session_and_sets_no_cookie() {
    let sink = Sink::failing_at(&[Callback]);
    let on_fail = Decide::new(OnFail::Reject(StatusCode::SERVICE_UNAVAILABLE));
    let (idp, app) = setup(required(&sink, &on_fail)).await;

    let mut b = Browser::default();
    let callback = to_callback(&idp, &app, &mut b).await;
    let resp = b.get(&app, &callback).await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!sets(&resp, SESSION_COOKIE));
    assert!(clears(&resp, LOGIN_COOKIE));
    assert_eq!(app.store.saves(), 0);
    assert!(b.cookies.is_empty());
    assert_eq!(b.whoami(&app).await, Err(StatusCode::UNAUTHORIZED));
    assert_eq!(
        sink.summary(),
        vec![(Login, Ok, None), (Callback, Ok, None)]
    );
}

#[tokio::test]
async fn a_failed_write_never_turns_a_refused_callback_into_a_login() {
    // Rejected: the host's status, and the login cookie is spent.
    let sink = Sink::failing_at(&[Callback]);
    let on_fail = Decide::new(OnFail::Reject(StatusCode::SERVICE_UNAVAILABLE));
    let (idp, app) = setup(required(&sink, &on_fail)).await;
    let mut b = Browser::default();
    let callback = to_callback(&idp, &app, &mut b).await;
    let state = callback.split("state=").nth(1).unwrap().to_string();
    let denied = format!("/auth/callback?error=access_denied&state={state}");
    let resp = b.get(&app, &denied).await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(clears(&resp, LOGIN_COOKIE));
    assert!(!sets(&resp, SESSION_COOKIE));
    assert_eq!(
        sink.summary(),
        vec![
            (Login, Ok, None),
            (Callback, Rejected, Some("provider_error"))
        ]
    );

    // Proceed: janiform's own refusal stands.
    let sink = Sink::failing_at(&[Callback]);
    let on_fail = Decide::new(OnFail::Proceed);
    let (idp, app) = setup(required(&sink, &on_fail)).await;
    let mut b = Browser::default();
    let callback = to_callback(&idp, &app, &mut b).await;
    let mut replayer = b.clone();
    assert_eq!(b.get(&app, &callback).await.status(), StatusCode::SEE_OTHER);
    let replay = replayer.get(&app, &callback).await;
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    assert!(clears(&replay, LOGIN_COOKIE));
    assert!(!sets(&replay, SESSION_COOKIE));
    assert_eq!(app.store.saves(), 1);
}

#[tokio::test]
async fn logout_revokes_before_its_write_and_a_reject_still_clears_the_cookie() {
    let gate = std::sync::Arc::new(Gate::default());
    let sink = Sink::gated_failing_at(Logout, gate.clone());
    let on_fail = Decide::new(OnFail::Reject(StatusCode::SERVICE_UNAVAILABLE));
    let (idp, app) = setup(required(&sink, &on_fail)).await;
    let mut b = Browser::default();
    let callback = to_callback(&idp, &app, &mut b).await;
    assert_eq!(b.get(&app, &callback).await.status(), StatusCode::SEE_OTHER);
    let mut stolen = b.clone();

    let req = http::Request::post("/auth/logout")
        .header(
            http::header::COOKIE,
            format!("{SESSION_COOKIE}={}", b.cookies[SESSION_COOKIE]),
        )
        .body(axum::body::Body::empty())
        .unwrap();
    let logout = tokio::spawn(tower::ServiceExt::oneshot(app.router.clone(), req));
    gate.entered().await;
    // The write is still held open, and the session is already gone.
    assert_eq!(stolen.whoami(&app).await, Err(StatusCode::UNAUTHORIZED));
    assert!(!logout.is_finished());
    gate.release();
    let resp = logout.await.unwrap().unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(clears(&resp, SESSION_COOKIE));
    assert_eq!(on_fail.asked(), vec![Logout]);
    assert_eq!(sink.summary().last(), Some(&(Logout, Ok, None)));
}

#[tokio::test]
async fn a_failed_logout_write_that_may_proceed_logs_out() {
    let sink = Sink::failing_at(&[Logout]);
    let on_fail = Decide::new(OnFail::Proceed);
    let (idp, app) = setup(required(&sink, &on_fail)).await;
    let mut b = Browser::default();
    let callback = to_callback(&idp, &app, &mut b).await;
    b.get(&app, &callback).await;
    let resp = b.send(&app, Method::POST, "/auth/logout").await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(clears(&resp, SESSION_COOKIE));
    assert_eq!(b.whoami(&app).await, Err(StatusCode::UNAUTHORIZED));
}

/// Another application's cookie that is not ASCII must not make a logout
/// answer as if it worked and leave the session alive.
#[tokio::test]
async fn a_logout_beside_a_cookie_that_is_not_ascii_ends_the_session() {
    let sink = Sink::acking();
    let on_fail = Decide::new(OnFail::Proceed);
    let (idp, app) = setup(required(&sink, &on_fail)).await;
    let mut b = Browser::default();
    let callback = to_callback(&idp, &app, &mut b).await;
    b.get(&app, &callback).await;
    assert_eq!(
        b.whoami(&app).await.as_deref(),
        std::result::Result::Ok(SUBJECT)
    );

    let cookies = format!(
        "city=Zürich; {SESSION_COOKIE}={}",
        b.cookies[SESSION_COOKIE]
    );
    let req = http::Request::post("/auth/logout")
        .header(http::header::COOKIE, cookies.as_bytes())
        .body(axum::body::Body::empty())
        .unwrap();
    let resp = tower::ServiceExt::oneshot(app.router.clone(), req)
        .await
        .unwrap();
    assert!(clears(&resp, SESSION_COOKIE));
    assert_eq!(b.whoami(&app).await, Err(StatusCode::UNAUTHORIZED));
    assert_eq!(sink.summary().last(), Some(&(Logout, Ok, None)));
}

/// A signed-in browser on an app whose logout writes fail and are rejected
/// with 503.
async fn signed_in_with_rejected_logout_writes() -> (FakeIdp, App, Browser, std::sync::Arc<Sink>) {
    let sink = Sink::failing_at(&[Logout]);
    let on_fail = Decide::new(OnFail::Reject(StatusCode::SERVICE_UNAVAILABLE));
    let (idp, app) = setup(required(&sink, &on_fail)).await;
    let mut b = Browser::default();
    let callback = to_callback(&idp, &app, &mut b).await;
    assert_eq!(b.get(&app, &callback).await.status(), StatusCode::SEE_OTHER);
    (idp, app, b, sink)
}

#[tokio::test]
async fn a_rejected_write_on_a_foreign_origin_logout_changes_nothing() {
    let (_idp, app, mut b, sink) = signed_in_with_rejected_logout_writes().await;
    let session = b.cookies[SESSION_COOKIE].clone();
    let forged = b
        .send_with(
            &app,
            Method::POST,
            "/auth/logout",
            &[("origin", "https://evil.app.test")],
            &[],
        )
        .await;
    assert_eq!(forged.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(forged.headers().get(http::header::SET_COOKIE).is_none());
    assert_eq!(b.cookies[SESSION_COOKIE], session);
    assert_eq!(b.whoami(&app).await, Result::Ok(SUBJECT.to_string()));
    assert_eq!(
        sink.summary().last(),
        Some(&(Logout, Rejected, Some("cross_origin")))
    );
}

#[tokio::test]
async fn a_rejected_write_on_a_logout_without_the_session_cookie_changes_nothing() {
    // A forged cross-site POST arrives without the SameSite=Lax cookie.
    let (_idp, app, mut b, sink) = signed_in_with_rejected_logout_writes().await;
    let session = b.cookies[SESSION_COOKIE].clone();
    let forged = b
        .send_with(&app, Method::POST, "/auth/logout", &[], &[SESSION_COOKIE])
        .await;
    assert_eq!(forged.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(forged.headers().get(http::header::SET_COOKIE).is_none());
    assert_eq!(b.cookies[SESSION_COOKIE], session);
    assert_eq!(b.whoami(&app).await, Result::Ok(SUBJECT.to_string()));
    assert_eq!(
        sink.summary().last(),
        Some(&(Logout, Rejected, Some("no_session")))
    );
}

#[tokio::test]
async fn a_rejected_write_after_a_token_exchange_failure_clears_the_login_cookie() {
    let idp = FakeIdp::start().await;
    let provider = ProviderConfig::new(&idp.issuer, CLIENT_ID, REDIRECT_URL)
        .with_secret(APP_SECRET)
        .with_timeouts(Duration::from_secs(1), Duration::from_millis(300));
    let sink = Sink::failing_at(&[Callback]);
    let on_fail = Decide::new(OnFail::Reject(StatusCode::SERVICE_UNAVAILABLE));
    let app = app_audited(provider, required(&sink, &on_fail)).await;
    idp.set_mode(common::fake_idp::Mode::Hang);

    let mut b = Browser::default();
    let callback = to_callback(&idp, &app, &mut b).await;
    let resp = b.get(&app, &callback).await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(clears(&resp, LOGIN_COOKIE));
    assert!(!sets(&resp, SESSION_COOKIE));
    assert_eq!(
        sink.summary(),
        vec![(Login, Ok, None), (Callback, Error, Some("token_exchange"))]
    );
}

#[tokio::test]
async fn a_rejected_write_after_a_session_save_failure_clears_the_login_cookie() {
    // The ok write fails and may proceed; the save fails; the write of
    // that error fails too, and the host rejects it.
    let sink = Sink::failing_at(&[Callback]);
    let on_fail = Decide::in_order(&[
        OnFail::Proceed,
        OnFail::Reject(StatusCode::SERVICE_UNAVAILABLE),
    ]);
    let (idp, app) = setup(required(&sink, &on_fail)).await;
    app.store.fail_saves();

    let mut b = Browser::default();
    let callback = to_callback(&idp, &app, &mut b).await;
    let resp = b.get(&app, &callback).await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(clears(&resp, LOGIN_COOKIE));
    assert!(!sets(&resp, SESSION_COOKIE));
    assert_eq!(
        sink.summary(),
        vec![
            (Login, Ok, None),
            (Callback, Ok, None),
            (Callback, Error, Some("session_store")),
        ]
    );
    assert_eq!(on_fail.asked(), vec![Callback, Callback]);
}
