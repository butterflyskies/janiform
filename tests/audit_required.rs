//! Required audit delivery: every login, callback and logout outcome is
//! written to the host's sink, and a failed write goes to the host's
//! failure policy, whose decision holds.
//!
//! The controlled provider drives most cases; one login runs against Dex.

mod common;

use std::time::Duration;

use common::audit::{required, Decide, Sink};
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
