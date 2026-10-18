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
    AuditMode, AuditOutcome, AuditPoint, IssuerId, OnFail, ProviderConfig, SubjectId,
    SESSION_COOKIE,
};

use AuditOutcome::{Ok, Rejected};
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
