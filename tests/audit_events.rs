//! Janiform's audit events reach a `tracing` subscriber the host installs,
//! one structured event per login, callback and logout, with the reason when
//! a callback is refused.

mod common;

use common::dex::{subject, Dex, USERS};
use common::trace::{ev, install, Collect};
use common::{app, Browser};
use http::StatusCode;

#[tokio::test]
async fn login_callback_and_logout_are_audited() {
    let collect = Collect::default();
    let _guard = install(&collect);

    let dex = Dex::start().await;
    let app = app(&dex).await;
    let mut browser = Browser::default();
    let authorize = browser.start_login(&app).await;
    let callback = dex.sign_in(&authorize, USERS[0]).await;
    let mut replayer = browser.clone();
    assert_eq!(
        browser.get(&app, &callback).await.status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(browser.whoami(&app).await, Ok(subject(USERS[0])));
    assert_eq!(
        replayer.get(&app, &callback).await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(browser.logout(&app).await, StatusCode::SEE_OTHER);

    assert_eq!(
        collect.summary(),
        vec![
            ev("login", "ok", None),
            ev("callback", "ok", None),
            ev("callback", "rejected", Some("unknown_state")),
            ev("logout", "ok", None),
        ]
    );
    // The successful callback and the logout say who.
    let events = collect.0.lock().unwrap().clone();
    assert_eq!(events[1]["subject"], subject(USERS[0]));
    assert_eq!(events[1]["issuer"], dex.issuer);
    assert_eq!(events[3]["subject"], subject(USERS[0]));
}

#[tokio::test]
async fn each_refused_callback_names_its_reason() {
    let collect = Collect::default();
    let _guard = install(&collect);
    let dex = Dex::start().await;
    let app = app(&dex).await;

    // No state at all.
    let mut b = Browser::default();
    b.get(&app, "/auth/callback?code=x").await;
    // State that is not this browser's.
    let mut b = Browser::default();
    let cb = dex
        .sign_in(&b.clone().start_login(&app).await, USERS[0])
        .await;
    b.get(&app, &cb).await;
    // The provider refused.
    let mut b = Browser::default();
    let authorize = b.start_login(&app).await;
    let state = authorize
        .split("state=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap();
    b.get(
        &app,
        &format!("/auth/callback?error=access_denied&state={state}"),
    )
    .await;
    // A code issued for another login's PKCE challenge.
    let mut other = Browser::default();
    let other_cb = dex.sign_in(&other.start_login(&app).await, USERS[1]).await;
    let other_code = other_cb
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap();
    let mut b = Browser::default();
    let cb = dex.sign_in(&b.start_login(&app).await, USERS[0]).await;
    let code = cb.split("code=").nth(1).unwrap().split('&').next().unwrap();
    b.get(&app, &cb.replace(code, other_code)).await;
    // A login left past its lifetime.
    let mut b = Browser::default();
    let cb = dex.sign_in(&b.start_login(&app).await, USERS[0]).await;
    app.clock.advance(janiform::LOGIN_TTL);
    b.get(&app, &cb).await;

    let rejected: Vec<_> = collect
        .summary()
        .into_iter()
        .filter(|(p, o, _)| p == "callback" && o == "rejected")
        .map(|(_, _, r)| r.unwrap())
        .collect();
    assert_eq!(
        rejected,
        [
            "missing_state",
            "state_mismatch",
            "provider_error",
            "code_rejected",
            "login_expired"
        ]
    );
}

/// The reasons a real provider gives no occasion for: a callback with no
/// code, a token answer with no ID token, and an ID token that is refused.
#[tokio::test]
async fn a_callback_refused_for_what_the_provider_sent_names_its_reason() {
    use common::fake_idp::{FakeIdp, Mode, APP_SECRET, CLIENT_ID, REDIRECT_URL};

    let collect = Collect::default();
    let _guard = install(&collect);
    let idp = FakeIdp::start().await;
    let provider =
        janiform::ProviderConfig::new(&idp.issuer, CLIENT_ID, REDIRECT_URL).with_secret(APP_SECRET);
    let app = common::app_with(provider).await;

    let mut b = Browser::default();
    let cb = idp.sign_in(&b.start_login(&app).await).await;
    let (_, state) = cb.split_once("state=").unwrap();
    b.get(&app, &format!("/auth/callback?state={state}")).await;

    idp.set_mode(Mode::WrongNonce);
    let mut b = Browser::default();
    let cb = idp.sign_in(&b.start_login(&app).await).await;
    b.get(&app, &cb).await;

    let answer = r#"{"access_token":"fake-access-token","token_type":"Bearer"}"#;
    idp.answer_token_with(StatusCode::OK, "application/json", answer.to_string());
    let mut b = Browser::default();
    let cb = idp.sign_in(&b.start_login(&app).await).await;
    b.get(&app, &cb).await;

    let started = ev("login", "ok", None);
    assert_eq!(
        collect.summary(),
        vec![
            started.clone(),
            ev("callback", "rejected", Some("missing_code")),
            started.clone(),
            ev("callback", "rejected", Some("id_token_invalid")),
            started,
            ev("callback", "rejected", Some("no_id_token")),
        ]
    );
}

#[tokio::test]
async fn required_audit_keeps_the_tracing_events() {
    use common::audit::{required, Decide, Sink};
    use janiform::{OnFail, ProviderConfig};

    let collect = Collect::default();
    let _guard = install(&collect);
    let dex = Dex::start().await;
    let sink = Sink::acking();
    let on_fail = Decide::new(OnFail::Proceed);
    let provider = ProviderConfig::new(
        &dex.issuer,
        common::dex::CLIENT_ID,
        common::dex::REDIRECT_URL,
    )
    .with_secret(common::dex::APP_SECRET);
    let app = common::app_audited(provider, required(&sink, &on_fail)).await;

    let mut browser = Browser::default();
    let callback = dex
        .sign_in(&browser.start_login(&app).await, USERS[0])
        .await;
    let mut replayer = browser.clone();
    assert_eq!(
        browser.get(&app, &callback).await.status(),
        StatusCode::SEE_OTHER
    );
    replayer.get(&app, &callback).await;
    assert_eq!(browser.logout(&app).await, StatusCode::SEE_OTHER);

    assert_eq!(
        collect.summary(),
        vec![
            ev("login", "ok", None),
            ev("callback", "ok", None),
            ev("callback", "rejected", Some("unknown_state")),
            ev("logout", "ok", None),
        ]
    );
    assert_eq!(sink.records().len(), 4);
}
