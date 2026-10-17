//! ID tokens a real provider will not produce, from a controlled provider:
//! each must be refused at the callback, while the same provider's correct
//! token signs the user in.

mod common;

use common::fake_idp::{FakeIdp, Mode, APP_SECRET, CLIENT_ID, REDIRECT_URL, SUBJECT};
use common::{app_with, App, Browser};
use http::StatusCode;
use janiform::ProviderConfig;

async fn setup() -> (FakeIdp, App) {
    let idp = FakeIdp::start().await;
    let app =
        app_with(ProviderConfig::new(&idp.issuer, CLIENT_ID, REDIRECT_URL).with_secret(APP_SECRET))
            .await;
    (idp, app)
}

/// One login through the controlled provider; the callback's status.
async fn login(idp: &FakeIdp, app: &App, browser: &mut Browser) -> StatusCode {
    let authorize = browser.start_login(app).await;
    let callback = idp.sign_in(&authorize).await;
    browser.get(app, &callback).await.status()
}

#[tokio::test]
async fn control_a_correct_token_signs_in() {
    let (idp, app) = setup().await;
    let mut b = Browser::default();
    assert_eq!(login(&idp, &app, &mut b).await, StatusCode::SEE_OTHER);
    assert_eq!(b.whoami(&app).await, Ok(SUBJECT.to_string()));
}

#[tokio::test]
async fn a_token_from_another_issuer_is_refused() {
    let (idp, app) = setup().await;
    idp.set_mode(Mode::WrongIssuer);
    let mut b = Browser::default();
    assert_eq!(login(&idp, &app, &mut b).await, StatusCode::BAD_REQUEST);
    assert_eq!(b.whoami(&app).await, Err(StatusCode::UNAUTHORIZED));
}

#[tokio::test]
async fn a_token_signed_with_an_unpublished_key_is_refused() {
    let (idp, app) = setup().await;
    idp.set_mode(Mode::ForeignKey);
    let mut b = Browser::default();
    assert_eq!(login(&idp, &app, &mut b).await, StatusCode::BAD_REQUEST);
    assert_eq!(b.whoami(&app).await, Err(StatusCode::UNAUTHORIZED));
}

#[tokio::test]
async fn a_symmetric_token_is_refused_even_when_advertised() {
    // The provider advertises HS256 and signs with the client secret. A
    // token anyone holding that secret could mint is not proof of the
    // provider's identity, so only asymmetric signatures are accepted.
    let (idp, app) = setup().await;
    idp.set_mode(Mode::SymmetricHs256);
    let mut b = Browser::default();
    assert_eq!(login(&idp, &app, &mut b).await, StatusCode::BAD_REQUEST);
    assert_eq!(b.whoami(&app).await, Err(StatusCode::UNAUTHORIZED));
}

#[tokio::test]
async fn a_hung_token_endpoint_times_out() {
    use std::time::Duration;
    let idp = FakeIdp::start().await;
    let app = app_with(
        ProviderConfig::new(&idp.issuer, CLIENT_ID, REDIRECT_URL)
            .with_secret(APP_SECRET)
            .with_timeouts(Duration::from_secs(1), Duration::from_millis(300)),
    )
    .await;
    idp.set_mode(Mode::Hang);
    let mut b = Browser::default();
    let status = tokio::time::timeout(Duration::from_secs(5), login(&idp, &app, &mut b))
        .await
        .expect("the callback hung with the provider");
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(b.whoami(&app).await, Err(StatusCode::UNAUTHORIZED));
}
