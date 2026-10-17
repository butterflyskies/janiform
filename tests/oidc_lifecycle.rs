//! The OIDC lifecycle against a real provider (Dex): login, invalid
//! callbacks, caller isolation, expiry and re-login, logout.

mod common;

use common::dex::{Dex, USERS};
use common::{app, location, Browser, SESSION_TTL};
use http::StatusCode;
use janiform::{LOGIN_COOKIE, LOGIN_TTL, SESSION_COOKIE};

const ALICE: &str = USERS[0];
const BOB: &str = USERS[1];

fn query_param(url: &str, name: &str) -> Option<String> {
    let query = url.split_once('?')?.1;
    query.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (k == name).then(|| v.to_string())
    })
}

fn with_param(url: &str, name: &str, value: &str) -> String {
    let (path, query) = url.split_once('?').unwrap();
    let query: Vec<String> = query
        .split('&')
        .map(|kv| match kv.split_once('=') {
            Some((k, _)) if k == name => format!("{k}={value}"),
            _ => kv.to_string(),
        })
        .collect();
    format!("{path}?{}", query.join("&"))
}

#[tokio::test]
async fn login_gives_the_handler_a_verified_principal() {
    let dex = Dex::start().await;
    let app = app(&dex).await;
    let mut browser = Browser::default();

    assert_eq!(
        browser.whoami(&app).await,
        Err(StatusCode::UNAUTHORIZED),
        "no session before login"
    );
    assert_eq!(
        browser.login(&app, &dex, ALICE).await,
        StatusCode::SEE_OTHER
    );
    assert!(browser.cookies.contains_key(SESSION_COOKIE));
    assert!(
        !browser.cookies.contains_key(LOGIN_COOKIE),
        "the login cookie is spent"
    );
    let subject = browser.whoami(&app).await.expect("signed in");
    assert!(!subject.is_empty());
}

#[tokio::test]
async fn login_redirect_uses_pkce_s256_and_binds_state_to_the_browser() {
    let dex = Dex::start().await;
    let app = app(&dex).await;
    let mut browser = Browser::default();
    let authorize = browser.start_login(&app).await;

    assert!(authorize.starts_with(&dex.issuer));
    assert_eq!(
        query_param(&authorize, "code_challenge_method").as_deref(),
        Some("S256")
    );
    let challenge = query_param(&authorize, "code_challenge").expect("PKCE challenge");
    assert_eq!(challenge.len(), 43, "base64url SHA-256");
    assert!(query_param(&authorize, "nonce").is_some());
    let state = query_param(&authorize, "state").expect("state");
    assert_eq!(browser.cookies.get(LOGIN_COOKIE), Some(&state));
}

#[tokio::test]
async fn a_callback_is_single_use() {
    let dex = Dex::start().await;
    let app = app(&dex).await;
    let mut browser = Browser::default();
    let authorize = browser.start_login(&app).await;
    let callback = dex.sign_in(&authorize, ALICE).await;
    // Someone who captured both the callback URL and the login cookie.
    let mut replayer = browser.clone();

    assert_eq!(
        browser.get(&app, &callback).await.status(),
        StatusCode::SEE_OTHER
    );
    let replay = replayer.get(&app, &callback).await;
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    assert!(!replayer.cookies.contains_key(SESSION_COOKIE));
}

#[tokio::test]
async fn a_callback_from_another_browsers_login_is_rejected() {
    // Login CSRF: the attacker signs in as themselves and sends the victim the
    // callback URL, hoping the victim ends up signed in as the attacker.
    let dex = Dex::start().await;
    let app = app(&dex).await;
    let mut attacker = Browser::default();
    let authorize = attacker.start_login(&app).await;
    let callback = dex.sign_in(&authorize, BOB).await;

    let mut victim = Browser::default();
    assert_eq!(
        victim.get(&app, &callback).await.status(),
        StatusCode::BAD_REQUEST
    );
    let _ = victim.start_login(&app).await; // a login of the victim's own
    assert_eq!(
        victim.get(&app, &callback).await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(victim.whoami(&app).await, Err(StatusCode::UNAUTHORIZED));
}

#[tokio::test]
async fn a_tampered_state_is_rejected() {
    let dex = Dex::start().await;
    let app = app(&dex).await;
    let mut browser = Browser::default();
    let authorize = browser.start_login(&app).await;
    let callback = dex.sign_in(&authorize, ALICE).await;
    let tampered = with_param(&callback, "state", "not-the-state");
    assert_eq!(
        browser.get(&app, &tampered).await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(browser.whoami(&app).await, Err(StatusCode::UNAUTHORIZED));
}

#[tokio::test]
async fn an_injected_code_fails_pkce() {
    // The attacker gets a code for their own login and splices it into the
    // victim's callback, keeping the victim's valid state. The code was issued
    // for the attacker's PKCE challenge, so it cannot be redeemed with the
    // victim's verifier.
    let dex = Dex::start().await;
    let app = app(&dex).await;
    let mut attacker = Browser::default();
    let attacker_cb = dex.sign_in(&attacker.start_login(&app).await, BOB).await;
    let attacker_code = query_param(&attacker_cb, "code").unwrap();

    let mut victim = Browser::default();
    let victim_cb = dex.sign_in(&victim.start_login(&app).await, ALICE).await;
    let spliced = with_param(&victim_cb, "code", &attacker_code);
    assert_eq!(
        victim.get(&app, &spliced).await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(victim.whoami(&app).await, Err(StatusCode::UNAUTHORIZED));
}

#[tokio::test]
async fn a_provider_error_consumes_the_login() {
    let dex = Dex::start().await;
    let app = app(&dex).await;
    let mut browser = Browser::default();
    let authorize = browser.start_login(&app).await;
    let state = query_param(&authorize, "state").unwrap();
    let denied = format!("/auth/callback?error=access_denied&state={state}");
    assert_eq!(
        browser.get(&app, &denied).await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(browser.whoami(&app).await, Err(StatusCode::UNAUTHORIZED));
}

#[tokio::test]
async fn a_login_left_too_long_expires() {
    let dex = Dex::start().await;
    let app = app(&dex).await;
    let mut browser = Browser::default();
    let authorize = browser.start_login(&app).await;
    let callback = dex.sign_in(&authorize, ALICE).await;
    app.clock.advance(LOGIN_TTL);
    assert_eq!(
        browser.get(&app, &callback).await.status(),
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn two_callers_each_see_only_themselves() {
    let dex = Dex::start().await;
    let app = app(&dex).await;
    let (mut a, mut b) = (Browser::default(), Browser::default());
    assert_eq!(a.login(&app, &dex, ALICE).await, StatusCode::SEE_OTHER);
    assert_eq!(b.login(&app, &dex, BOB).await, StatusCode::SEE_OTHER);
    let (alice, bob) = (a.whoami(&app).await.unwrap(), b.whoami(&app).await.unwrap());
    assert_ne!(alice, bob);
    // Interleaved requests keep their identities.
    assert_eq!(a.whoami(&app).await.unwrap(), alice);
    assert_eq!(b.whoami(&app).await.unwrap(), bob);
    assert_ne!(a.cookies[SESSION_COOKIE], b.cookies[SESSION_COOKIE]);
}

#[tokio::test]
async fn a_session_expires_and_the_user_signs_in_again() {
    let dex = Dex::start().await;
    let app = app(&dex).await;
    let mut browser = Browser::default();
    assert_eq!(
        browser.login(&app, &dex, ALICE).await,
        StatusCode::SEE_OTHER
    );
    let subject = browser.whoami(&app).await.unwrap();
    let first = browser.cookies[SESSION_COOKIE].clone();

    app.clock.advance(SESSION_TTL);
    assert_eq!(browser.whoami(&app).await, Err(StatusCode::UNAUTHORIZED));

    assert_eq!(
        browser.login(&app, &dex, ALICE).await,
        StatusCode::SEE_OTHER
    );
    assert_eq!(browser.whoami(&app).await.unwrap(), subject);
    assert_ne!(browser.cookies[SESSION_COOKIE], first, "a new session");
}

#[tokio::test]
async fn logout_invalidates_the_session() {
    let dex = Dex::start().await;
    let app = app(&dex).await;
    let mut browser = Browser::default();
    assert_eq!(
        browser.login(&app, &dex, ALICE).await,
        StatusCode::SEE_OTHER
    );
    let stolen = browser.clone(); // a copy of the cookie taken before logout

    let resp = browser.send(&app, http::Method::POST, "/auth/logout").await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&resp), "/");
    assert!(!browser.cookies.contains_key(SESSION_COOKIE));
    assert_eq!(browser.whoami(&app).await, Err(StatusCode::UNAUTHORIZED));
    // The server forgot the session; the old cookie is worthless.
    assert_eq!(
        stolen.clone().whoami(&app).await,
        Err(StatusCode::UNAUTHORIZED)
    );
}

#[tokio::test]
async fn logout_is_post_only() {
    let dex = Dex::start().await;
    let app = app(&dex).await;
    let mut browser = Browser::default();
    assert_eq!(
        browser.login(&app, &dex, ALICE).await,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        browser.get(&app, "/auth/logout").await.status(),
        StatusCode::METHOD_NOT_ALLOWED
    );
    assert!(browser.whoami(&app).await.is_ok());
}
