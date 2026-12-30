//! ID tokens a real provider will not produce, from a controlled provider:
//! each must be refused at the callback, while the same provider's correct
//! token signs the user in.
//!
//! Expiry mutant: move the full verifier's time back one second. The
//! at-expiry case must fail by signing in instead of refusing the token.

mod common;

use common::fake_idp::{FakeIdp, Mode, APP_SECRET, CLIENT_ID, REDIRECT_URL, SUBJECT};
use common::{app_with, App, Browser};
use http::StatusCode;
use janiform::{
    AuditMode, Config, Janiform, MemorySessionStore, OidcError, ProtectedResource, ProviderConfig,
};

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

/// The discovery document must name the configured issuer exactly (OpenID
/// Connect Discovery 1.0, section 4.3). Each spelling here reaches the same
/// provider, whose document names `idp.issuer`, and is refused for sign-in
/// and for a resource server alike.
#[tokio::test]
async fn a_provider_that_names_another_issuer_is_refused() {
    let idp = FakeIdp::start().await;
    let host = |issuer: &str| {
        Janiform::new(
            Config {
                provider: ProviderConfig::new(issuer, CLIENT_ID, REDIRECT_URL),
                session_ttl: common::SESSION_TTL,
            },
            std::sync::Arc::new(MemorySessionStore::default()),
            AuditMode::DiagnosticOnly,
        )
        .unwrap()
    };
    let resource = ProtectedResource::new("https://app.test/mcp");
    let good = host(&idp.issuer);
    assert!(good.routes().await.is_ok());
    assert!(good.resource_server(&resource).await.is_ok());
    for other in [
        format!("{}/", idp.issuer),
        idp.issuer.replace("127.0.0.1", "127.1"),
    ] {
        let jf = host(&other);
        for err in [
            jf.routes().await.err(),
            jf.resource_server(&resource).await.err(),
        ] {
            // `openidconnect`'s text for the comparison, so a failed
            // connection does not pass for it.
            assert!(
                matches!(&err, Some(OidcError::Discovery(why)) if why.contains("unexpected issuer")),
                "{other}: {err:?}"
            );
        }
    }
}

/// A provider that lists its PKCE methods without S256 gives no routes:
/// janiform never falls back to `plain` (ADR-0002).
#[tokio::test]
async fn a_provider_without_pkce_s256_gives_no_routes() {
    let idp = FakeIdp::start().await;
    let jf = Janiform::new(
        Config {
            provider: ProviderConfig::new(&idp.issuer, CLIENT_ID, REDIRECT_URL),
            session_ttl: common::SESSION_TTL,
        },
        std::sync::Arc::new(MemorySessionStore::default()),
        AuditMode::DiagnosticOnly,
    )
    .unwrap();
    idp.set_pkce_methods(&["plain"]);
    let err = jf.routes().await.err();
    assert!(
        matches!(err, Some(OidcError::PkceS256Unsupported)),
        "{err:?}"
    );
    // The refusal is not kept, and S256 beside `plain` is enough.
    idp.set_pkce_methods(&["plain", "S256"]);
    assert!(jf.routes().await.is_ok());
}

/// A redirect from the provider is never followed, though its target would
/// answer as the endpoint did: one from the token endpoint could take the
/// code and the client's secret elsewhere, and one from discovery or the key
/// set could put another's keys in the provider's place.
#[tokio::test]
async fn a_redirect_from_the_provider_is_never_followed() {
    for path in ["/.well-known/openid-configuration", "/jwks"] {
        let idp = FakeIdp::start().await;
        idp.move_away(path);
        let jf = Janiform::new(
            Config {
                provider: ProviderConfig::new(&idp.issuer, CLIENT_ID, REDIRECT_URL),
                session_ttl: common::SESSION_TTL,
            },
            std::sync::Arc::new(MemorySessionStore::default()),
            AuditMode::DiagnosticOnly,
        )
        .unwrap();
        let err = jf.routes().await.err();
        assert!(
            matches!(&err, Some(OidcError::Discovery(why)) if why.contains("status code 307")),
            "{path}: {err:?}"
        );
        assert_eq!((idp.redirected(), idp.followed()), (1, 0), "{path}");
    }

    // The key set again, now read for an unknown key id.
    let (idp, app) = setup().await;
    idp.rotate();
    idp.move_away("/jwks");
    let mut b = Browser::default();
    assert_eq!(login(&idp, &app, &mut b).await, StatusCode::BAD_REQUEST);
    assert_eq!((idp.redirected(), idp.followed()), (1, 0));

    let (idp, app) = setup().await;
    idp.move_away("/token");
    let mut b = Browser::default();
    assert_eq!(login(&idp, &app, &mut b).await, StatusCode::BAD_GATEWAY);
    assert_eq!((idp.redirected(), idp.followed()), (1, 0));
    assert_eq!(b.whoami(&app).await, Err(StatusCode::UNAUTHORIZED));
}

#[tokio::test]
async fn id_token_expiry_is_enforced_on_the_host_clock() {
    use janiform::{LOGIN_COOKIE, LOGIN_TTL, SESSION_COOKIE};
    use std::time::{Duration, SystemTime};

    // Far from real time: a verifier that ignores the host clock cannot
    // pass the positive control by luck. Only callback time varies; every
    // token has the provider's published signature, issuer, audience and
    // this login's nonce, with iat=t0 and exp=t0+300s.
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
    for seconds in [299, 300, 301] {
        let (idp, app) = setup().await;
        idp.set_token_time(t0);
        app.clock.set(t0);
        let mut b = Browser::default();
        let authorize = b.start_login(&app).await;
        assert!(b.cookies.contains_key(LOGIN_COOKIE));
        let callback = idp.sign_in(&authorize).await;
        let elapsed = Duration::from_secs(seconds);
        assert!(elapsed < LOGIN_TTL, "the pending login must still be live");
        app.clock.advance(elapsed);
        let response = b.get(&app, &callback).await;
        let set_cookies: Vec<_> = response
            .headers()
            .get_all(http::header::SET_COOKIE)
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect();
        assert!(set_cookies.iter().any(|value| {
            value.starts_with(&format!("{LOGIN_COOKIE}=;")) && value.contains("Max-Age=0")
        }));
        assert!(!b.cookies.contains_key(LOGIN_COOKIE));
        if seconds < 300 {
            assert_eq!(response.status(), StatusCode::SEE_OTHER);
            assert_eq!(app.store.saves(), 1);
            assert!(b.cookies.contains_key(SESSION_COOKIE));
            assert_eq!(b.whoami(&app).await, Ok(SUBJECT.to_string()));
        } else {
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert_eq!(app.store.saves(), 0);
            assert!(!set_cookies
                .iter()
                .any(|value| value.starts_with(&format!("{SESSION_COOKIE}="))));
            assert!(!b.cookies.contains_key(SESSION_COOKIE));
            assert_eq!(b.whoami(&app).await, Err(StatusCode::UNAUTHORIZED));
        }
    }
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

/// Janiform's own tokens may say `Ed25519` for `EdDSA`; a provider's ID
/// token may not. The token response that carries it can't be read, so the
/// answer is 502 rather than the 400 of an ID token that fails a check.
#[tokio::test]
async fn an_id_token_that_names_ed25519_is_refused() {
    let (idp, app) = setup().await;
    idp.set_mode(Mode::NamedEd25519);
    let mut b = Browser::default();
    assert_eq!(login(&idp, &app, &mut b).await, StatusCode::BAD_GATEWAY);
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

#[tokio::test]
async fn a_full_login_table_refuses_new_logins_until_entries_expire() {
    let (_idp, app) = setup().await;
    let mut b = Browser::default();
    for _ in 0..janiform::MAX_PENDING_LOGINS {
        assert_eq!(
            b.get(&app, "/auth/login").await.status(),
            StatusCode::SEE_OTHER
        );
    }
    assert_eq!(
        b.get(&app, "/auth/login").await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    // Once the pending logins are older than LOGIN_TTL they are purged.
    app.clock.advance(janiform::LOGIN_TTL);
    assert_eq!(
        b.get(&app, "/auth/login").await.status(),
        StatusCode::SEE_OTHER
    );
}

#[tokio::test]
async fn a_provider_error_uses_up_the_login() {
    // After the provider reports an error for a login, a later callback for
    // the same login (here with a valid code, from someone who kept the
    // login cookie) must find nothing to complete.
    let (idp, app) = setup().await;
    let mut b = Browser::default();
    let authorize = b.start_login(&app).await;
    let mut kept = b.clone();
    let callback = idp.sign_in(&authorize).await;
    let state = callback.split("state=").nth(1).unwrap().to_string();
    let error = format!("/auth/callback?error=access_denied&state={state}");
    assert_eq!(b.get(&app, &error).await.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        kept.get(&app, &callback).await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(kept.whoami(&app).await, Err(StatusCode::UNAUTHORIZED));
}
