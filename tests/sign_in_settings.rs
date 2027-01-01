//! `SignInSettings::check`: what an app's sign-in settings have to be in
//! each `SignInMode`, each refusal with the settings it names, and what an
//! accepted set of them gives. A wrong answer here can leave an app open
//! with no error, so every refusal is pinned to its exact value.
//!
//! The paths of accepted redirect URLs go through a real axum router, since
//! axum panics on some of the paths this check has to refuse.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::routing::get;
use axum::Router;
use http::{Request, StatusCode};
use janiform::{
    AuditMode, Janiform, MemorySessionStore, RoutesAt, SignIn, SignInMode, SignInSetting,
    SignInSettings, SignInSettingsError, DEFAULT_SESSION_TTL,
};
use tower::ServiceExt;

const ISSUER: &str = "https://idp.test";
const CLIENT_ID: &str = "app";
const SECRET: &str = "not-for-logs";
const REDIRECT_URL: &str = "https://app.test/auth/callback";
const AUDIENCE: &str = "https://app.test/mcp";

/// Every setting, in the order of the struct's fields.
const ALL: [SignInSetting; 6] = [
    SignInSetting::Issuer,
    SignInSetting::ClientId,
    SignInSetting::ClientSecret,
    SignInSetting::RedirectUrl,
    SignInSetting::Audience,
    SignInSetting::SessionTtl,
];

fn everything() -> SignInSettings {
    SignInSettings {
        issuer: Some(ISSUER.into()),
        client_id: Some(CLIENT_ID.into()),
        client_secret: Some(SECRET.into()),
        redirect_url: Some(REDIRECT_URL.into()),
        audience: Some(AUDIENCE.into()),
        session_ttl: Some(Duration::from_secs(3600)),
    }
}

fn login() -> SignInSettings {
    SignInSettings {
        audience: None,
        ..everything()
    }
}

fn only(setting: SignInSetting) -> SignInSettings {
    let all = everything();
    let mut one = SignInSettings::default();
    match setting {
        SignInSetting::Issuer => one.issuer = all.issuer,
        SignInSetting::ClientId => one.client_id = all.client_id,
        SignInSetting::ClientSecret => one.client_secret = all.client_secret,
        SignInSetting::RedirectUrl => one.redirect_url = all.redirect_url,
        SignInSetting::Audience => one.audience = all.audience,
        SignInSetting::SessionTtl => one.session_ttl = all.session_ttl,
    }
    one
}

/// Replaces a text setting.
fn with_text(mut s: SignInSettings, setting: SignInSetting, text: Option<&str>) -> SignInSettings {
    let text = text.map(str::to_owned);
    match setting {
        SignInSetting::Issuer => s.issuer = text,
        SignInSetting::ClientId => s.client_id = text,
        SignInSetting::ClientSecret => s.client_secret = text,
        SignInSetting::RedirectUrl => s.redirect_url = text,
        SignInSetting::Audience => s.audience = text,
        SignInSetting::SessionTtl => panic!("session_ttl is not text"),
    }
    s
}

fn accepted(settings: SignInSettings, mode: SignInMode) -> SignIn {
    settings
        .check(mode)
        .expect("the settings are accepted")
        .expect("sign-in is on")
}

fn redirect_reason(redirect_url: &str) -> String {
    let settings = with_text(login(), SignInSetting::RedirectUrl, Some(redirect_url));
    match settings.check(SignInMode::Login) {
        Err(SignInSettingsError::Invalid {
            setting: SignInSetting::RedirectUrl,
            reason,
        }) => reason,
        other => panic!("{redirect_url:?} must be refused, got {other:?}"),
    }
}

fn ttl_reason(session_ttl: Duration) -> String {
    let settings = SignInSettings {
        session_ttl: Some(session_ttl),
        ..login()
    };
    match settings.check(SignInMode::Login) {
        Err(SignInSettingsError::Invalid {
            setting: SignInSetting::SessionTtl,
            reason,
        }) => reason,
        other => panic!("{session_ttl:?} must be refused, got {other:?}"),
    }
}

#[test]
fn off_with_nothing_set_is_accepted() {
    assert_eq!(SignInSettings::default().check(SignInMode::Off), Ok(None));
}

#[test]
fn off_with_only_empty_strings_is_accepted() {
    let settings = SignInSettings {
        issuer: Some(String::new()),
        client_id: Some(String::new()),
        client_secret: Some(String::new()),
        redirect_url: Some(String::new()),
        audience: Some(String::new()),
        session_ttl: None,
    };
    assert_eq!(settings.check(SignInMode::Off), Ok(None));
}

#[test]
fn off_refuses_each_setting_set_alone() {
    for setting in ALL {
        assert_eq!(
            only(setting).check(SignInMode::Off),
            Err(SignInSettingsError::SetWhileOff {
                settings: vec![setting]
            }),
            "{setting}"
        );
    }
}

#[test]
fn off_names_every_setting_that_is_set_in_field_order() {
    let err = everything().check(SignInMode::Off).unwrap_err();
    assert_eq!(
        err,
        SignInSettingsError::SetWhileOff {
            settings: ALL.to_vec()
        }
    );
    assert_eq!(
        err.to_string(),
        "sign-in is off, but these settings are set: \
         issuer, client_id, client_secret, redirect_url, audience, session_ttl"
    );
}

#[test]
fn login_gives_the_config_the_settings_describe() {
    let sign_in = accepted(login(), SignInMode::Login);
    let provider = &sign_in.config.provider;
    assert_eq!(provider.issuer_url, ISSUER);
    assert_eq!(provider.client_id, CLIENT_ID);
    assert_eq!(provider.secret.as_deref(), Some(SECRET));
    assert_eq!(provider.redirect_url, REDIRECT_URL);
    assert_eq!(sign_in.config.session_ttl, Duration::from_secs(3600));
    assert_eq!(sign_in.resource, None);
    assert_eq!(sign_in.routes_at, RoutesAt::Nested("/auth".into()));
    assert!(Janiform::new(
        sign_in.config,
        Arc::new(MemorySessionStore::default()),
        AuditMode::DiagnosticOnly,
    )
    .is_ok());
}

#[test]
fn login_and_tokens_also_gives_the_resource() {
    let sign_in = accepted(everything(), SignInMode::LoginAndTokens);
    let resource = sign_in.resource.expect("tokens are on");
    assert_eq!(resource.resource(), AUDIENCE);
    assert_eq!(resource.scope(), None);
    assert_eq!(
        sign_in.config,
        accepted(login(), SignInMode::Login).config,
        "the audience changes nothing about signing in"
    );
}

#[test]
fn login_refuses_an_audience() {
    let not_used = Err(SignInSettingsError::NotUsed {
        settings: vec![SignInSetting::Audience],
    });
    assert_eq!(everything().check(SignInMode::Login), not_used);
    // It is said before anything that is missing.
    assert_eq!(
        only(SignInSetting::Audience).check(SignInMode::Login),
        not_used
    );
}

#[test]
fn a_required_setting_that_is_missing_or_empty_is_named() {
    for (mode, settings, required) in [
        (
            SignInMode::Login,
            login(),
            &[
                SignInSetting::Issuer,
                SignInSetting::ClientId,
                SignInSetting::RedirectUrl,
            ][..],
        ),
        (
            SignInMode::LoginAndTokens,
            everything(),
            &[
                SignInSetting::Issuer,
                SignInSetting::ClientId,
                SignInSetting::RedirectUrl,
                SignInSetting::Audience,
            ][..],
        ),
    ] {
        for &setting in required {
            for text in [None, Some("")] {
                assert_eq!(
                    with_text(settings.clone(), setting, text).check(mode),
                    Err(SignInSettingsError::Missing { setting }),
                    "{mode:?}, {setting}: {text:?}"
                );
            }
        }
    }
}

/// Each case has two faults that stand next to each other in the documented
/// order, and the first is the one that is named.
#[test]
fn of_two_faults_the_first_in_the_documented_order_is_named() {
    let bad_url = Some("https://app.test/login");
    let without = |setting, s| with_text(s, setting, None);
    let same_as_client = with_text(everything(), SignInSetting::Audience, Some(CLIENT_ID));
    let zero_ttl = |s| SignInSettings {
        session_ttl: Some(Duration::ZERO),
        ..s
    };
    let missing = |setting| SignInSettingsError::Missing { setting };

    for (first, second) in [
        (SignInSetting::Issuer, SignInSetting::ClientId),
        (SignInSetting::ClientId, SignInSetting::RedirectUrl),
        (SignInSetting::RedirectUrl, SignInSetting::Audience),
    ] {
        assert_eq!(
            without(second, without(first, everything())).check(SignInMode::LoginAndTokens),
            Err(missing(first)),
            "{first} before {second}"
        );
    }
    // Not used, before missing.
    assert_eq!(
        without(SignInSetting::Issuer, everything()).check(SignInMode::Login),
        Err(SignInSettingsError::NotUsed {
            settings: vec![SignInSetting::Audience]
        })
    );
    // Missing, before a redirect URL that is not valid.
    let settings = with_text(everything(), SignInSetting::RedirectUrl, bad_url);
    assert_eq!(
        without(SignInSetting::Audience, settings).check(SignInMode::LoginAndTokens),
        Err(missing(SignInSetting::Audience))
    );
    // The redirect URL, before the session lifetime.
    let settings = with_text(everything(), SignInSetting::RedirectUrl, bad_url);
    assert!(matches!(
        zero_ttl(settings).check(SignInMode::LoginAndTokens),
        Err(SignInSettingsError::Invalid {
            setting: SignInSetting::RedirectUrl,
            ..
        })
    ));
    // The session lifetime, before an audience that is the client id.
    assert!(matches!(
        zero_ttl(same_as_client).check(SignInMode::LoginAndTokens),
        Err(SignInSettingsError::Invalid {
            setting: SignInSetting::SessionTtl,
            ..
        })
    ));
}

#[test]
fn an_empty_audience_counts_as_not_set_in_login() {
    let settings = with_text(login(), SignInSetting::Audience, Some(""));
    assert_eq!(accepted(settings, SignInMode::Login).resource, None);
}

#[test]
fn a_missing_or_empty_secret_makes_a_public_client() {
    for text in [None, Some("")] {
        let settings = with_text(login(), SignInSetting::ClientSecret, text);
        let sign_in = accepted(settings, SignInMode::Login);
        assert_eq!(sign_in.config.provider.secret, None, "{text:?}");
    }
}

#[test]
fn a_redirect_url_at_the_root_puts_the_routes_at_the_root() {
    for redirect_url in [
        "https://app.test/callback",
        "http://localhost:3000/callback",
        "https://app.test/callback?from=idp",
    ] {
        let settings = with_text(login(), SignInSetting::RedirectUrl, Some(redirect_url));
        let sign_in = accepted(settings, SignInMode::Login);
        assert_eq!(sign_in.routes_at, RoutesAt::Root, "{redirect_url}");
        assert_eq!(sign_in.config.provider.redirect_url, redirect_url);
    }
}

#[tokio::test]
async fn routes_merged_at_the_root_serve_the_callback() {
    let redirect_url = Some("https://app.test/callback");
    let settings = with_text(login(), SignInSetting::RedirectUrl, redirect_url);
    let routes = Router::new().route("/callback", get(|| async { "signed in" }));
    let app = match accepted(settings, SignInMode::Login).routes_at {
        RoutesAt::Root => Router::new().merge(routes),
        RoutesAt::Nested(path) => Router::new().nest(&path, routes),
    };
    let response = app
        .oneshot(Request::get("/callback").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn a_nested_path_is_one_axum_nests_at_and_serves_the_callback_from() {
    // axum reads `:` and `*` as patterns only where a segment begins, and a
    // percent-encoded brace not at all.
    for (path, expected) in [
        ("/auth/callback", "/auth"),
        ("/app/auth/callback", "/app/auth"),
        ("/callback/callback", "/callback"),
        ("/a:b*c/callback", "/a:b*c"),
        ("/%7Btenant%7D/callback", "/%7Btenant%7D"),
        ("/my%20app/callback", "/my%20app"),
    ] {
        let redirect_url = format!("https://app.test{path}");
        let settings = with_text(login(), SignInSetting::RedirectUrl, Some(&redirect_url));
        let routes_at = accepted(settings, SignInMode::Login).routes_at;
        assert_eq!(routes_at, RoutesAt::Nested(expected.into()), "{path}");

        let routes = Router::new().route("/callback", get(|| async { "signed in" }));
        let response = Router::new()
            .nest(expected, routes)
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{path}");
    }
}

#[test]
fn a_redirect_url_that_is_not_a_url_is_refused_in_the_parsers_words() {
    for (redirect_url, message) in [
        ("app.test/callback", "relative URL without a base"),
        ("https://app.test:port/callback", "invalid port number"),
    ] {
        assert_eq!(redirect_reason(redirect_url), message, "{redirect_url}");
    }
}

#[test]
fn a_redirect_url_that_does_not_end_in_callback_is_refused() {
    for redirect_url in [
        "https://app.test",
        "https://app.test/",
        "https://app.test/auth",
        "https://app.test/callback/",
        "https://app.test/auth/callback/",
        "https://app.test/callbacks",
        "https://app.test/mycallback",
        "https://app.test/Callback",
        "https://app.test/auth?next=/callback",
    ] {
        let reason = redirect_reason(redirect_url);
        assert!(
            reason.contains("/auth/callback"),
            "{redirect_url}: {reason}"
        );
    }
}

#[test]
fn a_redirect_url_with_an_empty_path_segment_is_refused() {
    for redirect_url in [
        "https://app.test//callback",
        "https://app.test//auth/callback",
        "https://app.test/auth//callback",
        "https://app.test/a//b/callback",
    ] {
        let reason = redirect_reason(redirect_url);
        assert!(reason.contains("empty segment"), "{redirect_url}: {reason}");
    }
}

#[test]
fn a_redirect_url_whose_path_a_parser_rewrites_is_refused() {
    for redirect_url in [
        "https://app.test/a/../callback",
        "https://app.test/./callback",
        "https://app.test/%2e%2e/callback",
        "https://app.test\\auth\\callback",
        "https://app.test/caf\u{e9}/callback",
        "https://app.test/{tenant}/callback",
    ] {
        let reason = redirect_reason(redirect_url);
        assert!(
            reason.contains("as a browser requests it"),
            "{redirect_url:?}: {reason}"
        );
    }
}

#[test]
fn a_redirect_url_with_a_space_or_a_control_character_anywhere_is_refused() {
    for url in [
        " https://app.test/auth/callback",
        "https://app.test/auth/callback ",
        "https://app.test/auth/callback\n",
        "https://app.\ttest/auth/callback",
        "https://app.test/auth/callback?next=a b",
        "https://app.test/my app/callback",
        "\u{1}https://app.test/auth/callback",
        "https://app.test/auth/callback?next=\u{7f}",
    ] {
        assert_eq!(
            redirect_reason(url),
            "it has a space, a line break or another control character in it",
            "{url:?}"
        );
    }
}

#[test]
fn a_redirect_url_that_is_not_a_web_address_is_refused() {
    for url in [
        "myapp://app.test/auth/callback",
        "ftp://app.test/auth/callback",
        "file:///auth/callback",
    ] {
        assert_eq!(
            redirect_reason(url),
            "it must begin with https:// or http://",
            "{url:?}"
        );
    }
}

#[test]
fn a_redirect_url_without_its_host_after_the_slashes_is_refused() {
    for url in [
        "https:/app.test/callback",
        "https:app.test/callback",
        "https:///app.test/callback",
        "https:/app.test/callback?next=://y/callback",
    ] {
        assert_eq!(
            redirect_reason(url),
            "it must have '://' and then its host",
            "{url:?}"
        );
    }
}

#[test]
fn a_redirect_url_is_plain_http_only_on_this_machine() {
    for url in [
        "http://app.test/auth/callback",
        "http://192.168.1.20/auth/callback",
        "http://0.0.0.0:3000/auth/callback",
        "http://localhost.app.test/auth/callback",
        "http://[::2]/auth/callback",
    ] {
        assert_eq!(
            redirect_reason(url),
            "it must use https, or http only with a loopback host \
             (localhost, 127.0.0.0/8 or [::1])",
            "{url:?}"
        );
    }
    for url in [
        "http://localhost:3000/auth/callback",
        "http://127.0.0.1:3000/auth/callback",
        "http://[::1]:3000/auth/callback",
    ] {
        let settings = with_text(login(), SignInSetting::RedirectUrl, Some(url));
        accepted(settings, SignInMode::Login);
    }
}

#[test]
fn a_redirect_url_with_a_fragment_is_refused() {
    for url in [
        "https://app.test/auth/callback#top",
        "https://app.test/auth/callback#",
        "https://app.test/auth#/callback",
    ] {
        assert_eq!(
            redirect_reason(url),
            "it has a fragment ('#'), which a redirect URL must not have",
            "{url:?}"
        );
    }
}

#[test]
fn a_redirect_url_with_a_segment_axum_reads_as_a_pattern_is_refused() {
    for redirect_url in [
        "https://app.test/:tenant/callback",
        "https://app.test/*rest/callback",
        "https://app.test/app/:tenant/callback",
    ] {
        let reason = redirect_reason(redirect_url);
        assert!(
            reason.contains("begins with ':' or '*'"),
            "{redirect_url}: {reason}"
        );
    }
}

#[test]
fn a_session_lasts_eight_hours_unless_the_app_says_otherwise() {
    assert_eq!(DEFAULT_SESSION_TTL, Duration::from_secs(28_800));
    let settings = SignInSettings {
        session_ttl: None,
        ..login()
    };
    assert_eq!(
        accepted(settings, SignInMode::Login).config.session_ttl,
        Duration::from_secs(28_800)
    );
}

#[test]
fn a_session_lifetime_janiform_new_refuses_is_refused_here() {
    assert_eq!(ttl_reason(Duration::ZERO), "it must be greater than zero");
    assert_eq!(
        ttl_reason(Duration::from_millis(999)),
        "it must be at least one second"
    );
    let most = Duration::from_secs(1 << 52);
    assert_eq!(
        ttl_reason(most + Duration::from_nanos(1)),
        "it must be at most 2^52 seconds"
    );
    for session_ttl in [Duration::from_secs(1), most] {
        let settings = SignInSettings {
            session_ttl: Some(session_ttl),
            ..login()
        };
        assert_eq!(
            accepted(settings, SignInMode::Login).config.session_ttl,
            session_ttl
        );
    }
}

#[test]
fn an_audience_equal_to_the_client_id_is_refused() {
    // A URL that is valid as either, so that only the two being equal can
    // be what is wrong.
    let same = "https://app.test/mcp";
    let settings = with_text(everything(), SignInSetting::Audience, Some(same));
    let equal = with_text(settings.clone(), SignInSetting::ClientId, Some(same));
    assert_eq!(
        equal.check(SignInMode::LoginAndTokens),
        Err(SignInSettingsError::AudienceIsClientId)
    );
    let other = with_text(
        settings,
        SignInSetting::ClientId,
        Some("https://app.test/client"),
    );
    accepted(other, SignInMode::LoginAndTokens);
}

#[test]
fn the_url_rules_of_the_issuer_and_the_audience_stay_with_the_routes() {
    let settings = with_text(
        everything(),
        SignInSetting::Issuer,
        Some("http://idp.example.com"),
    );
    let settings = with_text(
        settings,
        SignInSetting::Audience,
        Some("http://app.example.com/mcp"),
    );
    accepted(settings, SignInMode::LoginAndTokens);
}

#[test]
fn settings_debug_redacts_the_secret() {
    let shown = format!("{:?}", everything());
    assert!(!shown.contains(SECRET), "{shown}");
    assert!(shown.contains("<redacted>"), "{shown}");
    for value in [ISSUER, CLIENT_ID, REDIRECT_URL, AUDIENCE] {
        assert!(shown.contains(value), "{value} is not in {shown}");
    }
}

#[test]
fn settings_debug_shows_an_empty_secret_as_none() {
    let settings = with_text(everything(), SignInSetting::ClientSecret, Some(""));
    let shown = format!("{settings:?}");
    assert!(shown.contains("client_secret: None"), "{shown}");
}

#[test]
fn sign_in_debug_redacts_the_secret() {
    let shown = format!("{:?}", accepted(everything(), SignInMode::LoginAndTokens));
    assert!(!shown.contains(SECRET), "{shown}");
    assert!(shown.contains("<redacted>"), "{shown}");
}
