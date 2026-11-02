//! The CORS boundary of #25 increment 3 (D20; design invariants 27 and
//! 29): the routes that read cookies, `/authorize` and the consent routes,
//! never answer CORS, whatever the `Origin` (absent, foreign, `null`, a
//! look-alike, the issuer's own) and the method; a cross-origin `POST` to
//! the consent route is 403; no response janiform writes carries
//! `Access-Control-Allow-Credentials`; and the cookie-free routes answer
//! alike with and without the new pending-authorization cookie.
//!
//! The origins and methods are few, so each property runs over all of
//! them, not a sample.
//!
//! Mutants these are to fail under (the increment plan names them, as
//! they apply to the route table of D45), applied and seen to fail at
//! `68f6198`, in runner job
//! `20261031T180716Z-taliesin-janiform-57-mutants-authorize-59ab938d`
//! (`scripts/mutants-authorize.sh`, `29-*` and `27-token-cookie`, the
//! latter killed by `tests/token_code.rs`):
//! - CORS on the consent routes: `cors(...)` around a consent answer and
//!   `no_cors` in `src/token.rs` returning the answer unchanged (with the
//!   table, both are needed);
//! - `/token` reading the session cookie (also `tests/token_code.rs`),
//!   with `no_cookies` returning the request unchanged;
//! - allow-credentials on: `Access-Control-Allow-Credentials: true` added
//!   in `cors` in `src/token.rs`.
//!
//! The route table of the plan, "in which each route declares whether it
//! reads cookies, and CORS can be attached only to a cookie-free route,
//! enforced at compile time", is built without a compile-time negative
//! case (D45: no `trybuild`): `Routes` in `src/token.rs` takes a route
//! only through `cookie_free`, which removes the request's cookies, or
//! `reads_cookies`, which removes every CORS header from the answers, and
//! `cors` is private to that module. This file holds the behaviour the
//! table is to guarantee.

mod common;

use common::authorize::{
    host, session, verifier, AsHost, Browser, Opts, Req, Upstream, CONSENT_PATH, LOGIN_PATH,
    ORIGIN, WEB,
};
use common::fake_idp::FakeIdp;
use common::token::{Answer, JWKS_PATH, METADATA_PATH, TOKEN_PATH};
use janiform::AUTHORIZE_COOKIE;

const ORIGINS: [Option<&str>; 8] = [
    None,
    Some("https://evil.test"),
    Some("null"),
    Some("https://app.test.evil.test"),
    Some("https://evil-app.test"),
    Some("http://app.test"),
    Some("https://app.test:444"),
    Some(ORIGIN),
];
const METHODS: [&str; 7] = ["GET", "POST", "OPTIONS", "PUT", "DELETE", "PATCH", "HEAD"];
const CORS_HEADERS: [&str; 5] = [
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "access-control-allow-methods",
    "access-control-allow-headers",
    "access-control-expose-headers",
];

async fn setup() -> (FakeIdp, AsHost) {
    let idp = FakeIdp::start().await;
    let h = host(Upstream::Fake(&idp), Opts::default()).await;
    (idp, h)
}

fn authorize_path() -> String {
    Req::new(WEB.id, "https://client.test/cb", &verifier(1))
        .scope("notes:read")
        .path()
}

/// A browser with a live session of a new principal, so that no consent
/// is remembered for it (D13), and no pending authorization.
async fn fresh(h: &AsHost) -> Browser {
    let who = format!("cors-{}", rand::random::<u64>());
    Browser::with_session(&session(h, &who, None).await)
}

/// A browser with a live session and a live pending authorization.
async fn pending(h: &AsHost) -> Browser {
    let mut b = fresh(h).await;
    let a = b.get(&h.router, &authorize_path()).await;
    assert!(
        a.status.is_redirection(),
        "/authorize answered {}",
        a.status
    );
    assert!(b.authorize_cookie().is_some(), "a pending authorization");
    b
}

async fn send(
    b: &mut Browser,
    h: &AsHost,
    method: &str,
    path: &str,
    origin: Option<&str>,
) -> Answer {
    let mut headers: Vec<(&str, &str)> = Vec::new();
    if let Some(o) = origin {
        headers.push(("origin", o));
    }
    if method == "OPTIONS" {
        headers.push(("access-control-request-method", "POST"));
        headers.push(("access-control-request-headers", "content-type"));
    }
    let token = b.authorize_cookie().unwrap_or_default();
    let form: Option<Vec<(&str, &str)>> = (method == "POST" && path == CONSENT_PATH)
        .then(|| vec![("decision", "allow"), ("token", token.as_str())]);
    b.send(&h.router, method, path, &headers, form.as_deref())
        .await
}

fn assert_no_cors(a: &Answer, what: &str) {
    for name in CORS_HEADERS {
        assert!(
            a.header(name).is_none(),
            "{what}: {name}: {:?}",
            a.header(name)
        );
    }
}

#[tokio::test]
async fn the_cookie_routes_never_answer_cors_whatever_the_origin_and_method() {
    let (_idp, h) = setup().await;
    let auth = authorize_path();
    for origin in ORIGINS {
        for method in METHODS {
            for path in [auth.as_str(), CONSENT_PATH] {
                for live in [false, true] {
                    let mut b = if live {
                        pending(&h).await
                    } else {
                        fresh(&h).await
                    };
                    let a = send(&mut b, &h, method, path, origin).await;
                    let what = format!("{method} {path} Origin {origin:?} pending {live}");
                    assert_no_cors(&a, &what);
                    // What the route answers, so that a 501 cannot pass:
                    // GET /authorize goes on to consent, GET /consent shows
                    // the page or 400, POST /consent is 403 from another
                    // origin, and otherwise a code or 400.
                    let foreign = origin.is_some_and(|o| o != ORIGIN);
                    match (method, path == CONSENT_PATH) {
                        ("GET", false) => {
                            assert!(a.status.is_redirection(), "{what}: {}", a.status)
                        }
                        ("GET", true) => {
                            assert_eq!(a.status, if live { 200 } else { 400 }, "{what}")
                        }
                        ("POST", true) if foreign => assert_eq!(a.status, 403, "{what}"),
                        ("POST", true) => {
                            if live {
                                assert!(a.status.is_redirection(), "{what}: {}", a.status)
                            } else {
                                assert_eq!(a.status, 400, "{what}")
                            }
                        }
                        _ => assert_ne!(a.status, 501, "{what}"),
                    }
                }
            }
        }
    }
}

#[tokio::test]
async fn a_cross_origin_post_to_consent_is_403_from_every_foreign_origin() {
    let (_idp, h) = setup().await;
    for origin in ORIGINS.into_iter().flatten().filter(|o| *o != ORIGIN) {
        let mut b = pending(&h).await;
        let a = send(&mut b, &h, "POST", CONSENT_PATH, Some(origin)).await;
        assert_eq!(a.status, 403, "Origin {origin}");
        assert!(a.header("location").is_none());
    }
}

/// Invariant 29, globally: every route janiform answers, under every
/// origin. A stub satisfies this by never setting the header; the mutant
/// that sets it is what the test is for. The other assertions here keep
/// it from passing on routes that answer nothing.
#[tokio::test]
async fn no_response_janiform_writes_carries_allow_credentials() {
    let (_idp, h) = setup().await;
    let auth = authorize_path();
    let routes: Vec<(&str, &str)> = vec![
        ("GET", auth.as_str()),
        ("GET", CONSENT_PATH),
        ("POST", CONSENT_PATH),
        ("OPTIONS", CONSENT_PATH),
        ("POST", TOKEN_PATH),
        ("OPTIONS", TOKEN_PATH),
        ("GET", JWKS_PATH),
        ("OPTIONS", JWKS_PATH),
        ("GET", METADATA_PATH),
        ("OPTIONS", METADATA_PATH),
        ("GET", "/oauth/elsewhere"),
        ("GET", LOGIN_PATH),
        ("GET", "/auth/callback?state=x&code=y"),
        ("POST", "/auth/logout"),
        ("GET", "/.well-known/oauth-protected-resource/mcp"),
        ("GET", "/mcp/whoami"),
    ];
    for origin in ORIGINS {
        for (method, path) in &routes {
            let mut b = pending(&h).await;
            let a = send(&mut b, &h, method, path, origin).await;
            assert!(
                a.header("access-control-allow-credentials").is_none(),
                "{method} {path} Origin {origin:?}"
            );
        }
    }
}

/// The cookie-free routes (invariant 27) answer alike with no cookie and
/// with a live session and a live pending authorization's cookie, the
/// cookie increment 3 adds.
#[tokio::test]
async fn the_cookie_free_routes_answer_alike_with_the_authorize_cookie() {
    let (_idp, h) = setup().await;
    let with = pending(&h).await;
    let jar = with
        .cookies
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ");
    assert!(jar.contains(AUTHORIZE_COOKIE));
    let shape = |a: &Answer| {
        let mut headers: Vec<(String, String)> = a
            .headers
            .iter()
            .filter(|(k, _)| *k != "date")
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
            .collect();
        headers.sort();
        (a.status, headers, a.body.clone())
    };
    for (method, path, body) in [
        ("GET", JWKS_PATH, None),
        ("GET", METADATA_PATH, None),
        ("OPTIONS", TOKEN_PATH, None),
        (
            "POST",
            TOKEN_PATH,
            Some("grant_type=authorization_code&client_id=web&code=nope&redirect_uri=x&code_verifier=y"),
        ),
    ] {
        let req = |cookie: Option<&str>| {
            let mut r = http::Request::builder()
                .method(method)
                .uri(path)
                .header("origin", "https://client.test");
            if let Some(c) = cookie {
                r = r.header("cookie", c);
            }
            if body.is_some() {
                r = r.header("content-type", "application/x-www-form-urlencoded");
            }
            r.body(axum::body::Body::from(body.unwrap_or("").to_string()))
                .unwrap()
        };
        let a = common::token::send(&h.router, req(None)).await;
        let b = common::token::send(&h.router, req(Some(&jar))).await;
        assert_eq!(shape(&a), shape(&b), "{method} {path}");
        assert_eq!(a.header("access-control-allow-origin"), Some("*"), "{method} {path}");
    }
}
