//! The refresh token grant and the revocation endpoint from a client's
//! side (#25 increment 5): clients registered for the refresh grant, a
//! grant obtained by redeeming a code, and the forms of a refresh and of
//! a revocation (RFC 6749, section 6; RFC 7009, section 2.1).
//!
//! Every value a test expects is written out here or in the test, never
//! read back from janiform.

#![allow(dead_code)] // each test binary uses a different part of this

use std::time::Duration;

use axum::body::Body;
use axum::Router;
use http::{header, Request};
use janiform::{Client, Clients};

use super::authorize::{
    code_for, confidential_key, host, redeem_form, session, verifier, AsHost, Browser, Opts, Req,
    Upstream, ALICE, CONFIDENTIAL_ID, CONFIDENTIAL_REDIRECT,
};
use super::fake_idp::FakeIdp;
use super::token::{
    claims, header as assertion_header, jwks, post_token, sign, Answer, ASSERTION_TYPE, FILES, MCP,
};

/// The revocation endpoint, as a path.
pub const REVOKE_PATH: &str = "/oauth/revoke";

/// A refresh token's own lifetime and a grant's absolute lifetime, the
/// defaults (D6), written out.
pub const REFRESH_TTL: u64 = 7 * 86_400;
pub const GRANT_TTL: u64 = 30 * 86_400;
/// One day, in seconds.
pub const DAY: u64 = 86_400;

/// `web`: public, registered for the refresh grant, `notes:read` and
/// `calendar:read` at the MCP resource.
pub const WEB: &str = "web";
pub const WEB_CB: &str = "https://client.test/cb";
/// `desktop`: public, registered for the refresh grant, every declared
/// scope at both resources.
pub const DESKTOP: &str = "desktop";
pub const DESKTOP_CB: &str = "http://127.0.0.1/callback";
/// `once`: public, not registered for the refresh grant.
pub const ONCE: &str = "once";
pub const ONCE_CB: &str = "https://once.test/cb";

/// The clients above, and `indexer-web`, confidential, registered for
/// the refresh grant, `notes:read` at the MCP resource.
pub fn clients() -> Clients {
    Clients::new(clients_with(&["notes:read", "calendar:read"], &[MCP], true)).unwrap()
}

/// The same clients, `web` allowed `web_scopes` at `web_resources`, and
/// left out when `with_web` is false.
pub fn clients_with(web_scopes: &[&str], web_resources: &[&str], with_web: bool) -> Vec<Client> {
    let mut all = Vec::new();
    if with_web {
        all.push(
            Client::public(WEB, [WEB_CB])
                .scopes(web_scopes.iter().copied())
                .resources(web_resources.iter().copied())
                .refresh_token(),
        );
    }
    all.push(
        Client::public(DESKTOP, [DESKTOP_CB])
            .scopes(["notes:read", "notes:write", "admin", "calendar:read"])
            .resources([MCP, FILES])
            .refresh_token(),
    );
    all.push(
        Client::public(ONCE, [ONCE_CB])
            .scopes(["notes:read"])
            .resources([MCP]),
    );
    all.push(
        Client::private_key_jwt(CONFIDENTIAL_ID, jwks(&[&confidential_key()]))
            .redirect_uris([CONFIDENTIAL_REDIRECT])
            .scopes(["notes:read"])
            .resources([MCP])
            .refresh_token(),
    );
    all
}

/// A host over a controlled provider, with [`clients`] unless `opts`
/// names others, and a browser signed in as Alice.
pub struct Setup {
    pub idp: FakeIdp,
    pub h: AsHost,
    pub b: Browser,
}

pub async fn setup(opts: Opts) -> Setup {
    let idp = FakeIdp::start().await;
    let clients = opts.clients.clone().unwrap_or_else(clients);
    let h = host(
        Upstream::Fake(&idp),
        Opts {
            clients: Some(clients),
            ..opts
        },
    )
    .await;
    let s = session(&h, ALICE, None).await;
    Setup {
        idp,
        h,
        b: Browser::with_session(&s),
    }
}

/// What a token answer handed the client.
#[derive(Debug, Clone)]
pub struct Tokens {
    pub access: String,
    pub refresh: String,
    pub scope: String,
}

/// The tokens of a 200 that carries both an access and a refresh token.
pub fn tokens(a: &Answer) -> Tokens {
    assert_eq!(a.status, 200, "{}", a.text());
    let body = a.json();
    let access = body["access_token"]
        .as_str()
        .unwrap_or_else(|| panic!("no access token: {}", a.text()))
        .to_string();
    let refresh = body["refresh_token"]
        .as_str()
        .unwrap_or_else(|| panic!("no refresh token: {}", a.text()))
        .to_string();
    let scope = body["scope"].as_str().unwrap_or_default().to_string();
    Tokens {
        access,
        refresh,
        scope,
    }
}

/// A grant of `client`, redirecting to `redirect`, for `scope`, from a code
/// the signed-in browser obtains and the client redeems.
pub async fn grant_of(
    s: &mut Setup,
    client: &str,
    redirect: &str,
    seed: u64,
    scope: &str,
) -> Tokens {
    let v = verifier(seed);
    let code = code_for(&s.h, &mut s.b, &Req::new(client, redirect, &v).scope(scope)).await;
    let a = post_token(
        &s.h.router,
        &redeem_form(client, &code, Some(redirect), Some(&v), None),
        &[],
    )
    .await;
    tokens(&a)
}

/// A grant of `web` for `notes:read`.
pub async fn web_grant(s: &mut Setup, seed: u64) -> Tokens {
    grant_of(s, WEB, WEB_CB, seed, "notes:read").await
}

/// The form of a refresh by a public client.
pub fn refresh_form(
    client: &str,
    token: &str,
    scope: Option<&str>,
    resource: Option<&str>,
) -> Vec<(String, String)> {
    let mut f = vec![
        ("grant_type".into(), "refresh_token".into()),
        ("client_id".into(), client.into()),
        ("refresh_token".into(), token.into()),
    ];
    if let Some(s) = scope {
        f.push(("scope".into(), s.into()));
    }
    if let Some(r) = resource {
        f.push(("resource".into(), r.into()));
    }
    f
}

/// A refresh of `token` by the public client `client`, asking nothing
/// more.
pub async fn refresh(router: &Router, client: &str, token: &str) -> Answer {
    post_token(router, &refresh_form(client, token, None, None), &[]).await
}

/// A client assertion of `indexer-web`, with `jti`, at `now` seconds.
pub fn confidential_assertion(jti: &str, now: u64) -> String {
    let key = confidential_key();
    sign(
        &assertion_header(&key),
        &claims(CONFIDENTIAL_ID, jti, now),
        &key,
    )
}

/// `form` with `indexer-web`'s assertion, for a confidential request.
pub fn with_assertion(
    mut form: Vec<(String, String)>,
    jti: &str,
    now: u64,
) -> Vec<(String, String)> {
    form.retain(|(k, _)| k != "client_id");
    form.push(("client_assertion_type".into(), ASSERTION_TYPE.into()));
    form.push(("client_assertion".into(), confidential_assertion(jti, now)));
    form
}

/// The form of a revocation by a public client (RFC 7009, section 2.1).
pub fn revoke_form(client: &str, token: &str, hint: Option<&str>) -> Vec<(String, String)> {
    let mut f = vec![
        ("client_id".into(), client.into()),
        ("token".into(), token.into()),
    ];
    if let Some(h) = hint {
        f.push(("token_type_hint".into(), h.into()));
    }
    f
}

/// `POST /oauth/revoke` with `pairs` as a form, and `extra` headers.
pub async fn post_revoke(
    router: &Router,
    pairs: &[(String, String)],
    extra: &[(&str, &str)],
) -> Answer {
    let mut req = Request::post(REVOKE_PATH)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    for (k, v) in extra {
        req = req.header(*k, *v);
    }
    super::token::send(
        router,
        req.body(Body::from(super::token::encode(pairs))).unwrap(),
    )
    .await
}

/// A revocation of `token` by the public client `client`, with no hint.
pub async fn revoke(router: &Router, client: &str, token: &str) -> Answer {
    post_revoke(router, &revoke_form(client, token, None), &[]).await
}

/// `a` is refused with `status` and `error`, and hands out no token.
pub fn refused(a: &Answer, status: u16, error: &str) {
    assert_eq!(
        (a.status.as_u16(), a.error().as_deref()),
        (status, Some(error)),
        "{}",
        a.text()
    );
    let body = a.json();
    assert!(body.get("access_token").is_none(), "{}", a.text());
    assert!(body.get("refresh_token").is_none(), "{}", a.text());
}

/// `a` is the revocation endpoint's one answer to an authenticated client
/// (RFC 7009, section 2.2): 200, an empty body, `Cache-Control: no-store`.
pub fn revoked_answer(a: &Answer) {
    assert_eq!(a.status, 200, "{}", a.text());
    assert!(a.body.is_empty(), "an empty body: {}", a.text());
    assert_eq!(a.header("cache-control"), Some("no-store"));
}

/// The host clock moved forward by `secs`.
pub fn advance(h: &AsHost, secs: u64) {
    h.clock.advance(Duration::from_secs(secs));
}
