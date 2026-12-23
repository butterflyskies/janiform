//! `GET {issuer}/authorize` (#25 increment 3; design page, "Authorization
//! code with PKCE, upstream login and consent"), by example: its checks in
//! order, the first two answered on janiform's error page and never by a
//! redirect (RFC 6749, section 4.1.2.1; invariant 14), the rest by a
//! redirect to the registered URI carrying `error`, the request's `state`
//! verbatim and `iss` (RFC 9207, section 2; invariant 15); the loopback
//! port rule (D16); S256 only (invariant 16); the default scope (D9); the
//! pending authorization's cookie and table bound (D3); that no request
//! parameter names the principal (invariant 19); and the metadata that
//! advertises the endpoint.
//!
//! Each refusal runs beside a control, the same request with the one
//! field put right, which reaches the consent route. The browser holds a
//! live session (D18), so no upstream login is needed; the upstream is the
//! controlled provider, only so that `routes()` can discover it.
//!
//! Mutants (`scripts/mutants-authorize.sh`): a parameter given twice let
//! through (`dup-param`); a registered redirect URI's fragment let through
//! (`redirect-fragment`), one the parser rewrites let through
//! (`redirect-round-trip`), or only a client's first redirect URI checked
//! (`redirect-first-only`); an over-long `state` let through
//! (`state-unbounded`), or one of exactly `MAX_STATE_BYTES` refused
//! (`state-boundary`) (its log line: `tests/authorize_trace.rs`); a repeated `resource`, which RFC 8707 lets repeat,
//! refused as a parameter given twice (`dup-resource`, caught by
//! `exactly_one_configured_resource_is_required`, which expects
//! `invalid_target` for two).

mod common;

use std::collections::HashSet;
use std::time::Duration;

use common::authorize::{
    code_for, host, is_consent_route, location, param, redeem_form, session, split, verifier,
    AsHost, Browser, Opts, Req, Upstream, ALICE, BARE, CONFIDENTIAL_ID, CONFIDENTIAL_REDIRECT,
    DESKTOP, PENDING_TTL, WEB,
};
use common::fake_idp::FakeIdp;
use common::token::{
    call, parts, post_token, Answer, FILES, ISSUER, MCP, METADATA_PATH, UNCONFIGURED,
};
use janiform::{
    Client, ClientError, Clients, Clock, AUTHORIZE_COOKIE, MAX_PENDING_AUTHORIZATIONS,
    MAX_STATE_BYTES,
};

const WEB_CB: &str = "https://client.test/cb";
/// A `state` a client might send, with characters a URL must escape.
const STATE: &str = "st 1/é&x=y";

async fn setup() -> (FakeIdp, AsHost, Browser) {
    let idp = FakeIdp::start().await;
    let h = host(Upstream::Fake(&idp), Opts::default()).await;
    let s = session(&h, ALICE, None).await;
    (idp, h, Browser::with_session(&s))
}

fn req() -> Req {
    let mut r = Req::new(WEB.id, WEB_CB, &verifier(1));
    r.state = Some(STATE.into());
    r
}

async fn send(h: &AsHost, b: &mut Browser, r: &Req) -> Answer {
    b.get(&h.router, &r.path()).await
}

/// The answer reached the consent route.
fn to_consent(a: &Answer) -> bool {
    a.status.is_redirection() && location(a).is_some_and(|l| is_consent_route(&l))
}

/// The answer is janiform's own error page: 400, no redirect.
fn error_page(a: &Answer) -> bool {
    a.status == 400 && location(a).is_none()
}

/// The answer redirects to `redirect` with `error`, the request's state
/// verbatim and `iss`, and no code.
fn assert_error_redirect(a: &Answer, redirect: &str, error: &str) {
    assert!(
        a.status.is_redirection(),
        "want a redirect with {error}, got {} {}",
        a.status,
        a.text()
    );
    let (base, params) = split(&location(a).unwrap());
    assert_eq!(base, redirect);
    assert_eq!(param(&params, "error"), Some(error));
    assert_eq!(param(&params, "state"), Some(STATE), "state verbatim");
    assert_eq!(param(&params, "iss"), Some(ISSUER), "RFC 9207 iss");
    assert_eq!(param(&params, "code"), None);
}

// ----- Checks 1 and 2: the error page, never a redirect (invariant 14) -----

#[tokio::test]
async fn an_unknown_or_missing_client_gets_the_error_page() {
    let (_idp, h, mut b) = setup().await;
    assert!(to_consent(&send(&h, &mut b, &req()).await), "control");
    for client in [Some("nobody"), Some(""), None] {
        let mut r = req();
        r.client_id = client.map(Into::into);
        let a = send(&h, &mut b, &r).await;
        assert!(
            error_page(&a),
            "client {client:?}: {} {:?}",
            a.status,
            location(&a)
        );
    }
}

#[tokio::test]
async fn an_unregistered_redirect_uri_gets_the_error_page() {
    let (_idp, h, mut b) = setup().await;
    assert!(to_consent(&send(&h, &mut b, &req()).await), "control");
    for redirect in [
        None,
        Some("https://client.test/cb/"),
        Some("https://client.test/cb/more"),
        Some("https://client.test/cb?x=1"),
        Some("https://client.test/cb#f"),
        Some("https://client.test.evil/cb"),
        Some("https://evil.test/cb"),
        Some("http://client.test/cb"),
        Some("HTTPS://CLIENT.TEST/cb"),
        // `localhost` by name matches exactly, port included (D16).
        Some("http://localhost:9090/cb"),
        Some("http://localhost/cb"),
        // Another client's URI.
        Some("http://127.0.0.1/callback"),
    ] {
        let mut r = req();
        r.redirect_uri = redirect.map(Into::into);
        let a = send(&h, &mut b, &r).await;
        assert!(
            error_page(&a),
            "redirect {redirect:?}: {} {:?}",
            a.status,
            location(&a)
        );
    }
}

#[tokio::test]
async fn an_unknown_client_is_refused_before_its_redirect_uri_is_trusted() {
    let (_idp, h, mut b) = setup().await;
    // A registered URI, and a broken response type, under an unknown
    // client: still the error page, not a redirect with an error.
    let mut r = req();
    r.client_id = Some("nobody".into());
    r.response_type = Some("token".into());
    assert!(error_page(&send(&h, &mut b, &r).await));
}

#[tokio::test]
async fn a_loopback_ip_literal_matches_on_any_port_and_localhost_exactly() {
    let (_idp, h, mut b) = setup().await;
    for redirect in [
        "http://127.0.0.1/callback",
        "http://127.0.0.1:53111/callback",
        "http://[::1]:4000/callback",
    ] {
        let r = Req::new(DESKTOP.id, redirect, &verifier(2));
        let a = send(&h, &mut b, &r).await;
        assert!(
            to_consent(&a),
            "{redirect}: {} {:?}",
            a.status,
            location(&a)
        );
    }
    let a = send(
        &h,
        &mut b,
        &Req::new(WEB.id, "http://localhost:8080/cb", &verifier(3)),
    )
    .await;
    assert!(to_consent(&a), "localhost with its registered port");
    for redirect in ["http://127.0.0.1:5000/other", "http://127.0.0.2/callback"] {
        let r = Req::new(DESKTOP.id, redirect, &verifier(2));
        assert!(error_page(&send(&h, &mut b, &r).await), "{redirect}");
    }
}

/// A redirect URI is registered only as an absolute URI with no fragment
/// (RFC 6749, section 3.1.2): the code is appended to the URI's query, so
/// a registered fragment would carry it in the fragment, which invariant
/// 26 forbids, and a relative URI names no client at all.
#[test]
fn a_redirect_uri_with_a_fragment_or_not_absolute_is_refused_at_registration() {
    for bad in [
        "https://frag.test/cb#f",
        "https://frag.test/cb#",
        "https://frag.test/cb?x=1#f",
        "http://127.0.0.1/cb#f",
        "/cb",
        "frag.test/cb",
    ] {
        let public = Clients::new([Client::public("frag", [bad])]);
        assert!(
            matches!(&public, Err(ClientError::InvalidRedirectUri { id, uri }) if id == "frag" && uri == bad),
            "public client, {bad:?}: {public:?}"
        );
        let confidential = Clients::new([Client::private_key_jwt(
            "frag-c",
            common::token::jwks(&[&common::authorize::confidential_key()]),
        )
        .redirect_uris([bad])]);
        assert!(
            matches!(&confidential, Err(ClientError::InvalidRedirectUri { id, uri }) if id == "frag-c" && uri == bad),
            "confidential client, {bad:?}: {confidential:?}"
        );
    }
    // Control: the same URIs with no fragment register.
    for good in [
        "https://frag.test/cb",
        "https://frag.test/cb?x=1",
        "http://127.0.0.1/cb",
    ] {
        let got = Clients::new([Client::public("frag", [good])]);
        assert!(got.is_ok(), "{good:?}: {got:?}");
    }
}

/// A redirect URI is registered only as the URI it parses to, character
/// for character. Matching at `/authorize` is exact, so a URI the parser
/// rewrites could register and never match: a trailing newline, space or
/// tab is dropped by the parser but never sent by a client. And
/// `https:app.test/cb` parses as `https://app.test/cb`, but a browser
/// resolves it against the issuer, sending the code to the issuer's own
/// origin. Every URI in a client's list is checked, not only the first.
#[test]
fn a_redirect_uri_that_does_not_read_back_as_written_is_refused_at_registration() {
    const GOOD: &str = "https://app.test/cb";
    for bad in [
        "https://app.test/cb\n",
        "https://app.test/cb ",
        "https://app.test/cb\t",
        "https:app.test/cb",
    ] {
        let alone = Clients::new([Client::public("rt", [bad])]);
        assert!(
            matches!(&alone, Err(ClientError::InvalidRedirectUri { id, uri }) if id == "rt" && uri == bad),
            "{bad:?}: {alone:?}"
        );
        // The same URI second in the list, after one that registers.
        let second = Clients::new([Client::public("rt", [GOOD, bad])]);
        assert!(
            matches!(&second, Err(ClientError::InvalidRedirectUri { id, uri }) if id == "rt" && uri == bad),
            "{bad:?} second: {second:?}"
        );
    }
    // A fragment second in the list is refused too.
    let frag = "https://app.test/cb#f";
    let second = Clients::new([Client::public("rt", [GOOD, frag])]);
    assert!(
        matches!(&second, Err(ClientError::InvalidRedirectUri { uri, .. }) if uri == frag),
        "{second:?}"
    );
    // Control: the good URI alone registers.
    let got = Clients::new([Client::public("rt", [GOOD])]);
    assert!(got.is_ok(), "{got:?}");
}

/// A `state` over 512 bytes, as decoded, is refused on the error page
/// before anything is stored: it is neither kept in the pending table nor
/// echoed in a redirect, so a request cannot make janiform hold or send
/// back an arbitrary amount of it. 512 bytes, in ASCII or in two-byte
/// characters, passes.
#[tokio::test]
async fn an_over_long_state_gets_the_error_page_and_is_not_stored() {
    assert_eq!(MAX_STATE_BYTES, 512, "the bound the cases below are at");
    let (_idp, h, mut b) = setup().await;
    for state in [
        "a".repeat(513),
        "é".repeat(256) + "a",
        "x".repeat(16 * 1024),
    ] {
        let mut r = req();
        r.state = Some(state.clone());
        let a = send(&h, &mut b, &r).await;
        assert!(
            error_page(&a),
            "state of {} bytes: {} {:?}",
            state.len(),
            a.status,
            location(&a)
        );
        // Not even with a later check failing: no redirect echoes it.
        r.response_type = Some("token".into());
        let a = send(&h, &mut b, &r).await;
        assert!(
            error_page(&a),
            "state of {} bytes, bad response_type",
            state.len()
        );
        assert!(b.authorize_cookie().is_none(), "nothing pending");
    }
    for state in ["a".repeat(512), "é".repeat(256)] {
        let mut r = req();
        r.state = Some(state.clone());
        assert!(
            to_consent(&send(&h, &mut b, &r).await),
            "state of {} bytes",
            state.len()
        );
        r.response_type = Some("token".into());
        let a = send(&h, &mut b, &r).await;
        let (_, params) = split(&location(&a).expect("an error redirect"));
        assert_eq!(param(&params, "state"), Some(state.as_str()), "verbatim");
    }
}

// ----- Checks 3 to 6: an error redirect with state and iss (invariant 15) -----

#[tokio::test]
async fn a_response_type_other_than_code_is_unsupported() {
    let (_idp, h, mut b) = setup().await;
    for rt in [Some("token"), Some("code id_token"), Some("CODE"), None] {
        let mut r = req();
        r.response_type = rt.map(Into::into);
        assert_error_redirect(
            &send(&h, &mut b, &r).await,
            WEB_CB,
            "unsupported_response_type",
        );
    }
}

#[tokio::test]
async fn a_challenge_must_be_43_base64url_characters_with_method_s256() {
    let (_idp, h, mut b) = setup().await;
    let good = req().code_challenge.unwrap();
    let cases: Vec<(Option<String>, Option<&str>)> = vec![
        (None, Some("S256")),
        (Some(good[..42].to_string()), Some("S256")),
        (Some(format!("{good}A")), Some("S256")),
        (Some(format!("{}+", &good[..42])), Some("S256")),
        (Some(format!("{}=", &good[..42])), Some("S256")),
        // RFC 7636 would read a missing method as `plain` (ADR-0002).
        (Some(good.clone()), None),
        (Some(good.clone()), Some("plain")),
        (Some(good.clone()), Some("s256")),
        (Some(good.clone()), Some("S512")),
    ];
    for (c, m) in cases {
        let mut r = req();
        r.code_challenge = c;
        r.code_challenge_method = m.map(Into::into);
        let a = send(&h, &mut b, &r).await;
        assert_error_redirect(&a, WEB_CB, "invalid_request");
    }
    assert!(to_consent(&send(&h, &mut b, &req()).await), "control");
}

/// A parameter given twice, but `resource`, is `invalid_request` (RFC
/// 6749, section 3.1), even one whose absence alone would pass: two
/// `scope`s, where no `scope` gives the default.
#[tokio::test]
async fn a_parameter_given_twice_is_invalid_request() {
    let (_idp, h, mut b) = setup().await;
    let mut r = req().scope("notes:read");
    r.extra.push(("scope".into(), "notes:read".into()));
    assert_error_redirect(&send(&h, &mut b, &r).await, WEB_CB, "invalid_request");
    assert!(
        to_consent(&send(&h, &mut b, &req().scope("notes:read")).await),
        "control"
    );
}

#[tokio::test]
async fn exactly_one_configured_resource_is_required() {
    let (_idp, h, mut b) = setup().await;
    for resources in [vec![], vec![MCP, FILES], vec![MCP, MCP], vec![UNCONFIGURED]] {
        let mut r = req();
        r.resources = resources.iter().map(|s| s.to_string()).collect();
        assert_error_redirect(&send(&h, &mut b, &r).await, WEB_CB, "invalid_target");
    }
}

#[tokio::test]
async fn every_requested_scope_must_be_declared() {
    let (_idp, h, mut b) = setup().await;
    for scope in [
        "notes:delete",
        "notes:read notes:delete",
        "notes:read  calendar:read",
    ] {
        let r = req().scope(scope);
        assert_error_redirect(&send(&h, &mut b, &r).await, WEB_CB, "invalid_scope");
    }
    assert!(
        to_consent(&send(&h, &mut b, &req().scope("notes:read")).await),
        "control"
    );
}

#[tokio::test]
async fn the_checks_run_in_order() {
    let (_idp, h, mut b) = setup().await;
    // Each request fails its check and every later one: the earliest
    // failing check answers.
    let mut r = req().scope("undeclared");
    r.resources = vec![];
    r.code_challenge_method = Some("plain".into());
    r.response_type = Some("token".into());
    assert_error_redirect(
        &send(&h, &mut b, &r).await,
        WEB_CB,
        "unsupported_response_type",
    );
    r.response_type = Some("code".into());
    assert_error_redirect(&send(&h, &mut b, &r).await, WEB_CB, "invalid_request");
    r.code_challenge_method = Some("S256".into());
    assert_error_redirect(&send(&h, &mut b, &r).await, WEB_CB, "invalid_target");
    r.resources = vec![MCP.into()];
    assert_error_redirect(&send(&h, &mut b, &r).await, WEB_CB, "invalid_scope");
}

// ----- The pending authorization (D3; invariant 13) -----

#[tokio::test]
async fn the_authorize_cookie_is_host_bound_and_holds_256_random_bits() {
    let (_idp, h, mut b) = setup().await;
    let a = send(&h, &mut b, &req()).await;
    let set: Vec<&str> = a
        .headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter(|v| v.starts_with(&format!("{AUTHORIZE_COOKIE}=")))
        .collect();
    assert_eq!(set.len(), 1, "one authorize cookie: {set:?}");
    let attrs: Vec<&str> = set[0].split(';').map(str::trim).collect();
    for want in ["Path=/", "HttpOnly", "Secure", "SameSite=Lax"] {
        assert!(attrs.contains(&want), "{want} in {}", set[0]);
    }
    assert!(!set[0].to_ascii_lowercase().contains("domain="));
    let value = b.authorize_cookie().unwrap();
    assert_eq!(value.len(), 43, "32 bytes, base64url without padding");
    assert!(value
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
}

#[tokio::test]
async fn each_authorization_gets_a_fresh_pending_id() {
    let (_idp, h, mut b) = setup().await;
    let mut seen = HashSet::new();
    for _ in 0..50 {
        assert!(to_consent(&send(&h, &mut b, &req()).await));
        assert!(
            seen.insert(b.authorize_cookie().unwrap()),
            "an id was reused"
        );
    }
}

#[tokio::test]
async fn a_full_pending_table_answers_503_and_frees_at_the_lifetime() {
    let (_idp, h, mut b) = setup().await;
    for i in 0..MAX_PENDING_AUTHORIZATIONS {
        let a = send(&h, &mut b, &req()).await;
        assert!(to_consent(&a), "request {i}: {}", a.status);
    }
    let a = send(&h, &mut b, &req()).await;
    assert_eq!(a.status, 503, "a full table refuses, and evicts nothing");
    assert!(location(&a).is_none());
    h.clock.advance(Duration::from_secs(PENDING_TTL));
    assert!(
        to_consent(&send(&h, &mut b, &req()).await),
        "expired entries free the table"
    );
}

// ----- What the code carries -----

#[tokio::test]
async fn no_scope_gives_the_declared_default() {
    let (_idp, h, mut b) = setup().await;
    // `desktop` is allowed every declared scope, so the default is
    // granted whole (D9): `notes:read calendar:read`.
    let v = verifier(4);
    let r = Req::new(DESKTOP.id, "http://127.0.0.1:9/callback", &v);
    let code = code_for(&h, &mut b, &r).await;
    let a = post_token(
        &h.router,
        &redeem_form(
            DESKTOP.id,
            &code,
            Some("http://127.0.0.1:9/callback"),
            Some(&v),
            None,
        ),
        &[],
    )
    .await;
    assert_eq!(a.status, 200, "{}", a.text());
    assert_eq!(a.json()["scope"], "notes:read calendar:read");
}

#[tokio::test]
async fn no_request_parameter_names_the_principal() {
    let (_idp, h, mut b) = setup().await;
    let v = verifier(5);
    let mut r = Req::new(WEB.id, WEB_CB, &v);
    for name in [
        "sub",
        "subject",
        "login_hint",
        "principal",
        "id_token_hint",
        "user",
    ] {
        r.extra.push((name.into(), "mallory".into()));
    }
    let code = code_for(&h, &mut b, &r).await;
    let a = post_token(
        &h.router,
        &redeem_form(WEB.id, &code, Some(WEB_CB), Some(&v), None),
        &[],
    )
    .await;
    assert_eq!(a.status, 200, "{}", a.text());
    let (_, claims) = parts(a.json()["access_token"].as_str().unwrap());
    assert_eq!(
        claims["sub"], ALICE,
        "the session's principal (invariant 19)"
    );
    assert_eq!(claims["jf_idp"], h.upstream.as_str());
}

/// D37 at `/authorize` (D43): after checks 5 and 6, the resource and every
/// requested scope must be allowed to the client, with `/token`'s tags.
/// `bare` is allowed nothing, so its request is `invalid_target`; `web`,
/// allowed `notes:read` and `calendar:read` at the MCP resource, is
/// `invalid_scope` for `notes:write` and `invalid_target` for the files
/// resource. A declared but disallowed scope comes after an undeclared one.
#[tokio::test]
async fn a_scope_or_resource_the_client_is_not_allowed_is_refused() {
    let (_idp, h, mut b) = setup().await;
    let mut bare = Req::new(BARE.id, BARE.redirect_uris[0], &verifier(6)).scope("notes:read");
    bare.state = Some(STATE.into());
    assert_error_redirect(
        &send(&h, &mut b, &bare).await,
        BARE.redirect_uris[0],
        "invalid_target",
    );
    assert_error_redirect(
        &send(&h, &mut b, &req().scope("notes:write")).await,
        WEB_CB,
        "invalid_scope",
    );
    assert_error_redirect(
        &send(&h, &mut b, &req().scope("notes:read notes:write")).await,
        WEB_CB,
        "invalid_scope",
    );
    let mut files = req().scope("notes:read");
    files.resources = vec![FILES.into()];
    assert_error_redirect(&send(&h, &mut b, &files).await, WEB_CB, "invalid_target");
    // Order: an undeclared scope is check 6, before the client's resource.
    let mut both = req().scope("undeclared");
    both.resources = vec![FILES.into()];
    assert_error_redirect(&send(&h, &mut b, &both).await, WEB_CB, "invalid_scope");
    // And the client's resource before its scopes.
    let mut order = req().scope("notes:write");
    order.resources = vec![FILES.into()];
    assert_error_redirect(&send(&h, &mut b, &order).await, WEB_CB, "invalid_target");
    assert!(
        to_consent(&send(&h, &mut b, &req().scope("notes:read calendar:read")).await),
        "control"
    );
}

/// With no `scope`, the default's names the client is allowed (D9, as at
/// `/token`; D43): `indexer-web` is allowed `notes:read` alone, so of the
/// default, `notes:read calendar:read`, its code carries `notes:read`.
#[tokio::test]
async fn no_scope_gives_the_defaults_names_the_client_is_allowed() {
    let (_idp, h, mut b) = setup().await;
    let v = verifier(8);
    let r = Req::new(CONFIDENTIAL_ID, CONFIDENTIAL_REDIRECT, &v);
    let code = code_for(&h, &mut b, &r).await;
    let digest = janiform::TokenDigest::from_bytes(common::authorize::sha256(&code));
    let grant = janiform::GrantId::new("g-test");
    match h
        .grants
        .take_code(&digest, &grant, h.clock.now())
        .await
        .unwrap()
    {
        janiform::CodeTake::Fresh { code: rec, .. } => {
            assert_eq!(rec.scope, vec!["notes:read".to_string()])
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_confidential_client_with_redirect_uris_can_be_authorized() {
    let (_idp, h, mut b) = setup().await;
    let r = Req::new(CONFIDENTIAL_ID, CONFIDENTIAL_REDIRECT, &verifier(7)).scope("notes:read");
    assert!(to_consent(&send(&h, &mut b, &r).await));
}

// ----- Metadata -----

#[tokio::test]
async fn the_metadata_advertises_the_authorization_endpoint_and_public_clients() {
    let (_idp, h, _b) = setup().await;
    let m = call(&h.router, "GET", METADATA_PATH).await.json();
    assert_eq!(m["authorization_endpoint"], format!("{ISSUER}/authorize"));
    assert_eq!(m["response_types_supported"], serde_json::json!(["code"]));
    let grants: HashSet<&str> = m["grant_types_supported"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert_eq!(
        grants,
        HashSet::from(["authorization_code", "client_credentials", "refresh_token"])
    );
    let methods: HashSet<&str> = m["token_endpoint_auth_methods_supported"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert_eq!(methods, HashSet::from(["private_key_jwt", "none"]));
    assert_eq!(
        m["code_challenge_methods_supported"],
        serde_json::json!(["S256"])
    );
    assert_eq!(m["authorization_response_iss_parameter_supported"], true);
}
