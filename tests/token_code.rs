//! `POST {issuer}/token` with `grant_type=authorization_code` (#25
//! increment 3; design page, "Request flows"), by example: a code is
//! redeemed only by its client, with its redirect URI, before its expiry,
//! with a verifier whose S256 hash is its challenge, for its resource
//! (invariant 12); the checks' positions as far as an answer shows them;
//! what a token from a code carries (invariants 1, 2, 24); and that the
//! route answers alike with and without a session cookie (invariant 27).
//!
//! Positions. Check 1 (client authentication) before check 2 (the take)
//! shows as `invalid_client` with the code left unspent; check 2 before
//! checks 3 to 7 shows as a refused request that has spent the code; checks
//! 3 to 6 before 7 shows as `invalid_grant` where both would fail. Checks 3
//! to 6 all answer `invalid_grant` after the take, so their order among
//! themselves is not visible from outside; their audit tags (see
//! `tests/authorize_audit.rs`) do not tell them apart either.
//!
//! Mutants (`scripts/mutants-authorize.sh`): the verifier's length clause
//! (`pkce-length`) or alphabet clause (`pkce-alphabet`) dropped; a public
//! client's `client_secret` (`pub-secret`) or `Authorization` header
//! (`pub-auth-header`) let through.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::authorize::{
    code_for, confidential_key, host, redeem_form, session, verifier, whoami_with, AsHost, Browser,
    Call, Opts, Recording, Req, Upstream, ALICE, BOB, CODE_TTL, CONFIDENTIAL_ID,
    CONFIDENTIAL_REDIRECT, DESKTOP, WEB,
};
use common::fake_idp::FakeIdp;
use common::token::{
    header, parts, post_token, sign, Answer, ASSERTION_TYPE, FILES, ISSUER, MCP, TTL, UNCONFIGURED,
};
use janiform::{Clock, CodeTake, GrantActivation, MemoryGrantStore, SESSION_COOKIE};
use serde_json::json;

const WEB_CB: &str = "https://client.test/cb";

struct Setup {
    _idp: FakeIdp,
    h: AsHost,
    b: Browser,
    store: Arc<Recording>,
}

async fn setup() -> Setup {
    let idp = FakeIdp::start().await;
    let store = Recording::new(MemoryGrantStore::default());
    let h = host(
        Upstream::Fake(&idp),
        Opts {
            grants: Some(store.clone()),
            ..Opts::default()
        },
    )
    .await;
    let s = session(&h, ALICE, None).await;
    Setup {
        _idp: idp,
        h,
        b: Browser::with_session(&s),
        store,
    }
}

/// A code of `web` for `notes:read` at the MCP resource, and its verifier.
async fn web_code(s: &mut Setup, seed: u64) -> (String, String) {
    let v = verifier(seed);
    let code = code_for(
        &s.h,
        &mut s.b,
        &Req::new(WEB.id, WEB_CB, &v).scope("notes:read"),
    )
    .await;
    (code, v)
}

async fn redeem(s: &Setup, form: &[(String, String)]) -> Answer {
    post_token(&s.h.router, form, &[]).await
}

fn ok(a: &Answer) {
    assert_eq!(a.status, 200, "{}", a.text());
    assert!(a.json()["access_token"].is_string(), "{}", a.text());
}

fn refused(a: &Answer, status: u16, error: &str) {
    assert_eq!(
        (a.status.as_u16(), a.error().as_deref()),
        (status, Some(error)),
        "{}",
        a.text()
    );
    assert!(a.json().get("access_token").is_none());
}

/// The grants activated so far.
fn activated(store: &Recording) -> usize {
    store
        .calls()
        .iter()
        .filter(|c| matches!(c, Call::Activate(_, GrantActivation::Activated)))
        .count()
}

fn takes(store: &Recording) -> usize {
    store
        .calls()
        .iter()
        .filter(|c| matches!(c, Call::TakeCode(..)))
        .count()
}

// ----- The happy path, and what the token carries -----

#[tokio::test]
async fn a_code_redeemed_by_its_public_client_gets_a_user_token() {
    let mut s = setup().await;
    let (code, v) = web_code(&mut s, 1).await;
    let a = redeem(
        &s,
        &redeem_form(WEB.id, &code, Some(WEB_CB), Some(&v), None),
    )
    .await;
    ok(&a);
    let body = a.json();
    assert_eq!(body["token_type"], "Bearer");
    // The host clock stands still at a real time, so partway through a
    // second: the whole seconds left are the lifetime less that part.
    let into_second =
        s.h.clock
            .now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
    let begun = u64::from(into_second.subsec_nanos() > 0);
    assert_eq!(body["expires_in"], TTL - begun);
    assert_eq!(body["scope"], "notes:read");
    assert!(
        body.get("refresh_token").is_none(),
        "no refresh grant before increment 5"
    );
    assert_eq!(a.header("cache-control"), Some("no-store"));
    let token = body["access_token"].as_str().unwrap();
    let (head, claims) = parts(token);
    assert_eq!(head["typ"], "at+jwt");
    assert_eq!(claims["iss"], ISSUER);
    assert_eq!(claims["sub"], ALICE);
    assert_eq!(claims["jf_idp"], s.h.upstream.as_str());
    assert_eq!(claims["aud"], MCP);
    assert_eq!(claims["client_id"], WEB.id);
    assert_eq!(claims["scope"], "notes:read");
    assert!(
        claims["jf_grant"].is_string(),
        "a user token names its grant (D12)"
    );
    assert_eq!(
        claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap(),
        TTL
    );
    assert_eq!(
        whoami_with(&s.h, token).await,
        Ok((ALICE.to_string(), s.h.upstream.clone())),
        "the token opens the resource as the session's principal (ADR-0017)"
    );
    assert_eq!(
        activated(&s.store),
        1,
        "the grant is active before the answer"
    );
}

#[tokio::test]
async fn the_resource_may_be_named_again_if_it_is_the_codes() {
    let mut s = setup().await;
    let (code, v) = web_code(&mut s, 2).await;
    let a = redeem(
        &s,
        &redeem_form(WEB.id, &code, Some(WEB_CB), Some(&v), Some(MCP)),
    )
    .await;
    ok(&a);
}

#[tokio::test]
async fn a_confidential_client_redeems_with_its_assertion() {
    let mut s = setup().await;
    let v = verifier(3);
    let r = Req::new(CONFIDENTIAL_ID, CONFIDENTIAL_REDIRECT, &v).scope("notes:read");
    let code = code_for(&s.h, &mut s.b, &r).await;
    // By client_id alone, as a public client would: refused before the
    // code is taken (check 1 before check 2), so the code is still good.
    let a = redeem(
        &s,
        &redeem_form(
            CONFIDENTIAL_ID,
            &code,
            Some(CONFIDENTIAL_REDIRECT),
            Some(&v),
            None,
        ),
    )
    .await;
    refused(&a, 401, "invalid_client");
    assert_eq!(takes(&s.store), 0);
    let now =
        s.h.clock
            .now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
    let key = confidential_key();
    let assertion = sign(
        &header(&key),
        &json!({
            "iss": CONFIDENTIAL_ID, "sub": CONFIDENTIAL_ID, "aud": ISSUER,
            "exp": now + 60, "iat": now, "jti": "code-1",
        }),
        &key,
    );
    let mut form = redeem_form(
        CONFIDENTIAL_ID,
        &code,
        Some(CONFIDENTIAL_REDIRECT),
        Some(&v),
        None,
    );
    form.push(("client_assertion_type".into(), ASSERTION_TYPE.into()));
    form.push(("client_assertion".into(), assertion));
    ok(&redeem(&s, &form).await);
}

// ----- Each check, beside a control (invariant 12) -----

#[tokio::test]
async fn an_unknown_client_is_invalid_client_and_spends_nothing() {
    let mut s = setup().await;
    let (code, v) = web_code(&mut s, 4).await;
    for client in ["nobody", ""] {
        let a = redeem(
            &s,
            &redeem_form(client, &code, Some(WEB_CB), Some(&v), None),
        )
        .await;
        refused(&a, 401, "invalid_client");
    }
    assert_eq!(
        takes(&s.store),
        0,
        "client authentication runs before the take"
    );
    ok(&redeem(
        &s,
        &redeem_form(WEB.id, &code, Some(WEB_CB), Some(&v), None),
    )
    .await);
}

/// A redemption form of `web` for `code`, with the parameter `name` left
/// out.
fn redeem_form_without(name: &str, code: &str, verifier: &str) -> Vec<(String, String)> {
    let mut form = redeem_form(WEB.id, code, Some(WEB_CB), Some(verifier), None);
    form.retain(|(k, _)| k != name);
    form
}

/// `code` is REQUIRED (RFC 6749, section 4.1.3): a redemption without it
/// is `invalid_request`, and nothing is taken. The same form with the code
/// is redeemed.
#[tokio::test]
async fn a_redemption_without_its_code_is_invalid_request() {
    let mut s = setup().await;
    let (code, v) = web_code(&mut s, 21).await;
    let a = redeem(&s, &redeem_form_without("code", &code, &v)).await;
    refused(&a, 400, "invalid_request");
    assert_eq!(takes(&s.store), 0);
    ok(&redeem(
        &s,
        &redeem_form(WEB.id, &code, Some(WEB_CB), Some(&v), None),
    )
    .await);
}

/// `grant_type` is REQUIRED (RFC 6749, section 4.1.3): a redemption
/// without it is `invalid_request`, and its code is not spent.
#[tokio::test]
async fn a_redemption_without_a_grant_type_is_invalid_request() {
    let mut s = setup().await;
    let (code, v) = web_code(&mut s, 22).await;
    let a = redeem(&s, &redeem_form_without("grant_type", &code, &v)).await;
    refused(&a, 400, "invalid_request");
    assert_eq!(takes(&s.store), 0);
    ok(&redeem(
        &s,
        &redeem_form(WEB.id, &code, Some(WEB_CB), Some(&v), None),
    )
    .await);
}

#[tokio::test]
async fn an_unknown_code_is_invalid_grant() {
    let mut s = setup().await;
    let (code, v) = web_code(&mut s, 5).await;
    let mut other = code.clone();
    other.replace_range(..1, if code.starts_with('A') { "B" } else { "A" });
    let a = redeem(
        &s,
        &redeem_form(WEB.id, &other, Some(WEB_CB), Some(&v), None),
    )
    .await;
    refused(&a, 400, "invalid_grant");
    ok(&redeem(
        &s,
        &redeem_form(WEB.id, &code, Some(WEB_CB), Some(&v), None),
    )
    .await);
}

#[tokio::test]
async fn a_code_presented_by_another_client_is_refused_and_spent() {
    let mut s = setup().await;
    let (code, v) = web_code(&mut s, 6).await;
    let a = redeem(
        &s,
        &redeem_form(DESKTOP.id, &code, Some(WEB_CB), Some(&v), None),
    )
    .await;
    refused(&a, 400, "invalid_grant");
    // Taking first spends a stolen code: its own client is now refused
    // too, and the grant the theft reserved never activates.
    let a = redeem(
        &s,
        &redeem_form(WEB.id, &code, Some(WEB_CB), Some(&v), None),
    )
    .await;
    refused(&a, 400, "invalid_grant");
    assert_eq!(activated(&s.store), 0);
}

#[tokio::test]
async fn the_redirect_uri_must_be_present_and_the_codes() {
    for redirect in [
        None,
        Some("https://client.test/cb/"),
        Some("http://localhost:8080/cb"),
    ] {
        let mut s = setup().await;
        let (code, v) = web_code(&mut s, 7).await;
        let a = redeem(&s, &redeem_form(WEB.id, &code, redirect, Some(&v), None)).await;
        refused(&a, 400, "invalid_grant");
        assert_eq!(activated(&s.store), 0, "redirect {redirect:?}");
    }
}

#[tokio::test]
async fn a_code_is_dead_at_its_expiry_on_the_host_clock() {
    let mut s = setup().await;
    let (code, v) = web_code(&mut s, 8).await;
    s.h.clock.advance(Duration::from_secs(CODE_TTL - 1));
    ok(&redeem(
        &s,
        &redeem_form(WEB.id, &code, Some(WEB_CB), Some(&v), None),
    )
    .await);
    let (code, v) = web_code(&mut s, 9).await;
    s.h.clock.advance(Duration::from_secs(CODE_TTL));
    let a = redeem(
        &s,
        &redeem_form(WEB.id, &code, Some(WEB_CB), Some(&v), None),
    )
    .await;
    refused(&a, 400, "invalid_grant");
}

#[tokio::test]
async fn the_verifier_must_hash_to_the_challenge() {
    let mut s = setup().await;
    let (code0, v0) = web_code(&mut s, 10).await;
    ok(&redeem(
        &s,
        &redeem_form(WEB.id, &code0, Some(WEB_CB), Some(&v0), None),
    )
    .await);
    let challenge = common::authorize::challenge(&verifier(11));
    let cases: Vec<Option<String>> = vec![
        None,
        Some(verifier(12)),
        // The challenge itself: what `plain` would accept (ADR-0002).
        Some(challenge),
        Some(verifier(11)[..42].to_string()),
        Some(format!("{}{}", verifier(11), "a".repeat(86))),
        Some(format!("{}!", &verifier(11)[..42])),
    ];
    for bad in cases {
        let (code, _v) = web_code(&mut s, 11).await;
        let a = redeem(
            &s,
            &redeem_form(WEB.id, &code, Some(WEB_CB), bad.as_deref(), None),
        )
        .await;
        refused(&a, 400, "invalid_grant");
    }
    assert_eq!(activated(&s.store), 1, "only the control activated");
}

#[tokio::test]
async fn a_verifier_of_43_to_128_characters_is_accepted() {
    let mut s = setup().await;
    for len in [43usize, 128] {
        let v: String = "a-._~0".chars().cycle().take(len).collect();
        let r = Req::new(WEB.id, WEB_CB, &v).scope("notes:read");
        let code = code_for(&s.h, &mut s.b, &r).await;
        ok(&redeem(
            &s,
            &redeem_form(WEB.id, &code, Some(WEB_CB), Some(&v), None),
        )
        .await);
    }
}

/// The verifier's own clause of check 6: 43 to 128 characters of RFC
/// 7636's alphabet (section 4.1). Each verifier here hashes to its code's
/// challenge, so the length or the alphabet alone is the reason it is
/// refused.
#[tokio::test]
async fn a_verifier_outside_the_length_or_alphabet_is_refused_though_it_hashes_to_the_challenge() {
    let mut s = setup().await;
    let cases = [
        "a".repeat(42),
        "a".repeat(129),
        format!("{}+", "a".repeat(42)),
    ];
    for v in cases {
        let r = Req::new(WEB.id, WEB_CB, &v).scope("notes:read");
        let code = code_for(&s.h, &mut s.b, &r).await;
        let a = redeem(
            &s,
            &redeem_form(WEB.id, &code, Some(WEB_CB), Some(&v), None),
        )
        .await;
        refused(&a, 400, "invalid_grant");
    }
    assert_eq!(activated(&s.store), 0);
    // Control: the same shape at 43 characters is accepted.
    let v = "a".repeat(43);
    let r = Req::new(WEB.id, WEB_CB, &v).scope("notes:read");
    let code = code_for(&s.h, &mut s.b, &r).await;
    ok(&redeem(
        &s,
        &redeem_form(WEB.id, &code, Some(WEB_CB), Some(&v), None),
    )
    .await);
}

/// A public client authenticates by `client_id` alone: one that also sends
/// a `client_secret`, or an `Authorization` header, is `invalid_client`
/// at check 1, before the take, so its code is not spent.
#[tokio::test]
async fn a_public_client_with_a_secret_or_an_authorization_header_is_invalid_client() {
    let mut s = setup().await;
    let (code, v) = web_code(&mut s, 20).await;
    let mut with_secret = redeem_form(WEB.id, &code, Some(WEB_CB), Some(&v), None);
    with_secret.push(("client_secret".into(), "not-a-secret".into()));
    refused(&redeem(&s, &with_secret).await, 401, "invalid_client");
    let a = post_token(
        &s.h.router,
        &redeem_form(WEB.id, &code, Some(WEB_CB), Some(&v), None),
        &[("authorization", "Basic d2ViOm5vdC1hLXNlY3JldA==")],
    )
    .await;
    refused(&a, 401, "invalid_client");
    // RFC 6749, section 5.2: the scheme the client used.
    assert_eq!(
        a.header("www-authenticate"),
        Some(r#"Basic realm="janiform""#)
    );
    assert_eq!(takes(&s.store), 0, "refused before the take");
    ok(&redeem(
        &s,
        &redeem_form(WEB.id, &code, Some(WEB_CB), Some(&v), None),
    )
    .await);
}

#[tokio::test]
async fn a_resource_other_than_the_codes_is_invalid_target() {
    for resource in [FILES, UNCONFIGURED] {
        let mut s = setup().await;
        let (code, v) = web_code(&mut s, 13).await;
        let a = redeem(
            &s,
            &redeem_form(WEB.id, &code, Some(WEB_CB), Some(&v), Some(resource)),
        )
        .await;
        refused(&a, 400, "invalid_target");
        assert_eq!(activated(&s.store), 0);
    }
}

#[tokio::test]
async fn the_grant_checks_run_before_the_resource_check() {
    let mut s = setup().await;
    let (code, _v) = web_code(&mut s, 14).await;
    let a = redeem(
        &s,
        &redeem_form(
            WEB.id,
            &code,
            Some(WEB_CB),
            Some(&verifier(99)),
            Some(FILES),
        ),
    )
    .await;
    refused(&a, 400, "invalid_grant");
}

#[tokio::test]
async fn a_refused_redemption_leaves_its_grant_pending_and_unactivated() {
    let mut s = setup().await;
    let (code, _v) = web_code(&mut s, 15).await;
    let a = redeem(
        &s,
        &redeem_form(WEB.id, &code, Some(WEB_CB), Some(&verifier(98)), None),
    )
    .await;
    refused(&a, 400, "invalid_grant");
    let fresh = s
        .store
        .calls()
        .iter()
        .filter(|c| matches!(c, Call::TakeCode(_, _, CodeTake::Fresh { .. })))
        .count();
    assert_eq!(fresh, 1, "the code was taken");
    assert_eq!(activated(&s.store), 0, "and its grant never activated");
}

// ----- Cookie blindness (invariant 27) -----

/// The answer with its token's varying parts (`jti`, `jf_grant`) set
/// aside: status, header names and values but `date`, and the body with
/// the token replaced by its claims less those two.
fn shape(a: &Answer) -> serde_json::Value {
    let mut headers: Vec<(String, String)> = a
        .headers
        .iter()
        .filter(|(k, _)| *k != "date")
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();
    headers.sort();
    let mut body = a.json();
    if let Some(t) = body.get("access_token").and_then(|t| t.as_str()) {
        let (head, mut claims) = parts(t);
        for k in ["jti", "jf_grant"] {
            claims.as_object_mut().unwrap().remove(k);
        }
        body["access_token"] = json!({ "header": head, "claims": claims });
    }
    json!({ "status": a.status.as_u16(), "headers": headers, "body": body })
}

#[tokio::test]
async fn a_redemption_answers_alike_with_and_without_a_session_cookie() {
    let mut s = setup().await;
    let bob = session(&s.h, BOB, None).await;
    let cookie = format!("{SESSION_COOKIE}={bob}");
    let (c1, v1) = web_code(&mut s, 16).await;
    let (c2, v2) = web_code(&mut s, 17).await;
    let without = redeem(&s, &redeem_form(WEB.id, &c1, Some(WEB_CB), Some(&v1), None)).await;
    let with = post_token(
        &s.h.router,
        &redeem_form(WEB.id, &c2, Some(WEB_CB), Some(&v2), None),
        &[("cookie", cookie.as_str())],
    )
    .await;
    ok(&without);
    assert_eq!(
        shape(&with),
        shape(&without),
        "bob's cookie changes nothing"
    );
    let (_, claims) = parts(with.json()["access_token"].as_str().unwrap());
    assert_eq!(
        claims["sub"], ALICE,
        "the code's principal, never the cookie's"
    );
    for code in [c1.as_str(), "no-such-code"] {
        let form = redeem_form(WEB.id, code, Some(WEB_CB), Some(&v1), None);
        let a = post_token(&s.h.router, &form, &[]).await;
        let b = post_token(&s.h.router, &form, &[("cookie", cookie.as_str())]).await;
        refused(&a, 400, "invalid_grant");
        assert_eq!(shape(&a), shape(&b));
    }
}

#[tokio::test]
async fn a_redemption_answers_cors_without_credentials() {
    let mut s = setup().await;
    let (code, v) = web_code(&mut s, 18).await;
    let a = post_token(
        &s.h.router,
        &redeem_form(WEB.id, &code, Some(WEB_CB), Some(&v), None),
        &[("origin", "https://client.test")],
    )
    .await;
    ok(&a);
    assert_eq!(a.header("access-control-allow-origin"), Some("*"));
    assert!(a.header("access-control-allow-credentials").is_none());
}
