//! The consent step (#25 increment 3; design page, "`GET
//! {issuer}/consent`", "`POST {issuer}/consent`", D13, D14), by example:
//! the page's headers and escaping (invariant 18) and a host's renderer;
//! the answer's checks in order, each beside a control (invariant 17); the
//! redirect a decision sends, with `state` and `iss` (invariant 15); the
//! code as it reaches the store, a digest (invariant 13); and remembered
//! consent for pre-registered clients (D13).
//!
//! Every client in increment 3 is pre-registered; remembered consent is
//! eligible for a confidential one, never for a public one (D50), and a
//! CIMD client always sees the page, which is increment 4's to test.
//!
//! Mutants (`scripts/mutants-authorize.sh`): a public client's remembered
//! consent honoured (`d50-public-remembered`, not yet run), or written
//! (`d50-public-written`, pointed at the consent answer's `remember` when
//! pending authorizations moved into the pending store, janiform#156, run
//! locally and killed by `a_public_clients_consent_is_never_remembered`).
//!
//! Mutant (`scripts/mutants-authorize.sh`): the pages served
//! `Referrer-Policy: no-referrer` again (`18-no-referrer`), under which a
//! browser posts the form with `Origin: null`.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::audit::Gate;
use common::authorize::{
    allow, assert_auto_post, code_for, confidential_key, host, is_consent_route, location, param,
    session, sha256, split, verifier, AsHost, Browser, Call, Opts, Recording, Req, Upstream, ALICE,
    BOB, CODE_TTL, CONFIDENTIAL_ID, CONFIDENTIAL_REDIRECT, CONSENT_PATH, DESKTOP, ORIGIN,
    PENDING_TTL, WEB,
};
use common::fake_idp::FakeIdp;
use common::token::{jwks, Answer, ClientKey, FILES, ISSUER, MCP};
use janiform::{
    Client, ClientId, Clients, Clock, CodePut, ConsentRenderer, ConsentView, GrantStore, IssuerId,
    MemoryGrantStore, SubjectId, TokenDigest, SESSION_COOKIE,
};

const WEB_CB: &str = "https://client.test/cb";
const STATE: &str = "st 9/é&x=y";

fn req() -> Req {
    let mut r = Req::new(WEB.id, WEB_CB, &verifier(1)).scope("notes:read");
    r.state = Some(STATE.into());
    r
}

struct Setup {
    _idp: FakeIdp,
    h: AsHost,
    b: Browser,
    store: Arc<Recording>,
}

async fn setup_with(opts: Opts) -> Setup {
    let idp = FakeIdp::start().await;
    let store = Recording::new(MemoryGrantStore::default());
    let opts = Opts {
        grants: Some(store.clone()),
        ..opts
    };
    let h = host(Upstream::Fake(&idp), opts).await;
    let s = session(&h, ALICE, None).await;
    Setup {
        _idp: idp,
        h,
        b: Browser::with_session(&s),
        store,
    }
}

async fn setup() -> Setup {
    setup_with(Opts::default()).await
}

/// Sends `req` to /authorize and expects the consent route.
async fn start(s: &mut Setup, r: &Req) {
    let a = s.b.get(&s.h.router, &r.path()).await;
    assert!(
        a.status.is_redirection() && location(&a).is_some_and(|l| is_consent_route(&l)),
        "/authorize answered {} {:?}",
        a.status,
        location(&a)
    );
}

fn codes_stored(store: &Recording) -> usize {
    store
        .calls()
        .iter()
        .filter(|c| matches!(c, Call::PutCode(_, CodePut::Stored)))
        .count()
}

fn assert_code_redirect(a: &Answer) -> String {
    assert_code_redirect_to(a, WEB_CB)
}

fn assert_code_redirect_to(a: &Answer, cb: &str) -> String {
    assert!(a.status.is_redirection(), "{} {}", a.status, a.text());
    let loc = location(a).unwrap();
    assert!(!loc.contains('#'), "nothing in a fragment (invariant 26)");
    let (base, params) = split(&loc);
    assert_eq!(base, cb);
    assert_eq!(param(&params, "state"), Some(STATE));
    assert_eq!(param(&params, "iss"), Some(ISSUER));
    param(&params, "code").expect("a code").to_string()
}

// ----- GET {issuer}/consent (invariant 18) -----

#[tokio::test]
async fn the_consent_page_is_never_framed_or_cached_and_refers_only_its_own_origin() {
    let mut s = setup().await;
    start(&mut s, &req()).await;
    let page = s.b.get(&s.h.router, CONSENT_PATH).await;
    assert_eq!(page.status, 200);
    let csp = page.header("content-security-policy").unwrap_or_default();
    assert!(csp.contains("frame-ancestors 'none'"), "CSP: {csp}");
    assert_eq!(page.header("x-frame-options"), Some("DENY"));
    assert_eq!(page.header("cache-control"), Some("no-store"));
    // `same-origin`, not `no-referrer`: under `no-referrer` a browser sends
    // `Origin: null` on the form's POST, which check 1 refuses, so no
    // consent could ever be given. No referrer goes to another origin.
    assert_eq!(page.header("referrer-policy"), Some("same-origin"));
}

#[tokio::test]
async fn the_default_page_shows_the_request_and_carries_the_form_token() {
    let mut s = setup().await;
    start(&mut s, &req()).await;
    let page = s.b.get(&s.h.router, CONSENT_PATH).await.text();
    let token = s.b.authorize_cookie().unwrap();
    for shown in [
        "web",
        "client.test",
        MCP,
        "notes:read",
        "Read your notes",
        &token,
    ] {
        assert!(page.contains(shown), "the page shows {shown}");
    }
}

#[tokio::test]
async fn the_default_page_escapes_every_string_from_a_client() {
    // A client id a stranger could have chosen (CIMD, increment 4, takes
    // it from the client's own document). The redirect URI is not shown
    // but for its host, and cannot carry markup: `Clients::new` refuses a
    // URI the parser would percent-encode, as it does `<` and `>` in a
    // path, and a host cannot hold them.
    let id = "<b>id</b>\"'&";
    let cb = "https://client.test/cb";
    let clients = Clients::new([Client::public(id, [cb])
        .scopes(["notes:read"])
        .resources([MCP])])
    .unwrap();
    let mut s = setup_with(Opts {
        clients: Some(clients),
        ..Opts::default()
    })
    .await;
    start(&mut s, &Req::new(id, cb, &verifier(2)).scope("notes:read")).await;
    let page = s.b.get(&s.h.router, CONSENT_PATH).await;
    assert_eq!(page.status, 200);
    let text = page.text();
    assert!(!text.contains("<b>"), "the client id is escaped");
    assert!(text.contains("&lt;b&gt;id&lt;/b&gt;"));
}

/// A renderer that keeps the view it was given.
#[derive(Default)]
struct Keep(Mutex<Vec<ConsentView>>);

impl ConsentRenderer for Keep {
    fn render(&self, view: &ConsentView) -> String {
        self.0.lock().unwrap().push(view.clone());
        format!("<p>host page for {}</p>", view.client_id)
    }
}

#[tokio::test]
async fn a_host_renderer_gets_the_view_and_janiform_keeps_the_headers() {
    let keep = Arc::new(Keep::default());
    // `web` as registered, but allowed `notes:write` too, so the request
    // for a scope that implies another passes D37 at /authorize (D43).
    let clients = Clients::new([Client::public(WEB.id, WEB.redirect_uris.iter().copied())
        .scopes(["notes:read", "notes:write", "calendar:read"])
        .resources([MCP])])
    .unwrap();
    let mut s = setup_with(Opts {
        renderer: Some(keep.clone()),
        clients: Some(clients),
        ..Opts::default()
    })
    .await;
    start(&mut s, &req().scope("notes:write")).await;
    let page = s.b.get(&s.h.router, CONSENT_PATH).await;
    assert_eq!(page.status, 200);
    assert_eq!(page.text(), "<p>host page for web</p>");
    assert!(page
        .header("content-security-policy")
        .unwrap_or_default()
        .contains("frame-ancestors 'none'"));
    assert_eq!(page.header("x-frame-options"), Some("DENY"));
    let views = keep.0.lock().unwrap().clone();
    assert_eq!(views.len(), 1);
    let v = &views[0];
    assert_eq!(v.client_id, "web");
    assert_eq!(v.redirect_host, "client.test");
    assert!(!v.loopback_only, "`web` has a non-loopback URI");
    assert_eq!(v.resource, MCP);
    assert_eq!(v.form_action, format!("{ISSUER}/consent"));
    assert_eq!(Some(v.form_token.clone()), s.b.authorize_cookie());
    assert_eq!(v.scopes.len(), 1);
    assert_eq!(v.scopes[0].name, "notes:write");
    assert_eq!(v.scopes[0].description, "Change your notes");
    assert_eq!(v.scopes[0].implies, vec!["notes:read".to_string()]);
    assert!(
        !format!("{v:?}").contains(&v.form_token),
        "Debug hides the token"
    );
}

/// A private-use scheme (RFC 8252, section 7.1) has no host: the page names
/// the scheme, which is what decides the app the answer goes to.
#[tokio::test]
async fn a_redirect_uri_with_no_host_is_shown_by_its_scheme() {
    const APP_CB: &str = "com.example.app:/callback";
    let keep = Arc::new(Keep::default());
    for renderer in [None, Some(keep.clone())] {
        let clients = Clients::new([Client::public("native", [APP_CB])
            .scopes(["notes:read"])
            .resources([MCP])])
        .unwrap();
        let mut s = setup_with(Opts {
            renderer: renderer.clone().map(|r| r as _),
            clients: Some(clients),
            ..Opts::default()
        })
        .await;
        start(&mut s, &Req::new("native", APP_CB, &verifier(3))).await;
        let page = s.b.get(&s.h.router, CONSENT_PATH).await;
        if renderer.is_none() {
            assert!(
                page.text().contains("at <strong>com.example.app:</strong>"),
                "{}",
                page.text()
            );
        }
    }
    let views = keep.0.lock().unwrap().clone();
    assert_eq!(views[0].redirect_host, "com.example.app:");
    assert!(!views[0].loopback_only);
}

#[tokio::test]
async fn a_loopback_only_client_is_marked_for_the_warning() {
    let keep = Arc::new(Keep::default());
    let mut s = setup_with(Opts {
        renderer: Some(keep.clone()),
        ..Opts::default()
    })
    .await;
    start(
        &mut s,
        &Req::new(DESKTOP.id, "http://127.0.0.1:7/callback", &verifier(3)),
    )
    .await;
    s.b.get(&s.h.router, CONSENT_PATH).await;
    assert!(keep.0.lock().unwrap()[0].loopback_only);
}

#[tokio::test]
async fn without_a_live_pending_authorization_the_page_is_400() {
    let mut s = setup().await;
    assert_eq!(s.b.get(&s.h.router, CONSENT_PATH).await.status, 400, "none");
    start(&mut s, &req()).await;
    s.h.clock.advance(Duration::from_secs(PENDING_TTL - 1));
    assert_eq!(
        s.b.get(&s.h.router, CONSENT_PATH).await.status,
        200,
        "control"
    );
    s.h.clock.advance(Duration::from_secs(1));
    assert_eq!(
        s.b.get(&s.h.router, CONSENT_PATH).await.status,
        400,
        "dead at LOGIN_TTL"
    );
    start(&mut s, &req()).await;
    assert_code_redirect(&s.b.consent(&s.h.router, "allow").await);
    assert_eq!(s.b.get(&s.h.router, CONSENT_PATH).await.status, 400, "used");
}

#[tokio::test]
async fn a_get_never_issues_a_code() {
    let mut s = setup().await;
    start(&mut s, &req()).await;
    let token = s.b.authorize_cookie().unwrap();
    let a =
        s.b.get(
            &s.h.router,
            &format!("{CONSENT_PATH}?decision=allow&token={token}"),
        )
        .await;
    assert!(location(&a).is_none_or(|l| !l.contains("code=")));
    assert_eq!(codes_stored(&s.store), 0);
    // The pending authorization was not spent by the GET.
    assert_code_redirect(&s.b.consent(&s.h.router, "allow").await);
}

// ----- POST {issuer}/consent, checks in order (invariant 17) -----

#[tokio::test]
async fn a_cross_origin_post_is_refused_with_403_and_changes_nothing() {
    let mut s = setup().await;
    start(&mut s, &req()).await;
    let token = s.b.authorize_cookie().unwrap();
    for origin in [
        "https://evil.test",
        "null",
        "https://app.test.evil",
        "http://app.test",
        "https://app.test:8443",
        "https://sub.app.test",
    ] {
        let a =
            s.b.consent_with(&s.h.router, "allow", &token, Some(origin))
                .await;
        assert_eq!(a.status, 403, "Origin {origin}");
        assert!(location(&a).is_none());
    }
    assert_eq!(codes_stored(&s.store), 0);
    // Nothing changed: the same pending authorization still completes,
    // and so does a POST with no Origin at all.
    let a = s.b.consent_with(&s.h.router, "allow", &token, None).await;
    assert_code_redirect(&a);
}

#[tokio::test]
async fn the_origin_is_checked_before_the_form_token() {
    let mut s = setup().await;
    start(&mut s, &req()).await;
    let a =
        s.b.consent_with(
            &s.h.router,
            "allow",
            "not-the-token",
            Some("https://evil.test"),
        )
        .await;
    assert_eq!(a.status, 403);
}

#[tokio::test]
async fn the_form_token_must_equal_the_cookie() {
    let mut s = setup().await;
    start(&mut s, &req()).await;
    let token = s.b.authorize_cookie().unwrap();
    for wrong in ["", "x", &token[..42], &format!("{token}x")] {
        let a =
            s.b.consent_with(&s.h.router, "allow", wrong, Some(ORIGIN))
                .await;
        assert_eq!(a.status, 400, "token {wrong:?}");
        assert!(location(&a).is_none());
    }
    // The token without the cookie: a cross-site POST arrives so.
    let mut no_cookie = s.b.clone();
    no_cookie.cookies.remove(janiform::AUTHORIZE_COOKIE);
    let a = no_cookie
        .consent_with(&s.h.router, "allow", &token, Some(ORIGIN))
        .await;
    assert_eq!(a.status, 400);
    assert_eq!(codes_stored(&s.store), 0);
    // A refused form token spent nothing: check 3 was never reached.
    assert_code_redirect(&s.b.consent(&s.h.router, "allow").await);
}

#[tokio::test]
async fn a_pending_authorization_is_answered_once() {
    let mut s = setup().await;
    start(&mut s, &req()).await;
    let token = s.b.authorize_cookie().unwrap();
    assert_code_redirect(&s.b.consent(&s.h.router, "allow").await);
    for decision in ["allow", "deny"] {
        let a =
            s.b.consent_with(&s.h.router, decision, &token, Some(ORIGIN))
                .await;
        assert_eq!(a.status, 400, "replayed {decision}");
    }
    assert_eq!(codes_stored(&s.store), 1);
}

/// A replay that carries the original cookie as well as the form token
/// passes check 2, so only check 3, the entry removed on first use, can
/// refuse it (invariant 17).
#[tokio::test]
async fn a_replay_with_the_original_cookie_is_refused_at_single_use() {
    let mut s = setup().await;
    start(&mut s, &req()).await;
    let token = s.b.authorize_cookie().unwrap();
    let jar = s.b.cookies.clone();
    assert_code_redirect(&s.b.consent(&s.h.router, "allow").await);
    for decision in ["allow", "deny"] {
        s.b.cookies = jar.clone();
        let a =
            s.b.consent_with(&s.h.router, decision, &token, Some(ORIGIN))
                .await;
        assert_eq!(a.status, 400, "replayed {decision}");
        assert_eq!(location(&a), None, "replayed {decision}");
    }
    assert_eq!(codes_stored(&s.store), 1);
}

#[tokio::test]
async fn an_answer_at_the_pending_lifetime_is_refused() {
    let mut s = setup().await;
    start(&mut s, &req()).await;
    s.h.clock.advance(Duration::from_secs(PENDING_TTL - 1));
    assert_code_redirect(&s.b.consent(&s.h.router, "allow").await);
    // Another scope, so the consent just remembered does not skip the page.
    start(&mut s, &req().scope("calendar:read")).await;
    s.h.clock.advance(Duration::from_secs(PENDING_TTL));
    let a = s.b.consent(&s.h.router, "allow").await;
    assert_eq!(a.status, 400, "dead at exactly LOGIN_TTL");
    assert_eq!(codes_stored(&s.store), 1);
}

#[tokio::test]
async fn the_answer_needs_a_live_session_of_the_principal_shown() {
    let mut s = setup().await;
    start(&mut s, &req()).await;
    let alice = s.b.cookies[SESSION_COOKIE].clone();
    let bob = session(&s.h, BOB, None).await;
    s.b.cookies.insert(SESSION_COOKIE.into(), bob);
    assert_eq!(s.b.consent(&s.h.router, "allow").await.status, 400, "bob");
    s.b.cookies.remove(SESSION_COOKIE);
    assert_eq!(s.b.consent(&s.h.router, "allow").await.status, 400, "none");
    assert_eq!(codes_stored(&s.store), 0);
    // A refusal at check 5 has spent the pending authorization: check 3
    // removed it before check 5 ran (the design's order), so alice's own
    // answer is now refused too.
    s.b.cookies.insert(SESSION_COOKIE.into(), alice);
    assert_eq!(s.b.consent(&s.h.router, "allow").await.status, 400);
}

/// D44: the page under another principal's session than the one the
/// pending authorization was started under is 400, and the pending
/// authorization is discarded, so its own principal cannot complete it
/// afterwards either. With no session at all the page is 400 and nothing
/// is discarded.
#[tokio::test]
async fn the_page_under_another_principal_is_400_and_discards_the_request() {
    let mut s = setup().await;
    start(&mut s, &req()).await;
    let alice = s.b.cookies[SESSION_COOKIE].clone();
    s.b.cookies.remove(SESSION_COOKIE);
    assert_eq!(s.b.get(&s.h.router, CONSENT_PATH).await.status, 400, "none");
    s.b.cookies.insert(SESSION_COOKIE.into(), alice.clone());
    assert_eq!(
        s.b.get(&s.h.router, CONSENT_PATH).await.status,
        200,
        "control: no session discarded nothing"
    );
    let bob = session(&s.h, BOB, None).await;
    s.b.cookies.insert(SESSION_COOKIE.into(), bob);
    assert_eq!(s.b.get(&s.h.router, CONSENT_PATH).await.status, 400, "bob");
    s.b.cookies.insert(SESSION_COOKIE.into(), alice);
    assert_eq!(
        s.b.get(&s.h.router, CONSENT_PATH).await.status,
        400,
        "discarded"
    );
    assert_eq!(s.b.consent(&s.h.router, "allow").await.status, 400);
    assert_eq!(codes_stored(&s.store), 0);
}

#[tokio::test]
async fn a_revoked_session_cannot_answer() {
    let mut s = setup().await;
    start(&mut s, &req()).await;
    let id = s.b.cookies[SESSION_COOKIE].clone();
    janiform::SessionStore::revoke(
        &*s.h.sessions,
        janiform::SessionDigest::of(&janiform::SessionId::new(id)),
    )
    .await
    .unwrap();
    assert_eq!(s.b.consent(&s.h.router, "allow").await.status, 400);
}

// ----- What a decision sends (invariants 13, 15) -----

#[tokio::test]
async fn deny_redirects_with_access_denied_state_and_iss() {
    let mut s = setup().await;
    start(&mut s, &req()).await;
    let a = s.b.consent(&s.h.router, "deny").await;
    assert!(a.status.is_redirection());
    let (base, params) = split(&location(&a).unwrap());
    assert_eq!(base, WEB_CB);
    assert_eq!(param(&params, "error"), Some("access_denied"));
    assert_eq!(param(&params, "state"), Some(STATE));
    assert_eq!(param(&params, "iss"), Some(ISSUER));
    assert_eq!(param(&params, "code"), None);
    assert_eq!(codes_stored(&s.store), 0);
}

#[tokio::test]
async fn an_unknown_decision_issues_nothing() {
    let mut s = setup().await;
    start(&mut s, &req()).await;
    for decision in ["", "ALLOW", "yes", "allow deny"] {
        let a = s.b.consent(&s.h.router, decision).await;
        assert!(
            location(&a).is_none_or(|l| !l.contains("code=")),
            "{decision:?}"
        );
    }
    assert_eq!(codes_stored(&s.store), 0);
}

#[tokio::test]
async fn allow_stores_the_codes_digest_with_what_it_was_issued_for() {
    let mut s = setup().await;
    let r = req();
    start(&mut s, &r).await;
    let now = s.h.clock.now();
    let code = assert_code_redirect(&s.b.consent(&s.h.router, "allow").await);
    assert_eq!(code.len(), 43, "256 bits, base64url (invariant 13)");
    let stored: Vec<_> = s
        .store
        .calls()
        .into_iter()
        .filter_map(|c| match c {
            Call::PutCode(rec, CodePut::Stored) => Some(rec),
            _ => None,
        })
        .collect();
    assert_eq!(stored.len(), 1);
    let rec = &stored[0];
    assert_eq!(rec.digest, TokenDigest::from_bytes(sha256(&code)));
    assert!(
        !format!("{rec:?}").contains(&code),
        "the store never sees the code"
    );
    assert_eq!(rec.client_id.as_str(), WEB.id);
    assert_eq!(rec.redirect_uri, WEB_CB);
    assert_eq!(Some(rec.code_challenge.clone()), r.code_challenge);
    assert_eq!(rec.subject.as_str(), ALICE);
    assert_eq!(rec.issuer.as_str(), s.h.upstream);
    assert_eq!(rec.scope, vec!["notes:read".to_string()]);
    assert_eq!(rec.resource, MCP);
    assert_eq!(rec.expires_at, now + Duration::from_secs(CODE_TTL));
}

// ----- Remembered consent (D13, D50) -----

/// A confidential client that uses the code grant, for remembered consent,
/// which a public client never has (D50): `notes-web`, key `n1`, redirect
/// URI `https://notes.test/cb`, `notes:read` and `calendar:read`, both
/// resources.
const NOTES: &str = "notes-web";
const NOTES_CB: &str = "https://notes.test/cb";

/// The harness's clients, `web`, `desktop` and `indexer-web`, and
/// `notes-web`.
fn remembering_clients() -> Clients {
    let public = [WEB, DESKTOP].map(|c| {
        Client::public(c.id, c.redirect_uris.iter().copied())
            .scopes(c.scopes.iter().copied())
            .resources(c.resources.iter().copied())
    });
    let mut all: Vec<Client> = public.into();
    all.push(
        Client::private_key_jwt(NOTES, jwks(&[&ClientKey::new(8, Some("n1"))]))
            .redirect_uris([NOTES_CB])
            .scopes(["notes:read", "calendar:read"])
            .resources([MCP, FILES]),
    );
    all.push(
        Client::private_key_jwt(CONFIDENTIAL_ID, jwks(&[&confidential_key()]))
            .redirect_uris([CONFIDENTIAL_REDIRECT])
            .scopes(["notes:read"])
            .resources([MCP]),
    );
    Clients::new(all).unwrap()
}

async fn remembering() -> Setup {
    setup_with(Opts {
        clients: Some(remembering_clients()),
        ..Opts::default()
    })
    .await
}

fn notes(scope: &str) -> Req {
    let mut r = Req::new(NOTES, NOTES_CB, &verifier(11)).scope(scope);
    r.state = Some(STATE.into());
    r
}

/// The code records the store was given, in order.
fn stored_codes(store: &Recording) -> Vec<janiform::CodeRecord> {
    store
        .calls()
        .into_iter()
        .filter_map(|c| match c {
            Call::PutCode(rec, CodePut::Stored) => Some(rec),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn a_remembered_consent_skips_the_page_within_its_scopes() {
    let mut s = remembering().await;
    allow(&s.h, &mut s.b, &notes("notes:read calendar:read")).await;
    // The page is skipped (D13), and still no code comes from a GET
    // (invariant 17; D42): /authorize answers with a page whose one script
    // posts the consent answer, and that POST runs the answer's checks.
    let a = s.b.get(&s.h.router, &notes("notes:read").path()).await;
    let token = s.b.authorize_cookie().expect("a pending authorization");
    assert_auto_post(&a, &token);
    assert_eq!(codes_stored(&s.store), 1, "the GET stored no code");
    // What the page's script sends: the form, from the issuer's origin.
    let code = assert_code_redirect_to(&s.b.consent(&s.h.router, "allow").await, NOTES_CB);
    let rec = stored_codes(&s.store).pop().expect("a code");
    assert_eq!(rec.digest, TokenDigest::from_bytes(sha256(&code)));
    assert_eq!(
        rec.scope,
        vec!["notes:read".to_string()],
        "the request's scope"
    );
}

#[tokio::test]
async fn a_wider_request_another_resource_or_client_shows_the_page() {
    let mut s = remembering().await;
    allow(&s.h, &mut s.b, &notes("notes:read")).await; // notes-web at MCP
    start(&mut s, &notes("notes:read calendar:read")).await;
    let mut other_resource = notes("notes:read");
    other_resource.resources = vec![FILES.into()];
    start(&mut s, &other_resource).await;
    start(
        &mut s,
        &Req::new(CONFIDENTIAL_ID, CONFIDENTIAL_REDIRECT, &verifier(1)).scope("notes:read"),
    )
    .await;
}

#[tokio::test]
async fn a_revoked_consent_shows_the_page_again() {
    let mut s = remembering().await;
    allow(&s.h, &mut s.b, &notes("notes:read")).await;
    // Control: remembered, the page is skipped.
    let a = s.b.get(&s.h.router, &notes("notes:read").path()).await;
    assert_eq!(a.status, 200, "the page that posts the answer");
    s.store
        .revoke_consent(
            &IssuerId::new(&s.h.upstream),
            &SubjectId::new(ALICE),
            &ClientId::new(NOTES),
            MCP,
        )
        .await
        .unwrap();
    start(&mut s, &notes("notes:read")).await;
}

#[tokio::test]
async fn a_denial_remembers_nothing() {
    let mut s = remembering().await;
    start(&mut s, &notes("notes:read")).await;
    s.b.consent(&s.h.router, "deny").await;
    start(&mut s, &notes("notes:read")).await;
    assert!(!s
        .store
        .calls()
        .iter()
        .any(|c| matches!(c, Call::PutConsent(..) | Call::AddConsentScopes(..))));
}

#[tokio::test]
async fn an_allowed_consent_is_remembered_for_its_principal_client_and_resource() {
    let mut s = remembering().await;
    let code = code_for(&s.h, &mut s.b, &notes("notes:read")).await;
    assert!(!code.is_empty());
    let remembered: Vec<_> = s
        .store
        .calls()
        .into_iter()
        .filter_map(|c| match c {
            Call::AddConsentScopes(sub, client, resource, scope) => {
                Some((sub, client, resource, scope))
            }
            Call::PutConsent(..) => panic!("a consent remembered by a put: {c:?}"),
            _ => None,
        })
        .collect();
    assert_eq!(
        remembered,
        vec![(
            ALICE.to_string(),
            NOTES.to_string(),
            MCP.to_string(),
            vec!["notes:read".to_string()]
        )]
    );
}

/// A revocation that commits while an allowed consent is being remembered,
/// after the store was read and before it is written, is not undone: the
/// consent then holds what was just approved, and none of what was
/// revoked (#74). A write of the union read before the revocation would
/// put the revoked names back.
#[tokio::test]
async fn a_revocation_while_a_consent_is_remembered_is_not_undone() {
    let mut s = remembering().await;
    allow(&s.h, &mut s.b, &notes("notes:read")).await;
    let (issuer, alice, client) = (
        IssuerId::new(&s.h.upstream),
        SubjectId::new(ALICE),
        ClientId::new(NOTES),
    );
    // Not covered by what is remembered: the page, then an allow.
    start(&mut s, &notes("calendar:read")).await;
    let page = s.b.get(&s.h.router, CONSENT_PATH).await;
    assert_eq!(page.status, 200, "the consent page: {}", page.text());
    let gate = Arc::new(Gate::default());
    s.store.hold_next_consent_read(gate.clone());
    let answer = {
        let router = s.h.router.clone();
        let mut b = s.b.clone();
        tokio::spawn(async move { b.consent(&router, "allow").await })
    };
    gate.entered().await;
    // The consent answer has read `notes:read`, and waits before writing.
    s.store
        .revoke_consent(&issuer, &alice, &client, MCP)
        .await
        .unwrap();
    gate.release();
    let a = answer.await.unwrap();
    assert!(a.status.is_redirection(), "consent answered {}", a.status);
    assert_eq!(
        s.store
            .inner
            .consent(&issuer, &alice, &client, MCP)
            .await
            .unwrap(),
        Some(vec!["calendar:read".to_string()]),
        "only what was approved after the revocation"
    );
}

/// An allow wider than the consent remembered adds its new names: a
/// remembered `notes:read` and an allowed `notes:read calendar:read`
/// leave both remembered (D13). A consent that holds some of the names
/// asked for, not all, is not one the write can be skipped for.
#[tokio::test]
async fn a_wider_allow_remembers_the_names_it_adds() {
    let mut s = remembering().await;
    allow(&s.h, &mut s.b, &notes("notes:read")).await;
    start(&mut s, &notes("notes:read calendar:read")).await;
    let page = s.b.get(&s.h.router, CONSENT_PATH).await;
    assert_eq!(page.status, 200, "the consent page: {}", page.text());
    let a = s.b.consent(&s.h.router, "allow").await;
    assert!(a.status.is_redirection(), "consent answered {}", a.status);
    let mut held = s
        .store
        .inner
        .consent(
            &IssuerId::new(&s.h.upstream),
            &SubjectId::new(ALICE),
            &ClientId::new(NOTES),
            MCP,
        )
        .await
        .unwrap()
        .expect("a remembered consent");
    held.sort();
    assert_eq!(held, ["calendar:read", "notes:read"]);
    // The wider request is now covered: the page that posts the answer.
    let a = s.b.get(&s.h.router, &notes("calendar:read").path()).await;
    assert_eq!(a.status, 200, "the page that posts the answer");
}

/// A public client's consent is never remembered (D50; RFC 8252, section
/// 8.6): any program can name a native client's id and loopback redirect
/// URI, so each authorization shows the person the page. An allowed
/// consent writes none, and even a consent the store holds for the client
/// does not skip the page.
#[tokio::test]
async fn a_public_clients_consent_is_never_remembered() {
    let mut s = setup().await;
    allow(&s.h, &mut s.b, &req()).await;
    assert!(
        !s.store
            .calls()
            .iter()
            .any(|c| matches!(c, Call::PutConsent(..) | Call::AddConsentScopes(..))),
        "no consent written for a public client"
    );
    start(&mut s, &req()).await;
    s.store
        .put_consent(
            &IssuerId::new(&s.h.upstream),
            &SubjectId::new(ALICE),
            &ClientId::new(WEB.id),
            MCP,
            &["notes:read".to_string()],
        )
        .await
        .unwrap();
    start(&mut s, &req()).await;
}
