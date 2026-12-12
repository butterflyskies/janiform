//! The authorization code flow through the upstream login (#25 increment
//! 3): positive flows against Dex (ADR-0003, "Interop"), negatives from the
//! controlled provider, each beside a control that succeeds (ADR-0005,
//! Consequences); the continuation to the consent route (D17); the upstream
//! `auth_time` recorded in the session and the host's freshness
//! requirement (D18a), measured at the request's creation (D18b) and
//! checked before remembered consent (D13).
//!
//! Dex tests need `JANIFORM_DEX_BIN` (AGENTS.md section 4). Freshness uses
//! the controlled provider, which can put any `auth_time` in its ID tokens.
//! The pinned Dex puts none, so against Dex freshness has only a negative:
//! a sign-in under `max_age` is refused as stale.
//!
//! Mutants for the tier-1 parts (identity and expiry). The first four
//! were applied and seen to fail at `68f6198`, by the tests not named
//! `dex_*`, in runner job
//! `20261031T180716Z-taliesin-janiform-57-mutants-authorize-59ab938d`
//! (`scripts/mutants-authorize.sh`, `d18*`). The last, D17, only the Dex
//! tests would catch; it is NOT YET RECORDED (the runner has no Dex):
//! - D18a: an ID token without `auth_time` passed through as fresh;
//! - D18a: `age > max_age` written `age >= max_age` (the boundary test);
//! - D18b: freshness measured at the consent answer, not the request;
//! - D18a/D13: the remembered-consent shortcut taken before the freshness
//!   check;
//! - D18a: `max_age` sent upstream only for a stale session, not for a
//!   browser with none (`d18a-no-max-age-signed-out`);
//! - D17: the callback's continuation read from a request parameter;
//! - D53: a stale consent page recorded on every refresh
//!   (`d53-every-refresh`), or not at all (`d53-unrecorded`).
//!
//! The D18a `max_age` mutant and the two D53 mutants were pointed at the
//! code of janiform#156 (pending authorizations in the pending store: the
//! stale mark's answers at the consent page, and `Oidc::start` given the
//! pending authorization's key), run locally with `ONLY=` on that tree,
//! and killed:
//! `d18a-no-max-age-signed-out` by
//! `an_authentication_older_than_max_age_at_the_request_is_refused` and
//! four others here; `d53-every-refresh` by
//! `a_stale_consent_page_is_recorded_once_per_pending_authorization`; and
//! `d53-unrecorded` by that test and
//! `a_stale_consent_pages_failed_write_is_tried_again_on_refresh`.

mod common;

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::audit::{required, Decide, Sink};
use common::authorize::{
    allow, code_of, host, is_consent_route, location, redeem_form, session, through_upstream,
    verifier, whoami_with, AsHost, Browser, Call, Opts, Recording, Req, Upstream, ALICE, BOB,
    CONFIDENTIAL_ID, CONFIDENTIAL_REDIRECT, CONSENT_PATH, LOGIN_PATH, ORIGIN, PENDING_TTL,
    REDIRECT_URL, WEB,
};
use common::dex::{self, Dex};
use common::fake_idp::{FakeIdp, Mode};
use common::token::{post_token, MCP};
use janiform::{
    AuditOutcome, AuditPoint, ClientId, Clock, GrantStore, IssuerId, MemoryGrantStore, OnFail,
    SubjectId, SESSION_COOKIE,
};

const WEB_CB: &str = "https://client.test/cb";
/// The freshness the host requires in the freshness tests.
const MAX_AGE: u64 = 300;

fn req(seed: u64) -> Req {
    Req::new(WEB.id, WEB_CB, &verifier(seed)).scope("notes:read")
}

/// A request of the confidential client, the one kind whose consent is
/// remembered (D13, D50).
fn confidential(seed: u64) -> Req {
    Req::new(CONFIDENTIAL_ID, CONFIDENTIAL_REDIRECT, &verifier(seed)).scope("notes:read")
}

fn unix(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

/// Sends `r` to /authorize from `b`; returns where it sent the browser.
async fn authorize(h: &AsHost, b: &mut Browser, r: &Req) -> String {
    let a = b.get(&h.router, &r.path()).await;
    assert!(
        a.status.is_redirection(),
        "/authorize answered {} {}",
        a.status,
        a.text()
    );
    location(&a).unwrap()
}

/// Whether a code was ever handed to the client in this answer.
fn has_code(loc: &Option<String>) -> bool {
    loc.as_deref().is_some_and(|l| l.contains("code="))
}

// ----- Against Dex -----

#[tokio::test]
async fn dex_a_signed_out_browser_signs_in_consents_and_gets_a_working_token() {
    let dex = Dex::start_for(REDIRECT_URL, ORIGIN).await;
    let dex_ref = &dex;
    let h = host(Upstream::Dex(&dex), Opts::default()).await;
    let mut b = Browser::default();
    let v = verifier(1);
    let r = Req::new(WEB.id, WEB_CB, &v).scope("notes:read");
    let loc = authorize(&h, &mut b, &r).await;
    assert!(
        !is_consent_route(&loc),
        "no session yet: sign-in comes first"
    );
    let back = through_upstream(&h, &mut b, &loc, |url| async move {
        dex_ref.sign_in(&url, "alice@example.com").await
    })
    .await;
    assert!(back.status.is_redirection());
    assert!(
        location(&back).is_some_and(|l| is_consent_route(&l)),
        "the callback continues to consent (D17): {:?}",
        location(&back)
    );
    assert!(
        b.cookies.contains_key(SESSION_COOKIE),
        "and creates the session as today"
    );
    let code = code_of(&allow(&h, &mut b, &r).await);
    let t = post_token(
        &h.router,
        &redeem_form(WEB.id, &code, Some(WEB_CB), Some(&v), None),
        &[],
    )
    .await;
    assert_eq!(t.status, 200, "{}", t.text());
    let token = t.json()["access_token"].as_str().unwrap().to_string();
    assert_eq!(
        whoami_with(&h, &token).await,
        Ok((dex::subject("alice@example.com"), dex.issuer.clone()))
    );
}

#[tokio::test]
async fn dex_two_people_each_get_a_token_for_themselves() {
    let dex = Dex::start_for(REDIRECT_URL, ORIGIN).await;
    let h = host(Upstream::Dex(&dex), Opts::default()).await;
    for (i, email) in dex::USERS.iter().enumerate() {
        let mut b = Browser::default();
        let v = verifier(10 + i as u64);
        let r = Req::new(WEB.id, WEB_CB, &v).scope("notes:read");
        let loc = authorize(&h, &mut b, &r).await;
        let dex = &dex;
        through_upstream(&h, &mut b, &loc, |url| async move {
            dex.sign_in(&url, email).await
        })
        .await;
        let code = code_of(&allow(&h, &mut b, &r).await);
        let t = post_token(
            &h.router,
            &redeem_form(WEB.id, &code, Some(WEB_CB), Some(&v), None),
            &[],
        )
        .await;
        let token = t.json()["access_token"].as_str().unwrap().to_string();
        assert_eq!(
            whoami_with(&h, &token).await.map(|w| w.0),
            Ok(dex::subject(email))
        );
    }
}

#[tokio::test]
async fn dex_a_plain_login_still_lands_on_slash() {
    let dex = Dex::start_for(REDIRECT_URL, ORIGIN).await;
    let dex_ref = &dex;
    let h = host(Upstream::Dex(&dex), Opts::default()).await;
    let mut b = Browser::default();
    let back = through_upstream(&h, &mut b, LOGIN_PATH, |url| async move {
        dex_ref.sign_in(&url, "alice@example.com").await
    })
    .await;
    assert_eq!(
        location(&back).as_deref(),
        Some("/"),
        "no authorization, no continuation"
    );
}

/// A host that requires freshness asks Dex for `max_age`, and the pinned
/// Dex (v2.41.1) puts no `auth_time` in its ID tokens. OIDC Core makes
/// `auth_time` required when `max_age` was asked, so a sign-in without it
/// is never fresh (D18a): the sign-in itself succeeds and continues to
/// consent (D17), the consent page is 400 and recorded `auth_stale`
/// (D53), and the consent answer is refused `auth_stale` (D27) with no
/// code and no redirect to the client.
/// The control is the same Dex with no requirement, which issues a code.
#[tokio::test]
async fn dex_without_auth_time_a_sign_in_under_max_age_is_refused_as_stale() {
    let dex = Dex::start_for(REDIRECT_URL, ORIGIN).await;
    let dex_ref = &dex;
    for max_age in [None, Some(Duration::from_secs(MAX_AGE))] {
        let sink = Sink::acking();
        let store = Recording::new(MemoryGrantStore::default());
        let h = host(
            Upstream::Dex(&dex),
            Opts {
                audit: required(&sink, &Decide::new(OnFail::Proceed)),
                grants: Some(store.clone()),
                max_auth_age: max_age,
                ..Opts::default()
            },
        )
        .await;
        let mut b = Browser::default();
        let loc = authorize(&h, &mut b, &req(1)).await;
        let sent = std::sync::Mutex::new(None::<String>);
        let sent_ref = &sent;
        let back = through_upstream(&h, &mut b, &loc, |url| async move {
            *sent_ref.lock().unwrap() = Some(url.clone());
            dex_ref.sign_in(&url, "alice@example.com").await
        })
        .await;
        // The authorization request the browser took to Dex carries the
        // host's max_age in seconds, and only when the host set one.
        let at_dex = sent.into_inner().unwrap().expect("the browser went to Dex");
        assert!(at_dex.starts_with(&h.upstream), "{at_dex}");
        assert_eq!(
            openidconnect::url::Url::parse(&at_dex)
                .unwrap()
                .query_pairs()
                .filter(|(k, _)| k == "max_age")
                .map(|(_, v)| v.into_owned())
                .collect::<Vec<_>>(),
            max_age
                .map(|a| a.as_secs().to_string())
                .into_iter()
                .collect::<Vec<_>>(),
            "OIDC max_age sent to Dex (D18a), max_auth_age {max_age:?}"
        );
        assert!(
            location(&back).is_some_and(|l| is_consent_route(&l)),
            "the Dex sign-in succeeds and continues to consent (D17), max_auth_age {max_age:?}"
        );
        let saved = h.sessions.saved();
        assert_eq!(saved.len(), 1);
        assert_eq!(
            saved[0].auth_time, None,
            "the pinned Dex sends no auth_time; if it now does, this test has lost its premise"
        );
        let page = b.get(&h.router, CONSENT_PATH).await;
        let a = b.consent(&h.router, "allow").await;
        let codes = store
            .calls()
            .iter()
            .filter(|c| matches!(c, Call::PutCode(..)))
            .count();
        let answers: Vec<_> = sink
            .records()
            .iter()
            .filter(|r| r.point == AuditPoint::Authorize)
            .map(|r| (r.outcome, r.reason))
            .collect();
        if max_age.is_none() {
            assert_eq!(page.status, 200, "control: the page is shown");
            assert!(has_code(&location(&a)), "control: a code is issued");
            assert_eq!(codes, 1, "control");
            assert_eq!(answers, vec![(AuditOutcome::Ok, None)], "control");
        } else {
            assert_eq!(page.status, 400, "no page for a stale authentication");
            assert_eq!(a.status, 400, "the answer is refused");
            assert_eq!(location(&a), None, "and nothing goes to the client");
            assert_eq!(codes, 0, "no code is created");
            // The page's refusal (D53), then the answer's (D27).
            assert_eq!(
                answers,
                vec![
                    (AuditOutcome::Rejected, Some("auth_stale")),
                    (AuditOutcome::Rejected, Some("auth_stale")),
                ],
                "audited auth_stale (D27, D53)"
            );
        }
    }
}

// ----- Negatives from the controlled provider, beside a control -----

#[tokio::test]
async fn a_refused_upstream_login_yields_no_consent_and_no_code() {
    for mode in [
        Mode::Good,
        Mode::WrongIssuer,
        Mode::WrongNonce,
        Mode::ForeignKey,
        Mode::WrongAudience,
    ] {
        let idp = FakeIdp::start().await;
        let idp_ref = &idp;
        idp.set_subject(ALICE);
        idp.set_mode(mode);
        let h = host(Upstream::Fake(&idp), Opts::default()).await;
        let mut b = Browser::default();
        let loc = authorize(&h, &mut b, &req(1)).await;
        let back = through_upstream(&h, &mut b, &loc, |url| async move {
            idp_ref.sign_in(&url).await
        })
        .await;
        if mode == Mode::Good {
            assert!(
                location(&back).is_some_and(|l| is_consent_route(&l)),
                "control"
            );
            assert_eq!(b.get(&h.router, CONSENT_PATH).await.status, 200, "control");
            assert!(
                has_code(&location(&b.consent(&h.router, "allow").await)),
                "control"
            );
        } else {
            assert_eq!(
                back.status, 400,
                "{mode:?}: the callback refuses (ADR-0005)"
            );
            assert_ne!(b.get(&h.router, CONSENT_PATH).await.status, 200, "{mode:?}");
            assert!(
                !has_code(&location(&b.consent(&h.router, "allow").await)),
                "{mode:?}"
            );
        }
    }
}

/// The design's two windows: the pending authorization's `LOGIN_TTL`
/// starts at /authorize, so a sign-in that completes inside it but leaves
/// the consent answer past it still creates the session, and consent is
/// then 400; the client starts again.
#[tokio::test]
async fn a_consent_after_the_pending_authorization_expires_is_refused_though_sign_in_completed() {
    let idp = FakeIdp::start().await;
    let idp_ref = &idp;
    idp.set_subject(ALICE);
    // The clock starts eleven minutes back, so it can pass LOGIN_TTL and
    // still be before the provider's ID token expiry (real time + 5 min).
    let h = host(
        Upstream::Fake(&idp),
        Opts {
            start: Some(SystemTime::now() - Duration::from_secs(660)),
            ..Opts::default()
        },
    )
    .await;
    let mut b = Browser::default();
    let loc = authorize(&h, &mut b, &req(1)).await;
    h.clock.advance(Duration::from_secs(PENDING_TTL - 10));
    let back = through_upstream(&h, &mut b, &loc, |url| async move {
        idp_ref.sign_in(&url).await
    })
    .await;
    assert!(
        location(&back).is_some_and(|l| is_consent_route(&l)),
        "control: still alive"
    );
    assert!(
        b.cookies.contains_key(SESSION_COOKIE),
        "the callback creates the session"
    );
    h.clock.advance(Duration::from_secs(10));
    assert_eq!(
        b.get(&h.router, CONSENT_PATH).await.status,
        400,
        "dead at LOGIN_TTL"
    );
    assert!(!has_code(&location(&b.consent(&h.router, "allow").await)));
}

// ----- The session records auth_time (D18a) -----

#[tokio::test]
async fn the_session_records_the_upstream_auth_time() {
    for auth_time in [Some(-30i64), None] {
        let idp = FakeIdp::start().await;
        let idp_ref = &idp;
        let h = host(Upstream::Fake(&idp), Opts::default()).await;
        let at = auth_time.map(|d| unix(h.clock.now()) + d);
        idp.set_auth_time(at);
        let mut b = Browser::default();
        through_upstream(&h, &mut b, LOGIN_PATH, |url| async move {
            idp_ref.sign_in(&url).await
        })
        .await;
        let saved = h.sessions.saved();
        assert_eq!(saved.len(), 1);
        assert_eq!(
            saved[0].auth_time,
            at.map(|t| UNIX_EPOCH + Duration::from_secs(t as u64)),
            "auth_time {auth_time:?}"
        );
    }
}

// ----- Freshness by host choice (D18a, D18b) -----

struct Fresh {
    idp: FakeIdp,
    h: AsHost,
    sink: Arc<Sink>,
    store: Arc<Recording>,
}

async fn fresh_host() -> Fresh {
    fresh_host_with(Sink::acking()).await
}

/// [`fresh_host`] auditing into `sink`, a failed write let through.
async fn fresh_host_with(sink: Arc<Sink>) -> Fresh {
    let idp = FakeIdp::start().await;
    idp.set_subject(ALICE);
    let store = Recording::new(MemoryGrantStore::default());
    let h = host(
        Upstream::Fake(&idp),
        Opts {
            audit: required(&sink, &Decide::new(OnFail::Proceed)),
            grants: Some(store.clone()),
            max_auth_age: Some(Duration::from_secs(MAX_AGE)),
            ..Opts::default()
        },
    )
    .await;
    Fresh {
        idp,
        h,
        sink,
        store,
    }
}

fn stale_tagged(f: &Fresh) -> bool {
    f.sink
        .records()
        .iter()
        .any(|r| r.reason == Some("auth_stale"))
}

#[tokio::test]
async fn a_live_session_too_old_signs_in_again_with_max_age() {
    let f = fresh_host().await;
    let now = f.h.clock.now();
    for (age, fresh) in [
        (Some(100u64), true),
        (Some(MAX_AGE + 100), false),
        (None, false),
    ] {
        let s = session(&f.h, ALICE, age.map(|a| now - Duration::from_secs(a))).await;
        let mut b = Browser::with_session(&s);
        let loc = authorize(&f.h, &mut b, &req(1)).await;
        if fresh {
            assert!(
                is_consent_route(&loc),
                "control: a session {age:?}s old goes to consent"
            );
        } else {
            assert!(
                !is_consent_route(&loc),
                "a session {age:?}s old signs in again"
            );
            // Where the browser is sent to sign in: janiform's login route
            // first, or the provider at once.
            let at_provider = if loc.starts_with(LOGIN_PATH) {
                location(&b.get(&f.h.router, &loc).await).unwrap()
            } else {
                loc
            };
            // The `max_age` sent upstream is the host's setting, in
            // seconds, not a smaller remainder (D40).
            let url = openidconnect::url::Url::parse(&at_provider).unwrap();
            assert!(at_provider.starts_with(&f.h.upstream), "{at_provider}");
            assert_eq!(
                url.query_pairs()
                    .filter(|(k, _)| k == "max_age")
                    .map(|(_, v)| v.into_owned())
                    .collect::<Vec<_>>(),
                vec![MAX_AGE.to_string()],
                "OIDC max_age (D18a)"
            );
        }
    }
}

/// The browser signs in upstream from /authorize with the provider's
/// `auth_time` at `auth_age` seconds before the request, then answers
/// consent `consent_after` seconds after the request. Returns whether a
/// code was issued.
async fn flow(f: &Fresh, auth_age: Option<u64>, consent_after: u64) -> bool {
    let idp_ref = &f.idp;
    let mut b = Browser::default();
    let created = f.h.clock.now();
    f.idp
        .set_auth_time(auth_age.map(|a| unix(created) - a as i64));
    let loc = authorize(&f.h, &mut b, &req(1)).await;
    let asked_before = f.idp.authorize_queries().len();
    let back = through_upstream(&f.h, &mut b, &loc, |url| async move {
        idp_ref.sign_in(&url).await
    })
    .await;
    // The provider is asked for the host's max_age on this sign-in (D18a),
    // so a fresh auth_time is the provider's answer to it, not luck: the
    // controlled provider ignores max_age and stamps what it was given.
    let asked = f.idp.authorize_queries();
    assert_eq!(asked.len(), asked_before + 1, "one sign-in upstream");
    assert_eq!(
        openidconnect::url::form_urlencoded::parse(asked[asked_before].as_bytes())
            .filter(|(k, _)| k == "max_age")
            .map(|(_, v)| v.into_owned())
            .collect::<Vec<_>>(),
        vec![MAX_AGE.to_string()],
        "OIDC max_age sent upstream (D18a)"
    );
    f.h.clock.advance(Duration::from_secs(consent_after));
    let _ = back;
    let page = b.get(&f.h.router, CONSENT_PATH).await;
    let a = b.consent(&f.h.router, "allow").await;
    let issued = has_code(&location(&a));
    assert_eq!(
        page.status == 200,
        issued,
        "the page shows exactly when consent can issue"
    );
    issued
}

/// A stale authentication found at `GET /consent`, after the callback,
/// is recorded as the consent answer records it, `Rejected` tagged
/// `auth_stale` with the person, client, scope and resource, once per
/// pending authorization (D53): a refresh of the page answers 400 again
/// and adds no record. The page itself writes no record when it shows.
#[tokio::test]
async fn a_stale_consent_page_is_recorded_once_per_pending_authorization() {
    let f = fresh_host().await;
    let stale_records = |f: &Fresh| {
        f.sink
            .records()
            .into_iter()
            .filter(|r| r.point == AuditPoint::Authorize && r.reason == Some("auth_stale"))
            .collect::<Vec<_>>()
    };
    // Control: a fresh sign-in's page shows, and is not recorded.
    assert!(flow(&f, Some(10), 0).await, "control");
    let authorize_records = |f: &Fresh| {
        f.sink
            .records()
            .iter()
            .filter(|r| r.point == AuditPoint::Authorize)
            .count()
    };
    assert_eq!(authorize_records(&f), 1, "only the consent answer's");
    let idp_ref = &f.idp;
    let mut b = Browser::default();
    let created = f.h.clock.now();
    f.idp
        .set_auth_time(Some(unix(created) - (MAX_AGE as i64 + 10)));
    let loc = authorize(&f.h, &mut b, &req(1)).await;
    through_upstream(&f.h, &mut b, &loc, |url| async move {
        idp_ref.sign_in(&url).await
    })
    .await;
    let page = b.get(&f.h.router, CONSENT_PATH).await;
    assert_eq!(page.status, 400);
    let got = stale_records(&f);
    assert_eq!(got.len(), 1, "{got:?}");
    let r = &got[0];
    assert_eq!(r.outcome, AuditOutcome::Rejected);
    assert_eq!(r.subject.as_ref().map(|s| s.as_str()), Some(ALICE));
    assert_eq!(r.client_id.as_ref().map(|c| c.as_str()), Some(WEB.id));
    assert_eq!(r.scope.as_deref(), Some("notes:read"));
    assert_eq!(r.audience.as_deref(), Some(MCP));
    let again = b.get(&f.h.router, CONSENT_PATH).await;
    assert_eq!(again.status, 400);
    assert_eq!(stale_records(&f).len(), 1, "a refresh adds no record");
}

/// A stale consent page whose record the sink failed to write is written
/// again at the next refresh (D53): the mark that stops a refresh adding a
/// record is kept only once the write succeeds, so a failed write is not
/// taken for a record. The sink keeps what it is handed, failed or not.
#[tokio::test]
async fn a_stale_consent_pages_failed_write_is_tried_again_on_refresh() {
    let f = fresh_host_with(Sink::failing_at(&[AuditPoint::Authorize])).await;
    let stale_writes = |f: &Fresh| {
        f.sink
            .records()
            .iter()
            .filter(|r| r.point == AuditPoint::Authorize && r.reason == Some("auth_stale"))
            .count()
    };
    let idp_ref = &f.idp;
    let mut b = Browser::default();
    let created = f.h.clock.now();
    f.idp
        .set_auth_time(Some(unix(created) - (MAX_AGE as i64 + 10)));
    let loc = authorize(&f.h, &mut b, &req(1)).await;
    through_upstream(&f.h, &mut b, &loc, |url| async move {
        idp_ref.sign_in(&url).await
    })
    .await;
    let page = b.get(&f.h.router, CONSENT_PATH).await;
    assert_eq!(page.status, 400);
    assert_eq!(stale_writes(&f), 1, "the first write, failed");
    let again = b.get(&f.h.router, CONSENT_PATH).await;
    assert_eq!(again.status, 400);
    assert_eq!(stale_writes(&f), 2, "the refresh writes it again");
}

#[tokio::test]
async fn an_id_token_without_auth_time_is_refused() {
    let f = fresh_host().await;
    assert!(flow(&f, Some(10), 0).await, "control");
    assert!(!stale_tagged(&f));
    assert!(
        !flow(&f, None, 0).await,
        "missing auth_time is refused, never passed through"
    );
    assert!(stale_tagged(&f), "audited auth_stale (D27)");
}

#[tokio::test]
async fn an_authentication_older_than_max_age_at_the_request_is_refused() {
    let f = fresh_host().await;
    // "At most max_age old": age <= max_age is fresh (D40).
    assert!(
        flow(&f, Some(MAX_AGE), 0).await,
        "exactly max_age old is fresh"
    );
    assert!(
        !flow(&f, Some(MAX_AGE + 1), 0).await,
        "one second more is stale"
    );
    assert!(stale_tagged(&f));
}

/// `auth_time` is a NumericDate, whole seconds; the request's creation time
/// is not. With the clock half a second past a whole second, an
/// authentication exactly `max_age` old in whole seconds is still fresh, and
/// one second more is stale (D40), whatever the real clock's fraction.
#[tokio::test]
async fn exactly_max_age_is_fresh_when_the_request_time_has_a_fraction_of_a_second() {
    let f = fresh_host().await;
    // Forward (never back, so ID tokens stamped at real time stay valid)
    // to the next instant at .5 s past a whole second.
    let frac = u64::from(
        f.h.clock
            .now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos(),
    );
    f.h.clock
        .advance(Duration::from_nanos((1_500_000_000 - frac) % 1_000_000_000));
    assert_eq!(
        f.h.clock
            .now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_millis(),
        500
    );
    assert!(
        flow(&f, Some(MAX_AGE), 0).await,
        "exactly max_age old is fresh"
    );
    assert!(!stale_tagged(&f));
    assert!(
        !flow(&f, Some(MAX_AGE + 1), 0).await,
        "one second more is stale"
    );
    assert!(stale_tagged(&f));
}

#[tokio::test]
async fn freshness_is_measured_at_the_requests_creation() {
    let f = fresh_host().await;
    // Fresh when the request was made; older than max_age by the time the
    // consent is answered, within the request's lifetime (D18b).
    assert!(flow(&f, Some(MAX_AGE - 10), 200).await);
}

#[tokio::test]
async fn freshness_is_checked_before_remembered_consent() {
    let f = fresh_host().await;
    f.store
        .put_consent(
            &IssuerId::new(&f.h.upstream),
            &SubjectId::new(ALICE),
            &ClientId::new(CONFIDENTIAL_ID),
            MCP,
            &["notes:read".to_string()],
        )
        .await
        .unwrap();
    let now = f.h.clock.now();
    let fresh = session(&f.h, ALICE, Some(now - Duration::from_secs(10))).await;
    // Control: fresh and remembered, no page (D13); the code comes from
    // the consent answer the skipping page posts (D42).
    let mut b = Browser::with_session(&fresh);
    let a = b.get(&f.h.router, &confidential(1).path()).await;
    let token = b.authorize_cookie().expect("a pending authorization");
    common::authorize::assert_auto_post(&a, &token);
    assert!(
        has_code(&location(&b.consent(&f.h.router, "allow").await)),
        "control: the posted answer issues the code"
    );
    let stale = session(&f.h, ALICE, Some(now - Duration::from_secs(MAX_AGE + 10))).await;
    let loc = authorize(&f.h, &mut Browser::with_session(&stale), &confidential(2)).await;
    assert!(
        !loc.contains("code="),
        "a stale session gets no code from a remembered consent"
    );
    assert!(!is_consent_route(&loc), "it signs in again");
}

#[tokio::test]
async fn reauthentication_as_another_person_discards_the_pending_consent() {
    let f = fresh_host().await;
    let now = f.h.clock.now();
    let stale = session(&f.h, ALICE, Some(now - Duration::from_secs(MAX_AGE + 10))).await;
    let idp_ref = &f.idp;
    let mut b = Browser::with_session(&stale);
    let loc = authorize(&f.h, &mut b, &req(1)).await;
    f.idp.set_subject(BOB);
    f.idp.set_auth_time(Some(unix(now)));
    through_upstream(&f.h, &mut b, &loc, |url| async move {
        idp_ref.sign_in(&url).await
    })
    .await;
    assert_ne!(b.get(&f.h.router, CONSENT_PATH).await.status, 200);
    assert!(!has_code(&location(&b.consent(&f.h.router, "allow").await)));
    assert!(
        !f.store
            .calls()
            .iter()
            .any(|c| matches!(c, Call::PutCode(..))),
        "no code for alice's request, and none for bob"
    );
}
