//! A redemption that is refused or fails after its take revokes the grant
//! the take reserved (#25 increment 3, D48), and keeps its answer: a check
//! after the take that refuses the code (`invalid_grant`), a host
//! `Reject` at the `Token` audit write (its status), and an issuance that
//! fails after the grant activated (500). Each is shown in the store's
//! calls, and in the grant cap: with a cap of one live grant, the next
//! code of the same person redeems, which a grant left `Pending` would
//! refuse until its code's expiry plus 60 s (D47, the backstop).
//!
//! Mutants (`scripts/mutants-authorize.sh`, not yet run): the revoke after
//! a refused check removed (`d48-check`), after a rejected write
//! (`d48-reject`), and after a failed issuance (`d48-issue`).

mod common;

use std::sync::Arc;

use common::audit::{required, Decide, Sink};
use common::authorize::{
    code_for, host, redeem_form, session, verifier, AsHost, Browser, Call, Opts, Recording, Req,
    Upstream, ALICE, WEB,
};
use common::fake_idp::FakeIdp;
use common::token::{post_token, Answer, FailingKeyStore};
use janiform::{AuditPoint, CodeTake, GrantActivation, GrantId, MemoryGrantStore, OnFail};

const WEB_CB: &str = "https://client.test/cb";

struct Setup {
    _idp: FakeIdp,
    h: AsHost,
    b: Browser,
    store: Arc<Recording>,
}

/// A host whose grant store records its calls and holds one live grant
/// per person and per client.
async fn setup(opts: Opts) -> Setup {
    let idp = FakeIdp::start().await;
    let store = Recording::new(MemoryGrantStore::default().with_caps(100, 1));
    let h = host(
        Upstream::Fake(&idp),
        Opts {
            grants: Some(store.clone()),
            ..opts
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

async fn code(s: &mut Setup, seed: u64) -> (String, String) {
    let v = verifier(seed);
    let r = Req::new(WEB.id, WEB_CB, &v).scope("notes:read");
    (code_for(&s.h, &mut s.b, &r).await, v)
}

async fn redeem(s: &Setup, code: &str, redirect: &str, v: &str) -> Answer {
    post_token(
        &s.h.router,
        &redeem_form(WEB.id, code, Some(redirect), Some(v), None),
        &[],
    )
    .await
}

/// The grant the last fresh take reserved.
fn reserved(store: &Recording) -> GrantId {
    store
        .calls()
        .into_iter()
        .rev()
        .find_map(|c| match c {
            Call::TakeCode(_, grant, CodeTake::Fresh { .. }) => Some(grant),
            _ => None,
        })
        .expect("a fresh take")
}

fn revoked(store: &Recording, grant: &GrantId) -> bool {
    store
        .calls()
        .iter()
        .any(|c| matches!(c, Call::Revoke(g) if g == grant))
}

/// The cap of one live grant is free again: the next code redeems.
async fn cap_is_free(s: &mut Setup, seed: u64) {
    let (code, v) = code(s, seed).await;
    let a = redeem(s, &code, WEB_CB, &v).await;
    assert_eq!(a.status, 200, "the cap is free: {}", a.text());
}

#[tokio::test]
async fn a_check_that_refuses_after_the_take_revokes_the_reserved_grant() {
    let mut s = setup(Opts::default()).await;
    let (code, v) = code(&mut s, 1).await;
    // Check 4: another registered redirect URI than the code's.
    let a = redeem(&s, &code, "http://localhost:8080/cb", &v).await;
    assert_eq!(
        (a.status.as_u16(), a.error().as_deref()),
        (400, Some("invalid_grant")),
        "the answer is the check's: {}",
        a.text()
    );
    let grant = reserved(&s.store);
    assert!(revoked(&s.store, &grant), "{:?}", s.store.calls());
    cap_is_free(&mut s, 2).await;
}

#[tokio::test]
async fn a_rejected_token_write_revokes_the_reserved_grant() {
    let mut s = setup(Opts {
        audit: required(
            &Sink::failing_at(&[AuditPoint::Token]),
            &Decide::new(OnFail::Reject(http::StatusCode::SERVICE_UNAVAILABLE)),
        ),
        ..Opts::default()
    })
    .await;
    let (code, v) = code(&mut s, 1).await;
    let a = redeem(&s, &code, WEB_CB, &v).await;
    assert_eq!(a.status, 503, "the host's status: {}", a.text());
    let grant = reserved(&s.store);
    assert!(revoked(&s.store, &grant), "{:?}", s.store.calls());
    assert!(
        !s.store
            .calls()
            .iter()
            .any(|c| matches!(c, Call::Activate(..))),
        "never activated"
    );
}

#[tokio::test]
async fn an_issuance_that_fails_after_activation_revokes_the_grant() {
    let keys = Arc::new(FailingKeyStore::default());
    let mut s = setup(Opts {
        keys: Some(keys.clone()),
        ..Opts::default()
    })
    .await;
    let (code, v) = code(&mut s, 1).await;
    keys.fail_from_now();
    let a = redeem(&s, &code, WEB_CB, &v).await;
    assert_eq!(a.status, 500, "{}", a.text());
    let grant = reserved(&s.store);
    let calls = s.store.calls();
    let activated = calls
        .iter()
        .position(|c| matches!(c, Call::Activate(g, GrantActivation::Activated) if *g == grant));
    let revoke = calls
        .iter()
        .position(|c| matches!(c, Call::Revoke(g) if *g == grant));
    assert!(
        matches!((activated, revoke), (Some(a), Some(r)) if a < r),
        "activated, then revoked: {calls:?}"
    );
    keys.fail.store(false, std::sync::atomic::Ordering::SeqCst);
    cap_is_free(&mut s, 2).await;
}
