//! What `GET {issuer}/authorize` logs (#25 increment 3): an over-long
//! `state`, answered on janiform's error page, is logged as a warning
//! naming the client and the state's length, never the state.
//!
//! The one test here installs a subscriber, so `tracing`'s per-callsite
//! interest is never cached as "off" by a test that runs without one
//! (`tests/authorize_endpoint.rs` drives the same callsite with none).
//!
//! Mutants (`scripts/mutants-authorize.sh`): the refusal logged at debug
//! only (`state-log-debug`), or with the state itself (`state-logged`).

mod common;

use common::authorize::{
    host, location, session, verifier, Browser, Opts, Req, Upstream, ALICE, WEB,
};
use common::fake_idp::FakeIdp;
use common::trace::{install_all, CollectAll};

const WEB_CB: &str = "https://client.test/cb";

/// An over-long `state` is answered on janiform's error page, which the
/// client never sees, so it is logged as a warning naming the client and
/// the state's length, for an operator to find the client to fix. The
/// state itself is the client's and is not logged.
#[tokio::test]
async fn an_over_long_state_is_logged_with_the_client_and_its_length_not_the_state() {
    let events = CollectAll::default();
    let _guard = install_all(&events);
    let idp = FakeIdp::start().await;
    let h = host(Upstream::Fake(&idp), Opts::default()).await;
    let mut b = Browser::with_session(&session(&h, ALICE, None).await);
    let state = "zq".repeat(300);
    let mut r = Req::new(WEB.id, WEB_CB, &verifier(1));
    r.state = Some(state.clone());
    let a = b.get(&h.router, &r.path()).await;
    assert_eq!(a.status, 400, "janiform's error page");
    assert!(location(&a).is_none(), "no redirect");
    let logged = events.with_message("authorize: state over MAX_STATE_BYTES");
    assert_eq!(logged.len(), 1, "{logged:?}");
    let e = &logged[0];
    assert_eq!(e.get("level").map(String::as_str), Some("WARN"), "{e:?}");
    assert_eq!(
        e.get("client_id").map(String::as_str),
        Some(WEB.id),
        "{e:?}"
    );
    assert_eq!(e.get("state_len").map(String::as_str), Some("600"), "{e:?}");
    // janiform's own events, as the other log tests check (a dependency's
    // event is not janiform's to keep clean); one from another target that
    // carries the state is printed, for a run with --nocapture.
    for event in events.0.lock().unwrap().iter() {
        let carries = event.values().any(|v| v.contains(state.as_str()));
        if event["target"].starts_with("janiform") {
            assert!(!carries, "a janiform event carries the state: {event:?}");
        } else if carries {
            eprintln!("another target's event carries the state: {event:?}");
        }
    }
}
