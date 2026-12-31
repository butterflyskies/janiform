//! Signing key refresh at the callback (ADR-0008). An ID token whose header
//! names a key id missing from the cached key set makes janiform fetch the
//! provider's key set again, at most once per refetch interval on the host
//! clock, one fetch at a time, and only for a token whose unverified issuer,
//! audience and nonce could pass. The fetched set replaces the cached one.
//!
//! The provider here is the controlled one from `tests/common/fake_idp.rs`,
//! which counts its key set requests. Discovery's own request is the first,
//! so each test counts from the number seen after setup.
//!
//! Mutants checked by hand against these tests (ADR-0003):
//! - interval: refetch whenever the kid is unknown, ignoring the stamp:
//!   `a_second_unknown_kid_inside_the_interval_is_not_fetched` fails.
//! - interval bound: `>` for `>=` in the elapsed check: the same test fails
//!   at exactly one interval.
//! - header kid: refetch on any `NoMatchingKey` instead of an unknown header
//!   kid: `a_known_kid_with_the_wrong_key_type_is_not_fetched` fails.
//! - replace, not merge: add the fetched keys to the cached ones:
//!   `an_old_key_verifies_while_published_and_not_after` fails.
//! - stamp when the fetch ends instead of when it starts:
//!   `the_interval_counts_from_the_start_of_the_fetch` fails.
//! - run the fetch in the callback itself, not in a task of its own:
//!   `a_callback_cancelled_mid_fetch_still_brings_the_new_key_in` fails.
//! - no re-check after waiting for the lock:
//!   `concurrent_callbacks_with_a_new_kid_fetch_once` fails.
//! - no unverified-claims check before the fetch:
//!   `bad_claims_with_an_unknown_kid_are_not_fetched` fails.
//!
//! Every test installs a subscriber, so `tracing`'s per-callsite interest is
//! never cached as "off" by a test that runs without one.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::fake_idp::{FakeIdp, Mode, APP_SECRET, CLIENT_ID, KIDS, REDIRECT_URL, SUBJECT};
use common::trace::{install_all, CollectAll};
use common::{app_with, App, Browser};
use http::StatusCode;
use janiform::ProviderConfig;
use tokio::task::JoinHandle;

/// The default refetch interval (ADR-0008).
const INTERVAL: Duration = Duration::from_secs(60);

/// The debug message a callback logs just before it waits for the refresh
/// lock.
const WAITING: &str = "unknown signing key id; refreshing the key set";

/// The message of a refresh that succeeds, at `info`.
const REFRESHED: &str = "signing key set refetched";

/// The message of a refresh that fails, at `warn`.
const NOT_FETCHED: &str = "signing key set could not be fetched";

struct Setup {
    idp: FakeIdp,
    app: Arc<App>,
    /// Key set requests seen once the routes are built (discovery's).
    base: usize,
    events: CollectAll,
    _guard: tracing::subscriber::DefaultGuard,
}

impl Setup {
    /// Key set requests since setup.
    fn fetches(&self) -> usize {
        self.idp.jwks_requests() - self.base
    }
}

async fn setup() -> Setup {
    setup_with(|p| p).await
}

async fn setup_with(provider: impl FnOnce(ProviderConfig) -> ProviderConfig) -> Setup {
    let events = CollectAll::default();
    let guard = install_all(&events);
    let idp = FakeIdp::start().await;
    let app = app_with(provider(
        ProviderConfig::new(&idp.issuer, CLIENT_ID, REDIRECT_URL).with_secret(APP_SECRET),
    ))
    .await;
    let base = idp.jwks_requests();
    Setup {
        idp,
        app: Arc::new(app),
        base,
        events,
        _guard: guard,
    }
}

/// One login through the controlled provider in a fresh browser; the
/// callback's status.
async fn login(s: &Setup) -> StatusCode {
    let mut b = Browser::default();
    let callback = to_callback(s, &mut b).await;
    b.get(&s.app, &callback).await.status()
}

/// How long a test waits for a callback to reach a held key set request,
/// or for a second callback to reach the refresh lock, before it fails.
const ARRIVAL: Duration = Duration::from_secs(10);

/// Aborts the callback tasks a test spawned when it drops, so a failing
/// test never leaves one running behind it.
struct Owned(Vec<tokio::task::AbortHandle>);

impl Drop for Owned {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

/// Waits until the held key set request has arrived. Fails in bounded time
/// when `task` answers first (the callback never fetched) or nothing arrives
/// within [`ARRIVAL`].
async fn until_fetch_held(s: &Setup, task: &mut JoinHandle<StatusCode>) {
    let arrived = async {
        tokio::select! {
            () = s.idp.jwks_entered() => Ok(()),
            done = &mut *task => Err(done),
        }
    };
    match tokio::time::timeout(ARRIVAL, arrived).await {
        Ok(Ok(())) => {}
        Ok(Err(done)) => panic!("the callback answered {done:?} without fetching the key set"),
        Err(_) => panic!("no key set request arrived within {ARRIVAL:?}"),
    }
}

/// Starts a login and returns the callback path, not yet visited.
async fn to_callback(s: &Setup, b: &mut Browser) -> String {
    let authorize = b.start_login(&s.app).await;
    s.idp.sign_in(&authorize).await
}

#[tokio::test]
async fn a_login_after_the_provider_rotates_its_key_signs_in() {
    let s = setup().await;
    assert_eq!(login(&s).await, StatusCode::SEE_OTHER, "control");
    s.idp.rotate();
    let mut b = Browser::default();
    let callback = to_callback(&s, &mut b).await;
    assert_eq!(
        b.get(&s.app, &callback).await.status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(b.whoami(&s.app).await, Ok(SUBJECT.to_string()));
    assert_eq!(s.fetches(), 1);
}

#[tokio::test]
async fn a_second_unknown_kid_inside_the_interval_is_not_fetched() {
    let s = setup().await;
    s.idp.rotate();
    assert_eq!(login(&s).await, StatusCode::SEE_OTHER);
    assert_eq!(s.fetches(), 1);
    s.idp.rotate();
    assert_eq!(login(&s).await, StatusCode::BAD_REQUEST);
    assert_eq!(s.fetches(), 1, "no fetch inside the interval");
    s.app.clock.advance(INTERVAL - Duration::from_secs(1));
    assert_eq!(login(&s).await, StatusCode::BAD_REQUEST);
    assert_eq!(s.fetches(), 1, "no fetch a second before the interval ends");
    s.app.clock.advance(Duration::from_secs(1));
    assert_eq!(login(&s).await, StatusCode::SEE_OTHER);
    assert_eq!(s.fetches(), 2, "the interval has elapsed");
}

/// The age limit is a resource server's (D28). An ID token comes straight
/// from the provider's token endpoint, and sign-in fetches the set again only
/// for an unknown `kid`, however old it is.
#[tokio::test]
async fn sign_in_puts_no_age_limit_on_the_key_set() {
    let s = setup().await;
    s.idp.fail_jwks(true);
    s.app.clock.advance(Duration::from_secs(3600));
    s.idp.set_token_time(janiform::Clock::now(&*s.app.clock));
    assert_eq!(login(&s).await, StatusCode::SEE_OTHER);
    assert_eq!(s.fetches(), 0);
}

#[tokio::test]
async fn the_host_sets_the_refetch_interval() {
    let interval = Duration::from_secs(5);
    let s = setup_with(|p| p.with_jwks_refetch_interval(interval)).await;
    s.idp.rotate();
    assert_eq!(login(&s).await, StatusCode::SEE_OTHER);
    s.idp.rotate();
    s.app.clock.advance(interval - Duration::from_secs(1));
    assert_eq!(login(&s).await, StatusCode::BAD_REQUEST);
    assert_eq!(s.fetches(), 1);
    s.app.clock.advance(Duration::from_secs(1));
    assert_eq!(login(&s).await, StatusCode::SEE_OTHER);
    assert_eq!(s.fetches(), 2);
}

#[tokio::test]
async fn an_old_key_verifies_while_published_and_not_after() {
    let s = setup().await;
    // Key 1 signs; keys 0 and 1 are published and fetched.
    s.idp.rotate();
    assert_eq!(login(&s).await, StatusCode::SEE_OTHER);
    s.idp.sign_with(0);
    assert_eq!(
        login(&s).await,
        StatusCode::SEE_OTHER,
        "key 0 still published"
    );
    assert_eq!(s.fetches(), 1);
    // Key 2 signs; keys 1 and 2 are published, so key 0 is dropped.
    s.app.clock.advance(INTERVAL);
    s.idp.rotate();
    s.idp.sign_with(2);
    s.idp.publish(&[1, 2]);
    assert_eq!(login(&s).await, StatusCode::SEE_OTHER);
    assert_eq!(s.fetches(), 2);
    s.idp.sign_with(0);
    assert_eq!(
        login(&s).await,
        StatusCode::BAD_REQUEST,
        "key 0 was dropped"
    );
    assert_eq!(s.fetches(), 2, "inside the interval");
    s.app.clock.advance(INTERVAL);
    assert_eq!(
        login(&s).await,
        StatusCode::BAD_REQUEST,
        "still unpublished"
    );
    assert_eq!(s.fetches(), 3);
}

#[tokio::test]
async fn a_known_kid_with_the_wrong_key_type_is_not_fetched() {
    // The header names the published key's id with an algorithm that key
    // cannot verify. The verifier reports no matching key, the same error
    // as an unknown kid, but the kid is known, so the key set is not
    // fetched again.
    let s = setup().await;
    s.idp.set_mode(Mode::WrongKeyType);
    assert_eq!(login(&s).await, StatusCode::BAD_REQUEST);
    assert_eq!(s.fetches(), 0);
    s.idp.set_mode(Mode::Good);
    assert_eq!(login(&s).await, StatusCode::SEE_OTHER, "control");
}

#[tokio::test]
async fn bad_claims_with_a_known_kid_are_not_fetched() {
    let s = setup().await;
    for mode in [Mode::WrongIssuer, Mode::WrongAudience, Mode::WrongNonce] {
        s.idp.set_mode(mode);
        assert_eq!(login(&s).await, StatusCode::BAD_REQUEST, "{mode:?}");
    }
    assert_eq!(s.fetches(), 0);
    s.idp.set_mode(Mode::Good);
    assert_eq!(login(&s).await, StatusCode::SEE_OTHER, "control");
}

#[tokio::test]
async fn bad_claims_with_an_unknown_kid_are_not_fetched() {
    // The kid is attacker-controlled, so an unknown kid alone does not earn
    // a fetch: a token whose unverified issuer, audience or nonce cannot
    // pass is refused before any request to the provider.
    let s = setup().await;
    s.idp.rotate();
    for mode in [Mode::WrongIssuer, Mode::WrongAudience, Mode::WrongNonce] {
        s.idp.set_mode(mode);
        assert_eq!(login(&s).await, StatusCode::BAD_REQUEST, "{mode:?}");
    }
    assert_eq!(s.fetches(), 0);
    // The same unknown kid with good claims is fetched, so the refusals
    // above did not consume the interval.
    s.idp.set_mode(Mode::Good);
    assert_eq!(login(&s).await, StatusCode::SEE_OTHER, "control");
    assert_eq!(s.fetches(), 1);
}

#[tokio::test]
async fn a_failed_fetch_refuses_and_stamps_the_interval() {
    let s = setup().await;
    s.idp.rotate();
    s.idp.fail_jwks(true);
    assert_eq!(login(&s).await, StatusCode::BAD_REQUEST);
    assert_eq!(s.fetches(), 1);
    s.idp.fail_jwks(false);
    assert_eq!(login(&s).await, StatusCode::BAD_REQUEST);
    assert_eq!(s.fetches(), 1, "the failed fetch stamped the interval");
    s.app.clock.advance(INTERVAL);
    assert_eq!(login(&s).await, StatusCode::SEE_OTHER);
    assert_eq!(s.fetches(), 2);
}

#[tokio::test]
async fn a_clock_that_steps_back_counts_as_elapsed_once() {
    let s = setup().await;
    s.idp.rotate();
    assert_eq!(login(&s).await, StatusCode::SEE_OTHER);
    assert_eq!(s.fetches(), 1);
    let then = janiform::Clock::now(&*s.app.clock);
    s.app.clock.set(then - Duration::from_secs(10));
    // Key 2 signs and is published beside key 1: unknown to the cache.
    s.idp.rotate();
    assert_eq!(
        login(&s).await,
        StatusCode::SEE_OTHER,
        "the step back counts"
    );
    assert_eq!(s.fetches(), 2);
    // The fetch stamped the stepped-back time, so the interval runs again
    // from there.
    s.idp.sign_with(0);
    s.idp.publish(&[0]);
    assert_eq!(login(&s).await, StatusCode::BAD_REQUEST);
    assert_eq!(s.fetches(), 2, "only once");
}

#[tokio::test]
async fn concurrent_callbacks_with_a_new_kid_fetch_once() {
    let s = setup().await;
    s.idp.rotate();
    s.idp.hold_jwks();
    let mut a = Browser::default();
    let mut b = Browser::default();
    let to_a = to_callback(&s, &mut a).await;
    let to_b = to_callback(&s, &mut b).await;
    let app = s.app.clone();
    let mut first = tokio::spawn(async move { a.get(&app, &to_a).await.status() });
    let mut owned = Owned(vec![first.abort_handle()]);
    until_fetch_held(&s, &mut first).await;
    let app = s.app.clone();
    let second = tokio::spawn(async move { b.get(&app, &to_b).await.status() });
    owned.0.push(second.abort_handle());
    // The second callback logs just before it waits for the lock the first
    // holds across its fetch. Once both have logged, the second is waiting.
    let both_waiting = async {
        while s.events.with_message(WAITING).len() < 2 {
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(ARRIVAL, both_waiting)
        .await
        .expect("the second callback never reached the lock");
    s.idp.release_jwks();
    assert_eq!(first.await.unwrap(), StatusCode::SEE_OTHER);
    assert_eq!(second.await.unwrap(), StatusCode::SEE_OTHER);
    assert_eq!(s.fetches(), 1);
}

#[tokio::test]
async fn a_callback_cancelled_mid_fetch_still_brings_the_new_key_in() {
    // The fetch runs in a task of its own. A callback whose request is
    // dropped while the key set request is in flight does not stop it.
    let s = setup().await;
    s.idp.rotate();
    s.idp.hold_jwks();
    let mut a = Browser::default();
    let to_a = to_callback(&s, &mut a).await;
    let app = s.app.clone();
    let mut task = tokio::spawn(async move { a.get(&app, &to_a).await.status() });
    let _owned = Owned(vec![task.abort_handle()]);
    until_fetch_held(&s, &mut task).await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    s.idp.release_jwks();
    assert_eq!(login(&s).await, StatusCode::SEE_OTHER);
    assert_eq!(s.fetches(), 1, "the cancelled callback's alone");
}

#[tokio::test]
async fn the_interval_counts_from_the_start_of_the_fetch() {
    // A fetch that takes half the interval and then fails: the next may be
    // made an interval after it started.
    let s = setup().await;
    s.idp.rotate();
    s.idp.hold_jwks();
    let mut a = Browser::default();
    let to_a = to_callback(&s, &mut a).await;
    let app = s.app.clone();
    let mut task = tokio::spawn(async move { a.get(&app, &to_a).await.status() });
    let _owned = Owned(vec![task.abort_handle()]);
    until_fetch_held(&s, &mut task).await;
    s.app.clock.advance(INTERVAL / 2);
    s.idp.fail_jwks(true);
    s.idp.release_jwks();
    assert_eq!(task.await.unwrap(), StatusCode::BAD_REQUEST);
    s.idp.fail_jwks(false);
    s.app.clock.advance(INTERVAL / 2 - Duration::from_secs(1));
    assert_eq!(login(&s).await, StatusCode::BAD_REQUEST);
    assert_eq!(s.fetches(), 1, "a second before the interval ends");
    s.app.clock.advance(Duration::from_secs(1));
    assert_eq!(login(&s).await, StatusCode::SEE_OTHER);
    assert_eq!(s.fetches(), 2);
}

#[tokio::test]
async fn a_refetch_is_logged_with_counts_and_never_a_key_id() {
    // The header kid that triggers a fetch is attacker-controlled, so the
    // refresh event never carries it: only the outcome, the key counts and,
    // when the fetch failed, the reason.
    let s = setup().await;
    s.idp.rotate();
    assert_eq!(login(&s).await, StatusCode::SEE_OTHER);
    s.app.clock.advance(INTERVAL);
    s.idp.rotate();
    s.idp.fail_jwks(true);
    assert_eq!(login(&s).await, StatusCode::BAD_REQUEST);
    let mut events = s.events.with_message(REFRESHED);
    events.extend(s.events.with_message(NOT_FETCHED));
    let shape: Vec<_> = events
        .iter()
        .map(|e| {
            (
                e.get("level").cloned(),
                e.get("outcome").cloned(),
                e.get("keys_before").cloned(),
                e.get("keys_after").cloned(),
            )
        })
        .collect();
    let some = |v: &str| Some(v.to_string());
    assert_eq!(
        shape,
        vec![
            (some("INFO"), some("replaced"), some("1"), some("2")),
            (some("WARN"), some("failed"), some("2"), some("2")),
        ]
    );
    let ours = |e: &&common::trace::Event| e["target"].starts_with("janiform");
    for e in s.events.0.lock().unwrap().iter().filter(ours) {
        for value in e.values() {
            for kid in KIDS {
                assert!(!value.contains(kid), "a key id was logged: {e:?}");
            }
        }
    }
    assert_eq!(
        events[1].get("error").map(String::as_str),
        Some("the provider answered with HTTP status 500")
    );
    for e in &events {
        let mut keys: Vec<_> = e.keys().map(String::as_str).collect();
        keys.sort_unstable();
        // `level` and `target` are the harness's own keys
        // (`tests/common/trace.rs`), not fields janiform logged.
        // Only a failed fetch says why.
        keys.retain(|k| *k != "error" || e["outcome"] != "failed");
        assert_eq!(
            keys,
            [
                "keys_after",
                "keys_before",
                "level",
                "message",
                "outcome",
                "target"
            ]
        );
    }
}
