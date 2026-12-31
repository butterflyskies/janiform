//! The age of an external provider's key set at a resource server (D28;
//! ADR-0008, amended). It counts on the clock's monotonic reading, from
//! before the last fetch that succeeded. From 5 minutes a request fetches
//! the set again; at 15 minutes exactly, and past it, every token is refused
//! until a fetch succeeds, as janiform's own key ring's copy is at its
//! deadline.
//!
//! Every token here outlives its test by hours ([`EXP`]), and each refusal
//! is checked by its logged reason, so none can be the token's own expiry.
//!
//! Mutants of `src/jwks.rs` and `src/bearer.rs`, each with the tests seen
//! to fail (ADR-0003):
//! - the age taken when the fetch ends: `the_age_counts_from_before_the_fetch`,
//!   and, for discovery's, `the_first_age_counts_from_before_discovery`;
//! - a failed fetch renews the age:
//!   `a_late_failed_refresh_does_not_move_the_deadline`;
//! - the age on the wall clock:
//!   `a_wall_clock_stepped_back_does_not_make_the_set_younger`;
//! - no refusal past the deadline, and `<=` for `<` at it:
//!   `a_late_failed_refresh_does_not_move_the_deadline`;
//! - `>` for `>=` at the refresh age:
//!   `two_requests_in_a_row_at_the_refresh_age_fetch_once`;
//! - waiting for a fetch that runs, within the deadline:
//!   `a_burst_at_the_refresh_age_fetches_once_and_only_one_request_waits` and
//!   `a_known_key_does_not_wait_for_an_unknown_kids_fetch`;
//! - not waiting for it past the deadline:
//!   `a_burst_past_the_deadline_shares_one_fetch` and
//!   `a_request_past_the_deadline_outlives_the_one_whose_fetch_it_waits_for`;
//! - a fetch that ended during that wait not taken as the answer:
//!   `a_slow_fetch_that_succeeds_is_not_repeated_by_those_who_waited` and
//!   `a_failed_fetch_longer_than_the_interval_is_not_repeated_by_those_who_waited`;
//! - one stamp for both kinds of attempt:
//!   `a_refresh_and_an_unknown_kid_do_not_spend_each_others_interval`;
//! - no interval between refreshes:
//!   `a_failed_refresh_is_tried_again_once_an_interval`;
//! - a stamp kept after a fetch that succeeded:
//!   `the_age_of_a_new_set_alone_says_when_the_next_refresh_is_due`;
//! - a refresh stamped when its fetch ends:
//!   `the_next_attempt_is_timed_from_the_start_of_the_last`;
//! - the fetch run by the request itself, not in a task of its own:
//!   `dropped_requests_do_not_keep_the_set_from_being_renewed` and
//!   `a_dropped_requests_fetch_still_brings_the_new_set_in`;
//! - the lock released before the fetch ends:
//!   `a_known_key_does_not_wait_for_an_unknown_kids_fetch`;
//! - a task without the request's span, or without its subscriber:
//!   `a_fetch_keeps_its_requests_span_and_subscriber`;
//! - the refetch interval not lowered:
//!   `a_long_refetch_interval_does_not_hold_a_refresh_past_the_deadline`,
//!   which also fails when it is lowered to a third of the time, not half;
//! - no floor of 1 s under it:
//!   `attempts_to_refresh_are_never_less_than_a_second_apart`;
//! - no second look at the deadline after a fetch for an unknown `kid`:
//!   `a_set_that_arrives_past_its_deadline_is_refused`;
//! - the first refusal given before that second look:
//!   `a_failed_fetch_for_an_unknown_kid_past_the_deadline_is_refused_as_stale`.
//!
//! Every test installs a subscriber, so `tracing`'s per-callsite interest is
//! never cached as "off" by a test that runs without one.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::routing::get;
use axum::Router;
use common::bearer::{rs_for, t0, Rs, RESOURCE, T0, USER};
use common::fake_idp::{By, FakeIdp, CLIENT_ID, KIDS, REDIRECT_URL};
use common::trace::{install_all, CollectAll};
use http::{Request, StatusCode};
use janiform::{
    require_principal, AuditMode, Clock as _, Config, Janiform, ManualClock, MemorySessionStore,
    ProtectedResource, ProviderConfig,
};
use serde_json::{json, Value};
use tokio::task::JoinHandle;
use tower::ServiceExt as _;
use tracing::instrument::{Instrument as _, WithSubscriber as _};
use tracing_subscriber::layer::{Context, Layer, SubscriberExt as _};
use tracing_subscriber::registry::LookupSpan;

/// When a request fetches the set again.
const REFRESH: Duration = Duration::from_secs(5 * 60);
/// When every token is refused.
const DEADLINE: Duration = Duration::from_secs(15 * 60);
/// The least time between two attempts of one kind.
const INTERVAL: Duration = Duration::from_secs(60);
const SECOND: Duration = Duration::from_secs(1);
/// The `exp` of every token: more than a day after the tests start.
const EXP: u64 = T0 + 100_000;
/// How long a test waits for a request that should not be held.
const PROMPT: Duration = Duration::from_secs(5);

fn claims(issuer: &str) -> Value {
    json!({
        "iss": issuer,
        "sub": USER,
        "aud": RESOURCE,
        "exp": EXP,
        "iat": T0,
        "jti": "jti-1",
        "client_id": "mcp-client",
    })
}

/// A correct token signed by the provider's key `i`.
fn token(idp: &FakeIdp, i: usize) -> String {
    let header = json!({ "alg": "EdDSA", "typ": "at+jwt", "kid": KIDS[i] });
    idp.mint(&header, &claims(&idp.issuer), By::Key(i))
}

/// A resource server whose key set is new, and what janiform logs.
struct Reader {
    rs: Rs,
    events: CollectAll,
    _guard: tracing::subscriber::DefaultGuard,
}

async fn reader() -> Reader {
    reader_with(|p| p).await
}

async fn reader_with(provider: impl FnOnce(ProviderConfig) -> ProviderConfig) -> Reader {
    let events = CollectAll::default();
    let guard = install_all(&events);
    Reader {
        rs: rs_for(FakeIdp::start().await, provider).await,
        events,
        _guard: guard,
    }
}

impl Reader {
    fn token(&self, i: usize) -> String {
        token(&self.rs.idp, i)
    }

    fn advance(&self, by: Duration) {
        self.rs.clock.advance(by);
    }

    /// Fetches since discovery's.
    fn fetches(&self) -> usize {
        self.rs.idp.jwks_requests() - 1
    }

    async fn accepts(&self, token: &str, what: &str) {
        let got = tokio::time::timeout(PROMPT, self.rs.bearer(token)).await;
        assert_eq!(got.ok(), Some(Ok(self.rs.expected(USER))), "{what}");
    }

    /// Sends `token`, which is refused for `reason`.
    async fn refuses(&self, token: &str, reason: &str, what: &str) {
        let got = tokio::time::timeout(PROMPT, self.rs.bearer(token)).await;
        assert_eq!(got.ok(), Some(Err(StatusCode::UNAUTHORIZED)), "{what}");
        assert_eq!(
            self.events.last_reason("bearer token refused").as_deref(),
            Some(reason),
            "{what}"
        );
    }

    /// Sends `token` in a task of its own.
    fn start(&self, token: &str) -> Running {
        Running(tokio::spawn(send(
            self.rs.router.clone(),
            token.to_string(),
        )))
    }

    /// Waits until a held fetch has reached the provider.
    async fn fetch_held(&self) {
        tokio::time::timeout(PROMPT, self.rs.idp.jwks_entered())
            .await
            .expect("no fetch reached the provider");
    }

    /// Sends `token` and drops the request once its fetch has reached the
    /// provider, which holds it.
    async fn drop_mid_fetch(&self, token: &str) {
        self.rs.idp.hold_jwks();
        let request = self.start(token);
        self.fetch_held().await;
        request.cancel().await;
    }

    /// Waits until `n` fetches have ended, as janiform logs them.
    async fn fetches_ended(&self, n: usize) {
        let ended = async {
            let logged = |message| self.events.with_message(message).len();
            while logged("signing key set refetched")
                + logged("signing key set could not be fetched")
                < n
            {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(PROMPT, ended)
            .await
            .expect("a fetch never ended");
    }
}

/// A request in a task of its own, aborted if the test ends first.
struct Running(JoinHandle<StatusCode>);

impl Running {
    async fn status(mut self) -> StatusCode {
        tokio::time::timeout(PROMPT, &mut self.0)
            .await
            .expect("the request was never answered")
            .unwrap()
    }

    async fn cancel(mut self) {
        self.0.abort();
        assert!((&mut self.0).await.unwrap_err().is_cancelled());
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Lets every task run until it waits for something the test holds.
async fn settle() {
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
}

async fn send(router: Router, token: String) -> StatusCode {
    let request = Request::get("/whoami")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    router.oneshot(request).await.unwrap().status()
}

#[tokio::test]
async fn two_requests_in_a_row_at_the_refresh_age_fetch_once() {
    let r = reader().await;
    let known = r.token(0);
    r.advance(REFRESH - Duration::from_nanos(1));
    r.accepts(&known, "just before the refresh age").await;
    assert_eq!(r.fetches(), 0, "just before the refresh age");
    r.advance(Duration::from_nanos(1));
    r.accepts(&known, "at the refresh age").await;
    assert_eq!(r.fetches(), 1, "at the refresh age");
    r.accepts(&known, "the second request").await;
    assert_eq!(r.fetches(), 1, "the second request fetches nothing");

    // The set is new again, so the next fetch is a whole refresh age away.
    r.advance(REFRESH - SECOND);
    r.accepts(&known, "before the next refresh").await;
    assert_eq!(r.fetches(), 1);
    r.advance(SECOND);
    r.accepts(&known, "at the next refresh").await;
    assert_eq!(r.fetches(), 2);
}

/// A refresh that succeeds holds nothing back: with a refresh age shorter
/// than the refetch interval, the next one is due a refresh age later, not an
/// interval later. So it is after a fetch for an unknown `kid`, even when a
/// refresh failed just before it.
#[tokio::test]
async fn the_age_of_a_new_set_alone_says_when_the_next_refresh_is_due() {
    let age = Duration::from_secs(10);
    let r = reader_with(|p| p.with_jwks_refresh_age(age)).await;
    let (known, new) = (r.token(0), r.token(1));
    for fetches in 1..=2 {
        r.advance(age);
        r.accepts(&known, "at the refresh age").await;
        assert_eq!(r.fetches(), fetches);
    }

    r.rs.idp.fail_jwks(true);
    r.advance(age);
    r.accepts(&known, "the refresh that fails").await;
    assert_eq!(r.fetches(), 3);
    r.rs.idp.fail_jwks(false);
    r.rs.idp.rotate();
    r.accepts(&new, "the unknown kid").await;
    assert_eq!(r.fetches(), 4);
    r.advance(age);
    r.accepts(&known, "at the new set's refresh age").await;
    assert_eq!(r.fetches(), 5);
}

/// While the provider fails, two requests in a row make one attempt, and
/// the next attempt comes an interval later.
#[tokio::test]
async fn a_failed_refresh_is_tried_again_once_an_interval() {
    let r = reader().await;
    let known = r.token(0);
    r.rs.idp.fail_jwks(true);
    r.advance(REFRESH);
    for _ in 0..2 {
        r.accepts(&known, "within the deadline").await;
        assert_eq!(r.fetches(), 1);
    }
    r.advance(INTERVAL - SECOND);
    r.accepts(&known, "inside the interval").await;
    assert_eq!(r.fetches(), 1);
    r.advance(SECOND);
    r.accepts(&known, "after the interval").await;
    assert_eq!(r.fetches(), 2);
}

/// Every request that starts a refresh is dropped while the provider holds
/// it, from the refresh age until past what would have been the deadline. The
/// set is renewed all the same, and the token is accepted throughout.
#[tokio::test]
async fn dropped_requests_do_not_keep_the_set_from_being_renewed() {
    let r = reader().await;
    let known = r.token(0);
    let mut age = REFRESH;
    let mut dropped = 0;
    r.advance(REFRESH);
    while age <= DEADLINE + REFRESH {
        r.rs.idp.hold_jwks();
        let mut request = r.start(&known);
        let fetching = tokio::time::timeout(PROMPT, async {
            tokio::select! {
                () = r.rs.idp.jwks_entered() => true,
                status = &mut request.0 => {
                    assert_eq!(status.unwrap(), StatusCode::OK, "{age:?}");
                    false
                }
            }
        });
        if fetching.await.expect("neither answered nor fetching") {
            request.cancel().await;
            dropped += 1;
        }
        r.accepts(&known, &format!("{age:?}, a fetch held")).await;
        r.rs.idp.release_jwks();
        r.fetches_ended(dropped).await;
        r.accepts(&known, &format!("{age:?}")).await;
        r.advance(INTERVAL);
        age += INTERVAL;
    }
    assert_eq!(dropped, 4, "at 5, 10, 15 and 20 minutes");
    assert_eq!(r.fetches(), dropped);
}

#[tokio::test]
async fn a_dropped_requests_fetch_still_brings_the_new_set_in() {
    let r = reader().await;
    let (withdrawn, kept) = (r.token(0), r.token(1));
    r.rs.idp.publish(&[1]);
    r.advance(REFRESH);
    r.drop_mid_fetch(&withdrawn).await;
    r.accepts(&withdrawn, "while the fetch is held").await;
    r.rs.idp.release_jwks();
    r.fetches_ended(1).await;
    r.accepts(&kept, "the key of the new set").await;
    assert_eq!(r.fetches(), 1, "the dropped request's alone");
    r.refuses(&withdrawn, "no_key", "the withdrawn key").await;
}

/// The next attempt is an interval after the last one started, not after it
/// ended: here a fetch whose request was dropped fails 30 s after it started,
/// and the set passes its deadline meanwhile.
#[tokio::test]
async fn the_next_attempt_is_timed_from_the_start_of_the_last() {
    let r = reader().await;
    let known = r.token(0);
    r.advance(DEADLINE - Duration::from_secs(10));
    r.drop_mid_fetch(&known).await;
    r.accepts(&known, "10 s before the deadline").await;
    let held = INTERVAL / 2;
    r.advance(held);
    r.rs.idp.fail_jwks(true);
    r.rs.idp.release_jwks();
    r.fetches_ended(1).await;
    r.rs.idp.fail_jwks(false);
    r.advance(INTERVAL - held - SECOND);
    r.refuses(&known, "stale_keys", "a second before the interval ends")
        .await;
    assert_eq!(r.fetches(), 1);
    r.advance(SECOND);
    r.accepts(&known, "when the interval ends").await;
    assert_eq!(r.fetches(), 2);
}

/// The names of the spans janiform's key set events were logged in.
#[derive(Clone, Default)]
struct Spans(Arc<Mutex<Vec<Option<&'static str>>>>);

impl<S> Layer<S> for Spans
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_event(&self, event: &tracing::Event<'_>, ctx: Context<'_, S>) {
        if event.metadata().target() == "janiform::jwks" {
            let span = ctx.event_span(event).map(|span| span.name());
            self.0.lock().unwrap().push(span);
        }
    }
}

/// The fetch logs in the span, and to the subscriber, of the request that
/// started it.
#[tokio::test]
async fn a_fetch_keeps_its_requests_span_and_subscriber() {
    let r = reader().await;
    let known = r.token(0);
    r.advance(REFRESH);
    let spans = Spans::default();
    async {
        let request = r.accepts(&known, "at the refresh age");
        request.instrument(tracing::info_span!("request")).await;
    }
    .with_subscriber(tracing_subscriber::registry().with(spans.clone()))
    .await;
    assert_eq!(*spans.0.lock().unwrap(), [Some("request")]);
}

/// A burst at the refresh age, on a provider that hangs: one request runs
/// the fetch, and every other is answered from the set as it is.
#[tokio::test]
async fn a_burst_at_the_refresh_age_fetches_once_and_only_one_request_waits() {
    let r = reader().await;
    let known = r.token(0);
    r.advance(REFRESH);
    r.rs.idp.hold_jwks();
    let first = r.start(&known);
    r.fetch_held().await;
    let burst: Vec<_> = (0..16).map(|_| r.start(&known)).collect();
    for request in burst {
        assert_eq!(request.status().await, StatusCode::OK);
    }
    r.rs.idp.release_jwks();
    assert_eq!(first.status().await, StatusCode::OK);
    r.accepts(&known, "after the burst").await;
    assert_eq!(r.fetches(), 1);
}

/// The provider goes offline, and one refresh fails a second before the
/// deadline. It buys no time: at the deadline exactly, which counts as past
/// it as it does for janiform's own key ring, the same token is refused.
/// The provider then comes back without that key.
#[tokio::test]
async fn a_late_failed_refresh_does_not_move_the_deadline() {
    let r = reader().await;
    let (old, new) = (r.token(0), r.token(1));
    r.rs.idp.fail_jwks(true);
    r.advance(DEADLINE - SECOND);
    r.accepts(&old, "a second before the deadline").await;
    assert_eq!(r.fetches(), 1, "the refresh that fails");
    r.advance(SECOND);
    r.refuses(&old, "stale_keys", "at the deadline").await;
    r.advance(Duration::from_nanos(1));
    r.refuses(&old, "stale_keys", "just past the deadline")
        .await;
    assert_eq!(r.fetches(), 1, "inside the interval of the failed one");

    r.rs.idp.fail_jwks(false);
    r.rs.idp.publish(&[1]);
    r.refuses(&new, "stale_keys", "before the next attempt")
        .await;
    r.advance(INTERVAL);
    r.accepts(&new, "the new key, once a fetch succeeded").await;
    assert_eq!(r.fetches(), 2);
    r.refuses(&old, "no_key", "the removed key").await;
}

/// Refreshes that fail all the way to the deadline and past it, then one
/// that succeeds with the same key still published.
#[tokio::test]
async fn a_provider_that_is_down_is_trusted_until_the_deadline_and_again_after_a_fetch() {
    let r = reader().await;
    let known = r.token(0);
    r.rs.idp.fail_jwks(true);
    r.advance(REFRESH);
    let mut age = REFRESH;
    let mut attempts = 0;
    while age < DEADLINE {
        r.accepts(&known, &format!("{age:?} old")).await;
        attempts += 1;
        assert_eq!(r.fetches(), attempts, "{age:?} old");
        r.advance(INTERVAL);
        age += INTERVAL;
    }
    assert_eq!(age, DEADLINE);
    r.refuses(&known, "stale_keys", "at the deadline").await;
    r.advance(DEADLINE);
    r.refuses(&known, "stale_keys", "long past the deadline")
        .await;
    assert_eq!(r.fetches(), attempts + 2, "both tried");
    r.rs.idp.fail_jwks(false);
    r.advance(INTERVAL);
    r.accepts(&known, "after a fetch that succeeded").await;
}

/// The wall clock steps back to where it started while the monotonic
/// reading goes on: the set still reaches its deadline.
#[tokio::test]
async fn a_wall_clock_stepped_back_does_not_make_the_set_younger() {
    let r = reader().await;
    let known = r.token(0);
    r.rs.idp.fail_jwks(true);
    r.advance(DEADLINE - SECOND);
    r.rs.clock.set(t0());
    r.accepts(&known, "a second before the deadline").await;
    r.advance(SECOND);
    assert_eq!(r.rs.clock.now(), t0() + SECOND);
    r.refuses(&known, "stale_keys", "at the deadline").await;
}

/// The age counts from before the fetch that brought the set in: a set that
/// took 100 s to arrive is 100 s old when it does.
#[tokio::test]
async fn the_age_counts_from_before_the_fetch() {
    let r = reader().await;
    let known = r.token(0);
    let slow = Duration::from_secs(100);
    r.advance(REFRESH);
    r.rs.idp.hold_jwks();
    let first = r.start(&known);
    r.fetch_held().await;
    r.advance(slow);
    r.rs.idp.release_jwks();
    assert_eq!(first.status().await, StatusCode::OK);
    r.rs.idp.fail_jwks(true);
    r.advance(DEADLINE - slow - SECOND);
    r.accepts(&known, "a second before the deadline").await;
    r.advance(SECOND);
    r.refuses(&known, "stale_keys", "at the deadline").await;
}

/// The same for the set discovery reads.
#[tokio::test]
async fn the_first_age_counts_from_before_discovery() {
    let events = CollectAll::default();
    let _guard = install_all(&events);
    let idp = FakeIdp::start().await;
    let clock = Arc::new(ManualClock::new(t0()));
    let slow = Duration::from_secs(100);
    let jf = Janiform::new(
        Config {
            provider: ProviderConfig::new(&idp.issuer, CLIENT_ID, REDIRECT_URL),
            session_ttl: Duration::from_secs(3600),
        },
        Arc::new(MemorySessionStore::default()),
        AuditMode::DiagnosticOnly,
    )
    .unwrap()
    .with_clock(clock.clone());
    idp.hold_jwks();
    let resource = ProtectedResource::new(RESOURCE);
    let (server, ()) = tokio::time::timeout(PROMPT, async {
        tokio::join!(jf.resource_server(&resource), async {
            idp.jwks_entered().await;
            clock.advance(slow);
            idp.release_jwks();
        })
    })
    .await
    .expect("discovery never finished");
    let router = Router::new()
        .route("/whoami", get(|| async {}))
        .route_layer(require_principal())
        .layer(server.unwrap().layer());

    idp.fail_jwks(true);
    let known = token(&idp, 0);
    clock.advance(DEADLINE - slow - SECOND);
    let before = send(router.clone(), known.clone()).await;
    assert_eq!(before, StatusCode::OK, "a second before the deadline");
    clock.advance(SECOND);
    let at = send(router, known).await;
    assert_eq!(at, StatusCode::UNAUTHORIZED, "at the deadline");
    assert_eq!(
        events.last_reason("bearer token refused").as_deref(),
        Some("stale_keys")
    );
}

/// After an idle spell past the deadline, a burst of valid requests: one
/// fetches and the others wait for it. When it succeeds they are all
/// accepted; when it fails they are all refused, and none tries again.
#[tokio::test]
async fn a_burst_past_the_deadline_shares_one_fetch() {
    for (fails, status) in [(false, StatusCode::OK), (true, StatusCode::UNAUTHORIZED)] {
        let r = reader().await;
        let known = r.token(0);
        r.advance(DEADLINE);
        r.rs.idp.hold_jwks();
        let mut burst = vec![r.start(&known)];
        r.fetch_held().await;
        burst.extend((0..16).map(|_| r.start(&known)));
        settle().await;
        assert!(burst.iter().all(|request| !request.0.is_finished()));
        r.rs.idp.fail_jwks(fails);
        r.rs.idp.release_jwks();
        for request in burst {
            assert_eq!(request.status().await, status, "fails: {fails}");
        }
        assert_eq!(r.fetches(), 1, "fails: {fails}");
        let refused = r.events.with_message("bearer token refused");
        assert_eq!(refused.len(), if fails { 17 } else { 0 });
        assert!(refused.iter().all(|e| e["reason"] == "stale_keys"));
    }
}

/// So it is when the fetch takes longer than the refresh age, here 1 s, so
/// that the new set is due for a refresh when it comes in: the requests that
/// waited use it, and do not fetch in turn.
#[tokio::test]
async fn a_slow_fetch_that_succeeds_is_not_repeated_by_those_who_waited() {
    let r = reader_with(|p| {
        p.with_jwks_refresh_age(SECOND)
            .with_jwks_deadline(Duration::from_secs(15))
    })
    .await;
    let known = r.token(0);
    r.advance(Duration::from_secs(15));
    r.rs.idp.hold_jwks();
    let mut burst = vec![r.start(&known)];
    r.fetch_held().await;
    burst.extend((0..4).map(|_| r.start(&known)));
    settle().await;
    r.advance(Duration::from_secs(2));
    r.rs.idp.release_jwks();
    for request in burst {
        assert_eq!(request.status().await, StatusCode::OK);
    }
    assert_eq!(r.fetches(), 1);
    r.accepts(&known, "a request that did not wait").await;
    assert_eq!(r.fetches(), 2);
}

/// So it is when the fetch takes longer than the interval, here 5 s: its
/// failure is the answer of every request that waited, and none of them takes
/// the interval's end as leave to try again.
#[tokio::test]
async fn a_failed_fetch_longer_than_the_interval_is_not_repeated_by_those_who_waited() {
    let r = reader_with(|p| {
        p.with_jwks_refresh_age(Duration::from_secs(10))
            .with_jwks_deadline(Duration::from_secs(20))
    })
    .await;
    let known = r.token(0);
    r.advance(Duration::from_secs(20));
    r.rs.idp.hold_jwks();
    let mut burst = vec![r.start(&known)];
    r.fetch_held().await;
    burst.extend((0..4).map(|_| r.start(&known)));
    settle().await;
    r.advance(Duration::from_secs(9));
    r.rs.idp.fail_jwks(true);
    r.rs.idp.release_jwks();
    for request in burst {
        assert_eq!(request.status().await, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(r.fetches(), 1);
    r.rs.idp.fail_jwks(false);
    r.accepts(&known, "a request that did not wait").await;
    assert_eq!(r.fetches(), 2);
}

/// A provider that never answers holds the burst no longer than one request
/// timeout: then the fetch has failed, for all of them.
#[tokio::test]
async fn a_burst_waits_one_request_timeout_for_a_provider_that_never_answers() {
    let timeout = Duration::from_millis(500);
    let r = reader_with(|p| p.with_timeouts(timeout, timeout)).await;
    let known = r.token(0);
    r.advance(DEADLINE);
    r.rs.idp.hold_jwks();
    let mut burst = vec![r.start(&known)];
    r.fetch_held().await;
    burst.extend((0..4).map(|_| r.start(&known)));
    for request in burst {
        assert_eq!(request.status().await, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(r.fetches(), 1);
    let refused = r.events.with_message("bearer token refused");
    assert!(refused.iter().all(|e| e["reason"] == "stale_keys"));
}

/// The fetch that a request past the deadline waits for may be one for an
/// unknown `kid`. When it fails, that is the answer too.
#[tokio::test]
async fn past_the_deadline_an_unknown_kids_failed_fetch_answers_a_known_key() {
    let r = reader().await;
    let (known, new) = (r.token(0), r.token(1));
    r.rs.idp.hold_jwks();
    let first = r.start(&new);
    r.fetch_held().await;
    r.advance(DEADLINE);
    let waiting = r.start(&known);
    settle().await;
    assert!(!waiting.0.is_finished());
    r.rs.idp.fail_jwks(true);
    r.rs.idp.release_jwks();
    assert_eq!(first.status().await, StatusCode::UNAUTHORIZED);
    assert_eq!(waiting.status().await, StatusCode::UNAUTHORIZED);
    assert_eq!(r.fetches(), 1);
    let refused = r.events.with_message("bearer token refused");
    assert_eq!(refused.len(), 2);
    assert!(refused.iter().all(|e| e["reason"] == "stale_keys"));
}

/// The request that started the fetch is dropped. The one that waits for it
/// is accepted when it ends, with no fetch of its own.
#[tokio::test]
async fn a_request_past_the_deadline_outlives_the_one_whose_fetch_it_waits_for() {
    let r = reader().await;
    let known = r.token(0);
    r.advance(DEADLINE);
    r.rs.idp.hold_jwks();
    let first = r.start(&known);
    r.fetch_held().await;
    let waiting = r.start(&known);
    settle().await;
    first.cancel().await;
    settle().await;
    assert!(!waiting.0.is_finished());
    r.rs.idp.release_jwks();
    assert_eq!(waiting.status().await, StatusCode::OK);
    assert_eq!(r.fetches(), 1);
}

/// An idle server makes no attempt between the refresh age and the deadline.
/// So one failed fetch at its first request refuses every token for an
/// interval, though the provider answers again at once.
#[tokio::test]
async fn one_failed_fetch_after_an_idle_spell_refuses_for_an_interval() {
    let r = reader().await;
    let known = r.token(0);
    r.advance(DEADLINE);
    r.rs.idp.fail_jwks(true);
    r.refuses(&known, "stale_keys", "the fetch that fails")
        .await;
    r.rs.idp.fail_jwks(false);
    r.refuses(&known, "stale_keys", "the provider is back")
        .await;
    r.advance(INTERVAL - SECOND);
    r.refuses(&known, "stale_keys", "a second before the interval ends")
        .await;
    assert_eq!(r.fetches(), 1);
    r.advance(SECOND);
    r.accepts(&known, "when the interval ends").await;
    assert_eq!(r.fetches(), 2);
}

/// A fetch for an unknown `kid` that hangs does not hold a request whose
/// key is known, even when that request would refresh the set.
#[tokio::test]
async fn a_known_key_does_not_wait_for_an_unknown_kids_fetch() {
    let r = reader().await;
    let (known, new) = (r.token(0), r.token(1));
    r.rs.idp.rotate();
    r.rs.idp.fail_jwks(true);
    r.advance(REFRESH);
    r.accepts(&known, "the refresh that fails").await;
    r.rs.idp.fail_jwks(false);
    r.rs.idp.hold_jwks();
    let first = r.start(&new);
    r.fetch_held().await;
    r.advance(INTERVAL);
    r.accepts(&known, "while the other fetch hangs").await;
    assert_eq!(r.fetches(), 2);
    r.rs.idp.release_jwks();
    assert_eq!(first.status().await, StatusCode::OK);
}

/// The two kinds of attempt have stamps of their own, so neither spends the
/// other's interval.
#[tokio::test]
async fn a_refresh_and_an_unknown_kid_do_not_spend_each_others_interval() {
    let r = reader().await;
    let (known, new) = (r.token(0), r.token(1));
    r.advance(REFRESH);
    r.accepts(&known, "the refresh").await;
    assert_eq!(r.fetches(), 1);
    r.rs.idp.rotate();
    r.accepts(&new, "a new key right after a refresh").await;
    assert_eq!(r.fetches(), 2);

    let r = reader().await;
    let (known, new) = (r.token(0), r.token(1));
    r.rs.idp.fail_jwks(true);
    r.advance(REFRESH - SECOND);
    r.refuses(&new, "no_key", "an unknown kid").await;
    assert_eq!(r.fetches(), 1);
    r.advance(SECOND);
    r.accepts(&known, "the refresh right after").await;
    assert_eq!(r.fetches(), 2);
}

/// A fetch for an unknown `kid` brings in a whole new set, so its age
/// starts again too.
#[tokio::test]
async fn a_fetch_for_an_unknown_kid_renews_the_age() {
    let r = reader().await;
    let new = r.token(1);
    r.rs.idp.rotate();
    r.advance(REFRESH - SECOND);
    r.accepts(&new, "the new key").await;
    assert_eq!(r.fetches(), 1);
    r.advance(REFRESH - SECOND);
    r.accepts(&new, "before the refresh age").await;
    assert_eq!(r.fetches(), 1);
    r.advance(SECOND);
    r.accepts(&new, "at the refresh age").await;
    assert_eq!(r.fetches(), 2);
}

/// The deadline is checked again after a fetch for an unknown `kid`: a set
/// that took the whole deadline to arrive is past it when it does.
#[tokio::test]
async fn a_set_that_arrives_past_its_deadline_is_refused() {
    for (took, status) in [
        (DEADLINE - SECOND, StatusCode::OK),
        (DEADLINE, StatusCode::UNAUTHORIZED),
    ] {
        let r = reader().await;
        r.rs.idp.rotate();
        r.rs.idp.hold_jwks();
        let request = r.start(&r.token(1));
        r.fetch_held().await;
        r.advance(took);
        r.rs.idp.release_jwks();
        assert_eq!(request.status().await, status, "{took:?}");
        let reason = r.events.last_reason("bearer token refused");
        let refused = status == StatusCode::UNAUTHORIZED;
        assert_eq!(reason.as_deref(), refused.then_some("stale_keys"));
    }
}

/// So it is when that fetch fails: a set that passed its deadline meanwhile
/// is why the token is refused, not the key it lacks.
#[tokio::test]
async fn a_failed_fetch_for_an_unknown_kid_past_the_deadline_is_refused_as_stale() {
    for (waited, reason) in [
        (SECOND - Duration::from_nanos(1), "no_key"),
        (SECOND, "stale_keys"),
    ] {
        let r = reader().await;
        r.rs.idp.fail_jwks(true);
        r.advance(DEADLINE - SECOND);
        r.accepts(&r.token(0), "a second before the deadline").await;
        r.rs.idp.hold_jwks();
        let request = r.start(&r.token(1));
        r.fetch_held().await;
        r.advance(waited);
        r.rs.idp.release_jwks();
        assert_eq!(request.status().await, StatusCode::UNAUTHORIZED);
        let logged = r.events.last_reason("bearer token refused");
        assert_eq!(logged.as_deref(), Some(reason), "{waited:?}");
    }
}

#[tokio::test]
async fn the_host_sets_both_ages() {
    let r = reader_with(|p| {
        p.with_jwks_refresh_age(Duration::from_secs(10))
            .with_jwks_deadline(Duration::from_secs(20))
    })
    .await;
    let known = r.token(0);
    r.advance(Duration::from_secs(9));
    r.accepts(&known, "before the refresh age").await;
    assert_eq!(r.fetches(), 0);
    r.rs.idp.fail_jwks(true);
    r.advance(SECOND);
    r.accepts(&known, "at the refresh age").await;
    assert_eq!(r.fetches(), 1);
    r.advance(Duration::from_secs(9));
    r.accepts(&known, "a second before the deadline").await;
    r.advance(SECOND);
    r.refuses(&known, "stale_keys", "at the deadline").await;
}

/// A refetch interval longer than the deadline still spaces the fetches for
/// unknown key ids, and does not hold a refresh back until the set is past
/// its deadline: a failed one is tried again before it.
#[tokio::test]
async fn a_long_refetch_interval_does_not_hold_a_refresh_past_the_deadline() {
    let r = reader_with(|p| p.with_jwks_refetch_interval(Duration::from_secs(3600))).await;
    let known = r.token(0);
    r.rs.idp.fail_jwks(true);
    r.advance(REFRESH);
    r.accepts(&known, "the refresh that fails").await;
    assert_eq!(r.fetches(), 1);
    r.rs.idp.fail_jwks(false);
    r.advance((DEADLINE - REFRESH) / 2 - SECOND);
    r.accepts(&known, "before half the time to the deadline")
        .await;
    assert_eq!(r.fetches(), 1);
    r.advance(SECOND);
    r.accepts(&known, "the next attempt").await;
    assert_eq!(r.fetches(), 2);
    r.advance(REFRESH - SECOND);
    r.accepts(&known, "before the next refresh is due").await;
    assert_eq!(r.fetches(), 2);
}

/// Two ages next to each other lower the interval to nothing, and the host may
/// set it to nothing. While the provider fails, attempts to refresh are a
/// second apart all the same.
#[tokio::test]
async fn attempts_to_refresh_are_never_less_than_a_second_apart() {
    let age = Duration::from_secs(10);
    let nano = Duration::from_nanos(1);
    for (deadline, interval) in [(age + nano, INTERVAL), (DEADLINE, Duration::ZERO)] {
        let r = reader_with(|p| {
            p.with_jwks_refresh_age(age)
                .with_jwks_deadline(deadline)
                .with_jwks_refetch_interval(interval)
        })
        .await;
        let known = r.token(0);
        r.rs.idp.fail_jwks(true);
        r.advance(age);
        for _ in 0..2 {
            r.accepts(&known, "at the refresh age").await;
            assert_eq!(r.fetches(), 1, "{deadline:?}");
        }
        r.advance(SECOND - nano);
        r.start(&known).status().await;
        assert_eq!(r.fetches(), 1, "{deadline:?}");
        r.rs.idp.fail_jwks(false);
        r.advance(nano);
        r.accepts(&known, "a second later").await;
        assert_eq!(r.fetches(), 2, "{deadline:?}");
    }
}
