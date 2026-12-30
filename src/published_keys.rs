//! The key set `GET {issuer}/jwks` serves (#45): a snapshot of the public
//! half of the key ring, so that the route, which anyone may call, reads
//! the key store at most once per refresh period per instance, however
//! often it is called.
//!
//! The refresh period is [`ProviderConfig::jwks_refetch_interval`] (which
//! also spaces the own validator's reloads), lowered to half the publish
//! lead ([`AuthorizationServerConfig::key_publish_lead`]) and to half the
//! key ring deadline if longer, and raised to 1 s if shorter
//! ([`refresh_period`]). Half, as `OwnKeys` reloads from half its deadline:
//! the snapshot is due well before it can no longer be served, so a
//! request that arrives while a healthy refresh loads is still answered
//! with the set. A request that finds the snapshot missing or a period old
//! refreshes it, and only when a period has passed since the last attempt,
//! failed or not. So a failed refresh is next tried by the first request a
//! full period later, whichever setting made the period. When the
//! failure came less than a
//! period before the serve limit, requests from the limit until the retry
//! can be refused even if the store has recovered (this instance issuing
//! a token or rotating refills the snapshot sooner): up to a period of them,
//! a minute at the defaults
//! (`a_failed_refresh_at_half_the_serve_limit_is_retried_only_past_it`,
//! where the period is half the lead and the first attempt came late).
//! Both are
//! measured on the clock's monotonic reading (D28), so stepping the wall
//! clock back cannot bring a refresh forward. A snapshot's age counts from
//! the reading taken before its load began, so a slow store cannot make it
//! look younger than the ring it holds.
//!
//! One refresh runs at a time. While the snapshot may still be served, no
//! request waits behind it: a request that finds one running serves the
//! snapshot as it is, as `OwnKeys` does (`src/own_keys.rs`).
//!
//! With no snapshot to serve, because none was loaded yet or the one there
//! is too old, a request waits for the refresh that is running, for at most
//! [`RELOAD_WAIT`]. Otherwise a burst at an instance's first use, or after
//! an idle spell, would be answered 500 but for its first request, on a
//! healthy store (#309). After waiting it never refreshes: it is answered
//! from the snapshot there is by then, whether that refresh or this
//! handle's own write brought it, or with a 500.
//!
//! A refresh runs in a task of its own ([`in_own_task`]), so a request that
//! is dropped while its refresh runs does not stop it: the snapshot takes
//! what the load brought. The attempt is stamped before the load, so without
//! this one request dropped at an instance's first use left nothing to
//! serve for a refresh period (#50).
//!
//! A store whose load hangs holds the request that started the load for at
//! most [`LOAD_LIMIT`], when the load is given up as failed, and any other
//! for at most the shorter wait above. While it hangs no other
//! request refreshes. Once the snapshot is past what may be served, each
//! request waits, and is answered 500 only if there is still nothing to
//! serve: this handle's signer or a rotation can put a new snapshot there
//! while the load hangs. A store whose every load takes as long as the serve limit yields only
//! snapshots too old to serve.
//!
//! A failed refresh leaves the snapshot as it was, and its age still counts
//! from its load. The last good set is served while it is younger than both
//! the own key ring's hard deadline (D28,
//! [`AuthorizationServerConfig::key_ring_deadline`]) and the publish lead,
//! then the route answers 500 until a refresh succeeds. Past the deadline,
//! a set may still hold a key dropped for compromise, which janiform's own
//! validator would already refuse; past the lead, it may lack a key that
//! another instance published and that may now sign.
//!
//! So a key another instance writes to the store with its publish lead is
//! in every answer this instance gives from a lead after the write: an
//! answer comes from a snapshot younger than the lead, whose load began
//! after the write. A client that honours the answer's `max-age` holds it
//! no longer than that either ([`max_age`]). A key that signs with no
//! publish lead (the first key, a host rotation with no Next key, a
//! compromise rotation) can be missing from this instance's answers for up
//! to a refresh period (ADR-0014, Consequences).
//!
//! This handle's own writes reach the snapshot at once: the signer takes
//! each ring it reads or writes, and so does a host rotation, so a first
//! key, a lazy rotation or `rotate_signing_key` on this instance is
//! published by its next answer. The snapshot only moves forward in the
//! ring's generation, as the validator's copy does ([`PublishedKeys::take`]).
//!
//! [`LOAD_LIMIT`]: crate::own_keys::LOAD_LIMIT
//! [`ProviderConfig::jwks_refetch_interval`]: crate::ProviderConfig::jwks_refetch_interval
//! [`AuthorizationServerConfig::key_publish_lead`]: crate::AuthorizationServerConfig::key_publish_lead
//! [`AuthorizationServerConfig::key_ring_deadline`]: crate::AuthorizationServerConfig::key_ring_deadline

use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwapOption;
use axum::body::Bytes;

use crate::clock::Clock;
use crate::keys::{KeyRing, SigningKeyStore};
use crate::own_keys::{in_own_task, load_ring, RELOAD_WAIT};

/// The shortest refresh period: an interval of zero would let every request
/// read the store.
const MIN_REFRESH: Duration = Duration::from_secs(1);

/// One published key set, as the route answers it.
struct Snapshot {
    /// `KeyRing::published`, serialized once.
    body: Bytes,
    /// The ring's generation: the snapshot only moves forward in it.
    generation: u64,
    /// The monotonic reading taken before the load that read it began.
    loaded_at: Duration,
}

/// What a request for the key set is answered with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Served {
    /// The key set document (RFC 7517), as JSON text.
    pub(crate) body: Bytes,
    /// The `max-age` of the answer, in seconds ([`max_age`]).
    pub(crate) max_age: u64,
}

/// The snapshot `/jwks` serves, one per authorization server. A clone shares
/// the snapshot and the last attempt: a refresh's task holds one.
#[derive(Clone)]
pub(crate) struct PublishedKeys {
    store: Arc<dyn SigningKeyStore>,
    /// `None` until the first successful load or take.
    snapshot: Arc<ArcSwapOption<Snapshot>>,
    /// The monotonic reading of the last refresh attempt, failed or not.
    /// The lock is held across the decision and the load, by the load's task
    /// from its start, so one refresh runs at a time.
    last_attempt: Arc<tokio::sync::Mutex<Option<Duration>>>,
    /// [`refresh_period`]: the snapshot is refreshed from this age, and
    /// attempts are this far apart.
    refresh: Duration,
    /// The least of the key ring deadline and the publish lead: no snapshot
    /// this old is served.
    max_served_age: Duration,
}

/// The refresh period for `interval`, the key ring `deadline` and the
/// publish `lead`: the interval, lowered to half the lead and to half the
/// deadline if longer, then raised to [`MIN_REFRESH`] if shorter. Half, as
/// `OwnKeys` reloads from half its deadline: the snapshot is due well
/// before it can no longer be served (the lesser of the deadline and the
/// lead), so a request arriving while a refresh loads is still served. A
/// failed refresh is retried a period later, which is past that limit
/// when the failure came less than a period before it. Half the deadline
/// never ends up the period above the floor: the server's configuration
/// refuses an interval that is not below it.
///
/// The floor is applied last, so a lead or deadline of 2 s or less leaves
/// no such margin. Below 1 s it is worse: the period (1 s) is longer than
/// the serve limit, so on a healthy store every request from the age of
/// the lead until the snapshot is 1 s old gets a 500, once a second.
/// Config accepts any lead and deadline above zero; whether to refuse
/// these is the maintainer's call (review 2790). Pinned by
/// `a_lead_under_a_second_is_refused_from_the_lead_until_a_second`.
fn refresh_period(interval: Duration, deadline: Duration, lead: Duration) -> Duration {
    interval.min(lead / 2).min(deadline / 2).max(MIN_REFRESH)
}

impl PublishedKeys {
    /// A snapshot of `store`'s ring, refreshed every
    /// [`refresh_period`]`(interval, deadline, lead)`, served while younger than both
    /// `deadline` and `lead`, whose answers are cached for less than the
    /// refresh period.
    pub(crate) fn new(
        store: Arc<dyn SigningKeyStore>,
        interval: Duration,
        deadline: Duration,
        lead: Duration,
    ) -> Self {
        Self {
            store,
            snapshot: Arc::default(),
            last_attempt: Arc::default(),
            refresh: refresh_period(interval, deadline, lead),
            max_served_age: deadline.min(lead),
        }
    }

    /// Takes `ring` as the snapshot, with `loaded_at` the monotonic reading
    /// taken before the read that returned it (or, for a ring this handle
    /// wrote, before the read it was planned from: the compare-and-set
    /// proves nothing was written in between). A ring of an older
    /// generation than the snapshot's is ignored, so a late take cannot put
    /// back a key a newer ring dropped. The same generation keeps the
    /// snapshot's body and takes the later of the two readings.
    pub(crate) fn take(&self, ring: &KeyRing, loaded_at: Duration) {
        let generation = ring.generation();
        let mut body = None;
        self.snapshot.rcu(|held| match held {
            Some(held) if held.generation > generation => Some(held.clone()),
            Some(held) if held.generation == generation => Some(Arc::new(Snapshot {
                body: held.body.clone(),
                generation,
                loaded_at: held.loaded_at.max(loaded_at),
            })),
            _ => {
                let body = body
                    .get_or_insert_with(|| Bytes::from(ring.published().to_string()))
                    .clone();
                Some(Arc::new(Snapshot {
                    body,
                    generation,
                    loaded_at,
                }))
            }
        });
    }

    /// The key set to answer with: refreshed first when the snapshot is
    /// missing or a refresh period old and a period has passed since the
    /// last attempt, unless another request's refresh is running; `None`
    /// when there is no snapshot younger than the deadline and the lead,
    /// after a wait of at most [`RELOAD_WAIT`] for a refresh that is running.
    pub(crate) async fn current(&self, clock: &Arc<dyn Clock>) -> Option<Served> {
        // The decision to refresh is made once, under the lock, so a refresh
        // that finished just before is seen.
        if let Ok(mut last) = self.last_attempt.clone().try_lock_owned() {
            let now = clock.monotonic();
            let due = self
                .snapshot
                .load()
                .as_ref()
                .is_none_or(|s| now.saturating_sub(s.loaded_at) >= self.refresh);
            let spaced = last.is_none_or(|at| now.saturating_sub(at) >= self.refresh);
            if due && spaced {
                // Stamped before the load is awaited, as ADR-0008 stamps a
                // fetch; and the snapshot's age counts from the same
                // reading.
                *last = Some(now);
                let keys = self.clone();
                in_own_task(async move {
                    // Held until the load ends, whether or not this request
                    // is still waiting.
                    let _last = last;
                    match load_ring(&*keys.store).await {
                        Ok(ring) => {
                            keys.take(&ring, now);
                            true
                        }
                        Err(_) => {
                            tracing::warn!(operation = "load", "key set could not be refreshed");
                            false
                        }
                    }
                })
                .await;
            }
        } else {
            // This reading is the answer when there is one: a second could
            // find the snapshot just past the limit, and answer 500 with no
            // wait.
            if let Some(served) = self.servable(clock) {
                return Some(served);
            }
            // Another request is refreshing, and there is nothing to serve
            // meanwhile. The lock is free once that refresh ends. What is
            // there after the wait is this request's answer too, so neither
            // a failure nor the end of the wait starts a second load here.
            let _ = tokio::time::timeout(RELOAD_WAIT, self.last_attempt.lock()).await;
        }
        self.servable(clock)
    }

    /// The answer from the snapshot as it is, or `None` when there is none
    /// younger than the deadline and the lead.
    fn servable(&self, clock: &Arc<dyn Clock>) -> Option<Served> {
        let snapshot = self.snapshot.load_full()?;
        let age = clock.monotonic().saturating_sub(snapshot.loaded_at);
        if age >= self.max_served_age {
            return None;
        }
        Some(Served {
            body: snapshot.body.clone(),
            max_age: max_age(age, self.refresh),
        })
    }
}

/// The `max-age` of an answer from a snapshot `age` old, in whole seconds:
/// the most for which `age + max-age` stays strictly below the refresh
/// period, or 0 when none does. The bound is the period, not the lead: a
/// client that honours it holds no set older than this instance would
/// refresh. That is also below the lead and the deadline: the period is
/// at most half of each unless the 1 s floor wins, and then `max-age` is
/// 0, for an answer served only while younger than both.
fn max_age(age: Duration, refresh: Duration) -> u64 {
    let left = refresh.saturating_sub(age);
    // Strictly below `left`: the largest whole number of seconds less than
    // it, so `age + max-age` never equals the bound.
    left.checked_sub(Duration::from_nanos(1))
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    //! The snapshot `/jwks` serves, against a model written from #45 and
    //! D28 (the module doc), with `P` the refresh period (the interval, at
    //! most half the lead and half the deadline, at least 1 s): a request
    //! finding the snapshot
    //! missing or `P` old reloads it, if `P` has passed since the last
    //! attempt, failed or not, on the monotonic reading; the snapshot's age
    //! counts from before its load; a failed load leaves the snapshot and
    //! its age; a take of an older generation is ignored; the snapshot is
    //! served while younger than the deadline and the lead, with a
    //! `max-age` that keeps `age + max-age` below `P`. Beside the model,
    //! every answer is checked against the property the clamp exists for:
    //! a ring written to the store a lead ago or more is never missing.
    //!
    //! Mutants (ADR-0003), applied and seen to fail at `083d531`, before
    //! the refresh period became half the lead, in runner job
    //! `20261030T140722Z-gwydion-jf49-mutants-7e09be42` (review 2790):
    //! - K1, no `due` (a load on every request);
    //! - K2, no spacing between attempts;
    //! - K3, a failed attempt not stamped;
    //! - K4, a failed load resetting the age;
    //! - K5, the age stamped after the load instead of before it;
    //! - K6, the refresh period not clamped to the lead;
    //! - K7, the serve limit not clamped to the lead;
    //! - K8, an interval of zero not raised to 1 s;
    //! - K9, no deadline;
    //! - K10, the deadline compared with `>`;
    //! - K11, a take of an older generation accepted;
    //! - K12, `max-age` equal to the bound at a whole number of seconds;
    //! - K13, a same-generation take keeping the earlier reading;
    //! - K14, `try_lock` replaced by `lock().await` (the hung-load test's
    //!   10 s timeout fails it).
    //!
    //! A dropped request's load and a hung one (#50) have theirs, from
    //! `a_dropped_first_request_still_brings_the_snapshot_in` on.
    //!
    //! The wait for a refresh when there is nothing to serve (#309) has its
    //! own tests, from `a_burst_with_no_snapshot_yet_is_served_after_one_load`
    //! on.
    //!
    //! In the same job, K16 (the signer's rotation not handed over) and K17
    //! (a host rotation not handed over) in `src/issuer.rs` were killed,
    //! the latter by `issuer::round_trip`. Three survived it, and two more
    //! were added after it. All five were applied and seen to fail at
    //! `d13da85`, in runner job
    //! `20261110T204508Z-gwydion-jf52-mutants-d141aaec` (the lib tests of
    //! `issuer::` and `published_keys::`):
    //! - K15, the signer's read-side `take` removed
    //!   (`issuer::round_trip::the_signers_read_publishes_another_instances_first_key`);
    //! - K19, the "already moved off" ring not handed over
    //!   (`issuer::round_trip::a_host_rotation_already_moved_off_publishes_the_ring_that_moved`);
    //! - K18, `refresh_period`'s floor and caps applied in the other order
    //!   (`a_lead_under_a_second_is_refused_from_the_lead_until_a_second`);
    //! - K20, the refresh period capped at the lead instead of half of it
    //!   (`a_failing_store_serves_no_set_as_old_as_the_lead`, among others);
    //! - K21, `max-age` from a fixed 60 s, the default interval, instead of
    //!   the refresh period
    //!   (`a_key_published_a_lead_ahead_is_served_before_it_signs_when_the_lead_is_short`).
    //!
    //! The stamps the signer and the host rotation hand over with their
    //! rings have their mutants in `src/issuer/ring_model.rs`.

    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, SystemTime};

    use proptest::prelude::*;
    use proptest::test_runner::{Config as ProptestConfig, TestRunner};
    use tokio::sync::Notify;

    use super::{max_age, refresh_period, PublishedKeys, Served, MIN_REFRESH};
    use crate::clock::{Clock, ManualClock};
    use crate::keys::{
        CompareAndSet, KeyRing, KeyState, KeyStoreError, MemorySigningKeyStore, SigningKey,
        SigningKeyStore,
    };
    use crate::own_keys::LOAD_LIMIT;
    use crate::BoxFut;

    fn t0() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000)
    }

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    /// The ring of generation `g`: one Current key from a seed of its own.
    fn ring(g: u64) -> KeyRing {
        let key = SigningKey::new([g as u8; 32], t0(), KeyState::Current { since: t0() });
        KeyRing::checked(g, vec![key]).unwrap()
    }

    /// A body as the key set it holds.
    fn set(body: &[u8]) -> serde_json::Value {
        serde_json::from_slice(body).unwrap()
    }

    /// A memory store that counts every `load`, failed or not; can be made
    /// to fail; with `stall`, moves a clock forward inside each load, as a
    /// slow store does; and with `hang` set, holds a load until `release`.
    #[derive(Default)]
    struct Store {
        inner: MemorySigningKeyStore,
        loads: AtomicUsize,
        fail: AtomicBool,
        stall: Mutex<Option<(Arc<ManualClock>, Duration)>>,
        hang: AtomicBool,
        hanging: Notify,
        release: Notify,
    }

    impl SigningKeyStore for Store {
        fn load(&self) -> BoxFut<'_, Result<KeyRing, KeyStoreError>> {
            Box::pin(async move {
                self.loads.fetch_add(1, Ordering::SeqCst);
                // The store's answer is read first, then the time passes.
                let ring = self.inner.load().await;
                if let Some((clock, by)) = self.stall.lock().unwrap().as_ref() {
                    clock.advance(*by);
                }
                if self.hang.load(Ordering::SeqCst) {
                    self.hanging.notify_one();
                    self.release.notified().await;
                }
                if self.fail.load(Ordering::SeqCst) {
                    return Err(KeyStoreError::Backend("store down".into()));
                }
                ring
            })
        }

        fn replace(
            &self,
            expected_generation: u64,
            ring: KeyRing,
        ) -> BoxFut<'_, Result<CompareAndSet, KeyStoreError>> {
            self.inner.replace(expected_generation, ring)
        }
    }

    fn keys(store: &Arc<Store>, interval: u64, deadline: u64, lead: u64) -> PublishedKeys {
        PublishedKeys::new(store.clone(), secs(interval), secs(deadline), secs(lead))
    }

    const DEADLINE: i64 = 300;

    #[derive(Debug, Clone)]
    enum Step {
        /// Moves the clock forward this many seconds.
        Advance(i64),
        /// One request for the key set.
        Request,
        /// Makes the store fail, or work.
        Fail(bool),
        /// Makes each later load take this many seconds.
        Stall(i64),
        /// Another instance writes the next generation to the store.
        Write,
        /// This handle takes the ring this many generations behind the
        /// store's, as a signer whose read is late does: stamped no later
        /// than the write that superseded it.
        Take(u64),
    }

    fn step() -> impl Strategy<Value = Step> {
        prop_oneof![
            3 => (0i64..=200).prop_map(Step::Advance),
            6 => Just(Step::Request),
            1 => any::<bool>().prop_map(Step::Fail),
            1 => (0i64..=20).prop_map(Step::Stall),
            2 => Just(Step::Write),
            1 => (0u64..=2).prop_map(Step::Take),
        ]
    }

    /// The model's state, in whole seconds on one clock (the test only
    /// moves the wall time and the monotonic reading together).
    struct Model {
        /// The refresh period and the serve limit, as the module doc
        /// states them.
        period: i64,
        max_served_age: i64,
        now: i64,
        /// When each generation was written to the store.
        written_at: Vec<i64>,
        failing: bool,
        stall: i64,
        /// The snapshot's generation and the reading before its load.
        snapshot: Option<(u64, i64)>,
        last_attempt: Option<i64>,
        loads: usize,
    }

    impl Model {
        fn new(interval: i64, lead: i64) -> Self {
            Self {
                // Whole seconds: half of an odd lead rounds down, which the
                // leads drawn below (1, 30, 60, 3600) make exact but for
                // 1 s, where the 1 s floor wins either way.
                period: interval.min(lead / 2).clamp(1, DEADLINE / 2),
                max_served_age: DEADLINE.min(lead),
                now: 0,
                written_at: vec![0],
                failing: false,
                stall: 0,
                snapshot: None,
                last_attempt: None,
                loads: 0,
            }
        }

        fn store_gen(&self) -> u64 {
            self.written_at.len() as u64 - 1
        }

        fn take(&mut self, g: u64, at: i64) {
            self.snapshot = match self.snapshot {
                Some((held, _)) if held > g => self.snapshot,
                Some((held, held_at)) if held == g => Some((g, held_at.max(at))),
                _ => Some((g, at)),
            };
        }

        /// One request: the generation and `max-age` it is answered with.
        fn request(&mut self) -> Option<(u64, u64)> {
            let start = self.now;
            let due = self
                .snapshot
                .is_none_or(|(_, at)| start - at >= self.period);
            let spaced = self.last_attempt.is_none_or(|at| start - at >= self.period);
            if due && spaced {
                self.last_attempt = Some(start);
                self.loads += 1;
                self.now += self.stall;
                if !self.failing {
                    self.take(self.store_gen(), start);
                }
            }
            let (g, at) = self.snapshot?;
            let age = self.now - at;
            if age >= self.max_served_age {
                return None;
            }
            let left = self.period - age;
            Some((g, if left > 0 { (left - 1) as u64 } else { 0 }))
        }
    }

    async fn run(interval: i64, lead: i64, steps: Vec<Step>) -> Result<(), TestCaseError> {
        let clock = Arc::new(ManualClock::new(t0()));
        let dyn_clock: Arc<dyn Clock> = clock.clone();
        let store = Arc::new(Store::default());
        store.inner.set(ring(0));
        let keys = keys(&store, interval as u64, DEADLINE as u64, lead as u64);
        let mut m = Model::new(interval, lead);
        for (i, s) in steps.iter().enumerate() {
            match s {
                Step::Advance(by) => {
                    clock.advance(secs(*by as u64));
                    m.now += by;
                }
                Step::Fail(on) => {
                    store.fail.store(*on, Ordering::SeqCst);
                    m.failing = *on;
                }
                Step::Stall(by) => {
                    *store.stall.lock().unwrap() = Some((clock.clone(), secs(*by as u64)));
                    m.stall = *by;
                }
                Step::Write => {
                    m.written_at.push(m.now);
                    store.inner.set(ring(m.store_gen()));
                }
                Step::Take(back) => {
                    let g = m.store_gen().saturating_sub(*back);
                    let at = m.written_at.get(g as usize + 1).copied().unwrap_or(m.now);
                    keys.take(&ring(g), secs(at as u64));
                    m.take(g, at);
                }
                Step::Request => {
                    let got = keys.current(&dyn_clock).await;
                    let want = m.request();
                    let got = got.map(|served| (set(&served.body), served.max_age));
                    if let Some((body, _)) = &got {
                        // Whatever the model says: a ring written a lead
                        // ago or more is in the answer, or a newer one is.
                        let served = (0..=m.store_gen())
                            .find(|g| ring(*g).published() == *body)
                            .expect("the answer is one of the store's rings");
                        let due = m
                            .written_at
                            .iter()
                            .rposition(|w| w + lead <= m.now)
                            .unwrap_or(0) as u64;
                        prop_assert!(
                            served >= due,
                            "generation {} served at {} s, {} was due: {:?}",
                            served,
                            m.now,
                            due,
                            steps
                        );
                    }
                    let want = want.map(|(g, age)| (ring(g).published(), age));
                    prop_assert_eq!(got, want, "step {} of {:?}", i, steps);
                }
            }
            prop_assert_eq!(
                store.loads.load(Ordering::SeqCst),
                m.loads,
                "loads after step {} of {:?}",
                i,
                steps
            );
        }
        Ok(())
    }

    /// The snapshot matches the model for random requests, clock moves,
    /// store failures, slow loads, writes by another instance and late
    /// takes, at a zero, short and default interval, and a lead below, at
    /// and above it and below the deadline.
    #[test]
    fn the_key_set_snapshot_matches_the_model() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut runner = TestRunner::new(ProptestConfig::with_cases(256));
        let config = (
            prop_oneof![Just(0i64), Just(1), Just(60)],
            prop_oneof![Just(1i64), Just(30), Just(60), Just(3600)],
            prop::collection::vec(step(), 1..60),
        );
        let result = runner.run(&config, |(interval, lead, steps)| {
            rt.block_on(run(interval, lead, steps))
        });
        if let Err(err) = result {
            panic!("{err}");
        }
    }

    /// Requests within one refresh period read the store once, whatever
    /// their number: the bound the design page states for `/jwks`.
    #[tokio::test]
    async fn requests_within_a_refresh_period_read_the_store_once() {
        let clock = Arc::new(ManualClock::new(t0()));
        let dyn_clock: Arc<dyn Clock> = clock.clone();
        let store = Arc::new(Store::default());
        let keys = keys(&store, 60, 300, 3600);
        for _ in 0..1000 {
            assert!(keys.current(&dyn_clock).await.is_some());
        }
        assert_eq!(store.loads.load(Ordering::SeqCst), 1);
        clock.advance(secs(60) - Duration::from_nanos(1));
        for _ in 0..1000 {
            keys.current(&dyn_clock).await;
        }
        assert_eq!(store.loads.load(Ordering::SeqCst), 1);
        clock.advance(Duration::from_nanos(1));
        for _ in 0..1000 {
            keys.current(&dyn_clock).await;
        }
        assert_eq!(store.loads.load(Ordering::SeqCst), 2);
    }

    /// An interval of zero, which `ProviderConfig` accepts, still spaces
    /// the key set's refreshes by 1 s.
    #[tokio::test]
    async fn a_zero_interval_refreshes_at_most_once_a_second() {
        let clock = Arc::new(ManualClock::new(t0()));
        let dyn_clock: Arc<dyn Clock> = clock.clone();
        let store = Arc::new(Store::default());
        let keys = keys(&store, 0, 300, 3600);
        for _ in 0..100 {
            keys.current(&dyn_clock).await;
        }
        assert_eq!(store.loads.load(Ordering::SeqCst), 1);
        clock.advance(MIN_REFRESH);
        for _ in 0..100 {
            keys.current(&dyn_clock).await;
        }
        assert_eq!(store.loads.load(Ordering::SeqCst), 2);
    }

    /// With a publish lead (30 s) shorter than the interval (60 s), a key
    /// another instance publishes is served by this one before it may
    /// sign: the snapshot is refreshed every 15 s, half the lead, not
    /// 60 s. Written at 1 s, it may sign from 31 s; it is served from 15 s,
    /// the first refresh after the write.
    #[tokio::test]
    async fn a_key_published_a_lead_ahead_is_served_before_it_signs_when_the_lead_is_short() {
        let clock = Arc::new(ManualClock::new(t0()));
        let dyn_clock: Arc<dyn Clock> = clock.clone();
        let store = Arc::new(Store::default());
        store.inner.set(ring(1));
        let keys = keys(&store, 60, 300, 30);
        let first = keys.current(&dyn_clock).await.unwrap();
        assert_eq!(set(&first.body), ring(1).published());
        assert_eq!(first.max_age, 14, "below half the lead, not the interval");
        clock.advance(secs(1));
        store.inner.set(ring(2));
        clock.advance(secs(13));
        let before = keys.current(&dyn_clock).await.unwrap();
        assert_eq!(set(&before.body), ring(1).published(), "at 14 s");
        clock.advance(secs(1));
        let after = keys.current(&dyn_clock).await.unwrap();
        assert_eq!(set(&after.body), ring(2).published(), "at 15 s");
        clock.advance(secs(10));
        let signing = keys.current(&dyn_clock).await.unwrap();
        assert_eq!(set(&signing.body), ring(2).published(), "at 40 s");
    }

    /// A lead under 1 s (here 500 ms) leaves the refresh period at its 1 s
    /// floor, longer than the serve limit (the lead): pinned as it is, a
    /// known gap the docs name, not a property. The set is served fresh,
    /// refused from 500 ms with no store read, and served again once a
    /// refresh is due at 1 s. A period with the floor applied first, then
    /// capped at half the lead (250 ms), would instead refresh at the
    /// first request after 250 ms, here at 499 ms, and serve at 500 ms.
    #[tokio::test]
    async fn a_lead_under_a_second_is_refused_from_the_lead_until_a_second() {
        let clock = Arc::new(ManualClock::new(t0()));
        let dyn_clock: Arc<dyn Clock> = clock.clone();
        let store = Arc::new(Store::default());
        store.inner.set(ring(1));
        let keys = PublishedKeys::new(
            store.clone(),
            secs(60),
            secs(300),
            Duration::from_millis(500),
        );
        let fresh = keys.current(&dyn_clock).await.unwrap();
        assert_eq!(fresh.max_age, 0);
        clock.advance(Duration::from_millis(499));
        assert!(keys.current(&dyn_clock).await.is_some(), "at 499 ms");
        clock.advance(Duration::from_millis(1));
        assert_eq!(keys.current(&dyn_clock).await, None, "at 500 ms");
        clock.advance(Duration::from_millis(499));
        assert_eq!(keys.current(&dyn_clock).await, None, "at 999 ms");
        assert_eq!(
            store.loads.load(Ordering::SeqCst),
            1,
            "no refresh before 1 s"
        );
        clock.advance(Duration::from_millis(1));
        assert!(keys.current(&dyn_clock).await.is_some(), "at 1 s");
        assert_eq!(store.loads.load(Ordering::SeqCst), 2);
    }

    /// With the store failing and a lead (30 s) shorter than the deadline
    /// (300 s), the last good set is served only while younger than the
    /// lead: an older one might lack a key that may now sign. One failed
    /// refresh, at 15 s, does not stop it being served; the second, at
    /// 30 s, finds it too old.
    #[tokio::test]
    async fn a_failing_store_serves_no_set_as_old_as_the_lead() {
        let clock = Arc::new(ManualClock::new(t0()));
        let dyn_clock: Arc<dyn Clock> = clock.clone();
        let store = Arc::new(Store::default());
        store.inner.set(ring(1));
        let keys = keys(&store, 60, 300, 30);
        assert!(keys.current(&dyn_clock).await.is_some());
        store.fail.store(true, Ordering::SeqCst);
        clock.advance(secs(15));
        assert!(keys.current(&dyn_clock).await.is_some(), "at 15 s");
        assert_eq!(store.loads.load(Ordering::SeqCst), 2, "a failed refresh");
        clock.advance(secs(14));
        assert!(keys.current(&dyn_clock).await.is_some(), "at 29 s");
        assert_eq!(store.loads.load(Ordering::SeqCst), 2, "spaced by 15 s");
        clock.advance(secs(1));
        assert_eq!(keys.current(&dyn_clock).await, None, "at 30 s");
        assert_eq!(
            store.loads.load(Ordering::SeqCst),
            3,
            "a second failed refresh"
        );
    }

    /// A failed refresh has no second chance under the serve limit when
    /// the period is half of it: attempts are a full period apart, so with
    /// a lead of 30 s (period 15 s) a refresh that fails at 20 s is next
    /// tried at 35 s. The store recovers at once, yet requests from 30 s
    /// find the set too old and no attempt spaced, and get nothing until
    /// the one at 35 s reloads it. Pinned as the price of one store read
    /// per period, failed or not, so the prose cannot promise more.
    #[tokio::test]
    async fn a_failed_refresh_at_half_the_serve_limit_is_retried_only_past_it() {
        let clock = Arc::new(ManualClock::new(t0()));
        let dyn_clock: Arc<dyn Clock> = clock.clone();
        let store = Arc::new(Store::default());
        store.inner.set(ring(1));
        let keys = keys(&store, 60, 300, 30);
        assert!(keys.current(&dyn_clock).await.is_some());
        store.fail.store(true, Ordering::SeqCst);
        clock.advance(secs(20));
        assert!(keys.current(&dyn_clock).await.is_some(), "at 20 s");
        assert_eq!(store.loads.load(Ordering::SeqCst), 2, "a failed refresh");
        store.fail.store(false, Ordering::SeqCst);
        clock.advance(secs(9));
        assert!(keys.current(&dyn_clock).await.is_some(), "at 29 s");
        clock.advance(secs(1));
        assert_eq!(keys.current(&dyn_clock).await, None, "at 30 s");
        clock.advance(secs(4));
        assert_eq!(keys.current(&dyn_clock).await, None, "at 34 s");
        assert_eq!(store.loads.load(Ordering::SeqCst), 2, "spaced by 15 s");
        clock.advance(secs(1));
        assert_eq!(keys.current(&dyn_clock).await.unwrap().max_age, 14);
        assert_eq!(store.loads.load(Ordering::SeqCst), 3, "retried at 35 s");
    }

    /// With a lead (30 s) shorter than the interval (60 s), a refresh is
    /// already due at 29 s, under the serve limit, and a request arriving
    /// while it loads is answered with the set, without reading the store.
    /// Were the snapshot due only at the lead, where it can no longer be
    /// served, no refresh would run at 29 s (this test then times out
    /// waiting for one), and every request arriving during the refresh at
    /// 30 s would get a 500. Bounded by a timeout, as below.
    #[tokio::test]
    async fn a_request_during_a_refresh_under_the_serve_limit_is_served() {
        let clock = Arc::new(ManualClock::new(t0()));
        let dyn_clock: Arc<dyn Clock> = clock.clone();
        let store = Arc::new(Store::default());
        store.inner.set(ring(1));
        let keys = keys(&store, 60, 300, 30);
        assert!(keys.current(&dyn_clock).await.is_some());
        clock.advance(secs(29));
        store.inner.set(ring(2));
        store.hang.store(true, Ordering::SeqCst);
        let refreshing = keys.current(&dyn_clock);
        let other = async {
            store.hanging.notified().await;
            let served = keys.current(&dyn_clock).await;
            assert!(served.is_some(), "a 500 during a healthy refresh");
            let served = served.unwrap();
            assert_eq!(set(&served.body), ring(1).published());
            assert_eq!(served.max_age, 0);
            assert_eq!(
                store.loads.load(Ordering::SeqCst),
                2,
                "only the refresh read"
            );
            store.hang.store(false, Ordering::SeqCst);
            store.release.notify_one();
        };
        let (refreshed, ()) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(refreshing, other)
        })
        .await
        .expect("a refresh starts before the serve limit");
        assert_eq!(set(&refreshed.unwrap().body), ring(2).published());
    }

    /// The snapshot's age counts from before its load: a load that takes
    /// 10 s gives a set 10 s old, so its `max-age` is 49, not 59.
    #[tokio::test]
    async fn the_snapshot_age_counts_from_before_the_load() {
        let clock = Arc::new(ManualClock::new(t0()));
        let dyn_clock: Arc<dyn Clock> = clock.clone();
        let store = Arc::new(Store::default());
        *store.stall.lock().unwrap() = Some((clock.clone(), secs(10)));
        let keys = keys(&store, 60, 300, 3600);
        assert_eq!(keys.current(&dyn_clock).await.unwrap().max_age, 49);
    }

    /// While the snapshot is young enough to serve and one request's refresh
    /// is waiting on the store, every other request is answered at once from
    /// the snapshot, without reading the store or waiting: a hung store holds
    /// only the request that runs the load, and a burst during a refresh
    /// costs one read. Bounded by a timeout, so a request that waited for the
    /// lock fails the test instead of hanging it.
    #[tokio::test]
    async fn requests_during_a_refresh_neither_read_the_store_nor_wait() {
        let clock = Arc::new(ManualClock::new(t0()));
        let dyn_clock: Arc<dyn Clock> = clock.clone();
        let store = Arc::new(Store::default());
        store.inner.set(ring(1));
        let keys = keys(&store, 60, 300, 3600);
        assert!(keys.current(&dyn_clock).await.is_some());
        clock.advance(secs(60));
        store.inner.set(ring(2));
        store.hang.store(true, Ordering::SeqCst);
        let refreshing = keys.current(&dyn_clock);
        let others = async {
            store.hanging.notified().await;
            for _ in 0..100 {
                let served = keys.current(&dyn_clock).await.unwrap();
                assert_eq!(
                    set(&served.body),
                    ring(1).published(),
                    "the snapshot as it is"
                );
                assert_eq!(served.max_age, 0, "a refresh period old");
            }
            assert_eq!(
                store.loads.load(Ordering::SeqCst),
                2,
                "only the refresh read"
            );
            store.hang.store(false, Ordering::SeqCst);
            store.release.notify_one();
        };
        let (refreshed, ()) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(refreshing, others)
        })
        .await
        .expect("no request waits behind the refresh");
        assert_eq!(set(&refreshed.unwrap().body), ring(2).published());
        assert_eq!(store.loads.load(Ordering::SeqCst), 2);
    }

    /// A store whose load takes 20 ms, under requests from eight threads at
    /// once: the store is read once, and every request is answered, those
    /// that arrive during the first load included (#309).
    #[test]
    fn requests_on_many_threads_read_the_store_once() {
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(t0()));
        let store = Arc::new(SlowStore::default());
        let keys = Arc::new(PublishedKeys::new(
            store.clone(),
            secs(60),
            secs(300),
            secs(3600),
        ));
        let start = Arc::new(std::sync::Barrier::new(8));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let (clock, keys, start) = (clock.clone(), keys.clone(), start.clone());
                std::thread::spawn(move || {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap();
                    start.wait();
                    rt.block_on(async {
                        let mut served = 0;
                        for _ in 0..200 {
                            if keys.current(&clock).await.is_some() {
                                served += 1;
                            }
                            tokio::task::yield_now().await;
                        }
                        served
                    })
                })
            })
            .collect();
        let served: usize = threads.into_iter().map(|t| t.join().unwrap()).sum();
        assert_eq!(store.loads.load(Ordering::SeqCst), 1);
        assert_eq!(served, 8 * 200, "a request was answered with no set");
    }

    /// Starts a refresh that hangs, then five more requests, and gives the
    /// refresh's answer and theirs, with how long the five took on tokio's
    /// paused clock. `meanwhile` runs once all six are waiting.
    async fn burst(
        keys: Arc<PublishedKeys>,
        store: Arc<Store>,
        clock: Arc<dyn Clock>,
        meanwhile: impl FnOnce(),
    ) -> (
        tokio::task::JoinHandle<Option<Served>>,
        Vec<Option<Served>>,
        Duration,
    ) {
        store.hang.store(true, Ordering::SeqCst);
        let request = || {
            let (keys, clock) = (keys.clone(), clock.clone());
            tokio::spawn(async move { keys.current(&clock).await })
        };
        let first = request();
        store.hanging.notified().await;
        let from = tokio::time::Instant::now();
        let others: Vec<_> = (0..5).map(|_| request()).collect();
        // On the paused clock this returns once every task is waiting.
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(
            others.iter().all(|o| !o.is_finished()),
            "a request with nothing to serve did not wait for the refresh"
        );
        // The first load is already held. Any other would return at once and
        // be counted, not hang the test.
        store.hang.store(false, Ordering::SeqCst);
        meanwhile();
        let mut answers = Vec::new();
        for other in others {
            answers.push(other.await.unwrap());
        }
        (first, answers, from.elapsed())
    }

    /// At an instance's first use, a burst on a healthy store: one read, and
    /// every request answered with the set.
    #[tokio::test(start_paused = true)]
    async fn a_burst_with_no_snapshot_yet_is_served_after_one_load() {
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(t0()));
        let store = Arc::new(Store::default());
        store.inner.set(ring(1));
        let keys = Arc::new(keys(&store, 60, 300, 3600));
        let (first, others, took) =
            burst(keys, store.clone(), clock, || store.release.notify_one()).await;
        for served in others.into_iter().chain([first.await.unwrap()]) {
            let served = served.expect("a 500 while a healthy store was read");
            assert_eq!(set(&served.body), ring(1).published());
        }
        assert_eq!(took, secs(1), "they waited only for the refresh");
        assert_eq!(store.loads.load(Ordering::SeqCst), 1);
    }

    /// After an idle spell the snapshot is too old to serve: the same.
    #[tokio::test(start_paused = true)]
    async fn a_burst_past_the_serve_limit_is_served_after_one_load() {
        let clock = Arc::new(ManualClock::new(t0()));
        let dyn_clock: Arc<dyn Clock> = clock.clone();
        let store = Arc::new(Store::default());
        store.inner.set(ring(1));
        let keys = Arc::new(keys(&store, 60, 300, 3600));
        assert!(keys.current(&dyn_clock).await.is_some());
        clock.advance(secs(300));
        store.inner.set(ring(2));
        let (first, others, took) = burst(keys, store.clone(), dyn_clock, || {
            store.release.notify_one()
        })
        .await;
        for served in others.into_iter().chain([first.await.unwrap()]) {
            let served = served.expect("a 500 while a healthy store was read");
            assert_eq!(set(&served.body), ring(2).published());
        }
        assert_eq!(took, secs(1), "they waited only for the refresh");
        assert_eq!(store.loads.load(Ordering::SeqCst), 2);
    }

    /// The snapshot reaches the serve limit just after a request found it
    /// young enough not to wait: the request is still answered from it.
    #[tokio::test]
    async fn a_snapshot_that_reaches_the_limit_after_it_was_read_is_served() {
        let start: Arc<dyn Clock> = Arc::new(ManualClock::new(t0()));
        let store = Arc::new(Store::default());
        store.inner.set(ring(1));
        let keys = keys(&store, 60, 300, 3600);
        assert!(keys.current(&start).await.is_some());
        let _refreshing = keys.last_attempt.lock().await;
        let clock: Arc<dyn Clock> = Arc::new(crate::clock::Crossing {
            limit: secs(300),
            before: 1.into(),
        });
        assert!(keys.current(&clock).await.is_some(), "a 500 at the limit");
        assert_eq!(clock.monotonic(), secs(300), "the clock did cross it");
        assert_eq!(store.loads.load(Ordering::SeqCst), 1);
    }

    /// A refresh that fails is the answer of every request that waited for
    /// it: none reads the store again.
    #[tokio::test(start_paused = true)]
    async fn a_burst_whose_refresh_fails_gets_no_set_after_one_load() {
        let clock = Arc::new(ManualClock::new(t0()));
        let dyn_clock: Arc<dyn Clock> = clock.clone();
        let store = Arc::new(Store::default());
        let keys = Arc::new(keys(&store, 60, 300, 3600));
        store.fail.store(true, Ordering::SeqCst);
        let (first, others, _) = burst(keys, store.clone(), dyn_clock, || {
            // A period later, so only the rule under test, and not the
            // spacing of attempts, keeps a waiter from reading the store.
            clock.advance(secs(60));
            store.release.notify_one();
        })
        .await;
        assert_eq!(first.await.unwrap(), None);
        assert_eq!(others, vec![None; 5]);
        assert_eq!(store.loads.load(Ordering::SeqCst), 1);
    }

    /// A store whose load hangs holds the other requests for 5 s, no longer.
    #[tokio::test(start_paused = true)]
    async fn a_hung_refresh_holds_other_requests_for_5_s() {
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(t0()));
        let store = Arc::new(Store::default());
        let keys = Arc::new(keys(&store, 60, 300, 3600));
        let (first, others, took) = burst(keys, store.clone(), clock, || ()).await;
        assert_eq!(others, vec![None; 5]);
        assert!(took >= secs(5) && took < secs(6), "waited {took:?}");
        assert_eq!(store.loads.load(Ordering::SeqCst), 1);
        assert!(!first.is_finished(), "the load still hangs");
        first.abort();
    }

    /// A ring this handle writes while the refresh hangs is what a request
    /// that waited is answered with.
    #[tokio::test(start_paused = true)]
    async fn a_ring_taken_during_a_hung_refresh_is_served_after_the_wait() {
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(t0()));
        let store = Arc::new(Store::default());
        let keys = Arc::new(keys(&store, 60, 300, 3600));
        let (first, others, _) = burst(keys.clone(), store.clone(), clock.clone(), || {
            keys.take(&ring(3), clock.monotonic())
        })
        .await;
        for served in others {
            assert_eq!(set(&served.unwrap().body), ring(3).published());
        }
        first.abort();
    }

    /// A memory store whose loads each take 20 ms of real time, and are
    /// counted.
    #[derive(Default)]
    struct SlowStore {
        inner: MemorySigningKeyStore,
        loads: AtomicUsize,
    }

    impl SigningKeyStore for SlowStore {
        fn load(&self) -> BoxFut<'_, Result<KeyRing, KeyStoreError>> {
            Box::pin(async move {
                self.loads.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(20)).await;
                self.inner.load().await
            })
        }

        fn replace(
            &self,
            expected_generation: u64,
            ring: KeyRing,
        ) -> BoxFut<'_, Result<CompareAndSet, KeyStoreError>> {
            self.inner.replace(expected_generation, ring)
        }
    }

    /// A same-generation take keeps the body and the later reading; an
    /// older generation is ignored whatever its reading.
    #[tokio::test]
    async fn a_take_moves_forward_in_generation_and_reading() {
        let clock = Arc::new(ManualClock::new(t0()));
        let dyn_clock: Arc<dyn Clock> = clock.clone();
        let store = Arc::new(Store::default());
        store.fail.store(true, Ordering::SeqCst);
        let keys = keys(&store, 60, 300, 3600);
        clock.advance(secs(100));
        keys.take(&ring(2), secs(50));
        assert_eq!(
            keys.current(&dyn_clock).await.unwrap().max_age,
            9,
            "50 s old"
        );
        keys.take(&ring(2), secs(40));
        assert_eq!(
            keys.current(&dyn_clock).await.unwrap().max_age,
            9,
            "kept 50 s"
        );
        keys.take(&ring(1), secs(100));
        let served = keys.current(&dyn_clock).await.unwrap();
        assert_eq!(set(&served.body), ring(2).published(), "older ignored");
        assert_eq!(served.max_age, 9);
        keys.take(&ring(2), secs(95));
        assert_eq!(keys.current(&dyn_clock).await.unwrap().max_age, 54);
    }

    proptest! {
        /// `max-age` is the largest whole number of seconds keeping
        /// `age + max-age` strictly below the refresh period; 0 when none
        /// does.
        #[test]
        fn max_age_keeps_the_cached_age_below_the_refresh_period(
            age in 0u64..=4_000_000_000_000,
            period in 0u64..=4_000_000_000_000,
        ) {
            let (age, period) = (Duration::from_nanos(age), Duration::from_nanos(period));
            let n = max_age(age, period);
            if age < period {
                prop_assert!(age + secs(n) < period);
                prop_assert!(age + secs(n + 1) >= period, "not the largest");
            } else {
                prop_assert_eq!(n, 0);
            }
        }

        /// The refresh period is at least 1 s; at most half the lead and
        /// half the deadline unless the 1 s floor wins; the interval when
        /// that lies between them; and so strictly below the serve limit
        /// whenever that is over 1 s.
        #[test]
        fn the_refresh_period_is_due_before_the_serve_limit(
            interval in 0u64..=4_000_000_000_000,
            deadline in 1u64..=4_000_000_000_000,
            lead in 1u64..=4_000_000_000_000,
        ) {
            let [interval, deadline, lead] = [interval, deadline, lead].map(Duration::from_nanos);
            let p = refresh_period(interval, deadline, lead);
            prop_assert!(p >= MIN_REFRESH);
            prop_assert!(p <= (lead / 2).max(MIN_REFRESH));
            prop_assert!(p <= (deadline / 2).max(MIN_REFRESH));
            if MIN_REFRESH <= interval && interval <= lead / 2 && interval <= deadline / 2 {
                prop_assert_eq!(p, interval);
            }
            let max_served_age = deadline.min(lead);
            if max_served_age > MIN_REFRESH {
                prop_assert!(p < max_served_age);
            }
        }
    }

    /// Runs `current` until the store holds its load, then drops it.
    async fn drop_mid_load(keys: &PublishedKeys, store: &Store, clock: &Arc<dyn Clock>) {
        store.hang.store(true, Ordering::SeqCst);
        tokio::select! {
            _ = keys.current(clock) => panic!("answered while its load was held"),
            () = store.hanging.notified() => {}
        }
        store.hang.store(false, Ordering::SeqCst);
    }

    /// Lets the load the store holds end, and waits until its task has.
    async fn finish_load(keys: &PublishedKeys, store: &Store) {
        store.release.notify_one();
        let ended = tokio::time::timeout(secs(10), keys.last_attempt.lock()).await;
        drop(ended.expect("the load never ended"));
    }

    /// #50: at an instance's first use, a request dropped while its load ran
    /// left nothing to serve for a refresh period.
    #[tokio::test]
    async fn a_dropped_first_request_still_brings_the_snapshot_in() {
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(t0()));
        let store = Arc::new(Store::default());
        store.inner.set(ring(1));
        let keys = keys(&store, 60, 300, 3600);
        drop_mid_load(&keys, &store, &clock).await;
        finish_load(&keys, &store).await;
        let served = keys
            .current(&clock)
            .await
            .expect("a 500 on a healthy store");
        assert_eq!(set(&served.body), ring(1).published());
        assert_eq!(
            store.loads.load(Ordering::SeqCst),
            1,
            "the dropped request's"
        );
    }

    /// #50: the first request of every period is dropped while its load
    /// runs, until well past the serve limit. The set is served throughout,
    /// and each period costs one load.
    #[tokio::test]
    async fn dropping_the_first_request_of_every_period_does_not_age_the_snapshot() {
        let clock = Arc::new(ManualClock::new(t0()));
        let dyn_clock: Arc<dyn Clock> = clock.clone();
        let store = Arc::new(Store::default());
        store.inner.set(ring(1));
        let keys = keys(&store, 60, 300, 3600);
        assert!(keys.current(&dyn_clock).await.is_some());
        for period in 1..=10 {
            clock.advance(secs(60));
            drop_mid_load(&keys, &store, &dyn_clock).await;
            assert!(keys.current(&dyn_clock).await.is_some(), "during {period}");
            finish_load(&keys, &store).await;
            assert!(keys.current(&dyn_clock).await.is_some(), "after {period}");
            assert_eq!(store.loads.load(Ordering::SeqCst), 1 + period);
        }
    }

    /// A load that hangs is given up at the limit, so it holds neither its
    /// own request nor the next period's refresh.
    #[tokio::test(start_paused = true)]
    async fn a_hung_load_is_given_up_and_a_later_refresh_succeeds() {
        let clock = Arc::new(ManualClock::new(t0()));
        let dyn_clock: Arc<dyn Clock> = clock.clone();
        let store = Arc::new(Store::default());
        store.inner.set(ring(1));
        let keys = keys(&store, 60, 300, 3600);
        store.hang.store(true, Ordering::SeqCst);
        let from = tokio::time::Instant::now();
        assert_eq!(keys.current(&dyn_clock).await, None);
        assert_eq!(from.elapsed(), LOAD_LIMIT);
        store.hang.store(false, Ordering::SeqCst);
        assert_eq!(keys.current(&dyn_clock).await, None, "the period is spent");
        clock.advance(secs(60));
        assert!(keys.current(&dyn_clock).await.is_some());
        assert_eq!(store.loads.load(Ordering::SeqCst), 2);
    }
}
