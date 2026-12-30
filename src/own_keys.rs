//! Janiform's own validator's copy of its key ring (ADR-0014, D28): the
//! published keys read from the key store in process, with no HTTP, cached
//! behind an `ArcSwap` as `KeySet` caches a provider's.
//!
//! The copy's age is measured on the clock's monotonic reading, from before
//! the last successful load began: a read that hangs cannot make the ring it
//! returns look newer than it is (#304). From half the deadline a request reloads it; at the
//! deadline every bearer token is refused until a reload succeeds. A failed
//! reload never resets the age. An unknown `kid` reloads it too, under
//! ADR-0008's rules with one departure: one reload at a time, at most one
//! attempt per interval on the host clock, the reload replacing the copy.
//!
//! The departure is on purpose. ADR-0008 has a second caller wait for the
//! fetch in progress, then look at the set again. Here, within the
//! deadline, no request waits behind another's reload: it uses the copy as
//! it is. A store whose load hangs then holds only the request that started
//! the load, not every bearer request. The cost: a valid token signed by a key the copy lacks, such
//! as a new key with no publish lead, is refused (401) if it arrives
//! while another request's reload runs, even when that reload brings the
//! key in. It verifies once that reload has finished, if the resulting
//! copy is still within its deadline. The refused request spends no
//! interval.
//!
//! Past the deadline there is no copy to use, so a request does wait for a
//! reload that is running, for at most [`RELOAD_WAIT`]. Otherwise a server
//! that was idle would refuse all but the first of a burst of valid
//! requests (#307). After waiting it never repeats the periodic reload: it
//! verifies against the copy if that is within its deadline by then, and is
//! refused if not. If that copy lacks the token's key, the request may still
//! run the unknown-`kid` reload, as any other request may.
//!
//! The periodic reload and
//! the unknown-`kid` reload are each limited to one attempt per interval,
//! on stamps of their own: a routine reload does not spend the unknown-`kid`
//! interval, and forged tokens cannot hold back the periodic reload. An
//! instance accepts a new key's token if its copy holds the key or this
//! request's reload brings it in, and the copy is within its deadline. It refuses one while its copy lacks the
//! key and either an earlier unknown `kid`, forged or not, has spent the
//! unknown-`kid` interval, until a reload of either kind supplies the key,
//! or another request's reload runs (ADR-0014).
//!
//! A reload runs in a task of its own ([`in_own_task`]), so a request that
//! is dropped while its reload runs, by a client that hangs up or a
//! host's timeout, does not stop it: the reload finishes and the copy takes
//! what it brought. The attempt is stamped before the load, so without this
//! each dropped request would spend an interval for nothing, and a few of
//! them could keep the copy from ever being reloaded (#50). The task
//! ends by [`LOAD_LIMIT`], so a store whose load hangs cannot hold the lock,
//! and with it every later reload, for longer than that.
//!
//! The copy only moves forward in the ring's generation: a ring older than
//! the one it holds is never taken (see [`OwnKeys::take`]).

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwapOption;
use tokio::sync::{Mutex, OwnedMutexGuard};
use tracing::instrument::{Instrument as _, WithSubscriber as _};

use crate::clock::Clock;
use crate::keys::{KeyRing, KeyStoreError, PublicKey, SigningKeyStore};

/// The longest a request past the deadline waits for a reload another
/// request is running: long for a healthy store's read, and short enough
/// that a store whose load hangs does not hold requests open. Counted on
/// tokio's clock, since the host's [`Clock`] cannot wake a waiter, so the
/// runtime that serves requests needs tokio's timer (`enable_time`).
/// `PublishedKeys` waits as long for a refresh of its snapshot (#309).
pub(crate) const RELOAD_WAIT: Duration = Duration::from_secs(5);

/// The longest one load of the key ring may take, for this copy and for
/// `PublishedKeys`' snapshot. Past it the load is dropped and counts as
/// failed. It is for a store that sets no bound. It is longer than one
/// attempt of the Postgres store by default (`DEFAULT_POSTGRES_CALL_TIMEOUT`,
/// 10 s), but that store may retry, or be given a longer bound, and then
/// this limit can end the load first. Counted on tokio's clock, as
/// [`RELOAD_WAIT`] is.
pub(crate) const LOAD_LIMIT: Duration = Duration::from_secs(15);

/// Loads the ring from `store`, for at most [`LOAD_LIMIT`]. A panic in the
/// store is logged here, where it happens: the request that asked may be
/// gone.
pub(crate) async fn load_ring(store: &dyn SigningKeyStore) -> Result<KeyRing, KeyStoreError> {
    struct LogPanic;
    impl Drop for LogPanic {
        fn drop(&mut self) {
            if std::thread::panicking() {
                tracing::warn!(operation = "load", "signing key load panicked");
            }
        }
    }
    let _log = LogPanic;
    tokio::time::timeout(LOAD_LIMIT, store.load())
        .await
        .unwrap_or_else(|_| Err(KeyStoreError::Backend("the load took too long".into())))
}

/// Runs `load` in a task of its own and waits for it, so a caller that is
/// dropped meanwhile does not stop it. Returns what it returned, or `false`
/// if it panicked ([`load_ring`] logs that).
pub(crate) async fn in_own_task(load: impl Future<Output = bool> + Send + 'static) -> bool {
    // The request's span and subscriber go with it.
    let task = tokio::spawn(load.in_current_span().with_current_subscriber());
    task.await.unwrap_or(false)
}

/// The last attempt of each kind of reload, on the host clock.
#[derive(Default)]
struct Attempts {
    /// The reload from half the deadline.
    periodic: Option<SystemTime>,
    /// The reload for a token whose key id the copy lacks.
    unknown_kid: Option<SystemTime>,
}

/// One loaded copy of the published keys.
struct Snapshot {
    set: Arc<[PublicKey]>,
    /// The ring's generation: the copy only moves forward in it.
    generation: u64,
    /// The monotonic reading taken before the load that read it began.
    loaded_at: Duration,
}

/// The validator's copy of the key ring, shared by every resource server
/// one handle builds. A clone shares the copy and the attempts: a reload's
/// task holds one.
#[derive(Clone)]
pub(crate) struct OwnKeys {
    store: Arc<dyn SigningKeyStore>,
    /// `None` until the first successful load: a copy never loaded is past
    /// its deadline.
    snapshot: Arc<ArcSwapOption<Snapshot>>,
    /// When each kind of reload was last attempted, failed or not, on the
    /// host clock. The lock is held across the decision and the load, by
    /// the load's task from its start, so one reload of either kind runs at
    /// a time.
    last_attempt: Arc<Mutex<Attempts>>,
    interval: Duration,
    deadline: Duration,
}

impl OwnKeys {
    pub(crate) fn new(
        store: Arc<dyn SigningKeyStore>,
        interval: Duration,
        deadline: Duration,
    ) -> Self {
        Self {
            store,
            snapshot: Arc::default(),
            last_attempt: Arc::default(),
            interval,
            deadline,
        }
    }

    /// A copy holding `set`, loaded now, over an empty store: for a test of
    /// a key no ring could publish, such as a small-order public key (D32).
    #[cfg(test)]
    pub(crate) fn holding(set: Vec<PublicKey>, clock: &Arc<dyn Clock>) -> Self {
        let own = Self::new(
            Arc::new(crate::keys::MemorySigningKeyStore::default()),
            Duration::from_secs(60),
            Duration::from_secs(3600),
        );
        own.snapshot.store(Some(Arc::new(Snapshot {
            set: set.into(),
            generation: 0,
            loaded_at: clock.monotonic(),
        })));
        own
    }

    /// Takes `ring` as the copy, with `loaded_at` the monotonic reading
    /// taken before the read that returned it (or, for a ring this handle
    /// wrote, before the read it was planned from), as
    /// `PublishedKeys::take` does. The store may have dropped a key at any
    /// time after the read began, so the age cannot start later (#304).
    ///
    /// The copy only moves forward in generation. A ring of an older
    /// generation than the copy's is ignored, and the copy and its age stay
    /// as they were: a handle's late `take` of a ring it read or wrote
    /// before a reload brought in a newer one must not put back a key the
    /// newer ring dropped (a compromise rotation), nor reset the age. A
    /// ring of the same generation refreshes the age: the store writes one
    /// ring per generation by compare-and-set, so it is the ring the copy
    /// holds, seen again in the store. It takes the later of the two
    /// readings, so a slow read never makes the copy look older. Returns
    /// whether the copy took it.
    pub(crate) fn take(&self, ring: &KeyRing, loaded_at: Duration) -> bool {
        let set: Arc<[PublicKey]> = ring.keys().iter().map(|k| k.public().clone()).collect();
        let generation = ring.generation();
        let mut taken = false;
        self.snapshot.rcu(|held| match held {
            Some(held) if held.generation > generation => {
                taken = false;
                Some(held.clone())
            }
            _ => {
                taken = true;
                let seen = held
                    .as_ref()
                    .filter(|held| held.generation == generation)
                    .map(|held| held.loaded_at);
                Some(Arc::new(Snapshot {
                    set: set.clone(),
                    generation,
                    loaded_at: seen.map_or(loaded_at, |seen| seen.max(loaded_at)),
                }))
            }
        });
        taken
    }

    /// Loads the ring now, whatever its age and the interval. Returns
    /// whether the load succeeded; on failure the copy is unchanged, and a
    /// ring older than the copy is ignored ([`OwnKeys::take`]). The age
    /// counts from before the load, which ends by [`LOAD_LIMIT`].
    pub(crate) async fn load_now(&self, clock: &Arc<dyn Clock>) -> bool {
        let read_at = clock.monotonic();
        match load_ring(&*self.store).await {
            Ok(ring) => {
                self.take(&ring, read_at);
                true
            }
            Err(_) => {
                tracing::warn!(operation = "load", "signing key store load failed");
                false
            }
        }
    }

    /// The copy's age on the monotonic reading, `None` before its first
    /// successful load.
    pub(crate) fn age(&self, clock: &Arc<dyn Clock>) -> Option<Duration> {
        self.snapshot
            .load()
            .as_ref()
            .map(|s| clock.monotonic().saturating_sub(s.loaded_at))
    }

    /// The copy to verify against, reloaded first when it is half its
    /// deadline old or more, or `None` when it is past its deadline: then
    /// every token is refused.
    ///
    /// Within the deadline a request never waits for a reload another
    /// request is running: it verifies against the copy it has. Past it, it
    /// waits for that reload, for at most [`RELOAD_WAIT`].
    pub(crate) async fn fresh(&self, clock: &Arc<dyn Clock>) -> Option<Arc<[PublicKey]>> {
        let due = self.age(clock).is_none_or(|age| age >= self.deadline / 2);
        if due {
            if let Ok(mut last) = self.last_attempt.clone().try_lock_owned() {
                // Another request may have reloaded since the age was read.
                let still_due = self.age(clock).is_none_or(|age| age >= self.deadline / 2);
                if still_due && self.interval_passed(last.periodic, clock.now()) {
                    last.periodic = Some(clock.now());
                    self.reload(last, clock).await;
                }
            } else {
                // This reading is the answer when there is one: a second
                // could find the copy just past the deadline, and refuse the
                // token with no wait.
                if let Some(set) = self.within_deadline(clock) {
                    return Some(set);
                }
                // Another request is reloading, and the copy is too old to
                // verify against. The lock is free once that reload ends.
                // The copy there is after the wait is this request's answer,
                // whether that reload or a rotation (`take`) brought it, so
                // neither a failure nor the end of the wait starts a second
                // load here.
                let _ = tokio::time::timeout(RELOAD_WAIT, self.last_attempt.lock()).await;
            }
        }
        self.within_deadline(clock)
    }

    /// The copy as it is, or `None` when it is past its deadline or was
    /// never loaded: then every token is refused.
    pub(crate) fn within_deadline(&self, clock: &Arc<dyn Clock>) -> Option<Arc<[PublicKey]>> {
        let snapshot = self.snapshot.load_full()?;
        if clock.monotonic().saturating_sub(snapshot.loaded_at) >= self.deadline {
            return None;
        }
        Some(snapshot.set.clone())
    }

    /// Reloads the copy for a token whose header names `kid`, which the copy
    /// lacks, unless another request has already brought it in, or the
    /// interval since the last unknown-`kid` attempt has not passed. A
    /// periodic reload does not count against it. Returns whether the copy
    /// may now verify the token. The load may have taken any time, so the
    /// caller looks the key up in [`OwnKeys::within_deadline`], which checks
    /// the age again (#304).
    ///
    /// While another request's reload of either kind runs, this one does
    /// not wait for it: it verifies against the copy as it is, and is
    /// refused if the copy still lacks `kid`. Waiting would let a store
    /// whose load hangs hold open every request whose token names a key
    /// the copy lacks, which any sender can arrange.
    pub(crate) async fn refresh(&self, kid: &str, clock: &Arc<dyn Clock>) -> bool {
        let held = |own: &Self| {
            own.snapshot
                .load()
                .as_ref()
                .is_some_and(|s| key_named(&s.set, kid).is_some())
        };
        // Both `held` checks below matter only on a multi-thread runtime,
        // where another request's reload can bring `kid` in between the
        // caller's lookup and here. The test suite runs single-threaded,
        // so no test reaches them with the key newly in.
        let Ok(mut last) = self.last_attempt.clone().try_lock_owned() else {
            return held(self);
        };
        if held(self) {
            return true;
        }
        if !self.interval_passed(last.unknown_kid, clock.now()) {
            return false;
        }
        // Stamped before the load is awaited, as ADR-0008 stamps a fetch.
        last.unknown_kid = Some(clock.now());
        self.reload(last, clock).await
    }

    /// Runs [`OwnKeys::load_now`] in a task of its own and waits for it. The
    /// caller has stamped its attempt in `last`, and the task holds that lock
    /// until the load ends, whether or not the caller is still waiting.
    async fn reload(&self, last: OwnedMutexGuard<Attempts>, clock: &Arc<dyn Clock>) -> bool {
        let (own, clock) = (self.clone(), clock.clone());
        in_own_task(async move {
            let _last = last;
            own.load_now(&clock).await
        })
        .await
    }

    /// Whether a reload may be attempted at `now`: none was attempted yet,
    /// or the interval has passed since, or the clock has stepped back
    /// before the last attempt (as `jwks::elapsed` counts it).
    fn interval_passed(&self, last: Option<SystemTime>, now: SystemTime) -> bool {
        last.is_none_or(|at| now.duration_since(at).map_or(true, |d| d >= self.interval))
    }
}

/// The key of `set` with id `kid`. A ring holds no key id twice
/// ([`KeyRing::checked`]), so there is at most one.
pub(crate) fn key_named<'s>(set: &'s [PublicKey], kid: &str) -> Option<&'s PublicKey> {
    set.iter().find(|key| key.kid() == kid)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::{Duration, SystemTime};

    use super::{key_named, OwnKeys};
    use crate::clock::{Clock, ManualClock};
    use crate::keys::{KeyRing, KeyState, MemorySigningKeyStore, PublicKey, SigningKey};

    fn t0() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000)
    }

    fn holds(set: &[PublicKey], kid: &str) -> bool {
        key_named(set, kid).is_some()
    }

    /// The copy reaches its deadline just after a request found it young
    /// enough not to wait for a running reload: the request still verifies
    /// against it.
    #[tokio::test]
    async fn a_copy_that_reaches_the_deadline_after_it_was_read_is_used() {
        let deadline = Duration::from_secs(300);
        let start: Arc<dyn Clock> = Arc::new(ManualClock::new(t0()));
        let key = SigningKey::new([1; 32], t0(), KeyState::Current { since: t0() });
        let store = Arc::new(MemorySigningKeyStore::default());
        store.set(KeyRing::checked(1, vec![key]).unwrap());
        let own = OwnKeys::new(store, Duration::from_secs(60), deadline);
        assert!(own.load_now(&start).await);
        let _reloading = own.last_attempt.lock().await;
        // One reading finds the reload due, and one the copy usable.
        let clock: Arc<dyn Clock> = Arc::new(crate::clock::Crossing {
            limit: deadline,
            before: 2.into(),
        });
        assert!(own.fresh(&clock).await.is_some(), "a 401 at the deadline");
        assert_eq!(clock.monotonic(), deadline, "the clock did cross it");
    }

    /// A reload brings in generation N+1, in which a compromise rotation
    /// dropped the key of generation N; a late `take` of generation N then
    /// changes nothing: the dropped key is not put back and the age is not
    /// reset. The same generation again refreshes the age.
    #[tokio::test]
    async fn a_late_take_of_an_older_ring_never_replaces_a_newer_copy() {
        let clock = Arc::new(ManualClock::new(t0()));
        let dyn_clock: Arc<dyn Clock> = clock.clone();
        let old_key = SigningKey::new([1; 32], t0(), KeyState::Current { since: t0() });
        let new_key = SigningKey::new([2; 32], t0(), KeyState::Current { since: t0() });
        let n = KeyRing::checked(4, vec![old_key.clone()]).unwrap();
        let n1 = KeyRing::checked(5, vec![new_key.clone()]).unwrap();
        let store = Arc::new(MemorySigningKeyStore::default());
        store.set(n1.clone());
        let own = OwnKeys::new(
            store.clone(),
            Duration::from_secs(60),
            Duration::from_secs(300),
        );

        assert!(own.load_now(&dyn_clock).await);
        clock.advance(Duration::from_secs(100));
        let now = dyn_clock.monotonic();
        assert!(!own.take(&n, now), "an older generation is taken");
        let copy = own.within_deadline(&dyn_clock).unwrap();
        assert!(holds(&copy, new_key.kid()));
        assert!(!holds(&copy, old_key.kid()), "the dropped key came back");
        assert_eq!(own.age(&dyn_clock), Some(Duration::from_secs(100)));

        // A store read that returns the older ring is ignored the same way.
        store.set(n.clone());
        assert!(own.load_now(&dyn_clock).await);
        let copy = own.within_deadline(&dyn_clock).unwrap();
        assert!(!holds(&copy, old_key.kid()));
        assert_eq!(own.age(&dyn_clock), Some(Duration::from_secs(100)));

        // The same generation refreshes the age; a newer one is taken.
        assert!(own.take(&n1, now));
        assert_eq!(own.age(&dyn_clock), Some(Duration::ZERO));
        // Unless the read that saw it began before the one the copy counts
        // from: a slow read does not make the copy look older.
        assert!(own.take(&n1, now - Duration::from_secs(40)));
        assert_eq!(own.age(&dyn_clock), Some(Duration::ZERO));
        let n2 = KeyRing::checked(6, vec![old_key.clone()]).unwrap();
        // A newer ring counts from its own read, though the copy's was later.
        assert!(own.take(&n2, now - Duration::from_secs(40)));
        assert_eq!(own.age(&dyn_clock), Some(Duration::from_secs(40)));
        let copy = own.within_deadline(&dyn_clock).unwrap();
        assert!(holds(&copy, old_key.kid()));
    }
}
