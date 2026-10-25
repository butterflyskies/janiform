//! Janiform's own validator's copy of its key ring (ADR-0014, D28): the
//! published keys read from the key store in process, with no HTTP, cached
//! behind an `ArcSwap` as `KeySet` caches a provider's.
//!
//! The copy's age is measured on the clock's monotonic reading from the last
//! successful load. From half the deadline a request reloads it; at the
//! deadline every bearer token is refused until a reload succeeds. A failed
//! reload never resets the age. An unknown `kid` reloads it too, under
//! ADR-0008's rules: one reload at a time, at most one attempt per interval
//! on the host clock, the reload replacing the copy. The periodic reload and
//! the unknown-`kid` reload share that one interval.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwapOption;
use openidconnect::core::CoreJsonWebKeySet;

use crate::clock::Clock;
use crate::jwks::holds;
use crate::keys::{KeyRing, SigningKeyStore};

/// One loaded copy of the published keys.
struct Snapshot {
    set: Arc<CoreJsonWebKeySet>,
    /// The monotonic reading when it was loaded.
    loaded_at: Duration,
}

/// The validator's copy of the key ring, shared by every resource server
/// one handle builds.
pub(crate) struct OwnKeys {
    store: Arc<dyn SigningKeyStore>,
    /// `None` until the first successful load: a copy never loaded is past
    /// its deadline.
    snapshot: ArcSwapOption<Snapshot>,
    /// When a reload was last attempted, failed or not, on the host clock.
    /// The lock is held across the decision and the load, so one reload
    /// runs at a time.
    last_attempt: tokio::sync::Mutex<Option<SystemTime>>,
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
            snapshot: ArcSwapOption::empty(),
            last_attempt: tokio::sync::Mutex::new(None),
            interval,
            deadline,
        }
    }

    /// Takes `ring` as the copy, loaded now: the ring this handle has just
    /// written.
    pub(crate) fn take(&self, ring: &KeyRing, clock: &Arc<dyn Clock>) {
        self.snapshot.store(Some(Arc::new(Snapshot {
            set: Arc::new(published(ring)),
            loaded_at: clock.monotonic(),
        })));
    }

    /// Loads the ring now, whatever its age and the interval. Returns
    /// whether it succeeded; on failure the copy is unchanged.
    pub(crate) async fn load_now(&self, clock: &Arc<dyn Clock>) -> bool {
        match self.store.load().await {
            Ok(ring) => {
                self.take(&ring, clock);
                true
            }
            Err(err) => {
                tracing::warn!(error = %err, "signing key store load failed");
                false
            }
        }
    }

    fn age(&self, clock: &Arc<dyn Clock>) -> Option<Duration> {
        self.snapshot
            .load()
            .as_ref()
            .map(|s| clock.monotonic().saturating_sub(s.loaded_at))
    }

    /// The copy to verify against, reloaded first when it is half its
    /// deadline old or more, or `None` when it is past its deadline: then
    /// every token is refused.
    pub(crate) async fn fresh(&self, clock: &Arc<dyn Clock>) -> Option<Arc<CoreJsonWebKeySet>> {
        let due = self.age(clock).is_none_or(|age| age >= self.deadline / 2);
        if due {
            let past = self.age(clock).is_none_or(|age| age >= self.deadline);
            // Within the deadline a request does not wait behind a reload
            // already running; past it, it waits, since it could not be
            // answered otherwise.
            let guard = if past {
                Some(self.last_attempt.lock().await)
            } else {
                self.last_attempt.try_lock().ok()
            };
            if let Some(mut last) = guard {
                // Another request may have reloaded while this one waited.
                let still_due = self.age(clock).is_none_or(|age| age >= self.deadline / 2);
                if still_due && self.interval_passed(*last, clock.now()) {
                    *last = Some(clock.now());
                    self.load_now(clock).await;
                }
            }
        }
        let snapshot = self.snapshot.load_full()?;
        if clock.monotonic().saturating_sub(snapshot.loaded_at) >= self.deadline {
            return None;
        }
        Some(snapshot.set.clone())
    }

    /// Reloads the copy for a token whose header names `kid`, which the copy
    /// lacks, unless another request already brought it in while this one
    /// waited, or the interval since the last attempt has not passed.
    /// Returns whether the copy may now verify the token.
    pub(crate) async fn refresh(&self, kid: &str, clock: &Arc<dyn Clock>) -> bool {
        let mut last = self.last_attempt.lock().await;
        if self
            .snapshot
            .load()
            .as_ref()
            .is_some_and(|s| holds(&s.set, kid))
        {
            return true;
        }
        if !self.interval_passed(*last, clock.now()) {
            return false;
        }
        // Stamped before the load is awaited, as ADR-0008 stamps a fetch.
        *last = Some(clock.now());
        self.load_now(clock).await
    }

    /// The copy as it is, for the key lookup after a refresh.
    pub(crate) fn current(&self) -> Option<Arc<CoreJsonWebKeySet>> {
        self.snapshot.load().as_ref().map(|s| s.set.clone())
    }

    /// Whether a reload may be attempted at `now`: none was attempted yet,
    /// or the interval has passed since, or the clock has stepped back
    /// before the last attempt (as `jwks::elapsed` counts it).
    fn interval_passed(&self, last: Option<SystemTime>, now: SystemTime) -> bool {
        last.is_none_or(|at| now.duration_since(at).map_or(true, |d| d >= self.interval))
    }
}

/// The ring's published keys, as the validator reads them.
fn published(ring: &KeyRing) -> CoreJsonWebKeySet {
    CoreJsonWebKeySet::new(ring.keys().iter().map(|k| k.verification_key()).collect())
}
