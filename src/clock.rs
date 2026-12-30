//! The host-supplied clock janiform reads whenever it judges session expiry
//! or stamps an audit record, and the monotonic reading it measures cache
//! ages on (D28).

use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

/// The time source janiform consults when it decides whether a session is
/// live and when it stamps an audit record. Hosts normally keep
/// [`SystemClock`]; tests supply [`ManualClock`] to put a request at an
/// exact instant.
pub trait Clock: Send + Sync + 'static {
    /// The current instant.
    fn now(&self) -> SystemTime;

    /// A monotonic reading: the time since a fixed origin in this process,
    /// which never goes backward, whatever the wall clock does. Janiform
    /// measures the age of its cached signing keys on it, so that stepping
    /// the wall clock back cannot extend that age (D28, ADR-0014). Only
    /// differences between two readings mean anything, and only within one
    /// process.
    ///
    /// It must advance with real time. A reading that stops, or stays at
    /// zero, never lets the cached keys age, so their hard deadline never
    /// passes and a compromised key dropped from the store keeps verifying
    /// at this process: the deadline fails open. Only a test clock that
    /// moves time by hand, as [`ManualClock`] does, may hold it still.
    ///
    /// The default reads [`Instant::now`], measured from the first reading
    /// in the process. A host clock that drives [`Clock::now`] in tests and
    /// wants the cache ages driven too overrides it, as [`ManualClock`]
    /// does; a host clock for production that overrides [`Clock::now`]
    /// should keep this default.
    fn monotonic(&self) -> Duration {
        static ORIGIN: OnceLock<Instant> = OnceLock::new();
        ORIGIN.get_or_init(Instant::now).elapsed()
    }
}

/// The default clock: [`SystemTime::now`], and [`Instant`] for the
/// monotonic reading.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
}

/// A clock that only moves when told to, for tests.
///
/// It keeps a wall time and a monotonic reading, which starts at zero.
/// [`ManualClock::advance`] moves both by the same amount, as real time
/// passing does. [`ManualClock::set`] moves the wall time only, as a host
/// whose system clock is stepped does: the monotonic reading stays where it
/// was, so a step back never makes it go backward.
#[derive(Debug)]
pub struct ManualClock {
    state: Mutex<State>,
}

#[derive(Debug)]
struct State {
    now: SystemTime,
    monotonic: Duration,
}

impl ManualClock {
    /// A clock stopped at `now`, with a monotonic reading of zero.
    pub fn new(now: SystemTime) -> Self {
        Self {
            state: Mutex::new(State {
                now,
                monotonic: Duration::ZERO,
            }),
        }
    }

    /// Moves the wall time to `now`, forward or back. The monotonic reading
    /// does not move.
    pub fn set(&self, now: SystemTime) {
        self.lock().now = now;
    }

    /// Moves the wall time and the monotonic reading forward by `by`.
    pub fn advance(&self, by: Duration) {
        let mut state = self.lock();
        state.now += by;
        state.monotonic += by;
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        // Every critical section is one or two assignments of plain values,
        // which a panic cannot leave half-written in a way a reader could
        // misuse: at worst the wall time moved and the reading did not.
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Clock for ManualClock {
    fn now(&self) -> SystemTime {
        self.lock().now
    }

    fn monotonic(&self) -> Duration {
        self.lock().monotonic
    }
}

/// A clock that reaches `limit` between two of its readings: the first
/// `before` are 1 ns short of it, and the rest are at it. For one task: two
/// that read it at once could both take the same early reading.
#[cfg(test)]
pub(crate) struct Crossing {
    pub(crate) limit: Duration,
    pub(crate) before: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
impl Clock for Crossing {
    fn now(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000)
    }

    fn monotonic(&self) -> Duration {
        use std::sync::atomic::Ordering::SeqCst;
        let left = self.before.load(SeqCst);
        if left == 0 {
            return self.limit;
        }
        self.before.store(left - 1, SeqCst);
        self.limit - Duration::from_nanos(1)
    }
}
