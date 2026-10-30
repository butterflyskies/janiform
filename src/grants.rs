//! The host-supplied grant store (ADR-0012). Increment 2 of #25 builds the
//! one operation client credentials needs: [`GrantStore::use_assertion`],
//! which makes a client assertion's `jti` single-use until its `exp`,
//! across every instance that shares the store (D21). Codes, grants,
//! refresh tokens and consents arrive with the increments that use them
//! (D31).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::SystemTime;

use crate::principal::ClientId;
use crate::BoxFut;

/// The outcome of [`GrantStore::use_assertion`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssertionUse {
    /// No live use of this client's `jti` was held: it is recorded now, and
    /// refused as [`AssertionUse::Replayed`] until its `exp`.
    Fresh,
    /// This client's `jti` was used before, and that use's `exp` has not
    /// passed.
    Replayed,
}

/// A grant store backend failed.
#[derive(Debug, thiserror::Error)]
pub enum GrantStoreError {
    /// The backend reported an error.
    #[error("grant store backend error: {0}")]
    Backend(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// Host-supplied storage for the authorization server's grants (ADR-0012).
/// Every instance of the host shares one.
///
/// Methods return boxed futures so the trait is dyn-compatible and can be
/// held as `Arc<dyn GrantStore>`.
///
/// Janiform sets no timeout on a call: the token request waits for the
/// answer. A store that can stall bounds its own calls and returns
/// [`GrantStoreError`] when the bound is reached, which the token endpoint
/// answers 500 (ADR-0012).
pub trait GrantStore: Send + Sync + 'static {
    /// Records one use of the client assertion `jti` of `client`, whose
    /// `exp` is `exp`, at `now` on the host clock, in one linearizable step
    /// (compare-and-set, D21):
    ///
    /// - when the store holds no use of `(client, jti)` whose `exp` is after
    ///   `now`, it records this one, to be kept until `exp`, and answers
    ///   [`AssertionUse::Fresh`];
    /// - otherwise it answers [`AssertionUse::Replayed`] and changes nothing.
    ///
    /// Of any number of concurrent calls for one `(client, jti)`, from any
    /// instance sharing the store, at most one is `Fresh`. The same `jti`
    /// of two clients is two entries. A use may be forgotten once its `exp`
    /// is at or before the host clock: janiform refuses such an assertion as
    /// expired before it asks. A store need keep nothing longer, so its
    /// entries are bounded by the assertions accepted within the maximum
    /// assertion lifetime.
    fn use_assertion<'a>(
        &'a self,
        client: &'a ClientId,
        jti: &'a str,
        exp: SystemTime,
        now: SystemTime,
    ) -> BoxFut<'a, Result<AssertionUse, GrantStoreError>>;
}

/// An in-process grant store for tests and examples. What it holds does
/// not survive a restart and is not shared between processes.
#[derive(Debug, Default)]
pub struct MemoryGrantStore {
    /// Each used assertion, by client and `jti`, with its `exp`.
    assertions: Mutex<HashMap<(String, String), SystemTime>>,
}

impl MemoryGrantStore {
    fn assertions(&self) -> std::sync::MutexGuard<'_, HashMap<(String, String), SystemTime>> {
        // A panic while holding the lock cannot leave the map half-written:
        // every critical section is one call of `use_assertion`, whose
        // writes are a `retain` and one `insert`.
        self.assertions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl GrantStore for MemoryGrantStore {
    fn use_assertion<'a>(
        &'a self,
        client: &'a ClientId,
        jti: &'a str,
        exp: SystemTime,
        now: SystemTime,
    ) -> BoxFut<'a, Result<AssertionUse, GrantStoreError>> {
        let outcome = {
            let mut held = self.assertions();
            // Uses whose `exp` has passed are dead: forget them, so the map
            // holds only assertions that could still be presented.
            held.retain(|_, until| *until > now);
            match held.entry((client.as_str().to_string(), jti.to_string())) {
                std::collections::hash_map::Entry::Occupied(_) => AssertionUse::Replayed,
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert(exp);
                    AssertionUse::Fresh
                }
            }
        };
        Box::pin(async move { Ok(outcome) })
    }
}
