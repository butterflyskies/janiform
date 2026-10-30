//! The host-supplied grant store (ADR-0012). Increment 2 of #25 builds the
//! one operation client credentials needs: [`GrantStore::use_assertion`],
//! which makes a client assertion's `jti` single-use until its `exp`,
//! across every instance that shares the store (D21). Codes, grants,
//! refresh tokens and consents arrive with the increments that use them
//! (D31).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use crate::principal::ClientId;
use crate::BoxFut;

/// How long past its `exp` a store keeps an assertion's use: 60 s, the
/// most the clocks of instances sharing a store may differ (the
/// multi-instance runbook, item 4; D28's allowance on `exp − now`, the same
/// 60 s). A use is asked about at each instance by that instance's clock,
/// so one forgotten when the earliest clock reached `exp` could still be
/// live at an instance up to 60 s behind it, which would then accept the
/// assertion again. Once a clock reaches `exp` plus this, every clock
/// within 60 s of it has reached `exp` and refuses the assertion as
/// expired. It errs the safe way, as the revocation entries' retention
/// does (`docs/authorization-server.md`, "Revocation").
pub const ASSERTION_KEPT_AFTER_EXP: Duration = crate::bearer::EXP_ALLOWANCE;

/// The longest client assertion `jti` janiform hands a [`GrantStore`]: 256
/// bytes of UTF-8. RFC 7519, section 4.1.7, sets no limit. A `jti` is a
/// unique identifier the client makes for each assertion, and 256 bytes
/// holds a UUID, or 128 random bits in any common encoding, several times
/// over. Without a cap, any length the request body allows (axum's 2 MiB)
/// reaches the store as a key, and a backend with a key-size limit fails
/// the request with a 500. A longer `jti` is refused as `invalid_client`,
/// like any other bad claim, before the store is asked.
pub const MAX_JTI_BYTES: usize = 256;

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
    ///   `now`, it records this one, in place of any it holds whose `exp`
    ///   is not, and answers [`AssertionUse::Fresh`];
    /// - otherwise it answers [`AssertionUse::Replayed`] and changes nothing.
    ///
    /// Of any number of concurrent calls for one `(client, jti)`, from any
    /// instance sharing the store, at most one is `Fresh`. The same `jti`
    /// of two clients is two entries.
    ///
    /// `jti` is a non-empty string of at most [`MAX_JTI_BYTES`] (256)
    /// bytes, and `client` is the id of a client the host registered: a key
    /// sized for both fits every call janiform makes.
    ///
    /// A use may be forgotten only once its `exp` plus
    /// [`ASSERTION_KEPT_AFTER_EXP`] (60 s) is at or before the `now` of a
    /// call, not once `exp` alone is. Instances call with their own clocks,
    /// which may differ by up to 60 s, and janiform asks only while the
    /// assertion is unexpired by the calling instance's clock: a use
    /// forgotten at `exp` by one clock could be asked about again by
    /// another clock still before `exp`, and would be `Fresh` twice. Kept
    /// that long, every instance whose clock is within 60 s of the caller's
    /// already refuses the assertion as expired. The 60 s budget covers the
    /// skew plus the time from janiform's clock read to the store's
    /// compare-and-set, since `now` is read before the call; only a
    /// networked backend makes that time worth counting. A store need keep nothing
    /// longer, so its entries are bounded by the assertions accepted within
    /// the maximum assertion lifetime plus 60 s.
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
            // Forget a use only once `exp` plus the allowance has passed on
            // this caller's clock: another instance's clock may be up to
            // that far behind, and the assertion still unexpired there. An
            // `exp` too far ahead to add to is kept.
            held.retain(|_, until| {
                until
                    .checked_add(ASSERTION_KEPT_AFTER_EXP)
                    .is_none_or(|end| end > now)
            });
            match held.entry((client.as_str().to_string(), jti.to_string())) {
                // A use whose `exp` is after `now` is live: a replay.
                std::collections::hash_map::Entry::Occupied(slot) if *slot.get() > now => {
                    AssertionUse::Replayed
                }
                // A use kept past its `exp` is not live at `now`: this one
                // replaces it.
                std::collections::hash_map::Entry::Occupied(mut slot) => {
                    slot.insert(exp);
                    AssertionUse::Fresh
                }
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert(exp);
                    AssertionUse::Fresh
                }
            }
        };
        Box::pin(async move { Ok(outcome) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn holds(store: &MemoryGrantStore, client: &str, jti: &str) -> bool {
        store
            .assertions()
            .contains_key(&(client.to_string(), jti.to_string()))
    }

    /// The store's entries stay bounded: a use is forgotten once a call's
    /// clock reaches its `exp` plus 60 s, and not one nanosecond before.
    /// The contract only allows forgetting, so no answer of
    /// `use_assertion` can show it; this reads the map.
    #[tokio::test]
    async fn a_use_is_forgotten_at_exp_plus_60_s_and_kept_until_then() {
        let store = MemoryGrantStore::default();
        let a = ClientId::new("a");
        let exp = at(2_000_000_060);
        let kept_until = exp + Duration::from_secs(60);
        let fresh = store
            .use_assertion(&a, "kept", exp, at(2_000_000_000))
            .await
            .unwrap();
        assert_eq!(fresh, AssertionUse::Fresh);
        // A call for another `jti`, from a clock just short of `exp` + 60 s.
        let short = kept_until - Duration::from_nanos(1);
        store
            .use_assertion(&a, "other", short + Duration::from_secs(60), short)
            .await
            .unwrap();
        assert!(holds(&store, "a", "kept"), "kept until exp + 60 s");
        // And one from a clock at `exp` + 60 s.
        store
            .use_assertion(
                &a,
                "another",
                kept_until + Duration::from_secs(60),
                kept_until,
            )
            .await
            .unwrap();
        assert!(!holds(&store, "a", "kept"), "forgotten at exp + 60 s");
        assert!(holds(&store, "a", "other"), "a live use is kept");
    }
}
