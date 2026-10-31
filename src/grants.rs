//! The host-supplied grant store (ADR-0012). Increment 2 of #25 builds the
//! two operations client credentials needs: [`GrantStore::use_assertion`],
//! which makes a client assertion's `jti` single-use until its `exp`,
//! across every instance that shares the store (D21), and
//! [`GrantStore::charge_issuance`], which takes one charge from the
//! deployment's issuance limit and the client's share of it (D12a, D35,
//! janiform#43). Codes, grants, refresh tokens and consents arrive with
//! the increments that use them (D31).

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

/// The most the clocks of instances sharing a store may differ, 60 s (the
/// multi-instance runbook, item 4; [`ASSERTION_KEPT_AFTER_EXP`] is the
/// same figure). [`GrantStore::charge_issuance`] disputes a caller whose
/// clock is further behind its own clock, and gives way once a dispute has
/// lasted this long with no trusted charge.
pub const MAX_CLOCK_SKEW: Duration = crate::bearer::EXP_ALLOWANCE;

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

/// One token bucket of the issuance limit (D12a): it holds at most
/// `capacity` charges, and regains one every `interval`, continuously.
/// Its rate is one charge per `interval`, and its burst `capacity`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssuanceBucket {
    /// The most charges the bucket holds, `B` for the deployment's.
    pub capacity: u32,
    /// The time the bucket takes to regain one charge: one second over
    /// `I` for the deployment's.
    pub interval: Duration,
}

/// The issuance limit a token request is charged to (D12a, D35): the
/// deployment's bucket, shared by every client, and the bucket each
/// client has as its share. Janiform builds it from
/// [`crate::AuthorizationServerConfig`]; every client's share is the same
/// fixed fraction of the deployment's capacity and rate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssuanceLimit {
    /// The bucket every client's charges are taken from.
    pub deployment: IssuanceBucket,
    /// The bucket each client has of its own.
    pub client: IssuanceBucket,
}

/// The instance of the host a [`GrantStore::charge_issuance`] call comes
/// from: an opaque string janiform makes once for each composed token
/// endpoint ([`crate::Janiform::compose`]), so once per process that
/// serves `/token`, from 16 random bytes (22 characters of unpadded
/// base64url). Every call from one instance reads one host clock, so the
/// store can measure a clock dispute on the clock of the instance that
/// disputes, and never across two clocks.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct InstanceId(String);

impl InstanceId {
    /// Wraps an identifier string.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The identifier as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// A fresh id, from 16 bytes of the random number generator.
    pub(crate) fn random() -> Self {
        use base64::Engine as _;
        let bytes: [u8; 16] = rand::random();
        Self(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
    }
}

/// The outcome of [`GrantStore::charge_issuance`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssuanceCharge {
    /// Both buckets held a charge, and one was taken from each.
    Charged,
    /// One bucket or both held none, and nothing was taken. `retry_after`
    /// is the least wait after which both would hold one, if nothing else
    /// were charged meanwhile.
    Exhausted {
        /// How long to wait.
        retry_after: Duration,
    },
    /// The caller's clock is more than [`MAX_CLOCK_SKEW`] behind the
    /// store's clock, so nothing was taken and nothing moved: either the
    /// caller's clock is wrong, or the store's clock was set by a caller
    /// whose clock was far ahead. The store gives way once the
    /// disagreement has lasted [`MAX_CLOCK_SKEW`] with no charge it
    /// trusts in between (the contract of [`GrantStore::charge_issuance`]).
    ClockDisputed {
        /// How far the caller's clock is behind the store's.
        behind: Duration,
        /// How long until the store would give way, if no trusted charge
        /// came first.
        retry_after: Duration,
    },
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

    /// Charges one token request of `client` to the issuance limit
    /// `limit`, at `now` on the host clock, in one linearizable step
    /// (compare-and-set, D12a, D35). The token endpoint calls it once per
    /// request whose client assertion has verified, before
    /// [`GrantStore::use_assertion`].
    ///
    /// The store keeps a clock of its own, `clock`, the `t` of the last
    /// charge it made (none before the first), `disputed_since`, the
    /// caller's `now` at the first disputed call since that charge (none
    /// if there was none), and two token buckets: the deployment's, one
    /// for every client, and `client`'s own. For each bucket it keeps
    /// `full_at`, the instant the bucket is full again; a bucket it holds
    /// nothing for is full. With `C` and `T` a bucket's `capacity` and
    /// `interval` in `limit`, a call at `now`:
    ///
    /// 1. **is disputed** when `now` is more than [`MAX_CLOCK_SKEW`]
    ///    (60 s) before `clock`. If `disputed_since` is unset, or after
    ///    `now`, it becomes `now`. Then, while `now − disputed_since` is
    ///    under 60 s, the store answers [`IssuanceCharge::ClockDisputed`]
    ///    with `behind` = `clock − now` and `retry_after` = 60 s −
    ///    (`now − disputed_since`), and moves nothing else: no bucket, not
    ///    `clock`. Once it has lasted 60 s, the store **gives way**: it
    ///    sets `clock` to `now`, lowers every bucket's `full_at` to at most
    ///    `now + C × T` (empty at `now`), unsets `disputed_since`, and goes
    ///    on to step 2;
    /// 2. is taken at `t`, the later of `now` and `clock`;
    /// 3. starts each bucket's charge from `start`, the later of its
    ///    `full_at` and `t`, which fits the bucket when `start + T − t ≤ C
    ///    × T` (it holds at least one charge):
    ///    - when it fits both buckets, the store sets each one's `full_at`
    ///      to its `start + T`, `clock` to `t`, unsets `disputed_since`,
    ///      and answers [`IssuanceCharge::Charged`];
    ///    - otherwise it changes nothing more, and answers
    ///      [`IssuanceCharge::Exhausted`] with `retry_after` the larger of
    ///      the two `start + T − C × T − now`, a bucket that fits counting
    ///      zero: the wait on the caller's own clock, which is `t − now`
    ///      longer than at `t` when the caller's clock is behind.
    ///
    /// So a bucket refills continuously, one charge per `T`, up to `C`, on
    /// the latest of the callers' clocks, and a charge never lowers a
    /// `full_at`: only giving way does. Instances call with their own
    /// clocks, which the runbook keeps within 60 s: a call from a clock
    /// behind by up to 60 s is taken at the store's clock and sees the
    /// buckets as the clock ahead left them (a bucket holding charges
    /// serves it; one the clock ahead emptied makes it wait up to the skew
    /// longer, which `retry_after` counts).
    ///
    /// A clock further off is not trusted, in either direction, to move
    /// the buckets for the others. A caller far behind is disputed and
    /// moves nothing; while any trusted charge comes within each 60 s, it
    /// never gets its way. A caller far ahead looks like a store that was
    /// idle, so it is served on its own clock and moves `clock` ahead; the
    /// correctly clocked callers are then disputed, and take the
    /// buckets back 60 s after its last charge (or after its clock is
    /// fixed, when it is disputed too). Issuance stays bounded throughout:
    /// no charge lowers a bucket, and giving way empties them. Of any
    /// number of concurrent calls, from any instance sharing the store, no
    /// more are `Charged` than the buckets hold.
    ///
    /// `client` is the id of a client the host registered, and janiform
    /// passes a `capacity` of at least 1 and a non-zero `interval`. A
    /// store may forget a client's bucket once its `full_at` is at or
    /// before `clock`: it is then full, as one the store holds nothing
    /// for.
    fn charge_issuance<'a>(
        &'a self,
        client: &'a ClientId,
        limit: &'a IssuanceLimit,
        instance: &'a InstanceId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<IssuanceCharge, GrantStoreError>>;
}

/// The time a bucket takes from empty to full, `C × T`; a window longer
/// than a `Duration` holds is never filled.
fn window(bucket: &IssuanceBucket) -> Duration {
    bucket
        .interval
        .checked_mul(bucket.capacity)
        .unwrap_or(Duration::MAX)
}

/// A bucket's `full_at` lowered to at most `t + C × T`, empty at `t`
/// (giving way, step 1 of the contract of
/// [`GrantStore::charge_issuance`]).
fn at_most_empty(
    full_at: Option<SystemTime>,
    bucket: &IssuanceBucket,
    t: SystemTime,
) -> Option<SystemTime> {
    let most = t.checked_add(window(bucket));
    full_at.map(|full_at| match most {
        Some(most) => full_at.min(most),
        None => full_at,
    })
}

/// Where a charge taken at `now`, the store's clock `t` in the contract of
/// [`GrantStore::charge_issuance`], leaves a bucket whose `full_at` is
/// `full_at` (`None`: full): `Ok` with its next `full_at` when it fits,
/// `Err` with the wait until it would.
fn fit(
    full_at: Option<SystemTime>,
    bucket: &IssuanceBucket,
    now: SystemTime,
) -> Result<SystemTime, Duration> {
    let start = full_at.map_or(now, |full_at| full_at.max(now));
    // An instant past what a `SystemTime` holds is never reached: refused.
    let next = start.checked_add(bucket.interval).ok_or(bucket.interval)?;
    let ahead = next
        .duration_since(now)
        .expect("start is not before now, so start + interval is not either");
    let window = window(bucket);
    if ahead <= window {
        Ok(next)
    } else {
        Err(ahead - window)
    }
}

/// The issuance limit's state in [`MemoryGrantStore`]: the store's clock,
/// the deployment's `full_at`, and each client's, by client id.
#[derive(Debug, Default)]
struct Buckets {
    clock: Option<SystemTime>,
    disputed_since: Option<SystemTime>,
    deployment: Option<SystemTime>,
    clients: HashMap<String, SystemTime>,
}

/// An in-process grant store for tests and examples. What it holds does
/// not survive a restart and is not shared between processes.
#[derive(Debug, Default)]
pub struct MemoryGrantStore {
    /// Each used assertion, by client and `jti`, with its `exp`.
    assertions: Mutex<HashMap<(String, String), SystemTime>>,
    /// The issuance limit's buckets. A client's is never forgotten: there
    /// is one per registered client, a number the host fixes.
    buckets: Mutex<Buckets>,
}

impl MemoryGrantStore {
    fn buckets(&self) -> std::sync::MutexGuard<'_, Buckets> {
        // A panic while holding the lock cannot leave the buckets
        // half-written: every critical section is one call of
        // `charge_issuance`, whose first writes each lower one `full_at`,
        // a state the contract allows on its own, and which then charges
        // both buckets or neither, after every computation that could
        // panic.
        self.buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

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

    fn charge_issuance<'a>(
        &'a self,
        client: &'a ClientId,
        limit: &'a IssuanceLimit,
        _instance: &'a InstanceId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<IssuanceCharge, GrantStoreError>> {
        let outcome = {
            let mut held = self.buckets();
            let key = client.as_str().to_string();
            // Step 1: a caller more than the skew behind the store's clock
            // is disputed, and moves nothing until the dispute has lasted
            // the skew with no trusted charge.
            let behind = held
                .clock
                .and_then(|clock| clock.duration_since(now).ok())
                .filter(|behind| *behind > MAX_CLOCK_SKEW);
            if let Some(behind) = behind {
                let since = match held.disputed_since {
                    Some(since) if since <= now => since,
                    _ => now,
                };
                held.disputed_since = Some(since);
                let lasted = now.duration_since(since).unwrap_or_default();
                if lasted < MAX_CLOCK_SKEW {
                    return Box::pin(async move {
                        Ok(IssuanceCharge::ClockDisputed {
                            behind,
                            retry_after: MAX_CLOCK_SKEW - lasted,
                        })
                    });
                }
                // The store gives way: its clock goes to `now`, and every
                // bucket is at most empty there.
                held.clock = Some(now);
                held.disputed_since = None;
                held.deployment = at_most_empty(held.deployment, &limit.deployment, now);
                for full_at in held.clients.values_mut() {
                    *full_at =
                        at_most_empty(Some(*full_at), &limit.client, now).unwrap_or(*full_at);
                }
            }
            // Step 2.
            let t = held.clock.map_or(now, |clock| clock.max(now));
            let deployment = fit(held.deployment, &limit.deployment, t);
            let own = fit(held.clients.get(&key).copied(), &limit.client, t);
            match (deployment, own) {
                (Ok(deployment), Ok(own)) => {
                    held.clock = Some(t);
                    held.disputed_since = None;
                    held.deployment = Some(deployment);
                    held.clients.insert(key, own);
                    IssuanceCharge::Charged
                }
                // Neither bucket is charged: a refused charge takes
                // nothing, from the deployment or the client.
                // The wait is counted from `t`; the caller's clock is
                // `t − now` behind it, and waits that much longer.
                (deployment, own) => IssuanceCharge::Exhausted {
                    retry_after: deployment
                        .err()
                        .unwrap_or_default()
                        .max(own.err().unwrap_or_default())
                        .saturating_add(t.duration_since(now).unwrap_or_default()),
                },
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
