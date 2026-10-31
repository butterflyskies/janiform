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
/// lasted this long on the disputing instance's clock with no trusted
/// call.
pub const MAX_CLOCK_SKEW: Duration = crate::bearer::EXP_ALLOWANCE;

/// How far past the `since` of an instance's clock dispute its disputed
/// `now` may be and the dispute still be the same one: 120 s, twice
/// [`MAX_CLOCK_SKEW`]. A later `now` begins the dispute again, so a clock
/// that jumps forward by more than this while disputed does not end its
/// dispute at once ([`GrantStore::charge_issuance`], step 1).
pub const DISPUTE_WINDOW: Duration = Duration::from_secs(2 * MAX_CLOCK_SKEW.as_secs());

/// The most instances' disputes, and the most instances' last give-ways,
/// [`MemoryGrantStore`] keeps at once: 64 of each, more instances than
/// one deployment runs. To make room it drops the entry with the earliest
/// instant: a dispute then begins again, and a give-way's cooldown ends.
const MAX_DISPUTES: usize = 64;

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
    /// whose clock was far ahead. The store gives way once this
    /// instance's dispute has lasted [`MAX_CLOCK_SKEW`] on its clock with
    /// no call the store trusts in between (the contract of
    /// [`GrantStore::charge_issuance`]).
    ClockDisputed {
        /// How far the caller's clock is behind the store's.
        behind: Duration,
        /// How long to wait before asking again: until the store would
        /// give way to this instance, if no trusted call came first, or
        /// 60 s ([`MAX_CLOCK_SKEW`]) when that is longer.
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
    /// `limit`, at `now` on the host clock of `instance`, in one
    /// linearizable step (compare-and-set, D12a, D35). The token endpoint
    /// calls it once per request whose client assertion has verified,
    /// before [`GrantStore::use_assertion`].
    ///
    /// The store keeps a clock of its own, `clock`, the `t` of the last
    /// charge it made (none before the first); `since` for each instance
    /// that is disputing, that instance's `now` when its dispute began
    /// (none for an instance that is not); `gave_way` for each instance the
    /// store has given way to, that instance's `now` then; and two token
    /// buckets: the
    /// deployment's, one for every client, and `client`'s own. For each
    /// bucket it keeps `full_at`, the instant the bucket is full again; a
    /// bucket it holds nothing for is full. With `C` and `T` a bucket's
    /// `capacity` and `interval` in `limit`, a call at `now`:
    ///
    /// 1. **is disputed** when `now` is more than [`MAX_CLOCK_SKEW`]
    ///    (60 s) before `clock`. `instance`'s dispute is kept when it has
    ///    a `since` at or before `now` and at most [`DISPUTE_WINDOW`]
    ///    (120 s) before it; otherwise it begins again, `since` = `now`.
    ///    Then, while `now − since` is under 60 s, or `now` is before
    ///    `instance`'s `gave_way` + 60 s (its cooldown), the store answers
    ///    [`IssuanceCharge::ClockDisputed`] with `behind` = `clock − now`
    ///    and `retry_after` the longer of 60 s − (`now − since`) and the
    ///    time to the cooldown's end, the latter counted at most 60 s (so
    ///    `retry_after` is never over 60 s; the cooldown of a clock
    ///    stepped back after a give-way can be longer, and it is then told
    ///    to come back sooner and disputed again), and moves nothing
    ///    else: no bucket, not `clock`, no other instance's `since`.
    ///    Once the dispute has
    ///    lasted 60 s and any cooldown has passed, the store **gives way**:
    ///    it sets `instance`'s `gave_way` to `now`, sets `clock` to `now`,
    ///    lowers every bucket's `full_at` to at most `now + C × T` (empty at
    ///    `now`), and goes on;
    /// 2. not disputed, or given way, unsets every instance's `since`: a
    ///    call the store trusts, charged or refused, ends every dispute.
    ///    It leaves every `gave_way`: nothing ends a cooldown early;
    /// 3. is taken at `t`, the later of `now` and `clock`;
    /// 4. starts each bucket's charge from `start`, the later of its
    ///    `full_at` and `t`, which fits the bucket when `start + T − t ≤ C
    ///    × T` (it holds at least one charge):
    ///    - when it fits both buckets, the store sets each one's `full_at`
    ///      to its `start + T` and `clock` to `t`, and answers
    ///      [`IssuanceCharge::Charged`];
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
    /// moves nothing; while any trusted call comes within each 60 s, it
    /// never gets its way, however many instances are behind and by how
    /// much: each dispute is measured on the clock of the instance that
    /// disputes, never from one clock's `since` to another's `now`. A
    /// caller far ahead looks like a store that was idle, so it is served
    /// on its own clock and moves `clock` ahead; the correctly clocked
    /// callers are then disputed, and take the buckets back at least 60 s
    /// after its last call (or after its clock is fixed, when it is
    /// disputed too). No charge lowers a bucket, and giving way empties
    /// them; but each give-way can hand the clocks that then charge a full
    /// burst they would not otherwise have had, so over a window `W` the
    /// deployment issues at most `I × (W + 60 s) + B` plus `B` for each
    /// give-way in it. The cooldown allows each instance at most one
    /// give-way per 60 s on its own clock, which is one per minute of real
    /// time for a clock that does not jump forward while disputed: `N`
    /// instances far off can make up to `N` a minute, and a restarted
    /// process is a new instance. A clock that does jump forward can make
    /// more: one behind by `A` that steps forward 60 s to 120 s on each
    /// call while disputed can earn up to about `A / 60 s` give-ways
    /// beyond one a minute, each worth up to `B` (a day behind: about
    /// 1,440). Its give-ways fall at least 60 s apart on its own clock, and
    /// each more than 60 s behind the store's, which the correct clocks
    /// keep at real time, so over a window `W` they span at most `W + A`
    /// of its clock: at most about `1 + (W + A) / 60 s`, with `A` how far
    /// behind it was at the first. Stepping back again earns no more, as
    /// each give-way needs its clock 60 s past the last. Of any number of
    /// concurrent calls, from any instance sharing the store, no more are
    /// `Charged` than the buckets hold.
    ///
    /// The window bounds what one clock can do: a clock that jumps forward
    /// more than 120 s while disputed begins its dispute again rather than
    /// ending it at once. Its cost is that an instance must call between
    /// 60 s and 120 s into its dispute to win it: one that calls less
    /// often than once a minute can miss that window each time, and so may
    /// never win (it stays refused, 503, until its clock and the store's
    /// agree again). A clock that jumps forward by 60 s to 120 s while
    /// disputed still ends its own dispute early: within the window the
    /// store cannot tell that jump from time passing. The cooldown then
    /// keeps such a clock, flapping between two offsets behind, to one
    /// give-way a minute; one that only steps forward gets the `A / 60 s`
    /// more above.
    ///
    /// `client` is the id of a client the host registered, and janiform
    /// passes a `capacity` of at least 1 and a non-zero `interval`. A
    /// store may forget a client's bucket once its `full_at` is at or
    /// before `clock`: it is then full, as one the store holds nothing
    /// for. A store may forget an instance's `since` at any time, which
    /// only makes that dispute begin again; `MemoryGrantStore` keeps at
    /// most 64, dropping the earliest `since` to make room. Only disputed
    /// calls add one, and step 2 empties them all, so they number at most
    /// the instances that have been disputed since the last trusted call:
    /// one per composed endpoint, so a restarted process is a new one. A
    /// store may forget a `gave_way` once a call's `now` from that
    /// instance is 60 s past it; it may keep fewer only at the price of
    /// ending a cooldown early, which loosens the bound above.
    /// `MemoryGrantStore` keeps at most 64, dropping the earliest, so only
    /// with more than 64 instances given way to can a cooldown end early.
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
/// the `since` of each disputing instance and the `now` of each
/// instance's last give-way, by instance id, the deployment's `full_at`,
/// and each client's, by client id.
#[derive(Debug, Default)]
struct Buckets {
    clock: Option<SystemTime>,
    disputes: HashMap<String, SystemTime>,
    gave_way: HashMap<String, SystemTime>,
    deployment: Option<SystemTime>,
    clients: HashMap<String, SystemTime>,
}

/// Sets `instance`'s instant in `map` to `at`, keeping at most
/// [`MAX_DISPUTES`] entries: when full, the one with the earliest instant
/// is dropped. Those are read on different clocks, so "earliest" is only
/// a rule for choosing; dropping a dispute only restarts it, and dropping
/// a give-way only ends its cooldown early.
fn insert_capped(map: &mut HashMap<String, SystemTime>, instance: &str, at: SystemTime) {
    if !map.contains_key(instance) && map.len() >= MAX_DISPUTES {
        let earliest = map
            .iter()
            .min_by_key(|(_, at)| **at)
            .map(|(id, _)| id.clone());
        if let Some(earliest) = earliest {
            map.remove(&earliest);
        }
    }
    map.insert(instance.to_string(), at);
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
        // `charge_issuance`, whose first writes each begin or end a
        // dispute or lower one `full_at`, states the contract allows on
        // their own, and which then charges both buckets or neither, after
        // every computation that could panic.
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
        instance: &'a InstanceId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<IssuanceCharge, GrantStoreError>> {
        let outcome = {
            let mut held = self.buckets();
            let key = client.as_str().to_string();
            // Step 1: a caller more than the skew behind the store's clock
            // is disputed, and moves nothing until the dispute has lasted
            // the skew with no trusted call.
            let behind = held
                .clock
                .and_then(|clock| clock.duration_since(now).ok())
                .filter(|behind| *behind > MAX_CLOCK_SKEW);
            if let Some(behind) = behind {
                // This instance's own dispute, measured on its own clock,
                // is kept while `now` is within the window after its
                // `since`; otherwise it begins again at `now`.
                let lasted = held
                    .disputes
                    .get(instance.as_str())
                    .and_then(|since| now.duration_since(*since).ok())
                    .filter(|lasted| *lasted <= DISPUTE_WINDOW);
                let lasted = match lasted {
                    Some(lasted) => lasted,
                    None => {
                        insert_capped(&mut held.disputes, instance.as_str(), now);
                        Duration::ZERO
                    }
                };
                // And no second give-way to this instance until its clock
                // has passed its last give-way by the skew: a cooldown that
                // no trusted call ends.
                let cooling = held
                    .gave_way
                    .get(instance.as_str())
                    .and_then(|at| at.checked_add(MAX_CLOCK_SKEW))
                    .and_then(|end| end.duration_since(now).ok())
                    .unwrap_or_default();
                // The wait it is told counts at most the skew of the
                // cooldown: a clock stepped far back after a give-way is
                // told to come back in 60 s, not in however long its clock
                // takes to pass its last give-way (a day, for a clock a
                // day back). Only a zero cooldown lets the store give way.
                let wait = MAX_CLOCK_SKEW
                    .saturating_sub(lasted)
                    .max(cooling.min(MAX_CLOCK_SKEW));
                if !wait.is_zero() {
                    return Box::pin(async move {
                        Ok(IssuanceCharge::ClockDisputed {
                            behind,
                            retry_after: wait,
                        })
                    });
                }
                // The store gives way: its clock goes to `now`, and every
                // bucket is at most empty there.
                insert_capped(&mut held.gave_way, instance.as_str(), now);
                held.clock = Some(now);
                held.deployment = at_most_empty(held.deployment, &limit.deployment, now);
                for full_at in held.clients.values_mut() {
                    *full_at =
                        at_most_empty(Some(*full_at), &limit.client, now).unwrap_or(*full_at);
                }
            }
            // Step 2: a trusted call, or one the store gave way to, ends
            // every dispute, charged or refused. Give-ways' cooldowns stay.
            held.disputes.clear();
            // Step 3.
            let t = held.clock.map_or(now, |clock| clock.max(now));
            let deployment = fit(held.deployment, &limit.deployment, t);
            let own = fit(held.clients.get(&key).copied(), &limit.client, t);
            match (deployment, own) {
                (Ok(deployment), Ok(own)) => {
                    held.clock = Some(t);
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

    /// The disputes the store keeps stay bounded: 100 instances an hour
    /// behind, each disputed once, leave the 64 latest `since`s, and a
    /// trusted call leaves none. The contract allows forgetting a dispute
    /// at any time, so no answer can show the cap; this reads the map.
    #[tokio::test]
    async fn at_most_64_disputes_are_kept_and_a_trusted_call_ends_them_all() {
        let store = MemoryGrantStore::default();
        let b = IssuanceBucket {
            capacity: 4,
            interval: Duration::from_secs(1),
        };
        let limit = IssuanceLimit {
            deployment: b,
            client: b,
        };
        let c = ClientId::new("c");
        let good = InstanceId::new("good");
        let t = 2_000_000_000;
        store
            .charge_issuance(&c, &limit, &good, at(t))
            .await
            .unwrap();
        for i in 0..100u64 {
            let got = store
                .charge_issuance(
                    &c,
                    &limit,
                    &InstanceId::new(format!("b{i}")),
                    at(t - 3600 + i),
                )
                .await
                .unwrap();
            assert!(
                matches!(got, IssuanceCharge::ClockDisputed { .. }),
                "b{i}: {got:?}"
            );
        }
        {
            let held = store.buckets();
            assert_eq!(held.disputes.len(), 64);
            assert!((36..100).all(|i| held.disputes.contains_key(&format!("b{i}"))));
        }
        store
            .charge_issuance(&c, &limit, &good, at(t + 1))
            .await
            .unwrap();
        assert!(
            store.buckets().disputes.is_empty(),
            "a trusted call ends every dispute"
        );
    }

    /// The give-ways the store remembers stay bounded too: 100 instances,
    /// each further behind than the last, each given way to once, leave 64,
    /// and a trusted call leaves them all, as the cooldowns they are.
    #[tokio::test]
    async fn at_most_64_give_ways_are_kept_and_a_trusted_call_keeps_them() {
        let store = MemoryGrantStore::default();
        let b = IssuanceBucket {
            capacity: 4,
            interval: Duration::from_secs(1),
        };
        let limit = IssuanceLimit {
            deployment: b,
            client: b,
        };
        let c = ClientId::new("c");
        let good = InstanceId::new("good");
        let t = 2_000_000_000;
        store
            .charge_issuance(&c, &limit, &good, at(t))
            .await
            .unwrap();
        for i in 0..100u64 {
            // 10,000 s further back each time: behind the clock the last
            // give-way left, by more than 60 s.
            let id = InstanceId::new(format!("b{i}"));
            let start = t - 10_000 * (i + 1);
            let first = store
                .charge_issuance(&c, &limit, &id, at(start))
                .await
                .unwrap();
            assert!(
                matches!(first, IssuanceCharge::ClockDisputed { .. }),
                "b{i}: {first:?}"
            );
            let then = store
                .charge_issuance(&c, &limit, &id, at(start + 60))
                .await
                .unwrap();
            assert!(
                !matches!(then, IssuanceCharge::ClockDisputed { .. }),
                "b{i} given way: {then:?}"
            );
        }
        assert_eq!(store.buckets().gave_way.len(), 64);
        store
            .charge_issuance(&c, &limit, &good, at(t + 1))
            .await
            .unwrap();
        assert_eq!(
            store.buckets().gave_way.len(),
            64,
            "a trusted call ends no cooldown"
        );
    }
}
