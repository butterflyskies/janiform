//! The revocation list an instance holds in memory (#25 increment 5; D12,
//! D12a, D24; design page, "The revocation list"): the store's entries,
//! read by a poll, behind an `ArcSwap`, so a bearer request reads no store.
//! A revocation this instance makes is added at once; another instance's
//! arrives at this one's next poll. A list never polled successfully is
//! stale whatever the host chose, so it refuses with 503 every token it
//! is asked about and does not hold, and the validator asks only about a
//! token whose signature and claims verify; [`StaleRevocations`] decides only what a list that has been polled
//! does once it is older than its maximum trusted age.
//!
//! What drives the poll is a [`RevocationRefresher`] (#71, Decision 1):
//! janiform owns its timing, polling every [`refresh_interval`], and the
//! host spawns it on its own runtime and owns its shutdown: it aborts the
//! task, and awaits its handle before taking another refresher. It is the
//! one way a host refreshes the list;
//! [`RevocationList::poll`] stays crate-internal, and the tests of the
//! list call it themselves.
//!
//! Each snapshot is replaced whole, never changed in place, and a guard
//! from `load()` lives only for the synchronous check in
//! [`RevocationList::verdict`] or [`RevocationList::len_at`], never across
//! an `await` (design page, "The bound follows").

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwap;
use tokio::sync::watch;
use tokio::time::MissedTickBehavior;

use crate::clock::Clock;
use crate::config::StaleRevocations;
use crate::grants::{GrantStore, GrantStoreError, Revocation, RevocationCursor};

/// What the validator knows of a janiform token, for the list to judge:
/// its issuer and `jti`, its grant (`jf_grant`, a user's token), the
/// principal it names, and its generation (`jf_gen`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Revocable<'a> {
    /// The token's `iss`, janiform's own issuer.
    pub(crate) iss: &'a str,
    /// The token's `jti`.
    pub(crate) jti: &'a str,
    /// The token's `jf_grant`; none for a service account's.
    pub(crate) grant: Option<&'a str>,
    /// The principal's issuer: the upstream `jf_idp` names, or janiform's
    /// own for a client (ADR-0017).
    pub(crate) principal_issuer: &'a str,
    /// The principal's subject, the token's `sub`.
    pub(crate) subject: &'a str,
    /// The token's `jf_gen`.
    pub(crate) generation: u64,
}

/// The list's answer for one token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// No entry names the token, and the list is fresh, or has been
    /// polled once and is stale with [`StaleRevocations::FallBackToExp`].
    Accept,
    /// An entry the list holds names the token.
    Revoked,
    /// The list has never been polled successfully, or is stale and the
    /// host chose [`StaleRevocations::FailClosed`]: 503, never
    /// `invalid_token`.
    Stale,
}

/// One instance's copy of the revocation list.
pub(crate) struct RevocationList {
    /// Janiform's own issuer: a `(iss, jti)` entry is held for it alone.
    issuer: String,
    /// The maximum trusted age, on the monotonic reading.
    max_age: Duration,
    /// What a stale list does with a revocation it has not seen.
    stale: StaleRevocations,
    /// D12a's bound on live entries with clocks in step, 3 × (`I` × `T` +
    /// `B`): a count above it is logged at `error` (invariant 46).
    bound: usize,
    /// The current snapshot.
    held: ArcSwap<Held>,
    /// `true` from the first successful poll on, when `polled` is first
    /// `Some`: what [`RevocationList::ready`] waits for.
    ready: watch::Sender<bool>,
    /// Whether a [`RevocationRefresher`] of this list is alive: at most
    /// one is, so a host that takes it twice does not poll twice.
    driven: AtomicBool,
}

/// One snapshot of the list: each kind of entry by what it matches, with
/// its `until`, and where the last successful poll left off.
#[derive(Clone, Default)]
struct Held {
    /// `(iss, jti)` entries of janiform's own issuer, by `jti`.
    tokens: HashMap<String, SystemTime>,
    /// Grant entries, by grant id.
    grants: HashMap<String, SystemTime>,
    /// Subject entries, by issuer and subject: the cutoff and its `until`.
    /// A subject holds one, its newest cutoff (D12a).
    subjects: HashMap<(String, String), (u64, SystemTime)>,
    /// The cursor the next poll asks with; `None` before the first.
    cursor: Option<RevocationCursor>,
    /// The monotonic reading of the last successful poll; `None` before
    /// the first, when the list is stale.
    polled: Option<Duration>,
}

impl Held {
    /// Takes `entry` in. A token entry of another issuer is not held. A
    /// subject's higher cutoff replaces its lower one, and is never
    /// replaced by it.
    fn take(&mut self, issuer: &str, entry: Revocation) {
        match entry {
            Revocation::Token {
                issuer: iss,
                jti,
                until,
            } => {
                if iss.as_str() == issuer {
                    let held = self.tokens.entry(jti).or_insert(until);
                    *held = (*held).max(until);
                }
            }
            Revocation::Grant { grant, until } => {
                let held = self
                    .grants
                    .entry(grant.as_str().to_string())
                    .or_insert(until);
                *held = (*held).max(until);
            }
            Revocation::Subject {
                issuer,
                subject,
                below,
                until,
            } => {
                let key = (issuer.as_str().to_string(), subject.as_str().to_string());
                let held = self.subjects.entry(key).or_insert((below, until));
                if below > held.0 || (below == held.0 && until > held.1) {
                    *held = (below, until);
                }
            }
        }
    }

    /// Forgets every entry dead at `now`.
    fn forget_dead(&mut self, now: SystemTime) {
        self.tokens.retain(|_, until| now < *until);
        self.grants.retain(|_, until| now < *until);
        self.subjects.retain(|_, (_, until)| now < *until);
    }

    /// The entries live at `now`.
    fn live_at(&self, now: SystemTime) -> usize {
        self.tokens.values().filter(|u| now < **u).count()
            + self.grants.values().filter(|u| now < **u).count()
            + self.subjects.values().filter(|(_, u)| now < *u).count()
    }

    /// Every entry, live or not.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.tokens.len() + self.grants.len() + self.subjects.len()
    }
}

impl RevocationList {
    /// An empty list, never polled: stale until its first poll succeeds.
    pub(crate) fn new(
        issuer: &str,
        max_age: Duration,
        stale: StaleRevocations,
        bound: usize,
    ) -> Self {
        Self {
            issuer: issuer.to_string(),
            max_age,
            stale,
            bound,
            held: ArcSwap::from_pointee(Held::default()),
            ready: watch::Sender::new(false),
            driven: AtomicBool::new(false),
        }
    }

    /// Reads what `store` holds since the last successful poll, at `now`
    /// on the host clock and `monotonic` on its monotonic reading. On
    /// success the list holds every live entry and its age restarts at
    /// `monotonic`; on failure it keeps what it held, and its age.
    ///
    /// # Errors
    ///
    /// The store's error; the list is unchanged, and a list not yet
    /// ready stays so.
    pub(crate) async fn poll(
        &self,
        store: &dyn GrantStore,
        now: SystemTime,
        monotonic: Duration,
    ) -> Result<(), GrantStoreError> {
        let cursor = self.held.load().cursor;
        let page = store.revocations_since(cursor, now).await?;
        let issuer = self.issuer.as_str();
        let next = self.held.rcu(|old| {
            let mut new = Held::clone(old);
            for entry in &page.entries {
                new.take(issuer, entry.clone());
            }
            new.forget_dead(now);
            // A slower poll that read an older page never moves the
            // cursor back, nor the age.
            new.cursor = Some(new.cursor.map_or(page.cursor, |c| c.max(page.cursor)));
            new.polled = Some(new.polled.map_or(monotonic, |p| p.max(monotonic)));
            Arc::new(new)
        });
        drop(next);
        // Only here, after the store answered and the snapshot holds it.
        self.ready.send_replace(true);
        self.check_bound(self.held.load().live_at(now));
        Ok(())
    }

    /// Resolves once a poll has succeeded, at once if one already has. A
    /// failed poll does not resolve it.
    pub(crate) async fn ready(&self) {
        let mut ready = self.ready.subscribe();
        // `wait_for` fails only once the sender is dropped, and it is this
        // list's own field, alive while `self` is borrowed.
        let _ = ready.wait_for(|ready| *ready).await;
    }

    /// This list's refresher over `store` on `clock`, or `None` while
    /// another of it is alive.
    pub(crate) fn refresher(
        self: &Arc<Self>,
        store: Arc<dyn GrantStore>,
        clock: Arc<dyn Clock>,
    ) -> Option<RevocationRefresher> {
        if self.driven.swap(true, Ordering::SeqCst) {
            return None;
        }
        Some(RevocationRefresher {
            list: self.clone(),
            store,
            clock,
        })
    }

    /// Adds an entry this instance wrote to the store, at once (invariant
    /// 47), at `now` on the host clock.
    #[cfg_attr(not(test), allow(dead_code))] // janiform adds through `add_all`
    pub(crate) fn add(&self, entry: Revocation, now: SystemTime) {
        self.add_all([entry], now);
    }

    /// Adds every entry of `entries` this instance wrote, as
    /// [`RevocationList::add`] does each. The entries dead at `now` are
    /// forgotten in the same copy, as a poll forgets them, so the list
    /// holds no more than its live entries however long nothing polls,
    /// and the bound is checked against those (D12a).
    pub(crate) fn add_all(&self, entries: impl IntoIterator<Item = Revocation>, now: SystemTime) {
        let entries: Vec<Revocation> = entries.into_iter().collect();
        if entries.is_empty() {
            return;
        }
        let issuer = self.issuer.as_str();
        self.held.rcu(|old| {
            let mut new = Held::clone(old);
            for entry in &entries {
                new.take(issuer, entry.clone());
            }
            new.forget_dead(now);
            Arc::new(new)
        });
        self.check_bound(self.held.load().live_at(now));
    }

    /// Logs at `error` a count above the bound (D12a). The bound is for
    /// clocks in step, so the count alone does not say why: clocks that
    /// differ loosen the issuance limits (D35), or a limit failed, which is
    /// a bug. The list carries no cap of its own.
    fn check_bound(&self, count: usize) {
        if count > self.bound {
            tracing::error!(
                entries = count,
                bound = self.bound,
                "the revocation list holds more entries than the issuance limits allow while every clock agrees (D12a)"
            );
        }
    }

    /// Judges `token` at `now` on the host clock and `monotonic` on its
    /// monotonic reading.
    pub(crate) fn verdict(
        &self,
        token: &Revocable<'_>,
        now: SystemTime,
        monotonic: Duration,
    ) -> Verdict {
        let held = self.held.load();
        let live = |until: Option<&SystemTime>| until.is_some_and(|u| now < *u);
        let by_jti = token.iss == self.issuer && live(held.tokens.get(token.jti));
        let by_grant = token.grant.is_some_and(|g| live(held.grants.get(g)));
        let by_subject = held
            .subjects
            .get(&(
                token.principal_issuer.to_string(),
                token.subject.to_string(),
            ))
            .is_some_and(|(below, until)| token.generation < *below && now < *until);
        if by_jti || by_grant || by_subject {
            return Verdict::Revoked;
        }
        // A list never polled is stale under either choice: falling back
        // to `exp` applies only once a poll has succeeded (#71, Decision 1).
        let Some(polled) = held.polled else {
            return Verdict::Stale;
        };
        let fresh = monotonic.saturating_sub(polled) < self.max_age;
        match (fresh, self.stale) {
            (true, _) | (false, StaleRevocations::FallBackToExp) => Verdict::Accept,
            (false, StaleRevocations::FailClosed) => Verdict::Stale,
        }
    }

    /// The live entries held at `now`.
    #[cfg_attr(not(test), allow(dead_code))] // read by the tests of the bound
    pub(crate) fn len_at(&self, now: SystemTime) -> usize {
        self.held.load().live_at(now)
    }

    /// Every entry held, live or dead, as the bound counts them.
    #[cfg(test)]
    pub(crate) fn held_len(&self) -> usize {
        self.held.load().len()
    }
}

/// The least interval a refresher waits between polls, so a tiny
/// maximum age never makes it spin.
const MIN_REFRESH_INTERVAL: Duration = Duration::from_millis(1);

/// How long a refresher waits between polls of a list whose maximum
/// trusted age is `max_age`: a third of it, and at least 1 ms. A healthy
/// list is then at most a third of its maximum age old when a poll
/// starts, and one poll that fails leaves it two thirds old at the next,
/// still fresh, with a third of the age to spare for the store's answer.
/// At the default 30 s it polls every 10 s. Below 3 ms the floor holds
/// it at 1 ms, which is not under a third of such an age.
pub(crate) fn refresh_interval(max_age: Duration) -> Duration {
    (max_age / 3).max(MIN_REFRESH_INTERVAL)
}

/// The driver of a handle's revocation list (#71, Decision 1), from
/// [`crate::Janiform::revocation_refresher`]: the host spawns
/// [`RevocationRefresher::run`] on its tokio runtime, and stops it by
/// aborting the task and awaiting its handle. Dropping the `JoinHandle`
/// does not stop it: the task runs on, detached. It is the one way the
/// list is refreshed. The runtime needs its timer (`enable_time`):
/// without it the task panics at its first tick, the refresher is
/// dropped, and [`crate::Janiform::revocations_ready`] never resolves,
/// as it does not when every poll fails, or the task is aborted before
/// its first success.
///
/// While it runs, a revocation made on another instance sharing the
/// grant store reaches this handle's validators within one
/// [`RevocationRefresher::interval`] plus one poll of being written,
/// once the poll that reads it succeeds: the next poll starts within an
/// interval, and the revocation is held when that poll ends. A poll
/// slower than the interval lengthens this by as much as it is slower,
/// since the next one waits for it. Until its first successful poll, a
/// handle answers 503 to every bearer token whose signature and claims
/// verify, and that its list does not hold, with either
/// [`StaleRevocations`].
/// A handle whose refresher stops after that polls no more: with
/// [`StaleRevocations::FallBackToExp`] it refuses what its last poll read
/// and the revocations made through it since, and accepts any other
/// revoked access token until its `exp`; with
/// [`StaleRevocations::FailClosed`] it answers those tokens 503 once its
/// list is older than the maximum trusted age.
///
/// At most one refresher of a handle is alive at a time. It is freed
/// when it is dropped: a refresher never run, or the task running it once
/// that task has ended. `abort()` cancels the task asynchronously, so
/// await its handle before taking another; a take right after `abort()`
/// can still be [`RevocationsError::RefresherTaken`].
#[must_use = "the list is refreshed only while `run()` is spawned; a refresher dropped unrun polls nothing"]
pub struct RevocationRefresher {
    list: Arc<RevocationList>,
    store: Arc<dyn GrantStore>,
    clock: Arc<dyn Clock>,
}

impl RevocationRefresher {
    /// How long it waits between the starts of two polls: a third of
    /// [`crate::AuthorizationServerConfig::revocation_max_age`], and at
    /// least 1 ms, so a healthy list is never stale and one failed poll
    /// does not make it so.
    pub fn interval(&self) -> Duration {
        refresh_interval(self.list.max_age)
    }

    /// Polls the grant store's revocations at once and then every
    /// [`RevocationRefresher::interval`], forever: it never returns. A
    /// failed poll is logged and tried again at the next tick;
    /// the list keeps what it held, and its age (invariant 47). A poll
    /// slower than the interval is followed by one poll at once, and the
    /// next an interval after that: the ticks it missed are not polled
    /// back to back.
    ///
    /// The first successful poll makes the list ready
    /// ([`crate::Janiform::revocations_ready`]).
    pub async fn run(self) {
        let mut ticks = tokio::time::interval(self.interval());
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            ticks.tick().await;
            let (now, monotonic) = (self.clock.now(), self.clock.monotonic());
            if self.list.poll(&*self.store, now, monotonic).await.is_err() {
                tracing::warn!(
                    operation = "revocations_since",
                    "the revocation list's poll failed; the next tick tries again"
                );
            }
        }
    }
}

/// A handle could not give its revocation refresher, or wait for its
/// revocation list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RevocationsError {
    /// No authorization server is configured on this handle, so it holds
    /// no revocation list.
    #[error("no authorization server is configured")]
    NotConfigured,
    /// The handle's refresher is alive: taken before, and not yet
    /// dropped, nor the task running it ended.
    #[error("the revocation list's refresher is already taken")]
    RefresherTaken,
}

impl Drop for RevocationRefresher {
    fn drop(&mut self) {
        self.list.driven.store(false, Ordering::SeqCst);
    }
}

impl std::fmt::Debug for RevocationRefresher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RevocationRefresher")
            .field("interval", &self.interval())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    //! Invariants 46 and 47 on one instance's list, polled by hand over a
    //! `MemoryGrantStore`: what the list refuses, fresh and stale, under
    //! both host choices; a failed poll; another instance's revocation;
    //! and the bound, by charging the most the issuance bucket allows and
    //! revoking each token three ways (design page, "Acceptance work for
    //! increment 5": "a test that tries to exceed `3 × (I × T + B)`
    //! through issuance"). The bound test drives the bucket and the store
    //! directly, not `/token`.
    //!
    //! Mutants to record once the list is built (ADR-0003, tier 1): the
    //! age read from the last poll attempt, not the last success
    //! (`a_failed_poll_keeps_the_list_and_its_age`, 47); an entry kept
    //! past its `until`, by as little as half of `T`
    //! (`the_list_never_holds_more_than_the_bound`, 46); an add that does not forget the entries dead at its `now`
    //! (`an_add_forgets_the_entries_dead_at_its_now` and
    //! `the_list_never_holds_more_than_the_bound`, 46);
    //! the subject cutoff compared with `<=`
    //! (`a_subject_cutoff_refuses_lower_generations_only`, 45); a list
    //! never polled that falls back to `exp` (`a_list_never_polled_is_stale`,
    //! and `a_fall_back_list_that_has_never_refreshed_refuses` in
    //! `tests/revocation_refresh.rs`, 47); an entry that counts only once
    //! the list has been polled
    //! (`a_list_never_polled_refuses_what_it_holds_as_revoked`, 47).
    //!
    //! The refresher (#71, Decision 1) runs on tokio's paused clock, with a
    //! `ManualClock` moved beside it. Its mutants: `run` that never polls
    //! (`a_failed_poll_does_not_end_the_refresher`, and
    //! `tests/revocation_refresh.rs`); an interval of the maximum age or
    //! longer (`a_driven_list_is_never_stale`); a failed poll that ends
    //! the loop (`a_failed_poll_does_not_end_the_refresher` and
    //! `readiness_waits_for_the_first_successful_poll`); readiness
    //! signalled on any attempt, not only a successful one
    //! (`readiness_waits_for_the_first_successful_poll`); a poll that
    //! reads `UNIX_EPOCH` for the host clock's `now`, so it never forgets
    //! an entry
    //! (`a_refreshed_list_forgets_an_entry_at_the_first_tick_past_its_until`).

    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;
    use crate::clock::ManualClock;
    use crate::grants::{
        CodePut, CodeRecord, CodeTake, GrantActivation, GrantId, IssuanceBucket, IssuanceCharge,
        IssuanceLimit, IssuanceShare, MemoryGrantStore, RefreshIssue, RevocationCursor,
        RevocationPage, TokenDigest,
    };
    use crate::principal::{ClientId, IssuerId, SubjectId};
    use crate::BoxFut;

    const ISSUER: &str = "https://app.test/oauth";
    const UPSTREAM: &str = "https://idp.test";
    const T0: u64 = 2_000_000_000;
    const MAX_AGE: Duration = Duration::from_secs(30);

    fn at(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn mono(secs: u64) -> Duration {
        Duration::from_secs(secs)
    }

    fn list(stale: StaleRevocations) -> RevocationList {
        RevocationList::new(ISSUER, MAX_AGE, stale, 1_000)
    }

    /// A user's token of grant `grant`, Alice's at generation `generation`.
    fn token<'a>(jti: &'a str, grant: &'a str, generation: u64) -> Revocable<'a> {
        Revocable {
            iss: ISSUER,
            jti,
            grant: Some(grant),
            principal_issuer: UPSTREAM,
            subject: "alice",
            generation,
        }
    }

    fn grant_entry(grant: &str, until: u64) -> Revocation {
        Revocation::Grant {
            grant: GrantId::new(grant),
            until: at(until),
        }
    }

    /// A memory store whose `revocations_since` fails while `down` is set.
    #[derive(Default)]
    struct Flaky {
        inner: MemoryGrantStore,
        down: AtomicBool,
    }

    impl GrantStore for Flaky {
        fn use_assertion<'a>(
            &'a self,
            client: &'a ClientId,
            jti: &'a str,
            exp: SystemTime,
            now: SystemTime,
        ) -> BoxFut<'a, Result<crate::grants::AssertionUse, GrantStoreError>> {
            self.inner.use_assertion(client, jti, exp, now)
        }
        fn charge_issuance<'a>(
            &'a self,
            share: &'a IssuanceShare,
            limit: &'a IssuanceLimit,
            instance: &'a crate::grants::InstanceId,
            now: SystemTime,
        ) -> BoxFut<'a, Result<IssuanceCharge, GrantStoreError>> {
            self.inner.charge_issuance(share, limit, instance, now)
        }
        fn put_code(
            &self,
            code: CodeRecord,
            now: SystemTime,
        ) -> BoxFut<'_, Result<CodePut, GrantStoreError>> {
            self.inner.put_code(code, now)
        }
        fn take_code<'a>(
            &'a self,
            digest: &'a TokenDigest,
            grant: &'a GrantId,
            now: SystemTime,
        ) -> BoxFut<'a, Result<CodeTake, GrantStoreError>> {
            self.inner.take_code(digest, grant, now)
        }
        fn activate_grant<'a>(
            &'a self,
            grant: &'a GrantId,
            refresh: Option<RefreshIssue>,
            live_until: SystemTime,
        ) -> BoxFut<'a, Result<GrantActivation, GrantStoreError>> {
            self.inner.activate_grant(grant, refresh, live_until)
        }
        fn revoke_grant<'a>(
            &'a self,
            grant: &'a GrantId,
            now: SystemTime,
        ) -> BoxFut<'a, Result<Option<Revocation>, GrantStoreError>> {
            self.inner.revoke_grant(grant, now)
        }
        fn refresh<'a>(
            &'a self,
            digest: &'a TokenDigest,
        ) -> BoxFut<'a, Result<Option<crate::grants::RefreshView>, GrantStoreError>> {
            self.inner.refresh(digest)
        }
        fn rotate_refresh<'a>(
            &'a self,
            presented: &'a TokenDigest,
            next: RefreshIssue,
            now: SystemTime,
            live_until: SystemTime,
        ) -> BoxFut<'a, Result<crate::grants::RefreshRotation, GrantStoreError>> {
            self.inner.rotate_refresh(presented, next, now, live_until)
        }
        fn issue_service<'a>(
            &'a self,
            issuer: &'a IssuerId,
            subject: &'a SubjectId,
            live_until: SystemTime,
        ) -> BoxFut<'a, Result<u64, GrantStoreError>> {
            self.inner.issue_service(issuer, subject, live_until)
        }
        fn revoke_subject<'a>(
            &'a self,
            issuer: &'a IssuerId,
            subject: &'a SubjectId,
            now: SystemTime,
        ) -> BoxFut<'a, Result<crate::grants::SubjectRevocation, GrantStoreError>> {
            self.inner.revoke_subject(issuer, subject, now)
        }
        fn revoke_client<'a>(
            &'a self,
            client: &'a ClientId,
            now: SystemTime,
        ) -> BoxFut<'a, Result<Vec<Revocation>, GrantStoreError>> {
            self.inner.revoke_client(client, now)
        }
        fn revoke_token<'a>(
            &'a self,
            issuer: &'a IssuerId,
            jti: &'a str,
            until: SystemTime,
            now: SystemTime,
        ) -> BoxFut<'a, Result<(), GrantStoreError>> {
            self.inner.revoke_token(issuer, jti, until, now)
        }
        fn revocations_since<'a>(
            &'a self,
            cursor: Option<RevocationCursor>,
            now: SystemTime,
        ) -> BoxFut<'a, Result<RevocationPage, GrantStoreError>> {
            if self.down.load(Ordering::SeqCst) {
                return Box::pin(async {
                    Err(GrantStoreError::Backend("the test store is down".into()))
                });
            }
            self.inner.revocations_since(cursor, now)
        }
        fn consent<'a>(
            &'a self,
            issuer: &'a IssuerId,
            subject: &'a SubjectId,
            client: &'a ClientId,
            resource: &'a str,
        ) -> BoxFut<'a, Result<Option<Vec<String>>, GrantStoreError>> {
            self.inner.consent(issuer, subject, client, resource)
        }
        fn put_consent<'a>(
            &'a self,
            issuer: &'a IssuerId,
            subject: &'a SubjectId,
            client: &'a ClientId,
            resource: &'a str,
            scope: &'a [String],
        ) -> BoxFut<'a, Result<(), GrantStoreError>> {
            self.inner
                .put_consent(issuer, subject, client, resource, scope)
        }
        fn add_consent_scopes<'a>(
            &'a self,
            issuer: &'a IssuerId,
            subject: &'a SubjectId,
            client: &'a ClientId,
            resource: &'a str,
            scope: &'a [String],
        ) -> BoxFut<'a, Result<(), GrantStoreError>> {
            self.inner
                .add_consent_scopes(issuer, subject, client, resource, scope)
        }
        fn revoke_consent<'a>(
            &'a self,
            issuer: &'a IssuerId,
            subject: &'a SubjectId,
            client: &'a ClientId,
            resource: &'a str,
        ) -> BoxFut<'a, Result<(), GrantStoreError>> {
            self.inner.revoke_consent(issuer, subject, client, resource)
        }
        fn export(
            &self,
            now: SystemTime,
        ) -> BoxFut<'_, Result<crate::GrantExport, GrantStoreError>> {
            self.inner.export(now)
        }
        fn import(
            &self,
            export: crate::GrantExport,
            now: SystemTime,
        ) -> BoxFut<'_, Result<crate::StoreImport, GrantStoreError>> {
            self.inner.import(export, now)
        }
    }

    /// An active grant `n` of `client` for `subject`, live until
    /// `live_until`.
    async fn active(
        store: &dyn GrantStore,
        n: u64,
        client: &str,
        subject: &str,
        now: SystemTime,
        live_until: SystemTime,
    ) -> GrantId {
        let digest = TokenDigest::of(&format!("code-{n}"));
        let code = CodeRecord {
            digest,
            client_id: ClientId::new(client),
            redirect_uri: "https://client.test/cb".into(),
            code_challenge: "c".repeat(43),
            subject: SubjectId::new(subject),
            issuer: IssuerId::new(UPSTREAM),
            scope: vec!["notes:read".into()],
            resource: "https://app.test/mcp".into(),
            expires_at: now + Duration::from_secs(120),
            refresh_token: true,
        };
        assert_eq!(store.put_code(code, now).await.unwrap(), CodePut::Stored);
        let grant = GrantId::new(format!("grant-{n}"));
        assert!(matches!(
            store.take_code(&digest, &grant, now).await.unwrap(),
            CodeTake::Fresh { .. }
        ));
        let refresh = RefreshIssue {
            digest: TokenDigest::of(&format!("refresh-{n}")),
            expires_at: now + Duration::from_secs(7 * 86_400),
            grant_ends_at: now + Duration::from_secs(30 * 86_400),
        };
        assert_eq!(
            store
                .activate_grant(&grant, Some(refresh), live_until)
                .await
                .unwrap(),
            GrantActivation::Activated
        );
        grant
    }

    // ----- Staleness (invariant 47) -----

    /// A list never polled is stale under either choice: it refuses every
    /// token it does not hold as stale (503). Falling back to `exp` starts
    /// only from the first successful poll.
    #[test]
    fn a_list_never_polled_is_stale() {
        // Invariant 47.
        let t = token("j1", "g1", 0);
        assert_eq!(
            list(StaleRevocations::FailClosed).verdict(&t, at(T0), mono(0)),
            Verdict::Stale
        );
        assert_eq!(
            list(StaleRevocations::FallBackToExp).verdict(&t, at(T0), mono(0)),
            Verdict::Stale
        );
    }

    /// A list never polled still refuses what it holds as revoked, not as
    /// stale, under either choice: a revocation made here before the
    /// first poll is `invalid_token` (401), and only a token it does not
    /// hold is 503.
    #[test]
    fn a_list_never_polled_refuses_what_it_holds_as_revoked() {
        // Invariant 47.
        for stale in [
            StaleRevocations::FallBackToExp,
            StaleRevocations::FailClosed,
        ] {
            let l = list(stale);
            l.add(grant_entry("g1", T0 + 300), at(T0));
            assert_eq!(
                l.verdict(&token("j1", "g1", 0), at(T0 + 1), mono(1)),
                Verdict::Revoked,
                "{stale:?}"
            );
            assert_eq!(
                l.verdict(&token("j2", "g2", 0), at(T0 + 1), mono(1)),
                Verdict::Stale,
                "{stale:?}"
            );
        }
    }

    /// A revocation this instance makes is refused at once, before any
    /// poll; a token it does not name is accepted beside it.
    #[tokio::test]
    async fn a_revocation_made_here_is_refused_at_once() {
        // Invariant 47.
        let store = MemoryGrantStore::default();
        let l = list(StaleRevocations::FailClosed);
        l.poll(&store, at(T0), mono(0)).await.unwrap();
        l.add(grant_entry("g1", T0 + 300), at(T0));
        assert_eq!(
            l.verdict(&token("j1", "g1", 0), at(T0 + 1), mono(1)),
            Verdict::Revoked
        );
        assert_eq!(
            l.verdict(&token("j2", "g2", 0), at(T0 + 1), mono(1)),
            Verdict::Accept
        );
    }

    /// Another instance's revocation is accepted until this instance's
    /// next poll, and refused from it on.
    #[tokio::test]
    async fn another_instances_revocation_is_refused_from_the_next_poll() {
        // Invariant 47.
        let store = MemoryGrantStore::default();
        let now = at(T0);
        let grant = active(&store, 1, "web", "alice", now, at(T0 + 400)).await;
        let here = list(StaleRevocations::FallBackToExp);
        here.poll(&store, now, mono(0)).await.unwrap();
        // The other instance revokes, through the store alone.
        store.revoke_grant(&grant, now).await.unwrap();
        let t = token("j1", grant.as_str(), 0);
        assert_eq!(here.verdict(&t, at(T0 + 1), mono(1)), Verdict::Accept);
        here.poll(&store, at(T0 + 2), mono(2)).await.unwrap();
        assert_eq!(here.verdict(&t, at(T0 + 2), mono(2)), Verdict::Revoked);
    }

    /// A failed poll keeps the old list and its age: what it held is
    /// still refused, and once the last success is older than the maximum
    /// age the list is stale, under either choice as each says.
    #[tokio::test]
    async fn a_failed_poll_keeps_the_list_and_its_age() {
        // Invariant 47.
        for stale in [
            StaleRevocations::FallBackToExp,
            StaleRevocations::FailClosed,
        ] {
            let store = Flaky::default();
            let now = at(T0);
            let grant = active(&store, 1, "web", "alice", now, at(T0 + 400)).await;
            store.revoke_grant(&grant, now).await.unwrap();
            let l = list(stale);
            l.poll(&store, now, mono(0)).await.unwrap();
            store.down.store(true, Ordering::SeqCst);
            assert!(l.poll(&store, at(T0 + 20), mono(20)).await.is_err());
            let held = token("j1", grant.as_str(), 0);
            let other = token("j2", "unseen", 0);
            // 29 s after the last success: fresh.
            assert_eq!(l.verdict(&held, at(T0 + 29), mono(29)), Verdict::Revoked);
            assert_eq!(l.verdict(&other, at(T0 + 29), mono(29)), Verdict::Accept);
            // 30 s: stale, whatever the failed poll at 20 s.
            assert_eq!(
                l.verdict(&held, at(T0 + 30), mono(30)),
                Verdict::Revoked,
                "{stale:?}: a stale list still refuses what it holds"
            );
            let want = match stale {
                StaleRevocations::FallBackToExp => Verdict::Accept,
                StaleRevocations::FailClosed => Verdict::Stale,
            };
            assert_eq!(l.verdict(&other, at(T0 + 30), mono(30)), want, "{stale:?}");
            // A poll that succeeds again makes it fresh.
            store.down.store(false, Ordering::SeqCst);
            l.poll(&store, at(T0 + 31), mono(31)).await.unwrap();
            assert_eq!(l.verdict(&other, at(T0 + 31), mono(31)), Verdict::Accept);
        }
    }

    /// The age is read on the monotonic reading: a wall clock set back
    /// does not make a stale list fresh.
    #[tokio::test]
    async fn the_lists_age_is_read_on_the_monotonic_clock() {
        // Invariant 47.
        let store = MemoryGrantStore::default();
        let l = list(StaleRevocations::FailClosed);
        l.poll(&store, at(T0 + 1_000), mono(0)).await.unwrap();
        let t = token("j1", "g1", 0);
        assert_eq!(l.verdict(&t, at(T0), mono(31)), Verdict::Stale);
    }

    /// A stale list refuses each entry it holds until that entry's `until`,
    /// and not from then on.
    #[tokio::test]
    async fn a_stale_list_refuses_what_it_holds_until_each_entry_expires() {
        // Invariant 47.
        let store = MemoryGrantStore::default();
        let l = list(StaleRevocations::FallBackToExp);
        l.poll(&store, at(T0), mono(0)).await.unwrap();
        l.add(grant_entry("g1", T0 + 100), at(T0));
        let t = token("j1", "g1", 0);
        assert_eq!(l.verdict(&t, at(T0 + 99), mono(99)), Verdict::Revoked);
        assert_eq!(l.verdict(&t, at(T0 + 100), mono(100)), Verdict::Accept);
    }

    /// A subject entry refuses a token whose generation is below its
    /// cutoff, and accepts one at it; a `jti` entry refuses that token of
    /// janiform's own issuer alone (D12).
    #[tokio::test]
    async fn a_subject_cutoff_refuses_lower_generations_only() {
        // Invariants 45 and 46.
        let store = MemoryGrantStore::default();
        let l = list(StaleRevocations::FallBackToExp);
        l.poll(&store, at(T0), mono(0)).await.unwrap();
        l.add(
            Revocation::Subject {
                issuer: IssuerId::new(UPSTREAM),
                subject: SubjectId::new("alice"),
                below: 2,
                until: at(T0 + 300),
            },
            at(T0),
        );
        l.add(
            Revocation::Token {
                issuer: IssuerId::new(ISSUER),
                jti: "j9".into(),
                until: at(T0 + 300),
            },
            at(T0),
        );
        let now = at(T0 + 1);
        assert_eq!(
            l.verdict(&token("j1", "g1", 1), now, mono(1)),
            Verdict::Revoked
        );
        assert_eq!(
            l.verdict(&token("j2", "g2", 2), now, mono(1)),
            Verdict::Accept
        );
        assert_eq!(
            l.verdict(&token("j9", "g3", 2), now, mono(1)),
            Verdict::Revoked
        );
        let bob = Revocable {
            subject: "bob",
            ..token("j3", "g4", 1)
        };
        assert_eq!(l.verdict(&bob, now, mono(1)), Verdict::Accept);
    }

    // ----- The bound (invariant 46) -----

    /// The most tokens the bucket allows, each revoked three ways, its
    /// `jti`, its grant and its subject: at every second each list holds at
    /// most 3 × (`I` × `T` + `B`) entries, live or dead (D12a). `I` = 5 a
    /// second, `B` = 10, an access token lifetime of 60 s, so `T` = 120 s
    /// and the bound is 3 × (600 + 10) = 1,830, over 300 s of the bucket at
    /// its rate. Two lists: one fed by its polls, and the revoking
    /// instance's own, fed only by what it adds and never polled, so a
    /// dead entry it keeps is counted and not hidden by a poll's forgetting.
    /// Each issuance writes all three entries, so the lists run close to
    /// the bound, and an entry kept half as long again as its `until`
    /// would pass it.
    #[tokio::test]
    async fn the_list_never_holds_more_than_the_bound() {
        // Invariant 46 (tier 1).
        const RATE: u64 = 5;
        const BURST: u32 = 10;
        const TTL: u64 = 60;
        const T: u64 = TTL + 60;
        const BOUND: usize = 3 * (RATE as usize * T as usize + BURST as usize);
        let store = MemoryGrantStore::default()
            .with_caps(1_000_000, 1_000_000)
            .with_principal_code_cap(1_000_000)
            .with_principal_total_code_cap(1_000_000);
        let bucket = IssuanceBucket {
            capacity: BURST,
            interval: Duration::from_millis(1_000 / RATE),
        };
        let limit = IssuanceLimit {
            deployment: bucket,
            client: bucket,
        };
        let instance = crate::grants::InstanceId::new("one");
        let l = RevocationList::new(ISSUER, MAX_AGE, StaleRevocations::FallBackToExp, BOUND);
        let here = RevocationList::new(ISSUER, MAX_AGE, StaleRevocations::FallBackToExp, BOUND);
        let mut n = 0u64;
        let mut most = 0;
        for second in 0..300u64 {
            let now = at(T0 + second);
            loop {
                let share = IssuanceShare::Client(ClientId::new(format!("c{n}")));
                let charged = store
                    .charge_issuance(&share, &limit, &instance, now)
                    .await
                    .unwrap();
                if charged != IssuanceCharge::Charged {
                    break;
                }
                let subject = format!("s{n}");
                let live_until = now + Duration::from_secs(T);
                let grant = active(&store, n, &format!("c{n}"), &subject, now, live_until).await;
                // The subject's `live_until` is raised too, so the
                // revocation below writes its entry: one each of grant,
                // token and subject per issuance.
                store
                    .issue_service(
                        &IssuerId::new(UPSTREAM),
                        &SubjectId::new(&subject),
                        live_until,
                    )
                    .await
                    .unwrap();
                here.add_all(store.revoke_grant(&grant, now).await.unwrap(), now);
                let jti = format!("j{n}");
                store
                    .revoke_token(&IssuerId::new(ISSUER), &jti, live_until, now)
                    .await
                    .unwrap();
                here.add(
                    Revocation::Token {
                        issuer: IssuerId::new(ISSUER),
                        jti,
                        until: live_until,
                    },
                    now,
                );
                let revoked = store
                    .revoke_subject(&IssuerId::new(UPSTREAM), &SubjectId::new(&subject), now)
                    .await
                    .unwrap();
                assert!(
                    revoked
                        .entries
                        .iter()
                        .any(|e| matches!(e, Revocation::Subject { .. })),
                    "issuance {n}: the subject's entry is written: {:?}",
                    revoked.entries
                );
                here.add_all(revoked.entries, now);
                n += 1;
            }
            l.poll(&store, now, mono(second)).await.unwrap();
            for (name, list) in [("polled", &l), ("here", &here)] {
                let held = list.held.load().len();
                assert!(
                    held <= BOUND,
                    "second {second}, {name}: {held} entries over {BOUND}"
                );
                most = most.max(held);
            }
        }
        assert!(n > 1_000, "the bucket was exercised: {n} tokens");
        // Over two thirds of the bound: an entry kept 1.5 × `T` would put
        // a list over it.
        assert!(
            most > 2 * BOUND / 3,
            "the lists ran close to the bound: at most {most} held"
        );
    }

    /// An entry dead at an add is forgotten in the same copy, so a list
    /// that is never polled holds only its live entries: ten entries until
    /// `T0 + 1`, then one until `T0 + 100` added at `T0 + 2`, leave one
    /// held, not eleven (D12a).
    #[test]
    fn an_add_forgets_the_entries_dead_at_its_now() {
        // Invariant 46.
        let l = list(StaleRevocations::FallBackToExp);
        for i in 0..10 {
            l.add(grant_entry(&format!("dead-{i}"), T0 + 1), at(T0));
        }
        assert_eq!(l.held.load().len(), 10, "all live at T0");
        l.add(grant_entry("live", T0 + 100), at(T0 + 2));
        assert_eq!(l.held.load().len(), 1, "the ten dead at T0 + 1 are gone");
    }

    /// Counts the `error` events this thread's subscriber sees.
    #[derive(Clone, Default)]
    struct Errors(std::sync::Arc<std::sync::atomic::AtomicUsize>);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Errors {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if *event.metadata().level() == tracing::Level::ERROR {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    /// A count above the bound is logged at `error`.
    #[tokio::test]
    async fn a_count_above_the_bound_is_logged_at_error() {
        // Invariant 46.
        let errors = Errors::default();
        let _guard = {
            use tracing_subscriber::layer::SubscriberExt;
            // A global registry, as `src/cimd/flow.rs` sets, so no callsite's
            // interest is cached as never by a thread with no subscriber; a
            // second set by another module fails, and is ignored.
            let _ = tracing::subscriber::set_global_default(tracing_subscriber::registry());
            tracing::subscriber::set_default(tracing_subscriber::registry().with(errors.clone()))
        };
        let store = MemoryGrantStore::default();
        let l = RevocationList::new(ISSUER, MAX_AGE, StaleRevocations::FallBackToExp, 1);
        l.poll(&store, at(T0), mono(0)).await.unwrap();
        l.add(grant_entry("g1", T0 + 300), at(T0));
        l.add(grant_entry("g2", T0 + 300), at(T0));
        assert_eq!(l.len_at(at(T0)), 2, "the list carries no cap of its own");
        assert!(
            errors.0.load(Ordering::SeqCst) > 0,
            "an error event over the bound"
        );
    }

    // ----- The refresher (#71, Decision 1) -----

    /// Lets the spawned refresher run what is due on tokio's paused clock.
    async fn settle() {
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
    }

    /// Moves the host clock and tokio's paused clock forward together by
    /// `by`, and lets the refresher run what falls due.
    async fn advance(clock: &ManualClock, by: Duration) {
        clock.advance(by);
        tokio::time::advance(by).await;
        settle().await;
    }

    /// The interval is a third of the maximum age, at least 1 ms.
    #[test]
    fn the_refresh_interval_is_a_third_of_the_maximum_age() {
        assert_eq!(refresh_interval(MAX_AGE), Duration::from_secs(10));
        assert_eq!(
            refresh_interval(Duration::from_secs(1)),
            Duration::from_nanos(333_333_333)
        );
        assert_eq!(
            refresh_interval(Duration::from_nanos(1)),
            Duration::from_millis(1)
        );
    }

    /// A list its refresher drives is never stale: read every half second
    /// over four maximum ages, each time just before the refresher's tick
    /// at that instant runs, it accepts what it does not hold, with
    /// fail-closed chosen, so a stale read would be `Stale`.
    #[tokio::test(start_paused = true)]
    async fn a_driven_list_is_never_stale() {
        // Invariant 47.
        let store = Arc::new(Flaky::default());
        let clock = Arc::new(ManualClock::new(at(T0)));
        let l = Arc::new(list(StaleRevocations::FailClosed));
        let r = l.refresher(store.clone(), clock.clone()).unwrap();
        assert!(r.interval() < MAX_AGE, "{:?}", r.interval());
        let task = tokio::spawn(r.run());
        settle().await;
        let t = token("j1", "g1", 0);
        let step = Duration::from_millis(500);
        let mut read = Duration::ZERO;
        while read < 4 * MAX_AGE {
            // The host clock first: the read sees the list as it is just
            // before the refresher wakes at this instant.
            clock.advance(step);
            read += step;
            assert_eq!(
                l.verdict(&t, clock.now(), clock.monotonic()),
                Verdict::Accept,
                "at {read:?}"
            );
            tokio::time::advance(step).await;
            settle().await;
        }
        task.abort();
    }

    /// A failed poll is retried at the next tick and does not end the
    /// refresher: with the store down for its first two ticks, the list is
    /// never polled until the third, which succeeds.
    #[tokio::test(start_paused = true)]
    async fn a_failed_poll_does_not_end_the_refresher() {
        // Invariant 47.
        let store = Arc::new(Flaky::default());
        store.down.store(true, Ordering::SeqCst);
        let clock = Arc::new(ManualClock::new(at(T0)));
        let l = Arc::new(list(StaleRevocations::FailClosed));
        let r = l.refresher(store.clone(), clock.clone()).unwrap();
        let every = r.interval();
        let task = tokio::spawn(r.run());
        settle().await;
        assert!(l.held.load().polled.is_none(), "the first tick failed");
        advance(&clock, every).await;
        assert!(l.held.load().polled.is_none(), "the second tick failed");
        store.down.store(false, Ordering::SeqCst);
        advance(&clock, every).await;
        assert_eq!(l.held.load().polled, Some(2 * every), "the third tick read");
        assert!(!task.is_finished(), "the refresher still runs");
        task.abort();
    }

    /// Each of the refresher's polls reads the host clock, and forgets the
    /// entries dead at that reading: an entry another instance wrote,
    /// live until half way between two ticks, is held from the tick
    /// after it was written and gone from the next, so a refreshed list
    /// holds no more than its live entries (D12a).
    #[tokio::test(start_paused = true)]
    async fn a_refreshed_list_forgets_an_entry_at_the_first_tick_past_its_until() {
        // Invariants 46 and 47.
        let store = Arc::new(Flaky::default());
        let clock = Arc::new(ManualClock::new(at(T0)));
        let l = Arc::new(list(StaleRevocations::FailClosed));
        let r = l.refresher(store.clone(), clock.clone()).unwrap();
        let every = r.interval();
        let task = tokio::spawn(r.run());
        settle().await;
        assert!(l.held.load().polled.is_some(), "the first tick read");
        // Another instance revokes, through the store alone.
        let until = clock.now() + every + every / 2;
        store
            .revoke_token(&IssuerId::new(ISSUER), "j1", until, clock.now())
            .await
            .unwrap();
        advance(&clock, every).await;
        assert_eq!(l.held_len(), 1, "held from the next tick");
        assert_eq!(
            l.verdict(&token("j1", "g1", 0), clock.now(), clock.monotonic()),
            Verdict::Revoked
        );
        advance(&clock, every).await;
        assert!(clock.now() > until);
        assert_eq!(
            l.held_len(),
            0,
            "forgotten at the first tick past its until"
        );
        task.abort();
    }

    /// A list gives one refresher at a time: a second while the first is
    /// alive is `None`, and dropping the first, or aborting the task that
    /// runs it and awaiting it, frees the list to give another.
    #[tokio::test]
    async fn a_list_gives_one_refresher_at_a_time() {
        let store: Arc<dyn GrantStore> = Arc::new(MemoryGrantStore::default());
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(at(T0)));
        let l = Arc::new(list(StaleRevocations::FallBackToExp));
        let first = l.refresher(store.clone(), clock.clone()).unwrap();
        assert!(l.refresher(store.clone(), clock.clone()).is_none());
        drop(first);
        let second = l.refresher(store.clone(), clock.clone()).unwrap();
        let task = tokio::spawn(second.run());
        assert!(l.refresher(store.clone(), clock.clone()).is_none());
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(l.refresher(store, clock).is_some());
    }

    /// The list is ready from its first successful poll, not from a failed
    /// one: with the store down for the refresher's first two ticks,
    /// readiness has not resolved after either, and resolves after the
    /// third, which succeeds. Once ready it stays so, and a later waiter
    /// resolves at once.
    #[tokio::test(start_paused = true)]
    async fn readiness_waits_for_the_first_successful_poll() {
        // Invariant 47.
        let store = Arc::new(Flaky::default());
        store.down.store(true, Ordering::SeqCst);
        let clock = Arc::new(ManualClock::new(at(T0)));
        let l = Arc::new(list(StaleRevocations::FailClosed));
        let r = l.refresher(store.clone(), clock.clone()).unwrap();
        let every = r.interval();
        let task = tokio::spawn(r.run());
        let waiter = {
            let l = l.clone();
            tokio::spawn(async move { l.ready().await })
        };
        settle().await;
        assert!(!waiter.is_finished(), "not ready after a failed first tick");
        advance(&clock, every).await;
        assert!(
            !waiter.is_finished(),
            "not ready after a second failed tick"
        );
        store.down.store(false, Ordering::SeqCst);
        advance(&clock, every).await;
        tokio::time::timeout(every, waiter)
            .await
            .expect("ready after the tick that read the store")
            .unwrap();
        store.down.store(true, Ordering::SeqCst);
        advance(&clock, every).await;
        tokio::time::timeout(Duration::from_millis(1), l.ready())
            .await
            .expect("still ready after a later failed poll: it proves the first read only");
        task.abort();
    }

    /// A poll by hand makes the list ready too, and a failed one does not.
    #[tokio::test(start_paused = true)]
    async fn a_failed_poll_by_hand_does_not_make_the_list_ready() {
        // Invariant 47.
        let store = Flaky::default();
        store.down.store(true, Ordering::SeqCst);
        let l = list(StaleRevocations::FailClosed);
        assert!(l.poll(&store, at(T0), mono(0)).await.is_err());
        assert!(
            tokio::time::timeout(Duration::from_secs(1), l.ready())
                .await
                .is_err(),
            "not ready after a failed poll"
        );
        store.down.store(false, Ordering::SeqCst);
        l.poll(&store, at(T0), mono(1)).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), l.ready())
            .await
            .expect("ready after a successful poll");
    }
}
