//! The revocation list an instance holds in memory (#25 increment 5; D12,
//! D12a, D24; design page, "The revocation list"): the store's entries,
//! read by a poll, behind an `ArcSwap`, so a bearer request reads no store.
//! A revocation this instance makes is added at once; another instance's
//! arrives at this one's next poll.
//!
//! What drives the poll in a host is not decided here: the design says
//! "a poll every few seconds" and janiform has no runtime of its own. The
//! tests call [`RevocationList::poll`] themselves.
//!
//! Increment 5's stub: every method that would decide something is
//! `todo!()`.

use std::time::{Duration, SystemTime};

use crate::config::StaleRevocations;
use crate::grants::{GrantStore, GrantStoreError, Revocation};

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
    /// No entry names the token, and the list is fresh, or stale with
    /// [`StaleRevocations::FallBackToExp`].
    Accept,
    /// An entry the list holds names the token.
    Revoked,
    /// The list is stale and the host chose
    /// [`StaleRevocations::FailClosed`]: 503, never `invalid_token`.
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
    /// D12a's bound on live entries, 3 × (`I` × `T` + `B`): a count above
    /// it means a limit failed, and is logged at `error` (invariant 46).
    bound: usize,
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
        }
    }

    /// Reads what `store` holds since the last successful poll, at `now`
    /// on the host clock and `monotonic` on its monotonic reading. On
    /// success the list holds every live entry and its age restarts at
    /// `monotonic`; on failure it keeps what it held, and its age.
    ///
    /// # Errors
    ///
    /// The store's error; the list is unchanged.
    pub(crate) async fn poll(
        &self,
        store: &dyn GrantStore,
        now: SystemTime,
        monotonic: Duration,
    ) -> Result<(), GrantStoreError> {
        let _ = (
            store,
            now,
            monotonic,
            &self.issuer,
            self.max_age,
            self.bound,
        );
        todo!("increment 5: the revocation list's poll")
    }

    /// Adds an entry this instance wrote to the store, at once (invariant
    /// 47).
    pub(crate) fn add(&self, entry: Revocation) {
        let _ = entry;
        todo!("increment 5: adding a revocation made on this instance")
    }

    /// Judges `token` at `now` on the host clock and `monotonic` on its
    /// monotonic reading.
    pub(crate) fn verdict(
        &self,
        token: &Revocable<'_>,
        now: SystemTime,
        monotonic: Duration,
    ) -> Verdict {
        let _ = (token, now, monotonic, self.stale);
        todo!("increment 5: the revocation list's verdict")
    }

    /// The live entries held at `now`.
    pub(crate) fn len_at(&self, now: SystemTime) -> usize {
        let _ = now;
        todo!("increment 5: the revocation list's count")
    }
}
