//! Host-supplied session storage.
//!
//! A session store is never handed the session id, which is the session
//! cookie's value: janiform hashes the cookie into a [`SessionDigest`]
//! before it calls the store, and a stored record carries the digest
//! (ADR-0021 D92). A read of a store, a backup of it or an export of its
//! records is then no set of working cookies, as ADR-0012 already has it
//! for codes and refresh tokens ("Secrets are stored only as digests").

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use crate::grants::export::DuplicateKey;
use crate::principal::{IssuerId, Principal, SessionId, SubjectId};
use crate::{BoxFut, StoreImport};

pub(crate) mod contract;

/// How long past its expiry a store keeps a session: 60 s, the most the
/// clocks of instances sharing a store may differ (as
/// [`crate::ASSERTION_KEPT_AFTER_EXP`]). A session is in force at each
/// instance by that instance's clock, so one forgotten when the earliest
/// clock reached its expiry could still be in force at an instance behind
/// it, and end there early.
pub const SESSION_KEPT_AFTER_EXPIRY: Duration = crate::bearer::EXP_ALLOWANCE;

/// The most expired sessions one [`SessionStore::save`] of a shipped store
/// forgets (janiform#123). A save adds one row, so a backlog, such as the
/// first save after a migration finds, drains over the next saves and no
/// one of them pays for it all.
pub(crate) const FORGOTTEN_PER_SAVE: usize = 100;

/// The last expiry a store may forget at `now`: `None` when `now` is too
/// early to have one.
pub(crate) fn forgettable_by(now: SystemTime) -> Option<SystemTime> {
    now.checked_sub(SESSION_KEPT_AFTER_EXPIRY)
}

/// The SHA-256 digest of a session id: the only form in which a session
/// id reaches a [`SessionStore`] (ADR-0021 D92). It revokes a session and
/// signs nobody in.
///
/// [`SessionDigest::of`] is public so that a host or a test can seed a
/// session: it saves a record under the digest of an id it made, and sets
/// that id as the cookie itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionDigest([u8; 32]);

impl SessionDigest {
    /// The digest of `id`, SHA-256 of its bytes.
    pub fn of(id: &SessionId) -> Self {
        use sha2::Digest as _;
        Self(sha2::Sha256::digest(id.as_str().as_bytes()).into())
    }

    /// Wraps a digest computed elsewhere, as a store reads it back.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The digest's bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// A stored session: who it authenticates and until when, under the digest
/// of its id, never the id (ADR-0021 D92).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRecord {
    /// The digest of the session's id, the session cookie's value
    /// ([`SessionDigest::of`]).
    pub digest: SessionDigest,
    /// The authenticated subject.
    pub subject: SubjectId,
    /// The identity provider that authenticated the subject.
    pub issuer: IssuerId,
    /// The session is invalid at and after this instant.
    pub expires_at: SystemTime,
    /// When the upstream provider authenticated the subject: the ID
    /// token's signed `auth_time`, when it carried one (D18a). Neither the
    /// callback's time nor the cookie's age stands for it. The callback
    /// records it from the verified ID token; a host's freshness
    /// requirement
    /// ([`AuthorizationServerConfig::with_max_auth_age`](crate::AuthorizationServerConfig::with_max_auth_age))
    /// refuses a session with none.
    pub auth_time: Option<SystemTime>,
}

impl SessionRecord {
    /// Whether the session is still valid at `now`.
    pub fn is_live_at(&self, now: SystemTime) -> bool {
        now < self.expires_at
    }

    /// The principal this session authenticates, on a request whose
    /// cookie carried `id`. The record holds only the id's digest, so the
    /// id comes from the request; janiform calls this only with the id
    /// whose digest it loaded the record by.
    pub fn principal(&self, id: &SessionId) -> Principal {
        Principal {
            subject: self.subject.clone(),
            issuer: self.issuer.clone(),
            session: Some(id.clone()),
        }
    }
}

/// A session store backend failed.
///
/// When a call returns this error, janiform logs a static message whose
/// `operation` field names the method. It does not log the error's
/// `Display`, its `Debug` or its sources: the backend's text is the host's
/// and may carry secrets.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The backend reported an error.
    #[error("session store backend error: {0}")]
    Backend(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// The sessions [`crate::Janiform::end_sessions`] ended (janiform#126).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "`ended` says how many sessions the call ended"]
pub struct SessionsEnded {
    /// How many sessions this call revoked: every one the session store
    /// answered for the person in its one read.
    pub ended: usize,
}

/// A host's [`crate::Janiform::end_sessions`] failed (janiform#126).
#[derive(Debug, thiserror::Error)]
pub enum EndSessionsError {
    /// The session store failed, at the lookup or at one revoke. The first
    /// `ended` sessions it answered are ended and the rest may not be; a
    /// call again ends what is left. Its `EndSessions` record, outcome
    /// `Error`, was written under [`crate::AuditMode::Required`], whether
    /// or not the sink acknowledged it.
    #[error("session store failed after ending {ended} sessions")]
    Store {
        /// How many sessions were ended before the store failed.
        ended: usize,
        /// The store's error.
        #[source]
        source: StoreError,
    },
    /// Every session was ended, and the `EndSessions` record was not
    /// acknowledged under [`crate::AuditMode::Required`]. The write follows
    /// the revokes and never undoes them (ADR-0020 D85, point 3), so there
    /// is nothing to retry for.
    #[error("{ended} sessions were ended, and the audit record was not acknowledged")]
    AuditUnacknowledged {
        /// How many sessions were ended.
        ended: usize,
        /// The sink's error.
        #[source]
        source: crate::audit::AuditError,
    },
}

/// Host-supplied session storage, keyed by [`SessionDigest`]: no method
/// takes or answers a session id (ADR-0021 D92).
///
/// Methods return boxed futures so the trait is dyn-compatible and can be
/// held as `Arc<dyn SessionStore>`. Janiform ships it in memory
/// ([`MemorySessionStore`]) and, behind their features, in the SQLite and
/// Postgres stores (ADR-0021 D90); [`crate::session_store_contract`] is the
/// contract each passes.
pub trait SessionStore: Send + Sync + 'static {
    /// Loads the session stored under `digest`. A revoked or unknown
    /// session is `Ok(None)`. An expired one may be answered or not: the
    /// caller checks [`SessionRecord::is_live_at`] against its own clock,
    /// and a store may forget a session once it is
    /// [`SESSION_KEPT_AFTER_EXPIRY`] past its expiry.
    fn load(&self, digest: SessionDigest) -> BoxFut<'_, Result<Option<SessionRecord>, StoreError>>;
    /// Inserts or replaces the session stored under `rec.digest`. `now` is
    /// the handle's clock. In the same step a store may forget sessions
    /// whose expiry is at least [`SESSION_KEPT_AFTER_EXPIRY`] before `now`,
    /// and no other: every sign-in saves once, so a store that forgets some
    /// here does not grow with the sign-ins that never log out
    /// (janiform#123). The shipped stores forget up to 100, the oldest
    /// first. A store that expires records by itself may ignore `now`, and
    /// keeps each that long past its expiry too.
    fn save(&self, rec: SessionRecord, now: SystemTime) -> BoxFut<'_, Result<(), StoreError>>;
    /// Revokes the session stored under `digest`, so later loads return
    /// `Ok(None)`. Revoking a session not stored succeeds and changes
    /// nothing.
    fn revoke(&self, digest: SessionDigest) -> BoxFut<'_, Result<(), StoreError>>;
    /// The digests of every session stored for the person `issuer` and
    /// `subject`, in no set order, read as one consistent read: a lookup by
    /// person, so that a person's sessions can be ended, one
    /// [`SessionStore::revoke`] per digest (ADR-0021 D90, card P2). It
    /// answers digests, never ids: a digest revokes a session and signs
    /// nobody in (D92). A session revoked before the call is not answered,
    /// and neither is one whose record a later save gave another person.
    /// An expired session may be answered or not, as [`SessionStore::load`]
    /// may answer it; revoking it changes nothing a caller can see. A
    /// person with no session answers an empty list. A subject means
    /// something only with its issuer, so a session of the same subject at
    /// another issuer is not answered.
    fn sessions_of<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
    ) -> BoxFut<'a, Result<Vec<SessionDigest>, StoreError>>;

    /// Every session live at `now` ([`SessionRecord::is_live_at`]), read in
    /// one consistent step and sorted by digest bytes, so two exports of
    /// one state at one `now` are equal (ADR-0023 D100, D102, D103, D105).
    /// An expired session is never in it, whether or not the store still
    /// holds it. Each is under its digest, so an export is no set of
    /// working cookies (D92). A store that holds no session live at `now`
    /// is *empty* at `now`, the rule [`SessionStore::import`] checks.
    ///
    /// The SQL stores bound the read with one of their own, in place of
    /// their short per-call bound (`SqliteConfig::with_export_deadline`,
    /// `PostgresConfig::with_export_timeout`).
    fn export(&self, now: SystemTime) -> BoxFut<'_, Result<Vec<SessionRecord>, StoreError>>;

    /// Saves every record of `sessions` in one atomic step, if the store
    /// is empty at `now` (ADR-0023 D104, step 4; D105): in the same step it
    /// checks that [`SessionStore::export`] at `now` would answer nothing,
    /// and answers [`StoreImport::NotEmpty`], writing nothing, if it would.
    /// An expired session the store holds does not count, and may be
    /// forgotten by the step. The step writes every record or none
    /// (invariant 53): a failure part-way is an error and leaves the store
    /// as it was, and two records under one digest are refused so, never
    /// one kept over the other.
    fn import(
        &self,
        sessions: Vec<SessionRecord>,
        now: SystemTime,
    ) -> BoxFut<'_, Result<StoreImport, StoreError>>;

    /// Whether the database this store keeps its sessions in also holds
    /// workspaces (ADR-0030), deleted ones included: a deleted workspace
    /// leaves its history and its spent name. An export carries none of
    /// it, so [`crate::Janiform::export`] asks this, also when it leaves
    /// the sessions out, and refuses on a yes (ADR-0023).
    ///
    /// The default answer is no. A store that wraps another one must
    /// forward this call to it: otherwise the workspaces are left out of
    /// an export with no word.
    fn holds_workspaces(&self) -> BoxFut<'_, Result<bool, StoreError>> {
        Box::pin(async { Ok(false) })
    }
}

/// An in-process session store for tests and examples. Sessions do not
/// survive a restart and are not shared between processes. It has no index
/// on the expiry, so each save reads every session to find the expired.
#[derive(Debug, Default)]
pub struct MemorySessionStore {
    sessions: Mutex<HashMap<SessionDigest, SessionRecord>>,
}

impl MemorySessionStore {
    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<SessionDigest, SessionRecord>> {
        // A panic while holding the lock cannot leave the map half-updated:
        // every critical section is a read that changes nothing, a single
        // HashMap call, or a save, whose removals are each of a session
        // that may go on its own.
        self.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl SessionStore for MemorySessionStore {
    fn load(&self, digest: SessionDigest) -> BoxFut<'_, Result<Option<SessionRecord>, StoreError>> {
        let rec = self.map().get(&digest).cloned();
        Box::pin(async move { Ok(rec) })
    }

    fn save(&self, rec: SessionRecord, now: SystemTime) -> BoxFut<'_, Result<(), StoreError>> {
        let mut held = self.map();
        forget_expired(&mut held, now);
        held.insert(rec.digest, rec);
        drop(held);
        Box::pin(async { Ok(()) })
    }

    fn revoke(&self, digest: SessionDigest) -> BoxFut<'_, Result<(), StoreError>> {
        self.map().remove(&digest);
        Box::pin(async { Ok(()) })
    }

    fn sessions_of<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
    ) -> BoxFut<'a, Result<Vec<SessionDigest>, StoreError>> {
        // One read of the map, under its lock: one consistent read.
        let found = self
            .map()
            .values()
            .filter(|rec| rec.issuer == *issuer && rec.subject == *subject)
            .map(|rec| rec.digest)
            .collect();
        Box::pin(async move { Ok(found) })
    }

    fn export(&self, now: SystemTime) -> BoxFut<'_, Result<Vec<SessionRecord>, StoreError>> {
        // One read of the map, under its lock.
        let found = live_sorted(&self.map(), now);
        Box::pin(async move { Ok(found) })
    }

    fn import(
        &self,
        sessions: Vec<SessionRecord>,
        now: SystemTime,
    ) -> BoxFut<'_, Result<StoreImport, StoreError>> {
        // The check and the write under one hold of the lock. The map is
        // built whole first, so a digest given twice writes nothing: this
        // store has no write that can fail part-way (invariant 53).
        let outcome = {
            let mut held = self.map();
            if held.values().any(|rec| rec.is_live_at(now)) {
                Ok(StoreImport::NotEmpty)
            } else {
                let mut built = HashMap::with_capacity(sessions.len());
                let mut refused = None;
                for rec in sessions {
                    if built.insert(rec.digest, rec).is_some() {
                        refused = Some(DuplicateKey("sessions"));
                        break;
                    }
                }
                match refused {
                    Some(e) => Err(StoreError::Backend(Box::new(e))),
                    None => {
                        // What the store held is expired, and may go.
                        *held = built;
                        Ok(StoreImport::Imported)
                    }
                }
            }
        };
        Box::pin(async move { outcome })
    }
}

/// Forgets up to [`FORGOTTEN_PER_SAVE`] of the sessions a store may forget
/// at `now`, the oldest first.
fn forget_expired(held: &mut HashMap<SessionDigest, SessionRecord>, now: SystemTime) {
    let Some(by) = forgettable_by(now) else {
        return;
    };
    let mut dead: Vec<(SystemTime, SessionDigest)> = held
        .values()
        .filter(|rec| rec.expires_at <= by)
        .map(|rec| (rec.expires_at, rec.digest))
        .collect();
    dead.sort_unstable_by_key(|(expires_at, _)| *expires_at);
    for (_, digest) in dead.into_iter().take(FORGOTTEN_PER_SAVE) {
        held.remove(&digest);
    }
}

/// The sessions of `held` live at `now`, sorted by digest bytes: what an
/// export answers.
fn live_sorted(
    held: &HashMap<SessionDigest, SessionRecord>,
    now: SystemTime,
) -> Vec<SessionRecord> {
    let mut found: Vec<SessionRecord> = held
        .values()
        .filter(|rec| rec.is_live_at(now))
        .cloned()
        .collect();
    sort_sessions(&mut found);
    found
}

/// Sorts `sessions` by digest bytes, the order an export answers them in.
pub(crate) fn sort_sessions(sessions: &mut [SessionRecord]) {
    sessions.sort_by(|a, b| a.digest.as_bytes().cmp(b.digest.as_bytes()));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The in-memory store forgets the expired as the shipped stores do.
    #[tokio::test]
    async fn the_memory_store_forgets_expired_sessions() {
        let store: std::sync::Arc<dyn SessionStore> =
            std::sync::Arc::new(MemorySessionStore::default());
        contract::a_save_forgets_the_oldest_expired([store.clone(), store])
            .await
            .unwrap();
    }

    /// The digest is SHA-256 of the id's bytes, computed here with `ring`,
    /// not the code under test, and it is not the id (ADR-0021 D92).
    #[test]
    fn a_session_digest_is_the_sha_256_of_the_id_and_not_the_id() {
        let id = SessionId::new("a-session-cookie-value");
        let want = ring::digest::digest(&ring::digest::SHA256, id.as_str().as_bytes());
        let got = SessionDigest::of(&id);
        assert_eq!(got.as_bytes().as_slice(), want.as_ref());
        assert_eq!(SessionDigest::from_bytes(*got.as_bytes()), got);
        assert_ne!(
            SessionDigest::of(&SessionId::new("another")),
            got,
            "two ids, two digests"
        );
        let shown = format!("{got:?}");
        assert!(!shown.contains("a-session-cookie-value"), "{shown}");
    }
}
