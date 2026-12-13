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
use std::time::SystemTime;

use crate::principal::{IssuerId, Principal, SessionId, SubjectId};
use crate::BoxFut;

pub(crate) mod contract;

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
    /// and a store may forget a session once it has expired.
    fn load(&self, digest: SessionDigest) -> BoxFut<'_, Result<Option<SessionRecord>, StoreError>>;
    /// Inserts or replaces the session stored under `rec.digest`.
    fn save(&self, rec: SessionRecord) -> BoxFut<'_, Result<(), StoreError>>;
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
}

/// An in-process session store for tests and examples. Sessions do not
/// survive a restart and are not shared between processes.
#[derive(Debug, Default)]
pub struct MemorySessionStore {
    sessions: Mutex<HashMap<SessionDigest, SessionRecord>>,
}

impl MemorySessionStore {
    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<SessionDigest, SessionRecord>> {
        // A panic while holding the lock cannot leave the map half-updated:
        // every critical section is a single HashMap call, or a read that
        // changes nothing.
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

    fn save(&self, rec: SessionRecord) -> BoxFut<'_, Result<(), StoreError>> {
        self.map().insert(rec.digest, rec);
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
}

#[cfg(test)]
mod tests {
    use super::*;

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
