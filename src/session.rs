//! Host-supplied session storage.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::SystemTime;

use crate::principal::{IssuerId, Principal, SessionId, SubjectId};
use crate::BoxFut;

/// A stored session: who it authenticates and until when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRecord {
    /// The session identifier, also the session cookie's value.
    pub id: SessionId,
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

    /// The principal this session authenticates.
    pub fn principal(&self) -> Principal {
        Principal {
            subject: self.subject.clone(),
            issuer: self.issuer.clone(),
            session: Some(self.id.clone()),
        }
    }
}

/// A session store backend failed.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The backend reported an error.
    #[error("session store backend error: {0}")]
    Backend(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// Host-supplied session storage.
///
/// Methods return boxed futures so the trait is dyn-compatible and can be
/// held as `Arc<dyn SessionStore>`.
pub trait SessionStore: Send + Sync + 'static {
    /// Loads a session. A revoked or unknown session is `Ok(None)`.
    fn load(&self, id: SessionId) -> BoxFut<'_, Result<Option<SessionRecord>, StoreError>>;
    /// Inserts or replaces a session.
    fn save(&self, rec: SessionRecord) -> BoxFut<'_, Result<(), StoreError>>;
    /// Revokes a session, so later loads return `Ok(None)`.
    fn revoke(&self, id: SessionId) -> BoxFut<'_, Result<(), StoreError>>;
}

/// An in-process session store for tests and examples. Sessions do not
/// survive a restart and are not shared between processes.
#[derive(Debug, Default)]
pub struct MemorySessionStore {
    sessions: Mutex<HashMap<SessionId, SessionRecord>>,
}

impl MemorySessionStore {
    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<SessionId, SessionRecord>> {
        // A panic while holding the lock cannot leave the map half-updated:
        // every critical section is a single HashMap call.
        self.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl SessionStore for MemorySessionStore {
    fn load(&self, id: SessionId) -> BoxFut<'_, Result<Option<SessionRecord>, StoreError>> {
        let rec = self.map().get(&id).cloned();
        Box::pin(async move { Ok(rec) })
    }

    fn save(&self, rec: SessionRecord) -> BoxFut<'_, Result<(), StoreError>> {
        self.map().insert(rec.id.clone(), rec);
        Box::pin(async { Ok(()) })
    }

    fn revoke(&self, id: SessionId) -> BoxFut<'_, Result<(), StoreError>> {
        self.map().remove(&id);
        Box::pin(async { Ok(()) })
    }
}
