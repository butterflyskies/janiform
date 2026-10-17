//! Janiform (working name): embedded identity, sessions, policy and audit
//! for Rust MCP apps.
//!
//! This release has the public types, the session store contract and the
//! audit contract. The OIDC login flow and policy checks are not here yet.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

mod audit;
mod config;
mod principal;
mod session;

pub use audit::{
    AuditError, AuditMode, AuditPoint, AuditRecord, AuditSink, OnAuditFailure, OnFail,
};
pub use config::{Config, ConfigError, ProviderConfig};
pub use principal::{IssuerId, Principal, SessionId, SubjectId};
pub use session::{MemorySessionStore, SessionRecord, SessionStore, StoreError};

/// A boxed, sendable future. Trait methods return it so the traits stay
/// dyn-compatible (`async fn` in a trait is not).
pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The janiform handle a host builds once and shares.
pub struct Janiform {
    #[expect(dead_code, reason = "read by the login and callback routes")]
    config: Config,
    #[expect(dead_code, reason = "read by the principal layer")]
    sessions: Arc<dyn SessionStore>,
    #[expect(
        dead_code,
        reason = "read once AuditMode::Required is supported (increment 2)"
    )]
    audit: AuditMode,
}

impl Janiform {
    /// Validates `cfg` and builds the handle.
    ///
    /// # Errors
    ///
    /// [`ConfigError::ZeroSessionTtl`] when `cfg.session_ttl` is zero, and
    /// [`ConfigError::AuditModeUnsupported`] for [`AuditMode::Required`],
    /// which is not supported until increment 2.
    pub fn new(
        cfg: Config,
        sessions: Arc<dyn SessionStore>,
        audit: AuditMode,
    ) -> Result<Self, ConfigError> {
        if cfg.session_ttl.is_zero() {
            return Err(ConfigError::ZeroSessionTtl);
        }
        if let AuditMode::Required { .. } = audit {
            return Err(ConfigError::AuditModeUnsupported);
        }
        Ok(Self {
            config: cfg,
            sessions,
            audit,
        })
    }
}
