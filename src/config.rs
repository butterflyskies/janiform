//! Janiform configuration.

use std::time::Duration;

/// Identity provider settings.
///
/// Placeholder: the fields (issuer URL, client id, redirect URL) arrive
/// with the OIDC flow.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProviderConfig {}

/// Janiform configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Identity provider settings.
    pub provider: ProviderConfig,
    /// How long a new session stays valid.
    pub session_ttl: Duration,
}

/// The configuration was rejected by [`crate::Janiform::new`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigError {
    /// `session_ttl` is zero, so every session would be born expired.
    #[error("session_ttl must be greater than zero")]
    ZeroSessionTtl,
    /// `AuditMode::Required` was requested. It is not supported until
    /// increment 2; only `AuditMode::DiagnosticOnly` is accepted before then.
    #[error(
        "AuditMode::Required is not supported until increment 2; use AuditMode::DiagnosticOnly"
    )]
    AuditModeUnsupported,
}
