//! Janiform configuration.

use std::time::Duration;

/// The OpenID Connect provider janiform signs users in with, and how this
/// app is registered with it.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProviderConfig {
    /// The issuer identifier. Discovery reads
    /// `{issuer_url}/.well-known/openid-configuration`, and ID tokens must
    /// name exactly this issuer.
    pub issuer_url: String,
    /// The client id this app is registered under.
    pub client_id: String,
    /// The OAuth client secret, for a confidential client. `None` for a
    /// public client.
    pub secret: Option<String>,
    /// The absolute URL of janiform's callback route as the browser reaches
    /// it. It must be registered with the provider.
    pub redirect_url: String,
}

impl ProviderConfig {
    /// A public client (no client secret).
    pub fn new(
        issuer_url: impl Into<String>,
        client_id: impl Into<String>,
        redirect_url: impl Into<String>,
    ) -> Self {
        Self {
            issuer_url: issuer_url.into(),
            client_id: client_id.into(),
            secret: None,
            redirect_url: redirect_url.into(),
        }
    }

    /// Makes this a confidential client that authenticates with `secret`.
    pub fn with_secret(mut self, secret: impl Into<String>) -> Self {
        self.secret = Some(secret.into());
        self
    }
}

impl std::fmt::Debug for ProviderConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderConfig")
            .field("issuer_url", &self.issuer_url)
            .field("client_id", &self.client_id)
            .field("secret", &self.secret.as_ref().map(|_| "<redacted>"))
            .field("redirect_url", &self.redirect_url)
            .finish()
    }
}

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
