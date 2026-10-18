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
    /// How long to wait for a TCP and TLS connection to the provider.
    pub connect_timeout: Duration,
    /// How long one request to the provider (discovery, token exchange) may
    /// take in total. A provider that hangs then fails the callback with 502
    /// instead of holding it open.
    pub request_timeout: Duration,
}

/// The default [`ProviderConfig::connect_timeout`].
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// The default [`ProviderConfig::request_timeout`].
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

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
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        }
    }

    /// Replaces the provider timeouts ([`DEFAULT_CONNECT_TIMEOUT`] and
    /// [`DEFAULT_REQUEST_TIMEOUT`] by default).
    pub fn with_timeouts(mut self, connect: Duration, request: Duration) -> Self {
        self.connect_timeout = connect;
        self.request_timeout = request;
        self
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
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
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
