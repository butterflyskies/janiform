//! Janiform: embedded identity, sessions, policy and audit
//! for Rust MCP apps.
//!
//! This release has the public types, the session store and audit
//! contracts, the principal layer, the [`Principal`] extractor and
//! [`require_principal`], which gives a whole subtree its answer, the OpenID
//! Connect login, callback and logout routes ([`Janiform::routes`]), whose
//! outcomes are audited through `tracing` and, with [`AuditMode::Required`],
//! the host's [`AuditSink`], and Cedar policy checks ([`Janiform::check`]),
//! audited the same way.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

mod audit;
mod check;
mod clock;
mod config;
mod cookie;
mod jwks;
mod layer;
mod oidc;
mod policy;
mod principal;
mod session;

pub use audit::{
    AuditError, AuditMode, AuditOutcome, AuditPoint, AuditRecord, AuditSink, OnAuditFailure, OnFail,
};
pub use check::{Action, CheckError, Checked, Decision, EntityRef, FactValue, Facts, Resource};
pub use clock::{Clock, ManualClock, SystemClock};
pub use config::{
    Config, ConfigError, ProviderConfig, DEFAULT_CONNECT_TIMEOUT, DEFAULT_JWKS_REFETCH_INTERVAL,
    DEFAULT_REQUEST_TIMEOUT,
};
pub use layer::{
    require_principal, PrincipalLayer, PrincipalService, RequirePrincipalLayer,
    RequirePrincipalService, SESSION_COOKIE,
};
pub use oidc::{OidcError, LOGIN_COOKIE, LOGIN_TTL, MAX_PENDING_LOGINS};
pub use policy::{
    MemoryPolicyStore, Policies, PolicyError, PolicyStore, PolicyStoreError, Probe, ReplaceError,
};
pub use principal::{IssuerId, Principal, SessionId, SubjectId};
pub use session::{MemorySessionStore, SessionRecord, SessionStore, StoreError};

/// A boxed, sendable future. Trait methods return it so the traits stay
/// dyn-compatible (`async fn` in a trait is not).
pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The janiform handle a host builds once and shares.
pub struct Janiform {
    config: Config,
    sessions: Arc<dyn SessionStore>,
    audit: AuditMode,
    clock: Arc<dyn Clock>,
    policies: Option<Arc<dyn PolicyStore>>,
}

impl Janiform {
    /// Validates `cfg` and builds the handle.
    ///
    /// # Errors
    ///
    /// [`ConfigError::ZeroSessionTtl`] when `cfg.session_ttl` is zero.
    pub fn new(
        cfg: Config,
        sessions: Arc<dyn SessionStore>,
        audit: AuditMode,
    ) -> Result<Self, ConfigError> {
        if cfg.session_ttl.is_zero() {
            return Err(ConfigError::ZeroSessionTtl);
        }
        Ok(Self {
            config: cfg,
            sessions,
            audit,
            clock: Arc::new(SystemClock),
            policies: None,
        })
    }

    /// Replaces the clock session expiry is judged against and audit records
    /// are stamped with. The default is [`SystemClock`]; tests pass a
    /// [`ManualClock`].
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// The layer that attaches a [`Principal`] to requests carrying a valid
    /// session cookie, and nothing otherwise. It never rejects.
    pub fn layer(&self) -> PrincipalLayer {
        PrincipalLayer::new(self.sessions.clone(), self.clock.clone())
    }

    /// Discovers the provider and builds the router with janiform's routes:
    ///
    /// - `GET /login` starts an authorization code flow with PKCE (S256) and
    ///   redirects the browser to the provider.
    /// - `GET /callback` completes it: it checks that the state belongs to
    ///   this browser and is unused, redeems the code with the PKCE verifier,
    ///   verifies the ID token and its nonce, creates a session and sets the
    ///   session cookie.
    /// - `POST /logout` revokes the caller's session and clears the cookie.
    ///
    /// Mount it where [`ProviderConfig::redirect_url`] points, for example
    /// with `Router::nest("/auth", routes)` for a redirect URL ending in
    /// `/auth/callback`. Handlers never see tokens or claims: once a
    /// request carries a session, they receive a [`Principal`].
    ///
    /// # Errors
    ///
    /// [`OidcError`] when the configured URLs are invalid, discovery fails,
    /// or the provider cannot do PKCE with S256.
    pub async fn routes(&self) -> Result<axum::Router, OidcError> {
        let oidc = oidc::Oidc::discover(
            &self.config.provider,
            self.sessions.clone(),
            self.clock.clone(),
            self.config.session_ttl,
            self.audit.clone(),
        )
        .await?;
        Ok(oidc.router())
    }
}
