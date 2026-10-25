//! Janiform: embedded identity, sessions, policy and audit
//! for Rust MCP apps.
//!
//! This release has the public types, the session store and audit
//! contracts, the principal layer, the [`Principal`] extractor and
//! [`require_principal`], which gives a whole subtree its answer, a
//! resource server's bearer layer and metadata
//! ([`Janiform::resource_server`]), the OpenID
//! Connect login, callback and logout routes ([`Janiform::routes`]), whose
//! outcomes are audited through `tracing` and, with [`AuditMode::Required`],
//! the host's [`AuditSink`], and Cedar policy checks ([`Janiform::check`]),
//! audited the same way.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

mod audit;
mod bearer;
mod check;
mod clock;
mod config;
mod cookie;
mod jwks;
mod layer;
mod oidc;
mod policy;
mod principal;
mod resource;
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
pub use resource::{PrincipalRejection, ProtectedResource, ResourceServer, RESOURCE_METADATA_PATH};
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

    /// Discovers the provider and builds the layer for a resource server:
    /// it attaches a [`Principal`] to a request whose `Authorization:
    /// Bearer` header carries a valid access token for `resource`, and
    /// nothing otherwise. Like [`Janiform::layer`], it never rejects (see
    /// ADR-0001, ADR-0010).
    ///
    /// The same as [`Janiform::resource_server`] for
    /// `ProtectedResource::new(resource)`, keeping only its layer. A host
    /// that uses it serves no metadata, though its refusals name the
    /// metadata URL; [`Janiform::resource_server`] gives the metadata
    /// routes as well.
    ///
    /// # Errors
    ///
    /// As [`Janiform::resource_server`].
    pub async fn bearer_layer(&self, resource: &str) -> Result<PrincipalLayer, OidcError> {
        Ok(self
            .resource_server(&ProtectedResource::new(resource))
            .await?
            .layer())
    }

    /// Discovers the provider and builds a resource server for `resource`:
    /// its principal layer in bearer mode, and its protected resource
    /// metadata (RFC 9728). See ADR-0010 and ADR-0011.
    ///
    /// The layer attaches a [`Principal`] to a request whose `Authorization:
    /// Bearer` header carries a valid access token for the resource, and
    /// nothing otherwise; it never rejects. A token is accepted when its
    /// header names an asymmetric algorithm and `typ` `at+jwt` (RFC 9068),
    /// its signature verifies against the provider's published keys
    /// (refetched on an unknown key id, as at the callback, ADR-0008), its
    /// `iss` is [`ProviderConfig::issuer_url`], its `aud` contains the
    /// resource URI verbatim, the host clock is before `exp` and not before
    /// `nbf`, it names a `sub`, and, when the resource requires a scope,
    /// its `scope` grants it. The principal is that `sub` and the
    /// configured issuer, with no session. The token is never passed on,
    /// and the session cookie and the query string are never read.
    ///
    /// Inside the layer, [`require_principal`] and the [`Principal`]
    /// extractor refuse a request it did not authenticate with a
    /// `WWW-Authenticate: Bearer` challenge naming
    /// [`ResourceServer::metadata_url`]: 401 when there is no token, with
    /// `error="invalid_token"` when one was refused, and 403 with
    /// `error="insufficient_scope"` when a valid token lacks the required
    /// scope. The metadata names the resource and, as its one
    /// authorization server, the configured issuer.
    ///
    /// ```
    /// # use std::convert::Infallible;
    /// # use axum::{body::Body, http::Request, response::Response, Router};
    /// # async fn host(jf: &janiform::Janiform) -> Result<Router, janiform::OidcError> {
    /// # let mcp = tower::service_fn(|_: Request<Body>| async {
    /// #     Ok::<_, Infallible>(Response::new(Body::empty()))
    /// # });
    /// use janiform::{require_principal, ProtectedResource};
    ///
    /// let rs = jf
    ///     .resource_server(&ProtectedResource::new("https://mcp.example.com/mcp").with_scope("mcp"))
    ///     .await?;
    /// let guarded = Router::new()
    ///     .nest_service("/mcp", mcp)
    ///     .route_layer(require_principal());
    /// Ok(Router::new()
    ///     .merge(rs.metadata()) // outside the guard: fetched before a token
    ///     .merge(guarded)
    ///     .layer(rs.layer()))
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// [`OidcError::InvalidUrl`] when `issuer_url` is not a valid URL, or
    /// the resource URI is not an `http` or `https` URL with a host and no
    /// user information, query or fragment; [`OidcError::InvalidScope`]
    /// when the required scope is not one scope token or is
    /// `offline_access`; [`OidcError`] when discovery fails.
    pub async fn resource_server(
        &self,
        resource: &ProtectedResource,
    ) -> Result<ResourceServer, OidcError> {
        let checked = resource::check_resource(resource.resource())?;
        if let Some(scope) = resource.scope() {
            resource::check_scope(scope)?;
        }
        let challenges = resource::Challenges::new(&checked.metadata_url, resource.scope());
        let bearer = bearer::Bearer::discover(&self.config.provider, resource, challenges).await?;
        let document = resource::metadata_document(
            resource.resource(),
            &self.config.provider.issuer_url,
            resource.scope(),
        );
        Ok(ResourceServer {
            layer: PrincipalLayer::bearer(bearer, self.clock.clone()),
            metadata: resource::metadata_router(&checked, document),
            metadata_url: checked.metadata_url,
        })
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
