//! Janiform: embedded identity, sessions, policy and audit
//! for Rust MCP apps.
//!
//! This release has the public types, the session store and audit
//! contracts, the principal layer, the [`VerifiedPrincipal`] extractor and
//! [`require_principal`], which gives a whole subtree its answer, a
//! resource server's bearer layer and metadata
//! ([`Janiform::resource_server`]), the OpenID
//! Connect login, callback and logout routes ([`Janiform::routes`]), whose
//! outcomes are audited through `tracing` and, with [`AuditMode::Required`],
//! the host's [`AuditSink`], and Cedar policy checks ([`Janiform::check`]),
//! audited the same way. With [`Janiform::with_authorization_server`] and
//! [`Janiform::compose`] it also issues its own access tokens (#25, in
//! progress).
//!
//! # How a request moves
//!
//! A guarded request is identified one of two ways, then checked:
//!
//! - `layer.rs`: the principal layer reads the session cookie
//!   (`session.rs`, `cookie.rs`) and, for a live session, attaches a
//!   [`VerifiedPrincipal`] (`principal.rs`); `require_principal` answers
//!   401 without one.
//! - `bearer.rs`: on a resource-server route, a bearer token is verified
//!   against the issuer's key set (`jwks.rs`, `remote_keys.rs`) and the
//!   revocation list (`revocations.rs`), and also becomes a
//!   [`VerifiedPrincipal`]; `resource.rs` serves the protected-resource metadata.
//!
//! Then `check.rs`: [`Janiform::check`] evaluates the Cedar policies
//! (`policy.rs`) for the verified caller, action, resource and host facts.
//!
//! Authorization-code sign-in, when janiform issues tokens:
//!
//! 1. `/authorize` (`consent.rs`) checks the client (`clients.rs`,
//!    `cimd.rs`).
//! 2. Without a live session it starts the upstream login itself
//!    (`Oidc::start` in `oidc.rs`, the same code path as `/login`) and
//!    redirects to the provider, whose answer comes back to `/callback`
//!    (`oidc.rs`); that sends the person on to `/consent`.
//! 3. `/consent` (`consent.rs`) records the person's answer and stores a
//!    one-time code (`grants.rs`).
//! 4. `/token` (`token.rs`) redeems the code with PKCE, which creates the
//!    grant and activates it with its first refresh token (`grants.rs`), or
//!    refreshes; it signs the access token (`issuer.rs`, with scopes from
//!    `scopes.rs` and keys from `keys.rs` and `own_keys.rs`), and also routes
//!    `/revoke`, `/jwks` (`published_keys.rs`) and the server metadata.
//!    `token.rs` also holds the route tables for these endpoints
//!    (`issuer_router`, and `metadata_router` for the metadata),
//!    `/authorize` and `/consent` included.
//!
//! Each store is a trait with a memory, SQLite and Postgres version
//! (`sqlite.rs`, `postgres.rs`). In the [authorization server
//! guide][guide], [§ Host-facing surface][guide-host] shows a host wiring
//! this up, and [§ Request flows][guide-flows] walks each token flow step
//! by step.
//!
//! [guide]: https://github.com/butterflyskies/janiform/blob/v0.2.0/docs/authorization-server.md
//! [guide-host]: https://github.com/butterflyskies/janiform/blob/v0.2.0/docs/authorization-server.md#host-facing-surface
//! [guide-flows]: https://github.com/butterflyskies/janiform/blob/v0.2.0/docs/authorization-server.md#request-flows
//!
//! # Platforms
//!
//! Janiform is built and tested on Linux. Native Windows is not supported
//! yet (#238): the `sqlite` feature, on by default, uses Unix file
//! permissions. On Windows, use WSL; it has not been tested there.
//!
//! # Decision numbers
//!
//! A `Dn` in these docs and in comments (D14, D19a) names a design
//! decision. D1 to D83 are rows of the table in the guide's
//! [§ Decisions for review][guide-decisions], and ADR-0019 sets out D77
//! to D83 in full. D84 and later are recorded in [the ADRs][adrs],
//! starting with ADR-0020, each under a heading `### Dn.`.
//!
//! [guide-decisions]: https://github.com/butterflyskies/janiform/blob/v0.2.0/docs/authorization-server.md#decisions-for-review
//! [adrs]: https://github.com/butterflyskies/janiform/tree/v0.2.0/docs/adr

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

// The shared test files under `tests/common/` are written against the
// public API, as a host's tests are; under this name the crate's own unit
// tests can include them with `#[path]`.
#[cfg(test)]
extern crate self as janiform;

/// The pending model (`tests/common/pending_model.rs`), loaded once for
/// the model runs of the SQL pending stores, which only janiform's own
/// tests can give the `ManualClock` the model test advances.
#[cfg(all(test, any(feature = "postgres", feature = "sqlite")))]
#[path = "../tests/common/pending_model.rs"]
mod pending_model;

/// The workspace model (`tests/common/workspace_model.rs`), for the same
/// reason.
#[cfg(all(
    test,
    any(feature = "postgres", feature = "sqlite"),
    feature = "workspaces"
))]
#[path = "../tests/common/workspace_model.rs"]
mod workspace_model;

mod audit;
mod bearer;
mod check;
mod cimd;
mod clients;
mod clock;
mod config;
mod consent;
mod cookie;
mod export;
mod grants;
mod issuer;
mod jwks;
mod key_maker;
mod keys;
mod layer;
mod oidc;
mod own_keys;
mod peer;
mod pending;
mod policy;
#[cfg(feature = "postgres")]
mod postgres;
mod principal;
mod published_keys;
mod remote_keys;
mod resource;
mod revocations;
mod scopes;
mod session;
mod sign_in;
mod spiffe;
// The value shapes the SQL stores share: compiled with either SQL store's
// feature.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
mod sql_encode;
#[cfg(feature = "sqlite")]
mod sqlite;
mod tls;
mod token;
#[cfg(feature = "workspaces")]
mod workspaces;

pub use audit::{
    Actor, ActorEvidence, AuditError, AuditMode, AuditOutcome, AuditPoint, AuditRecord, AuditSink,
    OnAuditFailure, OnFail,
};
pub use check::{Action, CheckError, Checked, Decision, EntityRef, FactValue, Facts, Resource};
pub use cimd::{ClientMetadataDocuments, DEFAULT_MAX_DOCUMENT_BYTES};
pub use clients::{Client, ClientError, Clients};
pub use clock::{Clock, ManualClock, SystemClock};
pub use config::{
    AuthorizationServerConfig, Config, ConfigError, ProviderConfig, StaleRevocations,
    DEFAULT_ACCESS_TOKEN_TTL, DEFAULT_CLIENT_SHARE, DEFAULT_CONNECT_TIMEOUT, DEFAULT_GRANT_TTL,
    DEFAULT_ISSUANCE_CAPACITY, DEFAULT_ISSUANCE_RATE, DEFAULT_JWKS_DEADLINE,
    DEFAULT_JWKS_REFETCH_INTERVAL, DEFAULT_JWKS_REFRESH_AGE, DEFAULT_KEY_PUBLISH_LEAD,
    DEFAULT_KEY_RING_DEADLINE, DEFAULT_KEY_ROTATION_PERIOD, DEFAULT_REFRESH_TOKEN_TTL,
    DEFAULT_REQUEST_TIMEOUT, DEFAULT_REVOCATION_MAX_AGE,
};
pub use consent::{
    ClientRegistration, ConsentRenderer, ConsentScope, ConsentView, AUTHORIZE_COOKIE,
    MAX_PENDING_AUTHORIZATIONS, MAX_STATE_BYTES,
};
pub use export::{
    Contents, DecodeError, Export, ExportError, ExportScope, ExportSection, GrantCounts,
    ImportError, Imported, PartialCause, SigningKeyCounts,
};
pub use grants::contract::{
    grant_store_contract, ContractCaps, ContractFailure, ContractRun, ContractStores,
};
pub use grants::digest::{AssertionDigest, ConsentDigest, SubjectDigest};
pub use grants::{
    AssertionRecord, AssertionUse, CodePut, CodeRecord, CodeTake, CodeTombstone, ConsentRecord,
    GrantActivation, GrantExport, GrantId, GrantRecord, GrantState, GrantStore, GrantStoreError,
    InstanceId, IssuanceBucket, IssuanceCharge, IssuanceLimit, IssuanceShare, MemoryGrantStore,
    RefreshIssue, RefreshRecord, RefreshRotation, RefreshView, Revocation, RevocationCursor,
    RevocationPage, RevokeError, StoreImport, SubjectGeneration, SubjectRevocation, TokenDigest,
    ASSERTION_KEPT_AFTER_EXP, DEFAULT_CODE_CAP, DEFAULT_GRANT_CAP, DEFAULT_PRINCIPAL_CODE_CAP,
    DEFAULT_PRINCIPAL_TOTAL_CODE_CAP, DISPUTE_WINDOW, MAX_CLOCK_SKEW, MAX_JTI_BYTES,
};
pub use issuer::{Rotated, SigningKeyError};
pub use keys::contract::signing_key_store_contract;
pub use keys::{
    CompareAndSet, KeyRing, KeyState, KeyStoreError, MemorySigningKeyStore, SigningAlgorithm,
    SigningKey, SigningKeyStore,
};
pub use layer::{
    require_principal, PrincipalLayer, PrincipalService, RequirePrincipalLayer,
    RequirePrincipalService, SESSION_COOKIE,
};
pub use oidc::{OidcError, LOGIN_COOKIE, LOGIN_TTL, MAX_PENDING_LOGINS};
pub use peer::{PeerError, PeerLeaf};
pub use pending::contract::{pending_store_contract, PendingContractCaps};
pub use pending::{
    AuthorizationRequest, ClientDocument, MemoryPendingStore, PendingAuthorization, PendingBind,
    PendingKey, PendingKind, PendingLogin, PendingMark, PendingPrincipal, PendingPut, PendingRow,
    PendingSecret, PendingStore, PendingStoreError, PendingTake,
};
pub use policy::contract::policy_store_contract;
pub use policy::{
    MemoryPolicyStore, Policies, PolicyError, PolicyStore, PolicyStoreError, Probe, ReplaceError,
};
#[cfg(all(feature = "postgres", feature = "workspaces"))]
pub use postgres::PostgresWorkspaceStore;
#[cfg(feature = "postgres")]
pub use postgres::{
    PostgresCode, PostgresConfig, PostgresError, PostgresGrantStore, PostgresPendingStore,
    PostgresPolicyStore, PostgresSessionStore, PostgresSigningKeyStore,
    DEFAULT_POSTGRES_ACQUIRE_TIMEOUT, DEFAULT_POSTGRES_CALL_TIMEOUT,
    DEFAULT_POSTGRES_EXPORT_TIMEOUT, DEFAULT_POSTGRES_LOCK_TIMEOUT,
    DEFAULT_POSTGRES_MAX_CONNECTIONS, DEFAULT_POSTGRES_SCHEMA, DEFAULT_POSTGRES_STATEMENT_TIMEOUT,
    POSTGRES_SCHEMA_VERSION,
};
pub use principal::{
    ClientId, IssuerId, Principal, SessionId, SubjectId, TokenClient, VerifiedPrincipal,
};
pub use resource::{PrincipalRejection, ProtectedResource, ResourceServer, RESOURCE_METADATA_PATH};
pub use revocations::{RevocationRefresher, RevocationsError};
pub use scopes::{DefaultScopes, Scope, ScopeError, Scopes};
pub use session::contract::session_store_contract;
pub use session::{
    EndSessionsError, MemorySessionStore, SessionDigest, SessionRecord, SessionStore,
    SessionsEnded, StoreError, SESSION_KEPT_AFTER_EXPIRY,
};
pub use sign_in::{
    RoutesAt, SignIn, SignInMode, SignInSetting, SignInSettings, SignInSettingsError,
    DEFAULT_SESSION_TTL,
};
pub use spiffe::{SpiffeError, SpiffeTrust};
#[cfg(all(feature = "sqlite", feature = "workspaces"))]
pub use sqlite::SqliteWorkspaceStore;
#[cfg(feature = "sqlite")]
pub use sqlite::{
    SqliteCode, SqliteConfig, SqliteError, SqliteGrantStore, SqlitePendingStore, SqlitePolicyStore,
    SqliteSessionStore, SqliteSigningKeyStore, SqliteStore, DEFAULT_SQLITE_CONNECTION_DEADLINE,
    DEFAULT_SQLITE_EXPORT_DEADLINE, SQLITE_SCHEMA_VERSION,
};
pub use tls::TlsPolicy;
#[cfg(feature = "workspaces")]
pub use workspaces::contract::workspace_store_contract;
#[cfg(feature = "workspaces")]
pub use workspaces::{
    AttributeEvent, AttributeFreshness, AttributeName, AttributeValue, AttributesChange,
    EventReceipt, GrantSet, InvitationDigest, InvitationId, InvitationPut, JoinedThrough,
    MemberAdd, MemberBlock, MemberKind, MemberRemove, MemberUnblock, MemoryWorkspaceStore,
    NewInvitation, NewOffer, NewWorkspace, OfferId, OfferPut, RoleName, RuleRemove, RuleSet,
    SearchShow, Withdraw, Workspace, WorkspaceAccess, WorkspaceActor, WorkspaceBlock,
    WorkspaceChange, WorkspaceCreate, WorkspaceDelete, WorkspaceGrant, WorkspaceHistoryRow,
    WorkspaceId, WorkspaceInvitation, WorkspaceJoin, WorkspaceMember, WorkspaceName,
    WorkspaceNameError, WorkspaceOffer, WorkspacePerson, WorkspaceRoster, WorkspaceRule,
    WorkspaceStanding, WorkspaceStore, WorkspaceStoreError, EVENT_RECEIPT_LIFETIME,
    INVITATION_LIFETIME,
};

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
    authorization_server: Option<Arc<issuer::AuthorizationServer>>,
    consent_renderer: Option<Arc<dyn ConsentRenderer>>,
    /// Client registration by metadata document, when the host turned it
    /// on (D58): each composed instance builds its own resolver from it.
    client_metadata_documents: Option<cimd::Setup>,
    /// The handle's one OpenID Connect client, discovered at first use and
    /// shared by [`Janiform::routes`] and the authorization server's routes
    /// (#25 increment 3).
    oidc: Arc<tokio::sync::OnceCell<Arc<oidc::Oidc>>>,
    pending: std::sync::OnceLock<Arc<dyn PendingStore>>,
    /// The issuers of the authorization servers [`Janiform::compose`]
    /// served, whose consent routes the callback sends a login
    /// `/authorize` started to (D17): the one that holds its pending
    /// authorization (D3).
    consent_routes: Arc<oidc::ConsentRoutes>,
}

impl Janiform {
    /// Validates `cfg` and builds the handle.
    ///
    /// # Errors
    ///
    /// [`ConfigError::ZeroSessionTtl`] when `cfg.session_ttl` is zero;
    /// [`ConfigError::SessionTtlBelowOneSecond`] when it is any other
    /// time below one second; [`ConfigError::DurationTooLong`] when it is
    /// more than 2^52 seconds;
    /// [`ConfigError::JwksRefreshAgeNotBelowDeadline`] when the provider's
    /// [`ProviderConfig::jwks_refresh_age`] is not shorter than its
    /// [`ProviderConfig::jwks_deadline`].
    pub fn new(
        cfg: Config,
        sessions: Arc<dyn SessionStore>,
        audit: AuditMode,
    ) -> Result<Self, ConfigError> {
        config::check_session_ttl(cfg.session_ttl)?;
        if cfg.provider.jwks_refresh_age >= cfg.provider.jwks_deadline {
            return Err(ConfigError::JwksRefreshAgeNotBelowDeadline);
        }
        Ok(Self {
            config: cfg,
            sessions,
            audit,
            clock: Arc::new(SystemClock),
            policies: None,
            authorization_server: None,
            consent_renderer: None,
            client_metadata_documents: None,
            oidc: Arc::default(),
            pending: std::sync::OnceLock::new(),
            consent_routes: Arc::default(),
        })
    }

    /// The handle's shared OpenID Connect client, discovered with this
    /// handle's settings at its first use.
    fn shared_oidc(&self) -> oidc::SharedOidc {
        oidc::SharedOidc::new(self)
    }

    /// The handle's pending store: the host's, or one memory store on this
    /// handle's clock, made at its first use.
    fn pending_store(&self) -> Arc<dyn PendingStore> {
        self.pending
            .get_or_init(|| Arc::new(MemoryPendingStore::new(self.clock.clone())))
            .clone()
    }

    /// Replaces the clock session expiry is judged against and audit records
    /// are stamped with. The default is [`SystemClock`]; tests pass a
    /// [`ManualClock`].
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Keeps pending logins and pending authorizations in `pending`,
    /// shared with the host's other handles (ADR-0024), so a sign-in
    /// started on one handle finishes on any other that shares the store,
    /// and an authorization on any other that shares it and composes the
    /// same issuer: a pending authorization stays with the composition
    /// that created it (ADR-0024 Q4). Without this setting, one memory store uses this
    /// handle's clock, chosen at first use. Configure the handle before
    /// building its routes.
    pub fn with_pending_store(mut self, pending: Arc<dyn PendingStore>) -> Self {
        self.pending = std::sync::OnceLock::from(pending);
        self
    }

    /// Makes this handle janiform's own authorization server too (#25): it
    /// issues access tokens for `server`'s resources, signed with keys from
    /// `keys`, for the scopes `scopes` declares (ADR-0013 to ADR-0015), to
    /// the pre-registered `clients` (ADR-0016), keeping what must outlive a
    /// request in `grants` (ADR-0012). Its routes are served by
    /// [`Janiform::compose`]. The signing key ring is created in `keys` at
    /// the first issuance and rotated lazily at each later one (ADR-0014).
    ///
    /// Every handle of a host that shares `keys` signs with the same
    /// Current key and publishes the same key set, and every handle that
    /// shares `grants` refuses a client assertion another has accepted.
    ///
    /// **The host must also run [`Janiform::revocation_refresher`]** if this
    /// handle checks these tokens itself, on a route behind
    /// [`Janiform::resource_server`]. Until its first successful poll, each
    /// of them whose signature and claims verify, and that the handle's
    /// revocation list does not hold, is answered 503.
    /// [`Janiform::revocations_ready`] shows how to wait for that before
    /// serving.
    ///
    /// # Errors
    ///
    /// [`ConfigError::ZeroDuration`] for a zero lifetime or deadline;
    /// [`ConfigError::ZeroIssuanceLimit`] for a zero issuance rate or
    /// capacity; [`ConfigError::InvalidClientShare`] for a client share
    /// that is not a fraction above 0 and at most 1, and
    /// [`ConfigError::ClientShareBelowOne`] for one whose share of the
    /// capacity is less than one request;
    /// [`ConfigError::FractionalAccessTokenTtl`] for an access token
    /// lifetime that is not whole seconds;
    /// [`ConfigError::AccessTokenTtlTooLong`] for one that, plus the 60 s
    /// a token's `exp` may lie beyond it, is more than 2^52 seconds;
    /// [`ConfigError::DurationTooLong`] for a refresh token or grant
    /// lifetime of more than 2^52 seconds;
    /// [`ConfigError::PublishLeadNotBelowRotation`] when the publish lead is
    /// not shorter than the rotation period;
    /// [`ConfigError::RefetchIntervalNotBelowHalfDeadline`] when
    /// [`ProviderConfig::jwks_refetch_interval`] is not shorter than half
    /// the key ring deadline; [`ConfigError::InvalidIssuer`]
    /// for an issuer that is not an `https` URL with a host and no user
    /// information, query or fragment; [`ConfigError::IssuerOrigin`] when its
    /// origin is not [`ProviderConfig::redirect_url`]'s;
    /// [`ConfigError::InvalidRedirectUrl`] when
    /// [`ProviderConfig::redirect_url`] is not a URL, so the origins cannot
    /// be compared; [`ConfigError::IssuerIsUpstream`] when the issuer is
    /// [`ProviderConfig::issuer_url`]; [`ConfigError::NoResource`] and
    /// [`ConfigError::InvalidResource`] when the resources are none, or one
    /// is not a URI [`ProtectedResource::new`] describes;
    /// [`ConfigError::ClientScope`] when a client is allowed a scope
    /// `scopes` does not declare, and [`ConfigError::ClientResource`] when
    /// it is allowed a resource `server` does not name.
    pub fn with_authorization_server(
        mut self,
        server: AuthorizationServerConfig,
        scopes: Scopes,
        clients: Clients,
        grants: Arc<dyn GrantStore>,
        keys: Arc<dyn SigningKeyStore>,
    ) -> Result<Self, ConfigError> {
        let server = issuer::AuthorizationServer::new(server, scopes, keys, &self.config.provider)?
            .with_clients(clients, grants)?;
        self.authorization_server = Some(Arc::new(server));
        Ok(self)
    }

    /// Mounts janiform's authorization server in front of the host's `app`
    /// (D19a): the routes under the issuer's path, `POST {issuer}/token`
    /// and `GET {issuer}/jwks`, and the authorization server metadata at
    /// its RFC 8414 location for the issuer, are matched first, and `app`
    /// answers everything else. Janiform owns the issuer's whole path: a
    /// request for any path under it, with any method, is janiform's to
    /// answer, never the app's, so an app route there is shadowed and not
    /// served. A host that wraps the result in a router of its own can
    /// still undo that, and should not: call `compose` last, on the app
    /// with all its routes and layers, and serve what it returns.
    ///
    /// The shadow check below knows only the URLs janiform is configured
    /// with, the redirect URL and the resources. Any other app route under
    /// the issuer's path is shadowed without an error: with an issuer at
    /// `…/auth` and a redirect URL at `…/callback`, an app route
    /// `/auth/login` is answered by janiform's 404.
    ///
    /// # Errors
    ///
    /// [`ConfigError::NoAuthorizationServer`] without
    /// [`Janiform::with_authorization_server`]; [`ConfigError::RootIssuer`]
    /// for an issuer with no path (D19b); [`ConfigError::IssuerPath`] for
    /// one whose path ends in `/` or has a segment axum reads as route
    /// syntax; [`ConfigError::IssuerPathShadows`] when the issuer's path,
    /// matched on whole segments, is the path of
    /// [`ProviderConfig::redirect_url`] or of a resource on the issuer's
    /// origin, or a prefix of it, so the app could not answer there: with
    /// sign-in nested at `/auth` (redirect URL `…/auth/callback`), an
    /// issuer `…/auth` is refused, and `…/oauth` or `…/authx` is not. With
    /// [`Janiform::with_client_metadata_documents`],
    /// [`ConfigError::ClientScope`] for a ceiling scope the server's
    /// declaration lacks, and [`ConfigError::ClientResource`] for a
    /// ceiling resource it does not issue for, each naming the client
    /// `client metadata documents`.
    pub fn compose(&self, app: axum::Router) -> Result<axum::Router, ConfigError> {
        let server = self
            .authorization_server
            .as_ref()
            .ok_or(ConfigError::NoAuthorizationServer)?;
        // Parsed when `with_authorization_server` checked it.
        let issuer = &server.issuer_url;
        let path = issuer.path();
        // Checked here, before axum would panic at `nest("/")` and point the
        // host at `merge`, where nothing is reserved (D19b).
        if path.is_empty() || path == "/" {
            return Err(ConfigError::RootIssuer);
        }
        let invalid = |reason: &str| ConfigError::IssuerPath {
            reason: reason.to_string(),
        };
        if path.ends_with('/') {
            return Err(invalid("it ends in '/', so {issuer}/token would hold '//'"));
        }
        // axum reads such a segment as route syntax (as `check_resource`
        // refuses it for a resource, ADR-0011).
        if resource::has_route_syntax(path) {
            return Err(invalid(
                "a segment begins with ':' or '*' or holds '{' or '}'",
            ));
        }
        // The app's own paths on the issuer's origin, which reserving the
        // issuer's path would take from it: the sign-in callback, and each
        // resource, as `with_authorization_server` parsed them.
        for (what, url) in &server.app_urls {
            if url.origin() == issuer.origin() && reserves(path, url.path()) {
                return Err(ConfigError::IssuerPathShadows {
                    issuer_path: path.to_string(),
                    what,
                    path: url.path().to_string(),
                });
            }
        }
        // Here, not when either was given, so a server given again after
        // the ceiling is checked too.
        if let Some(setup) = &self.client_metadata_documents {
            Self::check_ceiling(server, &setup.policy)?;
        }
        let endpoint = Arc::new(token::Endpoint {
            server: server.clone(),
            clock: self.clock.clone(),
            audit: self.audit.clone(),
            clock_warned: std::sync::Mutex::new(None),
            instance: crate::grants::InstanceId::random(),
            sessions: self.sessions.clone(),
            oidc: self.shared_oidc(),
            pending: self.pending_store(),
            renderer: self.consent_renderer.clone(),
            cimd: self
                .client_metadata_documents
                .as_ref()
                .map(|setup| Arc::new(cimd::Cimd::new(setup, self.clock.clone()))),
        });
        // The callback continues a login `/authorize` started here to this
        // composition's consent route (D17).
        self.consent_routes.composed(server.config.issuer());
        let metadata_path = format!("{}{path}", token::AUTHORIZATION_SERVER_METADATA_PATH);
        Ok(axum::Router::new()
            // `nest_service`, not `nest`: it routes the prefix itself, the
            // prefix with a trailing `/` and every path below it to
            // janiform's router, where `nest` leaves `{issuer}/` to the
            // app's fallback (axum 0.8.9, `PathRouter::nest_service`).
            .nest_service(path, token::issuer_router(endpoint.clone()))
            .merge(token::metadata_router(endpoint, &metadata_path))
            .fallback_service(app))
    }

    /// Renders the consent page with the host's `renderer` instead of
    /// janiform's plain default (D14). Janiform still sets the page's
    /// headers; escaping is the renderer's job. Give it before
    /// [`Janiform::compose`], which builds the consent route with it.
    pub fn with_consent_renderer(mut self, renderer: Arc<dyn ConsentRenderer>) -> Self {
        self.consent_renderer = Some(renderer);
        self
    }

    /// Turns on client registration by Client ID Metadata Documents (#25
    /// increment 4; D58): a `client_id` that is an
    /// `https` URL and names no pre-registered client is resolved by
    /// fetching its document, under `policy`'s ceiling of scopes and
    /// resources (D55). Without it nothing is ever fetched. Give it before
    /// [`Janiform::compose`], before or after
    /// [`Janiform::with_authorization_server`]: `compose` checks the
    /// ceiling against the server it is given last.
    ///
    /// A request such a client gets wrong is answered at `/authorize` on
    /// janiform's error page, never by a redirect to the client: its
    /// address is only what the document's owner published. The reason goes
    /// to `tracing`. For a request whose document, redirect address and
    /// `state` length were accepted, it is at `debug`, message `authorize:
    /// refused`, with the `error` and the `client_id`; each of those three
    /// is refused earlier, with a message of its own.
    ///
    /// # Errors
    ///
    /// [`ConfigError::ZeroSizeCap`] for a
    /// [`ClientMetadataDocuments::max_document_bytes`] of zero. The
    /// ceiling's errors are [`Janiform::compose`]'s.
    pub fn with_client_metadata_documents(
        self,
        policy: ClientMetadataDocuments,
    ) -> Result<Self, ConfigError> {
        self.with_setup(cimd::Setup::new(policy))
    }

    /// [`Janiform::with_client_metadata_documents`] over `transport`: the
    /// seam the whole-flow tests give a fake (D70). Crate-internal, and
    /// only in a test build: no release build has a way to put another
    /// transport, or one without the address policy, under the resolver.
    #[cfg(test)]
    pub(crate) fn with_client_metadata_documents_over(
        self,
        policy: ClientMetadataDocuments,
        transport: Arc<dyn cimd::transport::Transport>,
    ) -> Result<Self, ConfigError> {
        self.with_setup(cimd::Setup { policy, transport })
    }

    /// Checks what `setup` holds alone, and keeps it; the ceiling is
    /// checked against the authorization server in
    /// [`Janiform::compose`], so the order of the builders does not
    /// matter.
    fn with_setup(mut self, setup: cimd::Setup) -> Result<Self, ConfigError> {
        if setup.policy.max_document_bytes == 0 {
            return Err(ConfigError::ZeroSizeCap {
                setting: "max_document_bytes",
            });
        }
        self.client_metadata_documents = Some(setup);
        Ok(self)
    }

    /// The CIMD ceiling checked against `server`, as
    /// [`issuer::AuthorizationServer::with_clients`] checks a client's
    /// (invariant 39): each scope declared, each resource configured.
    fn check_ceiling(
        server: &issuer::AuthorizationServer,
        policy: &ClientMetadataDocuments,
    ) -> Result<(), ConfigError> {
        const CLIENT: &str = "client metadata documents";
        if let Some(scope) = policy.scopes.iter().find(|s| !server.scopes.is_declared(s)) {
            return Err(ConfigError::ClientScope {
                client: CLIENT.to_string(),
                scope: scope.clone(),
            });
        }
        if let Some(resource) = policy
            .resources
            .iter()
            .find(|r| !server.config.resources().contains(r))
        {
            return Err(ConfigError::ClientResource {
                client: CLIENT.to_string(),
                resource: resource.clone(),
            });
        }
        Ok(())
    }

    /// Rotates the authorization server's signing key at once, for every
    /// handle that shares its key store: the Next key, or a new key, becomes
    /// Current, and the old Current key is retired, still published for one
    /// access token lifetime (ADR-0014).
    ///
    /// With `compromised`, every key in the ring is dropped instead,
    /// Current, Next and Retired, and a new key becomes Current: whoever
    /// read the key store has all of them. **Every token those keys
    /// signed stops verifying, honest ones included**, so clients have to
    /// refresh or sign in again.
    ///
    /// Every handle sharing the store signs with the new key from its next
    /// issuance. When the call answers
    /// `Ok`, this handle's own validators, and the key set its `GET
    /// {issuer}/jwks` serves, take the new ring at once; other instances'
    /// take it once they load the rotated ring, and so do this handle's
    /// after an error. A remote validator drops the old keys once it fetches
    /// a key set without them.
    ///
    /// With `compromised`, the first read of the ring decides which keys are
    /// dropped: every one in it, whichever instance wrote it and however
    /// recently. A key this handle began before the call is dropped too, if
    /// another call on it writes that key meanwhile. A key another instance
    /// had begun but not yet written is out of its reach, and that instance
    /// may still publish it afterwards. Another instance's key that is absent
    /// from the first read and first seen on a retry is kept, unless this
    /// handle has made too many keys to tell it from an earlier one of its
    /// own: then it is dropped, and tokens it signed stop verifying (ADR-0027
    /// D125). A store with no key yet is left as it is, unless with
    /// `compromised` this handle has begun a key: then a first key is
    /// written, and a call that still waits for the earlier one uses it.
    ///
    /// A new key has the algorithm
    /// [`AuthorizationServerConfig::with_signing_algorithm`] selects, and a
    /// Next key keeps its own: after that selection changes, a Next key made
    /// before the change becomes Current first, and a second call reaches
    /// the new algorithm (ADR-0027 D116).
    ///
    /// `actor` names who rotated (ADR-0020 D86). Under
    /// [`AuditMode::Required`] the act is recorded whichever way it went
    /// (D85, point 3): one `RotateSigningKey` record per call, naming the
    /// act `rotate_signing_key` and the actor as the host asserted it. On
    /// success it follows the rotation, outcome `Ok`, and a failed write
    /// never undoes the rotation. On a failure it is outcome `Error`, with
    /// reason `key_store` for [`SigningKeyError::Store`] and
    /// [`SigningKeyError::Contended`], and `random` for
    /// [`SigningKeyError::Random`]; the error is what the call returns,
    /// whether or not the record was acknowledged. An `Error` record says
    /// that the call failed, not that the key did not rotate.
    ///
    /// # Errors
    ///
    /// [`SigningKeyError::NotConfigured`] without
    /// [`Janiform::with_authorization_server`], which writes no record;
    /// [`SigningKeyError::Store`] when the key store fails;
    /// [`SigningKeyError::Random`] when no key can be made;
    /// [`SigningKeyError::Contended`] when other writers win every attempt.
    /// After `Random` or `Contended` this call has written nothing. After
    /// `Store` it may have rotated the key: a store can apply a write and
    /// still answer an error. This handle may then still accept tokens the old
    /// key signed, and may still publish it, until it loads the rotated
    /// ring. A call again then rotates away from the key this one made, and with
    /// `compromised` drops it. The Current key of the ring
    /// [`SigningKeyStore::load`] answers, compared with the one from before
    /// the call, says whether the key changed.
    ///
    /// Once the store has answered that it rotated, the answer is
    /// [`Rotated`], whatever became of its record: `audit` is
    /// `Some(Err(_))` when the sink did not
    /// acknowledge it. That is not a reason to call again: a second call
    /// rotates away from the key this one made, and with `compromised`
    /// drops it (ADR-0020 D85, point 4).
    pub async fn rotate_signing_key(
        &self,
        actor: &Actor,
        compromised: bool,
    ) -> Result<Rotated, SigningKeyError> {
        const ACT: &str = "rotate_signing_key";
        let server = self
            .authorization_server
            .as_ref()
            .ok_or(SigningKeyError::NotConfigured)?;
        let rotated = server.rotate(compromised, &self.clock).await;
        let (outcome, reason) = match &rotated {
            Ok(_) => {
                tracing::info!(
                    target: "janiform::audit",
                    point = "rotate_signing_key",
                    outcome = "ok",
                    act = ACT,
                    actor_subject = actor.subject(),
                    actor_issuer = actor.issuer(),
                    actor_host = actor.host(),
                    actor_evidence = ActorEvidence::Asserted.as_str(),
                    compromised,
                );
                (AuditOutcome::Ok, None)
            }
            Err(err) => {
                let reason = err.reason();
                tracing::error!(
                    target: "janiform::audit",
                    point = "rotate_signing_key",
                    outcome = "error",
                    reason,
                    act = ACT,
                    actor_subject = actor.subject(),
                    actor_issuer = actor.issuer(),
                    actor_host = actor.host(),
                    actor_evidence = ActorEvidence::Asserted.as_str(),
                    compromised,
                );
                (AuditOutcome::Error, Some(reason))
            }
        };
        // Rotate, then write: the record follows the rotation and a failed
        // write never undoes it. Not an HTTP route, so no `OnAuditFailure`
        // is asked: the failure is the host's to see.
        let audit = match &self.audit {
            AuditMode::Required { sink, .. } => {
                let mut rec = AuditRecord::asserted_act(
                    AuditPoint::RotateSigningKey,
                    outcome,
                    self.clock.now(),
                    ACT,
                    actor,
                );
                rec.reason = reason;
                Some(audit::write_act(&**sink, rec).await)
            }
            AuditMode::DiagnosticOnly => None,
        };
        rotated.map(|_| Rotated { audit })
    }

    /// Revokes every grant of the principal `issuer` and `subject`, and
    /// every token they issued, for every handle that shares the grant
    /// store, for example when a person is deprovisioned (#25 increment 5;
    /// D12; invariant 45). It advances the subject's generation in the
    /// store in the same step: a sign-in ordered after it makes a grant at
    /// the new generation, which passes. Once the store has answered `Ok`,
    /// this handle's validators refuse the revoked access tokens from the
    /// next request on (invariant 47).
    /// Another handle sharing the grant store refuses them from its
    /// refresher's next successful poll, within one
    /// [`RevocationRefresher::interval`] plus one poll while its
    /// [`Janiform::revocation_refresher`] runs. A handle whose list has
    /// never refreshed answers 503 to every token whose signature and
    /// claims verify, and that the list does not hold, under either
    /// [`StaleRevocations`]. One whose
    /// refresher stopped before the revocation was written does not see
    /// it: with [`StaleRevocations::FallBackToExp`] it accepts the revoked
    /// access token until its `exp`; with [`StaleRevocations::FailClosed`]
    /// it answers that token 503 once its list is older than the maximum
    /// trusted age. No instance refreshes a revoked grant, since that is the
    /// store's record.
    ///
    /// Under [`AuditMode::Required`] the act is recorded whichever way it
    /// went (D27; ADR-0020 D85, point 3): one `Revoke` record per call,
    /// naming the act `revoke_subject`, `actor`, who revoked, as the host
    /// asserted it (D86), and the person as `subject` and `issuer`. On
    /// success it follows the revocation, outcome `Ok`, and a failed write
    /// never undoes the revocation. On a store failure it is outcome
    /// `Error`, reason `grant_store`, which says that the call failed, not
    /// that nothing was revoked.
    ///
    /// It does not end the person's browser sessions: it never calls the
    /// session store. [`Janiform::end_sessions`] does, as a call of its
    /// own: the two stores share no transaction.
    ///
    /// # Errors
    ///
    /// [`RevokeError::NotConfigured`] without
    /// [`Janiform::with_authorization_server`], which writes no record;
    /// [`RevokeError::Store`] when the grant store fails, whether or not
    /// the record of that was acknowledged: whether the revocation happened
    /// is unknown, and the host should call again. If it did, this handle
    /// learns of it as another handle does, from its refresher's next poll,
    /// and the second call also revokes a grant from a sign-in made in
    /// between.
    /// [`RevokeError::AuditUnacknowledged`] when the revocation happened
    /// and its record was not acknowledged. That is no reason to call
    /// again: a second call advances the subject's generation again, so it
    /// also revokes a grant from a sign-in made in between (ADR-0020 D85,
    /// point 4).
    pub async fn revoke_subject(
        &self,
        actor: &Actor,
        issuer: &IssuerId,
        subject: &SubjectId,
    ) -> Result<(), RevokeError> {
        const ACT: &str = "revoke_subject";
        let server = self
            .authorization_server
            .as_ref()
            .ok_or(RevokeError::NotConfigured)?;
        let now = self.clock.now();
        let outcome = match server.grants.revoke_subject(issuer, subject, now).await {
            Ok(revoked) => {
                // This handle's validators refuse what was written from the
                // next request on (invariant 47).
                server.revocations.add_all(revoked.entries, now);
                tracing::info!(
                    target: "janiform::audit",
                    point = "revoke",
                    outcome = "ok",
                    subject = subject.as_str(),
                    issuer = issuer.as_str(),
                    act = ACT,
                    actor_subject = actor.subject(),
                    actor_issuer = actor.issuer(),
                    actor_host = actor.host(),
                    actor_evidence = ActorEvidence::Asserted.as_str(),
                );
                Ok(())
            }
            Err(err) => {
                tracing::error!(
                    target: "janiform::audit",
                    point = "revoke",
                    outcome = "error",
                    reason = "grant_store",
                    subject = subject.as_str(),
                    issuer = issuer.as_str(),
                    act = ACT,
                    actor_subject = actor.subject(),
                    actor_issuer = actor.issuer(),
                    actor_host = actor.host(),
                    actor_evidence = ActorEvidence::Asserted.as_str(),
                );
                Err(err)
            }
        };
        // Revoke, then write: the record follows the revocation and a
        // failed write never undoes it (D27). Not an HTTP route, so no
        // `OnAuditFailure` is asked: the failure is the host's to see.
        let audit = match &self.audit {
            AuditMode::Required { sink, .. } => {
                let (rec_outcome, reason) = if outcome.is_ok() {
                    (AuditOutcome::Ok, None)
                } else {
                    (AuditOutcome::Error, Some("grant_store"))
                };
                let mut rec =
                    AuditRecord::asserted_act(AuditPoint::Revoke, rec_outcome, now, ACT, actor);
                rec.reason = reason;
                rec.subject = Some(subject.clone());
                rec.issuer = Some(issuer.clone());
                audit::write_act(&**sink, rec).await
            }
            AuditMode::DiagnosticOnly => Ok(()),
        };
        match (outcome, audit) {
            (Err(source), _) => Err(RevokeError::Store(source)),
            (Ok(()), Err(source)) => Err(RevokeError::AuditUnacknowledged(source)),
            (Ok(()), Ok(())) => Ok(()),
        }
    }

    /// Ends every browser session of the person `issuer` and `subject`, on
    /// every instance that shares the session store, for example when a
    /// person is deprovisioned (janiform#126; ADR-0020 D84, D85). It reads
    /// the person's sessions with [`SessionStore::sessions_of`], one
    /// consistent read, and revokes each digest it answered. Every instance
    /// refuses each of them from its next request, since each request loads
    /// its session from the store. It needs no authorization server: it
    /// calls the session store only, and touches no grant or token;
    /// [`Janiform::revoke_subject`] revokes those, as a separate call with
    /// no shared transaction.
    ///
    /// This instance holds no copy of any session (ADR-0020 D85, point 2):
    /// the principal layer and the logout route load each session from the
    /// store, so there is nothing in process to update.
    ///
    /// Under [`AuditMode::Required`] the act is recorded whichever way it
    /// went (D85, point 3): one `EndSessions` record per call, naming the
    /// act `end_sessions`, `actor` as the host asserted it (D86), and the
    /// person as `subject` and `issuer`. On success it is written after
    /// the revokes, outcome `Ok`, and a failed write never undoes them. On
    /// a store failure it is outcome `Error`, reason `session_store`. Not
    /// an HTTP route, so no `OnAuditFailure` is asked. Calling
    /// [`SessionStore::revoke`] on the store directly ends a session too,
    /// but writes no record (D84).
    ///
    /// A repeat never undoes the first call, and changes nothing for the
    /// sessions the first ended: the store no longer answers them, and
    /// revoking a revoked digest changes nothing. But it is relative to
    /// now, not a named-state act (D85, point 4): a repeat also ends every
    /// session the person signed in with since the first call. It ends
    /// every session of this person as of when it runs. A sign-in that
    /// lands after the lookup keeps its session; to keep a person out,
    /// remove them at the upstream provider first.
    ///
    /// # Errors
    ///
    /// [`EndSessionsError::Store`] when the session store fails, at the
    /// lookup or at a revoke, carrying how many sessions were ended before
    /// it; calling again ends what is left.
    /// [`EndSessionsError::AuditUnacknowledged`] when every session was
    /// ended and the record was not acknowledged, carrying how many: that
    /// is no reason to call again.
    pub async fn end_sessions(
        &self,
        actor: &Actor,
        issuer: &IssuerId,
        subject: &SubjectId,
    ) -> Result<SessionsEnded, EndSessionsError> {
        const ACT: &str = "end_sessions";
        let mut ended = 0;
        let failed = match self.sessions.sessions_of(issuer, subject).await {
            Ok(digests) => {
                let mut failed = None;
                for digest in digests {
                    if let Err(err) = self.sessions.revoke(digest).await {
                        failed = Some(err);
                        break;
                    }
                    ended += 1;
                }
                failed
            }
            Err(err) => Some(err),
        };
        let outcome = if let Some(source) = failed {
            tracing::error!(
                target: "janiform::audit",
                point = "end_sessions",
                outcome = "error",
                reason = "session_store",
                subject = subject.as_str(),
                issuer = issuer.as_str(),
                ended,
                act = ACT,
                actor_subject = actor.subject(),
                actor_issuer = actor.issuer(),
                actor_host = actor.host(),
                actor_evidence = ActorEvidence::Asserted.as_str(),
            );
            Err(source)
        } else {
            tracing::info!(
                target: "janiform::audit",
                point = "end_sessions",
                outcome = "ok",
                subject = subject.as_str(),
                issuer = issuer.as_str(),
                ended,
                act = ACT,
                actor_subject = actor.subject(),
                actor_issuer = actor.issuer(),
                actor_host = actor.host(),
                actor_evidence = ActorEvidence::Asserted.as_str(),
            );
            Ok(())
        };
        // Revoke, then write: the record follows the revokes and a failed
        // write never undoes them.
        let audit = match &self.audit {
            AuditMode::Required { sink, .. } => {
                let (rec_outcome, reason) = if outcome.is_ok() {
                    (AuditOutcome::Ok, None)
                } else {
                    (AuditOutcome::Error, Some("session_store"))
                };
                let mut rec = AuditRecord::asserted_act(
                    AuditPoint::EndSessions,
                    rec_outcome,
                    self.clock.now(),
                    ACT,
                    actor,
                );
                rec.reason = reason;
                rec.subject = Some(subject.clone());
                rec.issuer = Some(issuer.clone());
                audit::write_act(&**sink, rec).await
            }
            AuditMode::DiagnosticOnly => Ok(()),
        };
        match (outcome, audit) {
            (Err(source), _) => Err(EndSessionsError::Store { ended, source }),
            (Ok(()), Err(source)) => Err(EndSessionsError::AuditUnacknowledged { ended, source }),
            (Ok(()), Ok(())) => Ok(SessionsEnded { ended }),
        }
    }

    /// The driver of this handle's revocation list (#71, Decision 1),
    /// for the host to spawn on its tokio runtime:
    ///
    /// ```no_run
    /// # async fn host(jf: janiform::Janiform) -> Result<(), janiform::RevocationsError> {
    /// let refresher = jf.revocation_refresher()?;
    /// let task = tokio::spawn(refresher.run());
    /// // …and at shutdown: abort, then await, so the refresher is dropped.
    /// task.abort();
    /// let _ = task.await;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// Janiform owns its timing and the host its runtime and shutdown:
    /// [`RevocationRefresher::run`] polls the grant store's revocations
    /// at once, then every [`RevocationRefresher::interval`], a third of
    /// [`AuthorizationServerConfig::revocation_max_age`], and never
    /// returns. It is the one way the list is refreshed: a revocation
    /// made on another instance reaches this one only through it. See
    /// [`RevocationRefresher`] for a handle whose refresher is not
    /// running.
    ///
    /// # Errors
    ///
    /// [`RevocationsError::NotConfigured`] without
    /// [`Janiform::with_authorization_server`];
    /// [`RevocationsError::RefresherTaken`] while a refresher this method
    /// gave is alive. To restart one, the host aborts the task and awaits
    /// its handle before taking another: dropping the `JoinHandle` leaves
    /// the task running, and `abort()` cancels it asynchronously, so a
    /// take right after `abort()` can still be `RefresherTaken`.
    pub fn revocation_refresher(&self) -> Result<RevocationRefresher, RevocationsError> {
        let server = self
            .authorization_server
            .as_ref()
            .ok_or(RevocationsError::NotConfigured)?;
        server
            .revocations
            .refresher(server.grants.clone(), self.clock.clone())
            .ok_or(RevocationsError::RefresherTaken)
    }

    /// Resolves once this handle's revocation list has read the grant
    /// store successfully for the first time, at once if it already has:
    /// a host awaits it at start-up, after spawning the refresher, before
    /// it serves bearer requests.
    ///
    /// ```no_run
    /// # async fn host(jf: janiform::Janiform) -> Result<(), Box<dyn std::error::Error>> {
    /// use std::time::Duration;
    /// tokio::spawn(jf.revocation_refresher()?.run());
    /// // Bounded, since it never resolves while no poll succeeds.
    /// tokio::time::timeout(Duration::from_secs(30), jf.revocations_ready()).await??;
    /// // …now serve.
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// A failed poll does not make the list ready. This never resolves
    /// while no poll has succeeded: with no refresher running, when every
    /// poll fails, or when the task running the refresher ends before its
    /// first success, aborted or panicked (under a runtime without its
    /// timer, it panics at its first tick), so a host bounds the wait, as
    /// above. It proves the first read only: once resolved it stays so,
    /// and it does not see a refresher that stops later, or polls that
    /// fail from then on. Until it resolves, the
    /// handle answers 503 to every bearer token whose signature and
    /// claims verify, and that its revocation list does not hold, with
    /// either [`StaleRevocations`].
    ///
    /// # Errors
    ///
    /// [`RevocationsError::NotConfigured`] without
    /// [`Janiform::with_authorization_server`], at once.
    pub async fn revocations_ready(&self) -> Result<(), RevocationsError> {
        let server = self
            .authorization_server
            .as_ref()
            .ok_or(RevocationsError::NotConfigured)?;
        server.revocations.ready().await;
        Ok(())
    }

    /// The layer that attaches a [`VerifiedPrincipal`] to requests carrying
    /// a valid session cookie, and nothing otherwise. It never rejects.
    pub fn layer(&self) -> PrincipalLayer {
        PrincipalLayer::new(
            self.sessions.clone(),
            IssuerId::new(self.config.provider.issuer_url.clone()),
            self.clock.clone(),
        )
    }

    /// Discovers the provider and builds a resource server for `resource`:
    /// its principal layer in bearer mode, and its protected resource
    /// metadata (RFC 9728). See ADR-0010 and ADR-0011.
    ///
    /// The layer attaches a [`VerifiedPrincipal`] to a request whose
    /// `Authorization: Bearer` header carries a valid access token for the
    /// resource, and nothing otherwise; it never rejects. A token is
    /// accepted when its header names an asymmetric algorithm, ML-DSA-65 and
    /// ML-DSA-87 included (RFC 9964), and `typ` `at+jwt` (RFC 9068),
    /// its signature verifies against the provider's published keys
    /// (refetched on an unknown key id, as at the callback, ADR-0008), its
    /// `iss` is [`ProviderConfig::issuer_url`], its `aud` contains the
    /// resource URI verbatim, the host clock is before `exp` and not before
    /// `nbf`, it names a `sub`, and, when the resource requires a scope,
    /// its `scope` grants it. The principal is that `sub` and the
    /// configured issuer, with no session. The token is never passed on,
    /// and the session cookie and the query string are never read. For a
    /// path that browsers call too, [`ResourceServer::layer_or_session`]
    /// gives a layer that also takes a session.
    ///
    /// The provider's keys are fetched here, again for a token whose key id
    /// they lack, and again by the first request once they are
    /// [`ProviderConfig::jwks_refresh_age`] old (5 minutes by default), so a
    /// key the provider withdraws stops being accepted with no restart. Once
    /// they are [`ProviderConfig::jwks_deadline`] old (15 minutes by
    /// default), every token is refused until a fetch succeeds (D28). A
    /// failed fetch never makes them younger. While one request fetches,
    /// others whose key is known don't wait for it before the deadline: they
    /// are judged by the keys as they are. Past the deadline they wait, and
    /// do not repeat it. A request starts at most two fetches, a refresh and
    /// one for an unknown key id, each at most
    /// [`ProviderConfig::request_timeout`] long, and may also wait for ones
    /// that other requests started. A fetch runs in a tokio task and goes on
    /// if its request is dropped. Each resource server has its own keys:
    /// calling this again does not refresh one already built.
    ///
    /// These waits come before a token's signature is checked, so anyone who
    /// can send a well-formed token can be made to wait, and janiform does
    /// not limit how many requests wait at once. A host that needs a limit
    /// sets its own, such as a concurrency limit outside this layer.
    ///
    /// Inside the layer, [`require_principal`] and the [`VerifiedPrincipal`]
    /// extractor refuse a request it did not authenticate with a
    /// `WWW-Authenticate: Bearer` challenge naming
    /// [`ResourceServer::metadata_url`]: 401 when there is no token, with
    /// `error="invalid_token"` when one was refused, and 403 with
    /// `error="insufficient_scope"` when a valid token lacks the required
    /// scope. The metadata names the resource and, as its one
    /// authorization server, the configured issuer.
    ///
    /// With [`Janiform::with_authorization_server`], the resource server
    /// validates janiform's own tokens instead (D22), with no discovery: the
    /// resource must be one the authorization server issues for, and its
    /// required scope a declared one; `iss` must be the authorization
    /// server's issuer; the keys are its key ring, read from the key store
    /// in process; `exp` may be at most the access token lifetime plus 60 s
    /// after the host clock (D28), so a token signed with a compromised key
    /// cannot carry a longer life; a required scope is granted by any scope that implies it
    /// ([`Scopes::satisfies`]); and the principal is the user's, named by
    /// the token's `jf_idp` among the configured upstream issuers, or with
    /// no `jf_idp` the client's, with the authorization server as issuer
    /// (ADR-0017). A token naming another upstream is refused. The ring's
    /// copy is reloaded from half its deadline
    /// ([`AuthorizationServerConfig::with_key_ring_deadline`]) and on an
    /// unknown key id, and past the deadline every token is refused until
    /// a reload succeeds (D28). The metadata names the authorization
    /// server's issuer and the advertised scopes. Tokens from the upstream
    /// provider are not accepted.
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
    /// [`OidcError::InvalidUrl`] when `issuer_url` is not one
    /// [`ProviderConfig::issuer_url`] describes, or the resource URI is not
    /// one [`ProtectedResource::new`] describes; [`OidcError::InvalidScope`]
    /// when the required scope is not one scope token or is
    /// `offline_access`; [`OidcError`] when discovery fails. With an
    /// authorization server: [`OidcError::InvalidUrl`] when the resource is
    /// not one it issues for, and [`OidcError::InvalidScope`] when the
    /// required scope is not declared.
    ///
    /// # Panics
    ///
    /// With an authorization server, on a tokio runtime without its timer
    /// (`enable_time` or `enable_all`): the load of the signing keys has a
    /// time limit. The runtime that serves requests needs the timer too.
    pub async fn resource_server(
        &self,
        resource: &ProtectedResource,
    ) -> Result<ResourceServer, OidcError> {
        let checked = resource::check_resource(resource.resource())?;
        let certificate_binding = resource.requires_certificate_binding();
        if let Some(scope) = resource.scope() {
            resource::check_scope(scope)?;
        }
        let challenges = resource::Challenges::new(&checked.metadata_url, resource.scope());
        let (bearer, document) = match &self.authorization_server {
            // Janiform's own authorization server (D22): its issuer, its key
            // ring in process, no discovery.
            Some(server) => {
                if !server
                    .config
                    .resources()
                    .iter()
                    .any(|r| r == resource.resource())
                {
                    return Err(OidcError::InvalidUrl {
                        field: "resource",
                        reason: "not a resource the authorization server issues for".into(),
                    });
                }
                if let Some(scope) = resource.scope() {
                    if !server.scopes.is_declared(scope) {
                        return Err(OidcError::InvalidScope {
                            reason: "not a scope the declaration names".into(),
                        });
                    }
                }
                // A copy that cannot be loaded now starts past its
                // deadline, and the first request tries again.
                server.own_keys.load_now(&self.clock).await;
                let advertised: Vec<&str> = server.scopes.advertised().collect();
                let document = resource::metadata_document(
                    resource.resource(),
                    server.config.issuer(),
                    &advertised,
                );
                let bearer = bearer::Bearer::own(
                    server.config.issuer(),
                    server.own_keys.clone(),
                    vec![server.upstream.clone()],
                    server.scopes.clone(),
                    server.max_remaining,
                    resource,
                    challenges,
                )
                .with_revocations(server.revocations.clone());
                (bearer, document)
            }
            None => {
                let bearer = bearer::Bearer::discover(
                    &self.config.provider,
                    resource,
                    challenges,
                    &self.clock,
                )
                .await?;
                let document = resource::metadata_document(
                    resource.resource(),
                    &self.config.provider.issuer_url,
                    resource.scope().as_slice(),
                );
                (bearer, document)
            }
        };
        let bearer = Arc::new(bearer);
        Ok(ResourceServer {
            layer: PrincipalLayer::bearer(bearer.clone(), self.clock.clone()),
            bearer,
            certificate_binding,
            sessions: self.sessions.clone(),
            provider: IssuerId::new(self.config.provider.issuer_url.clone()),
            redirect_url: self.config.provider.redirect_url.clone(),
            clock: self.clock.clone(),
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
    /// request carries a session, they receive a [`VerifiedPrincipal`].
    ///
    /// The provider is discovered once per handle, at the first call of
    /// `routes` or the first sign-in the authorization server starts
    /// ([`Janiform::compose`]); every router `routes` returns, and the
    /// authorization server, share that one client and its store of
    /// pending logins. A failed discovery is not kept: the next call tries
    /// again.
    ///
    /// # Errors
    ///
    /// [`OidcError`] when the configured URLs are invalid, discovery fails,
    /// or the provider cannot do PKCE with S256.
    pub async fn routes(&self) -> Result<axum::Router, OidcError> {
        Ok(self.shared_oidc().get().await?.router())
    }
}

/// Whether reserving `prefix`, a path not ending in `/`, reserves `path`
/// too: `path` is `prefix`, or lies below it on a segment boundary, so
/// `/auth` reserves `/auth` and `/auth/callback`, and not `/authx/callback`.
fn reserves(prefix: &str, path: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}
