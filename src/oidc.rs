//! The OpenID Connect authorization code flow with PKCE: login, callback and
//! logout routes.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwap;

use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use base64::Engine as _;
use http::{header, HeaderMap, HeaderValue, StatusCode};
use openidconnect::core::{
    CoreAuthDisplay, CoreAuthenticationFlow, CoreClaimName, CoreClaimType, CoreClient,
    CoreClientAuthMethod, CoreErrorResponseType, CoreGrantType, CoreJsonWebKey,
    CoreJweContentEncryptionAlgorithm, CoreJweKeyManagementAlgorithm, CoreJwsSigningAlgorithm,
    CoreResponseMode, CoreResponseType, CoreSubjectIdentifierType,
};
use openidconnect::{
    AdditionalProviderMetadata, AsyncHttpClient, AuthorizationCode, ClaimsVerificationError,
    ClientId, ClientSecret, CsrfToken, EndpointMaybeSet, EndpointNotSet, EndpointSet,
    ErrorResponse, IssuerUrl, Nonce, PkceCodeChallenge, PkceCodeVerifier, ProviderMetadata,
    RedirectUrl, RequestTokenError, SignatureVerificationError, TokenResponse,
};
use serde::{Deserialize, Serialize};

use crate::audit::{AuditMode, AuditOutcome, AuditPoint, AuditRecord, OnFail};
use crate::clock::Clock;
use crate::config::ProviderConfig;
use crate::cookie::single_cookie;
use crate::jwks::Keys;
use crate::layer::{session_cookie, SESSION_COOKIE};
use crate::pending::{
    PendingBind, PendingKey, PendingKind, PendingLogin, PendingPrincipal, PendingPut, PendingRow,
    PendingSecret, PendingStore, PendingTake,
};
use crate::principal::{IssuerId, Principal, SessionId, SubjectId};
use crate::resource::is_loopback;
use crate::session::{SessionDigest, SessionRecord, SessionStore};

/// The cookie that binds a login attempt to the browser that started it.
/// Host-bound by its `__Host-` prefix, like [`SESSION_COOKIE`]: a sibling
/// domain cannot plant a login state for the victim to complete.
pub const LOGIN_COOKIE: &str = "__Host-janiform_login";

/// How long a started login may take to come back through the callback.
pub const LOGIN_TTL: Duration = Duration::from_secs(600);

/// The memory store's default cap on live pending logins, counted across
/// every handle that shares the store (ADR-0024 Q1).
pub const MAX_PENDING_LOGINS: usize = 10_000;

/// The ID token signature algorithms janiform accepts, whatever the provider
/// advertises: asymmetric ones only. An HMAC token is keyed with the client
/// secret, so anyone holding that secret could mint one; it does not prove
/// that the provider issued it.
pub(crate) const ASYMMETRIC_ALGS: [CoreJwsSigningAlgorithm; 10] = [
    CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
    CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha384,
    CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha512,
    CoreJwsSigningAlgorithm::RsaSsaPssSha256,
    CoreJwsSigningAlgorithm::RsaSsaPssSha384,
    CoreJwsSigningAlgorithm::RsaSsaPssSha512,
    CoreJwsSigningAlgorithm::EcdsaP256Sha256,
    CoreJwsSigningAlgorithm::EcdsaP384Sha384,
    CoreJwsSigningAlgorithm::EcdsaP521Sha512,
    CoreJwsSigningAlgorithm::EdDsa,
];

/// Where the browser goes after logout, and after a login that no
/// authorization started (a login `/authorize` started continues to the
/// consent route, D17; ADR-0005 as amended).
const AFTER_AUTH: &str = "/";

/// The issuers of the authorization servers a handle composed, in the
/// order of their last composition, so the callback knows the consent
/// route of each (D17). Read at each callback, so a handle discovered
/// before its authorization server was given still knows it.
#[derive(Default)]
pub(crate) struct ConsentRoutes(ArcSwap<Vec<String>>);

impl ConsentRoutes {
    /// Records that the handle composed the authorization server whose
    /// issuer is `issuer`, as its latest.
    pub(crate) fn composed(&self, issuer: &str) {
        self.0.rcu(|issuers| {
            let mut issuers = Vec::clone(issuers);
            issuers.retain(|i| i != issuer);
            issuers.push(issuer.to_string());
            issuers
        });
    }

    /// The consent route of the authorization server the handle composed
    /// last; `None` before it composes one.
    fn latest(&self) -> Option<String> {
        self.0
            .load()
            .last()
            .map(|issuer| format!("{issuer}/consent"))
    }

    /// The consent route of the authorization server whose issuer is
    /// `issuer`, if the handle composed it; never a route it did not.
    fn of(&self, issuer: &str) -> Option<String> {
        self.0
            .load()
            .iter()
            .any(|i| i == issuer)
            .then(|| format!("{issuer}/consent"))
    }
}

/// The routes could not be built: the provider configuration or the provider
/// itself is unusable.
#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    /// `issuer_url` or `redirect_url` is not a valid URL, `issuer_url` is
    /// `http` with a host that is not loopback, or a resource URI is not
    /// one a resource server can be named by (ADR-0010, ADR-0011).
    #[error("invalid {field}: {reason}")]
    InvalidUrl {
        /// Which [`ProviderConfig`] field.
        field: &'static str,
        /// Why it was rejected.
        reason: String,
    },
    /// The HTTP client could not be built.
    #[error("HTTP client: {0}")]
    HttpClient(String),
    /// Provider discovery failed (unreachable, malformed, or the issuer it
    /// names is not `issuer_url`).
    #[error("provider discovery failed: {0}")]
    Discovery(String),
    /// The provider's discovery document has no token endpoint.
    #[error("the provider has no token endpoint")]
    NoTokenEndpoint,
    /// The provider lists its PKCE methods and S256 is not among them.
    /// Janiform will not fall back to `plain` (ADR-0002).
    #[error("the provider does not support PKCE S256")]
    PkceS256Unsupported,
    /// The scope a resource server requires is not a single scope token,
    /// or is `offline_access` (ADR-0011).
    #[error("invalid scope: {reason}")]
    InvalidScope {
        /// Why it was rejected.
        reason: String,
    },
    /// The resource accepts only tokens bound to a client certificate
    /// ([`ProtectedResource::require_certificate_binding`](crate::ProtectedResource::require_certificate_binding)),
    /// so it has no layer that also takes a session cookie, which is bound
    /// to none
    /// ([`ResourceServer::layer_or_session`](crate::ResourceServer::layer_or_session)).
    #[error("the resource requires certificate-bound tokens, and a session cookie is not bound")]
    CertificateBindingRequired,
}

/// The one discovery field janiform reads beyond OpenID Connect Discovery
/// itself (RFC 8414, section 2).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct PkceMethods {
    code_challenge_methods_supported: Option<Vec<String>>,
}

impl AdditionalProviderMetadata for PkceMethods {}

pub(crate) type Metadata = ProviderMetadata<
    PkceMethods,
    CoreAuthDisplay,
    CoreClientAuthMethod,
    CoreClaimName,
    CoreClaimType,
    CoreGrantType,
    CoreJweContentEncryptionAlgorithm,
    CoreJweKeyManagementAlgorithm,
    CoreJsonWebKey,
    CoreResponseMode,
    CoreResponseType,
    CoreSubjectIdentifierType,
>;

type Client = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

/// Whether a provider that advertises `methods` can be used. Providers that
/// do not advertise their PKCE methods are assumed to support S256. That is
/// not a guarantee: a provider that does not implement PKCE may ignore the
/// verifier, and the login then succeeds without PKCE protection, so the
/// host has to establish separately that such a provider enforces S256
/// (ADR-0002).
pub(crate) fn supports_s256(methods: Option<&[String]>) -> bool {
    methods.is_none_or(|m| m.iter().any(|x| x == "S256"))
}

/// What the provider's discovery document says of the `auth_time` claim,
/// which a host freshness requirement needs in every ID token (D18a,
/// D52).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthTimeClaim {
    /// `claims_supported` lists `auth_time`.
    Listed,
    /// `claims_supported` is present and does not list it.
    Unlisted,
    /// The document has no `claims_supported`.
    NoList,
}

impl AuthTimeClaim {
    fn of(claims: Option<&Vec<CoreClaimName>>) -> Self {
        match claims {
            None => AuthTimeClaim::NoList,
            Some(c) if c.iter().any(|n| n.as_str() == "auth_time") => AuthTimeClaim::Listed,
            Some(_) => AuthTimeClaim::Unlisted,
        }
    }
}

/// Logs, once a provider is discovered, what its discovery document says
/// of `auth_time` when the host requires freshness (D52). Discovery never
/// fails for it: OpenID Connect Discovery 1.0, section 3, says the list
/// "might not be an exhaustive list", so a provider may send `auth_time`
/// without listing it, and every sign-in still refuses a missing or stale
/// one (D18a). A list without it is a warning; no list is an `info` line;
/// with no requirement, nothing is logged.
pub(crate) fn log_auth_time_claim(max_auth_age: Option<Duration>, claim: AuthTimeClaim) {
    let Some(max) = max_auth_age else {
        return;
    };
    match claim {
        AuthTimeClaim::Listed => {}
        AuthTimeClaim::Unlisted => tracing::warn!(
            max_auth_age_secs = max.as_secs(),
            "the provider's claims_supported does not list auth_time: with a maximum authentication age every sign-in needs a signed auth_time, so compatibility is unconfirmed, and sign-ins without one are refused as stale (D52)"
        ),
        AuthTimeClaim::NoList => tracing::info!(
            max_auth_age_secs = max.as_secs(),
            "the provider's discovery document has no claims_supported: whether its ID tokens carry auth_time, which a maximum authentication age needs, is unconfirmed (D52)"
        ),
    }
}

/// The configured issuer as an [`IssuerUrl`]: an `https` URL, or an `http`
/// one whose host is loopback, as a resource URI may be (OpenID Connect
/// Discovery 1.0, section 7.1). Over plain `http` anyone on the path could
/// answer discovery with keys of their own.
pub(crate) fn issuer_url(provider: &ProviderConfig) -> Result<IssuerUrl, OidcError> {
    let invalid = |reason: String| OidcError::InvalidUrl {
        field: "issuer_url",
        reason,
    };
    let issuer = IssuerUrl::new(provider.issuer_url.clone()).map_err(|e| invalid(e.to_string()))?;
    let url = issuer.url();
    match url.scheme() {
        "https" => Ok(issuer),
        "http" if url.host().is_some_and(|h| is_loopback(&h)) => Ok(issuer),
        _ => Err(invalid(
            "an issuer uses https, or http only with a loopback host \
             (localhost, 127.0.0.0/8 or [::1])"
                .into(),
        )),
    }
}

/// The HTTP client every request to the provider goes through: discovery,
/// the token exchange and key set fetches. With an `https` issuer it sends
/// nothing over plain `http`, whatever endpoints the discovery document
/// names; only a loopback `http` issuer's may be `http`.
pub(crate) fn provider_client(
    provider: &ProviderConfig,
    issuer: &IssuerUrl,
) -> Result<reqwest::Client, OidcError> {
    // Redirects are never followed: a token endpoint that redirects could
    // otherwise send the authorization code somewhere else.
    let builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(provider.connect_timeout)
        .timeout(provider.request_timeout);
    crate::tls::configure(
        builder,
        provider.tls_policy,
        issuer.url().scheme() == "https",
    )
    .map_err(OidcError::HttpClient)?
    .build()
    .map_err(|e| OidcError::HttpClient(e.to_string()))
}

/// Reads the provider's discovery document and its key set. The issuer it
/// names must be `issuer_url`.
pub(crate) async fn discover<'c, C: AsyncHttpClient<'c>>(
    issuer_url: IssuerUrl,
    http: &'c C,
) -> Result<Metadata, OidcError> {
    Metadata::discover_async(issuer_url, http)
        .await
        .map_err(|e| OidcError::Discovery(error_chain(&e)))
}

/// The one [`Oidc`] of a handle, discovered at its first use and shared by
/// [`crate::Janiform::routes`] and the authorization server's routes
/// (design page: "the handle has to build one `Oidc`"), so the callback
/// that completes a login started by `/authorize` uses the same pending
/// store. Any login, plain or started by `/authorize`, may finish on any
/// handle sharing the store (ADR-0024).
#[derive(Clone)]
pub(crate) struct SharedOidc {
    cell: Arc<tokio::sync::OnceCell<Arc<Oidc>>>,
    provider: ProviderConfig,
    sessions: Arc<dyn SessionStore>,
    clock: Arc<dyn Clock>,
    session_ttl: Duration,
    audit: AuditMode,
    pending: Arc<dyn PendingStore>,
    /// The consent routes of the authorization servers the handle
    /// composed (D17).
    consent_routes: Arc<ConsentRoutes>,
    /// The authorization server's freshness requirement, if any, for the
    /// log line on `auth_time` at discovery (D52).
    max_auth_age: Option<Duration>,
}

impl SharedOidc {
    /// What [`SharedOidc::get`] discovers with, held in `cell`; every
    /// `SharedOidc` built over one cell answers with one `Oidc`.
    pub(crate) fn new(handle: &crate::Janiform) -> Self {
        Self {
            cell: handle.oidc.clone(),
            provider: handle.config.provider.clone(),
            sessions: handle.sessions.clone(),
            clock: handle.clock.clone(),
            session_ttl: handle.config.session_ttl,
            audit: handle.audit.clone(),
            pending: handle.pending_store(),
            consent_routes: handle.consent_routes.clone(),
            max_auth_age: handle
                .authorization_server
                .as_ref()
                .and_then(|a| a.config.max_auth_age()),
        }
    }

    /// The handle's `Oidc`, discovered now if no call has yet. A failed
    /// discovery is not kept: the next call tries again. A discovery that
    /// succeeds logs what the provider says of `auth_time` when the
    /// authorization server requires freshness (D52), once.
    pub(crate) async fn get(&self) -> Result<Arc<Oidc>, OidcError> {
        self.cell
            .get_or_try_init(|| async {
                let oidc = Oidc::discover(
                    &self.provider,
                    self.sessions.clone(),
                    self.clock.clone(),
                    self.session_ttl,
                    self.audit.clone(),
                    self.pending.clone(),
                    self.consent_routes.clone(),
                )
                .await?;
                log_auth_time_claim(self.max_auth_age, oidc.auth_time_claim);
                Ok(oidc)
            })
            .await
            .cloned()
    }
}

pub(crate) struct Oidc {
    /// Builds authorization URLs and redeems codes. ID tokens are verified
    /// against `keys`, not against the key set this client was built with.
    client: Client,
    keys: Keys,
    http: reqwest::Client,
    issuer: IssuerId,
    /// The app's own origin, from the redirect URL. State-changing requests
    /// that announce a different origin are refused.
    app_origin: String,
    sessions: Arc<dyn SessionStore>,
    clock: Arc<dyn Clock>,
    session_ttl: Duration,
    audit: AuditMode,
    pending: Arc<dyn PendingStore>,
    /// The consent routes of the handle's composed authorization servers,
    /// where a login `/authorize` started continues (D17); none until the
    /// handle composes one.
    consent_routes: Arc<ConsentRoutes>,
    /// What discovery's `claims_supported` said of `auth_time` (D52).
    auth_time_claim: AuthTimeClaim,
}

impl Oidc {
    pub(crate) async fn discover(
        provider: &ProviderConfig,
        sessions: Arc<dyn SessionStore>,
        clock: Arc<dyn Clock>,
        session_ttl: Duration,
        audit: AuditMode,
        pending: Arc<dyn PendingStore>,
        consent_routes: Arc<ConsentRoutes>,
    ) -> Result<Arc<Self>, OidcError> {
        let issuer_url = issuer_url(provider)?;
        let redirect_url = redirect_url(&provider.redirect_url)?;
        let http = provider_client(provider, &issuer_url)?;
        let loaded_at = clock.monotonic();
        let metadata = discover(issuer_url, &http).await?;
        if metadata.token_endpoint().is_none() {
            return Err(OidcError::NoTokenEndpoint);
        }
        let methods = metadata
            .additional_metadata()
            .code_challenge_methods_supported
            .as_deref();
        if !supports_s256(methods) {
            return Err(OidcError::PkceS256Unsupported);
        }
        let app_origin = app_origin(&redirect_url);
        let auth_time_claim = AuthTimeClaim::of(metadata.claims_supported());
        let keys = Keys::new(
            metadata.jwks_uri().clone(),
            metadata.jwks().clone(),
            loaded_at,
            provider.jwks_refetch_interval,
            ClientId::new(provider.client_id.clone()),
            metadata.issuer().clone(),
        );
        let client = CoreClient::from_provider_metadata(
            metadata,
            ClientId::new(provider.client_id.clone()),
            provider.secret.clone().map(ClientSecret::new),
        )
        .set_redirect_uri(redirect_url);
        Ok(Arc::new(Self {
            client,
            keys,
            http,
            issuer: IssuerId::new(provider.issuer_url.clone()),
            app_origin,
            sessions,
            clock,
            session_ttl,
            audit,
            pending,
            consent_routes,
            auth_time_claim,
        }))
    }

    pub(crate) fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/login", get(login))
            .route("/callback", get(callback))
            .route("/logout", post(logout))
            .with_state(self)
    }

    /// Audits one outcome at `point`: the `tracing` event, and with
    /// [`AuditMode::Required`] a record written to the host's sink. When the
    /// write fails, the host's [`crate::OnAuditFailure`] decides.
    async fn audit(&self, point: AuditPoint, outcome: Outcome, who: Option<&Principal>) -> OnFail {
        trace(point, outcome, who);
        self.write(point, outcome, who).await
    }

    /// Writes the record for one outcome at `point` when audit is required.
    /// Without required audit, and once the sink acknowledges, the request
    /// proceeds.
    async fn write(&self, point: AuditPoint, outcome: Outcome, who: Option<&Principal>) -> OnFail {
        let AuditMode::Required { sink, on_fail } = &self.audit else {
            return OnFail::Proceed;
        };
        let (kind, reason) = match outcome {
            Outcome::Ok => (AuditOutcome::Ok, None),
            Outcome::Rejected(r) => (AuditOutcome::Rejected, Some(r)),
            Outcome::Error(r) => (AuditOutcome::Error, Some(r)),
        };
        let rec = AuditRecord {
            point,
            outcome: kind,
            reason,
            subject: who.map(|p| p.subject.clone()),
            issuer: who.map(|p| p.issuer.clone()),
            at: self.clock.now(),
            decision: None,
            action: None,
            resource: None,
            client_id: None,
            grant_type: None,
            scope: None,
            audience: None,
            act: None,
            actor: None,
            actor_evidence: None,
            export: None,
        };
        match sink.write(rec).await {
            Ok(()) => OnFail::Proceed,
            Err(err) => {
                tracing::warn!(operation = "write", point = ?point, "audit write failed");
                on_fail.decide(point, &err)
            }
        }
    }
}

/// `err` and its sources, joined with `: `, for an error whose text
/// janiform can vouch for (a provider's metadata or keys, a transport's).
/// Never for a token answer, which carries a person's claims
/// ([`exchange_error`], [`id_token_error`]), nor for a host
/// backend's error ([`crate::StoreError`], [`crate::GrantStoreError`],
/// [`crate::KeyStoreError`], [`crate::PolicyStoreError`],
/// [`crate::AuditError`]): its text is the host's and may carry secrets, so
/// a failed call is logged as a static message naming the operation.
pub(crate) fn error_chain(err: &dyn std::error::Error) -> String {
    let mut out = err.to_string();
    let mut src = err.source();
    while let Some(e) = src {
        out.push_str(": ");
        out.push_str(&e.to_string());
        src = e.source();
    }
    out
}

/// What went wrong in a failed code exchange. A token answer that does not
/// parse is told by the kind of error and its place, never by the parser's
/// own text or path: the text quotes the value it could not read, which can
/// be a claim of the person signing in, and the path can hold a name the
/// provider chose.
fn exchange_error<RE, T>(err: &RequestTokenError<RE, T>) -> String
where
    RE: std::error::Error + 'static,
    T: ErrorResponse + 'static,
{
    match err {
        RequestTokenError::Parse(parse, _) => {
            let at = parse.inner();
            format!(
                "the provider's token answer does not parse: {:?} error, line {} column {}",
                at.classify(),
                at.line(),
                at.column(),
            )
        }
        RequestTokenError::ServerResponse(_) => "the provider answered with an error".into(),
        // Its text quotes the answer's `Content-Type`.
        RequestTokenError::Other(_) => "the provider's token answer is empty or not JSON".into(),
        RequestTokenError::Request(_) => error_chain(err),
    }
}

/// Which check an ID token failed, never the error's own text: that quotes
/// the token's issuer, audience or header, which nobody has vouched for
/// before its signature is checked.
fn id_token_error(err: &ClaimsVerificationError) -> &'static str {
    match err {
        ClaimsVerificationError::Expired(_) => "expired",
        ClaimsVerificationError::InvalidIssuer(_) => "issuer",
        ClaimsVerificationError::InvalidAudience(_) => "audience",
        ClaimsVerificationError::InvalidNonce(_) => "nonce",
        ClaimsVerificationError::SignatureVerification(
            SignatureVerificationError::NoMatchingKey,
        ) => "no_key",
        ClaimsVerificationError::SignatureVerification(
            SignatureVerificationError::DisallowedAlg(_),
        ) => "algorithm",
        ClaimsVerificationError::SignatureVerification(_) => "signature",
        ClaimsVerificationError::Unsupported(_) => "unsupported",
        _ => "other",
    }
}

/// A provider's error code, if RFC 6749 section 5.2 defines it, and `other`
/// if not: any other code is text the provider chose, and may name a person.
fn known_code(code: &CoreErrorResponseType) -> &str {
    match code {
        CoreErrorResponseType::Extension(_) => "other",
        known => known.as_ref(),
    }
}

/// 32 bytes from a CSPRNG, base64url without padding.
pub(crate) fn random_token() -> String {
    let bytes: [u8; 32] = rand::random();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// The configured redirect URL, parsed.
pub(crate) fn redirect_url(url: &str) -> Result<RedirectUrl, OidcError> {
    RedirectUrl::new(url.to_string()).map_err(|e| OidcError::InvalidUrl {
        field: "redirect_url",
        reason: e.to_string(),
    })
}

/// The app's own origin, that of its redirect URL, as a browser writes it in
/// `Origin`. A URL with no scheme, host and port to name gives `null`.
pub(crate) fn app_origin(redirect_url: &RedirectUrl) -> String {
    redirect_url.url().origin().ascii_serialization()
}

/// Whether the request says that it comes from another origin than
/// `app_origin`. `null` is another origin. A request with no `Origin` says
/// nothing, and is not foreign.
pub(crate) fn is_foreign_origin(headers: &HeaderMap, app_origin: &str) -> bool {
    headers
        .get(header::ORIGIN)
        .is_some_and(|origin| origin.as_bytes() != app_origin.as_bytes())
}

/// A host-bound cookie (ADR-0005): `__Host-` named by its callers,
/// `Path=/`, `HttpOnly`, `Secure`, `SameSite=Lax`, no `Domain`. `Max-Age`
/// is `max_age` in whole seconds, rounded up, so the browser is never told
/// to drop a cookie early (#233); what the cookie names is refused once it
/// has expired, whatever the browser keeps.
pub(crate) fn cookie(name: &str, value: &str, max_age: Duration) -> HeaderValue {
    let s = format!(
        "{name}={value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={}",
        max_age.as_secs() + u64::from(max_age.subsec_nanos() > 0)
    );
    HeaderValue::from_str(&s).expect("cookie names and values are base64url")
}

fn clear_cookie(name: &str) -> HeaderValue {
    cookie(name, "", Duration::ZERO)
}

fn see_other(location: &str, cookies: &[HeaderValue]) -> Response {
    let mut resp = StatusCode::SEE_OTHER.into_response();
    let h = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(location) {
        h.insert(header::LOCATION, v);
    }
    for c in cookies {
        h.append(header::SET_COOKIE, c.clone());
    }
    resp
}

/// The structured audit event for one audit point. Hosts collect these by
/// installing a `tracing` subscriber that accepts the `janiform::audit`
/// target.
fn trace(point: AuditPoint, outcome: Outcome, who: Option<&Principal>) {
    let point = match point {
        AuditPoint::Login => "login",
        AuditPoint::Callback => "callback",
        AuditPoint::Logout => "logout",
        AuditPoint::Check => "check",
        AuditPoint::Token => "token",
        AuditPoint::Authorize => "authorize",
        AuditPoint::Revoke => "revoke",
        AuditPoint::RotateSigningKey => "rotate_signing_key",
        AuditPoint::EndSessions => "end_sessions",
        AuditPoint::Export => "export",
        AuditPoint::Import => "import",
    };
    let subject = who.map(|p| p.subject.as_str());
    let issuer = who.map(|p| p.issuer.as_str());
    match outcome {
        Outcome::Ok => tracing::info!(
            target: "janiform::audit",
            point,
            outcome = "ok",
            subject,
            issuer,
        ),
        Outcome::Rejected(reason) => tracing::warn!(
            target: "janiform::audit",
            point,
            outcome = "rejected",
            reason,
            subject,
            issuer,
        ),
        Outcome::Error(reason) => tracing::error!(
            target: "janiform::audit",
            point,
            outcome = "error",
            reason,
            subject,
            issuer,
        ),
    }
}

/// Applies the host's decision on a failed audit write to the response
/// janiform would otherwise send. On [`OnFail::Reject`] the host's status
/// replaces janiform's and the `Set-Cookie` headers of `resp` are kept.
/// Only responses that set no new cookie come here, so a rejected request
/// never gains a login or session cookie, while a cookie janiform clears
/// is cleared either way.
fn overrule(decision: OnFail, resp: Response) -> Response {
    let OnFail::Reject(status) = decision else {
        return resp;
    };
    let mut out = status.into_response();
    for c in resp.headers().get_all(header::SET_COOKIE) {
        out.headers_mut().append(header::SET_COOKIE, c.clone());
    }
    out
}

#[derive(Clone, Copy)]
enum Outcome {
    Ok,
    /// The request was refused; the reason is a stable machine-readable tag.
    Rejected(&'static str),
    /// Janiform or a dependency failed.
    Error(&'static str),
}

async fn login(State(oidc): State<Arc<Oidc>>) -> Response {
    oidc.start(None, None).await
}

impl Oidc {
    /// Starts a login: the `/login` route, and `/authorize` for a browser
    /// with no live session, or one whose upstream authentication is older
    /// than the host's freshness requirement (D18a), the one code path for
    /// both (design page). With `max_age`, the provider is asked for an
    /// authentication at most that old (OIDC `max_age`, the host's setting
    /// in whole seconds). With `authorization`, the key of the pending
    /// authorization `/authorize` holds, the pending login carries it, and
    /// the callback binds that authorization and continues to the consent
    /// route instead of `/` (D17).
    ///
    /// The answer is a redirect to the provider with the login cookie, or
    /// 503 when the store is at its cap or the pending write fails, or the
    /// host's status when it rejects the login's audit write: the only
    /// answers that set the cookie are the redirects.
    pub(crate) async fn start(
        &self,
        max_age: Option<Duration>,
        authorization: Option<PendingKey>,
    ) -> Response {
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let mut request = self
            .client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                CsrfToken::new_random,
                Nonce::new_random,
            )
            .set_pkce_challenge(challenge);
        if let Some(age) = max_age {
            request = request.set_max_age(age);
        }
        let (url, state, nonce) = request.url();
        let key = PendingKey::of(PendingKind::Login, state.secret());
        let pending = PendingLogin {
            nonce: PendingSecret::new(nonce.secret().clone()),
            verifier: PendingSecret::new(verifier.secret().clone()),
            authorization,
        };
        let reason = match self
            .pending
            .put(key, PendingRow::Login(pending), LOGIN_TTL)
            .await
        {
            Ok(PendingPut::Created) => None,
            Ok(PendingPut::AtCapacity) => Some("too_many_pending"),
            Ok(PendingPut::Exists) => {
                tracing::warn!("a fresh pending login id is already held");
                Some("pending_store")
            }
            Err(_) => {
                tracing::warn!(
                    operation = "put",
                    "pending store failed holding a pending login"
                );
                Some("pending_store")
            }
        };
        if let Some(reason) = reason {
            let decision = self
                .audit(AuditPoint::Login, Outcome::Error(reason), None)
                .await;
            return overrule(decision, StatusCode::SERVICE_UNAVAILABLE.into_response());
        }
        // The event is traced after the write, so a login the host rejects
        // is traced as rejected, not as started.
        if let OnFail::Reject(status) = self.write(AuditPoint::Login, Outcome::Ok, None).await {
            trace(AuditPoint::Login, Outcome::Rejected("audit_write"), None);
            // A failed removal leaves an orphan to expire. The browser
            // never learns this state; no asynchronous drop is needed.
            if self.pending.remove(key).await.is_err() {
                tracing::warn!("pending login removal failed after audit rejection");
            }
            return status.into_response();
        }
        trace(AuditPoint::Login, Outcome::Ok, None);
        see_other(
            url.as_str(),
            &[cookie(LOGIN_COOKIE, state.secret(), LOGIN_TTL)],
        )
    }
}

#[derive(Deserialize)]
struct CallbackParams {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

/// Refuses a callback before any pending login is taken. The login cookie
/// is kept: it may name a newer login, started in another tab, that can
/// still finish (ADR-0005).
async fn refuse_untaken(oidc: &Oidc, reason: &'static str) -> Response {
    let decision = oidc
        .audit(AuditPoint::Callback, Outcome::Rejected(reason), None)
        .await;
    overrule(decision, StatusCode::BAD_REQUEST.into_response())
}

/// Refuses a callback whose login is spent, and clears its cookie.
async fn reject(oidc: &Oidc, reason: &'static str, status: StatusCode) -> Response {
    let decision = oidc
        .audit(AuditPoint::Callback, Outcome::Rejected(reason), None)
        .await;
    let mut resp = status.into_response();
    resp.headers_mut()
        .append(header::SET_COOKIE, clear_cookie(LOGIN_COOKIE));
    overrule(decision, resp)
}

/// Applies the host's decision on a failed audit write to a callback answer
/// given after the pending login was taken from the table. On
/// [`OnFail::Reject`] the host's status replaces janiform's and the login
/// cookie is cleared, because that login can no longer complete.
fn spent(decision: OnFail, resp: Response) -> Response {
    match decision {
        OnFail::Proceed => resp,
        OnFail::Reject(status) => rejected_callback(status),
    }
}

/// The host's status, with the spent login cookie cleared.
fn rejected_callback(status: StatusCode) -> Response {
    let mut resp = status.into_response();
    resp.headers_mut()
        .append(header::SET_COOKIE, clear_cookie(LOGIN_COOKIE));
    resp
}

async fn callback(
    State(oidc): State<Arc<Oidc>>,
    headers: HeaderMap,
    Query(params): Query<CallbackParams>,
) -> Response {
    let Some(state) = params.state else {
        return refuse_untaken(&oidc, "missing_state").await;
    };
    // The state must come back to the browser that started the login: a
    // callback carrying someone else's state is a login CSRF attempt.
    if single_cookie(&headers, LOGIN_COOKIE) != Some(state.as_str()) {
        return refuse_untaken(&oidc, "state_mismatch").await;
    }
    // Single use: the pending login is consumed by its first callback.
    let key = PendingKey::of(PendingKind::Login, &state);
    let pending = match oidc.pending.take(key).await {
        Ok(PendingTake::Taken(PendingRow::Login(pending))) => pending,
        Ok(PendingTake::Taken(PendingRow::Authorization(_))) => {
            tracing::warn!("callback: the pending store answered an authorization");
            let decision = oidc
                .audit(AuditPoint::Callback, Outcome::Error("pending_store"), None)
                .await;
            return spent(decision, rejected_callback(StatusCode::SERVICE_UNAVAILABLE));
        }
        Ok(PendingTake::Expired) => {
            return reject(&oidc, "login_expired", StatusCode::BAD_REQUEST).await
        }
        Ok(PendingTake::Unknown) => {
            return reject(&oidc, "unknown_state", StatusCode::BAD_REQUEST).await
        }
        Err(_) => {
            tracing::warn!(operation = "take", "callback: pending store failed");
            let decision = oidc
                .audit(AuditPoint::Callback, Outcome::Error("pending_store"), None)
                .await;
            // The take may not have committed: leave the login cookie
            // untouched, even when the host rejects audit, so a retry can
            // still take the row and the pending authorization it names.
            return overrule(decision, StatusCode::SERVICE_UNAVAILABLE.into_response());
        }
    };
    // A login `/authorize` started continues to a consent route (D17),
    // the handle's own, never a URL from the request. A handle with no
    // authorization server composed cannot continue it.
    let continuation = match pending.authorization {
        None => None,
        Some(authorization) => match oidc.consent_routes.latest() {
            Some(latest) => Some((authorization, latest)),
            None => {
                tracing::warn!(
                    "a login /authorize started reached a handle with no authorization server"
                );
                let decision = oidc
                    .audit(AuditPoint::Callback, Outcome::Error("pending_store"), None)
                    .await;
                return spent(decision, rejected_callback(StatusCode::SERVICE_UNAVAILABLE));
            }
        },
    };
    if params.error.is_some() {
        return reject(&oidc, "provider_error", StatusCode::BAD_REQUEST).await;
    }
    let Some(code) = params.code else {
        return reject(&oidc, "missing_code", StatusCode::BAD_REQUEST).await;
    };

    let Ok(request) = oidc.client.exchange_code(AuthorizationCode::new(code)) else {
        let decision = oidc
            .audit(
                AuditPoint::Callback,
                Outcome::Error("no_token_endpoint"),
                None,
            )
            .await;
        return spent(decision, StatusCode::INTERNAL_SERVER_ERROR.into_response());
    };
    let token = match request
        .set_pkce_verifier(PkceCodeVerifier::new(pending.verifier.as_str().to_string()))
        .request_async(&oidc.http)
        .await
    {
        Ok(token) => token,
        Err(RequestTokenError::ServerResponse(err)) => {
            // Not its `error_description`: free text, in which a provider may
            // name the person signing in.
            tracing::debug!(error = %known_code(err.error()), "token endpoint refused the code");
            return reject(&oidc, "code_rejected", StatusCode::BAD_REQUEST).await;
        }
        Err(err) => {
            tracing::warn!(error = %exchange_error(&err), "token exchange failed");
            let decision = oidc
                .audit(AuditPoint::Callback, Outcome::Error("token_exchange"), None)
                .await;
            return spent(decision, StatusCode::BAD_GATEWAY.into_response());
        }
    };
    let Some(id_token) = token.id_token() else {
        return reject(&oidc, "no_id_token", StatusCode::BAD_REQUEST).await;
    };
    let claims = match oidc
        .keys
        .verify(
            id_token,
            &Nonce::new(pending.nonce.as_str().to_string()),
            &oidc.http,
            &oidc.clock,
        )
        .await
    {
        Ok(claims) => claims,
        Err(err) => {
            tracing::debug!(error = id_token_error(&err), "ID token rejected");
            return reject(&oidc, "id_token_invalid", StatusCode::BAD_REQUEST).await;
        }
    };

    let id = SessionId::new(random_token());
    let record = SessionRecord {
        digest: SessionDigest::of(&id),
        subject: SubjectId::new(claims.subject().as_str()),
        issuer: oidc.issuer.clone(),
        expires_at: oidc.clock.now() + oidc.session_ttl,
        // The verified ID token's signed `auth_time` (D18a), whole seconds
        // after the epoch; one before it is not a time janiform can hold,
        // and is recorded as none, which no freshness check accepts.
        auth_time: claims
            .auth_time()
            .and_then(|t| u64::try_from(t.timestamp()).ok())
            .map(|secs| SystemTime::UNIX_EPOCH + Duration::from_secs(secs)),
    };
    let principal = record.principal(&id);
    // The record is written before the session exists, so a rejected write
    // leaves no session behind.
    if let OnFail::Reject(status) = oidc
        .write(AuditPoint::Callback, Outcome::Ok, Some(&principal))
        .await
    {
        trace(
            AuditPoint::Callback,
            Outcome::Rejected("audit_write"),
            Some(&principal),
        );
        return rejected_callback(status);
    }
    // A login `/authorize` started binds its pending authorization to the
    // person who signed in, or finds it discarded if it was started under
    // another (D18a), before any session exists: a failed bind signs nobody
    // in (ADR-0024 Q3), since the consent page would otherwise bind an
    // unbound one to whatever session the browser then holds (D44). The
    // key came from the pending login janiform holds, never from the
    // request. A bound one continues to the consent route of the
    // composition that holds it (D3), if this handle composed it; any
    // other answer, to the handle's latest, whose page refuses it.
    let mut consent_route = None;
    if let Some((authorization, _)) = &continuation {
        match oidc
            .pending
            .bind(*authorization, PendingPrincipal::from(&principal))
            .await
        {
            Ok(PendingBind::Bound(p)) => {
                consent_route = oidc.consent_routes.of(&p.server_issuer);
            }
            Ok(PendingBind::Discarded) => tracing::debug!(
                "reauthentication signed in another person: pending authorization discarded"
            ),
            // Dead or taken meanwhile: the consent page refuses it.
            Ok(PendingBind::Gone) => {}
            Err(_) => {
                tracing::warn!(operation = "bind", "pending store bind failed");
                let decision = oidc
                    .audit(
                        AuditPoint::Callback,
                        Outcome::Error("pending_store"),
                        Some(&principal),
                    )
                    .await;
                return spent(decision, rejected_callback(StatusCode::SERVICE_UNAVAILABLE));
            }
        }
    }
    if oidc.sessions.save(record, oidc.clock.now()).await.is_err() {
        tracing::warn!(operation = "save", "session store save failed");
        let decision = oidc
            .audit(
                AuditPoint::Callback,
                Outcome::Error("session_store"),
                Some(&principal),
            )
            .await;
        return spent(decision, StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }
    trace(AuditPoint::Callback, Outcome::Ok, Some(&principal));
    // A login started by `/authorize` continues to the consent route
    // (D17).
    let to = match (&consent_route, &continuation) {
        (Some(route), _) => route.as_str(),
        (None, Some((_, latest))) => latest.as_str(),
        (None, None) => AFTER_AUTH,
    };
    see_other(
        to,
        &[
            cookie(SESSION_COOKIE, id.as_str(), oidc.session_ttl),
            clear_cookie(LOGIN_COOKIE),
        ],
    )
}

async fn logout(State(oidc): State<Arc<Oidc>>, headers: HeaderMap) -> Response {
    // A browser names the page that sent a POST in `Origin`. A logout posted
    // from another origin (a sibling domain is same-site, so its POST still
    // carries the session cookie) is a forgery, and nothing changes.
    if is_foreign_origin(&headers, &oidc.app_origin) {
        let decision = oidc
            .audit(AuditPoint::Logout, Outcome::Rejected("cross_origin"), None)
            .await;
        return overrule(decision, StatusCode::FORBIDDEN.into_response());
    }
    // Without a session cookie there is nothing to end. Do not clear
    // cookies either: a forged cross-site POST arrives without the
    // SameSite=Lax session cookie, yet the browser would still apply a
    // clearing Set-Cookie to the real one.
    let Some(id) = session_cookie(&headers) else {
        let decision = oidc
            .audit(AuditPoint::Logout, Outcome::Rejected("no_session"), None)
            .await;
        return overrule(decision, see_other(AFTER_AUTH, &[]));
    };
    // The store is handed the cookie's digest, never the cookie (ADR-0021
    // D92).
    let digest = SessionDigest::of(&id);
    let who = match oidc.sessions.load(digest).await {
        Ok(rec) => rec.map(|r| r.principal(&id)),
        Err(_) => None,
    };
    if oidc.sessions.revoke(digest).await.is_err() {
        // The session may still be valid server-side, so do not tell the
        // browser it is signed out.
        tracing::warn!(operation = "revoke", "session store revoke failed");
        let decision = oidc
            .audit(
                AuditPoint::Logout,
                Outcome::Error("session_store"),
                who.as_ref(),
            )
            .await;
        return overrule(decision, StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }
    // The session is already revoked while the write runs: a slow or failing
    // sink cannot keep it alive.
    let decision = oidc
        .audit(AuditPoint::Logout, Outcome::Ok, who.as_ref())
        .await;
    overrule(
        decision,
        see_other(AFTER_AUTH, &[clear_cookie(SESSION_COOKIE)]),
    )
}

/// The Dex harness the integration tests use, shared with the unit tests.
#[cfg(test)]
#[path = "../tests/common/dex.rs"]
mod test_dex;

/// The controlled provider the integration tests use, shared with the unit
/// tests.
#[cfg(test)]
#[path = "../tests/common/fake_idp.rs"]
pub(crate) mod test_fake_idp;

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use axum::body::Body;
    use http::{header, Request, StatusCode};
    use tower::ServiceExt;

    use super::{
        issuer_url, provider_client, supports_s256, ConsentRoutes, Oidc, OidcError, LOGIN_COOKIE,
    };
    use crate::{AuditMode, MemorySessionStore, ProviderConfig, SystemClock};

    use super::test_dex as dex;
    use super::test_fake_idp;

    #[test]
    fn s256_is_required_only_when_methods_are_listed() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert!(supports_s256(None));
        assert!(supports_s256(Some(&s(&["S256"]))));
        assert!(supports_s256(Some(&s(&["plain", "S256"]))));
        assert!(!supports_s256(Some(&s(&["plain"]))));
        assert!(!supports_s256(Some(&s(&[]))));
    }

    fn upstream(issuer: &str) -> ProviderConfig {
        ProviderConfig::new(issuer, "app", "https://app.test/auth/callback")
    }

    #[test]
    fn an_http_issuer_is_accepted_only_on_a_loopback_host() {
        for ok in [
            "https://idp.test",
            "https://idp.test/realms/a",
            "http://localhost:5556/dex",
            "http://127.0.0.1:5556/dex",
            "http://[::1]:5556/dex",
        ] {
            assert!(issuer_url(&upstream(ok)).is_ok(), "{ok}");
        }
        for bad in [
            "http://idp.test",
            "http://localhost.idp.test/dex",
            "http://10.0.0.1:5556/dex",
            "ftp://127.0.0.1/dex",
            "not a url",
        ] {
            assert!(
                matches!(
                    issuer_url(&upstream(bad)),
                    Err(OidcError::InvalidUrl {
                        field: "issuer_url",
                        ..
                    })
                ),
                "{bad}"
            );
        }
    }

    /// The endpoints come from the discovery document, so an `https`
    /// issuer's client refuses an `http` one before it connects. A
    /// loopback `http` issuer's client reaches the same listener.
    #[tokio::test]
    async fn the_client_of_an_https_issuer_sends_nothing_over_http() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/token", listener.local_addr().unwrap());
        let client = |issuer: &str| {
            let provider = upstream(issuer);
            provider_client(&provider, &issuer_url(&provider).unwrap()).unwrap()
        };
        let refused = client("https://idp.test").get(&endpoint).send().await;
        assert!(refused.unwrap_err().is_builder());
        let sent = tokio::spawn(client("http://127.0.0.1:5556").get(&endpoint).send());
        let connected = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await;
        assert!(connected.unwrap().is_ok());
        sent.abort();
    }

    /// Runs one login through Dex. When `expect_nonce` is given, the pending
    /// login is made to expect that nonce instead of the one sent to Dex.
    async fn login(dex: &dex::Dex, oidc: &Arc<Oidc>, expect_nonce: Option<&str>) -> StatusCode {
        let router = oidc.clone().router();
        let resp = router
            .clone()
            .oneshot(Request::get("/login").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let authorize = resp.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .to_string();
        let set = resp.headers()[header::SET_COOKIE].to_str().unwrap();
        let state = set
            .strip_prefix(&format!("{LOGIN_COOKIE}="))
            .and_then(|v| v.split(';').next())
            .unwrap()
            .to_string();
        if let Some(nonce) = expect_nonce {
            let key = crate::PendingKey::of(crate::PendingKind::Login, &state);
            let crate::PendingTake::Taken(crate::PendingRow::Login(mut row)) =
                oidc.pending.take(key).await.unwrap()
            else {
                panic!("the started login is held");
            };
            row.nonce = crate::PendingSecret::new(nonce);
            assert_eq!(
                oidc.pending
                    .put(key, crate::PendingRow::Login(row), super::LOGIN_TTL)
                    .await
                    .unwrap(),
                crate::PendingPut::Created
            );
        }
        let callback = dex.sign_in(&authorize, dex::USERS[0]).await;
        let callback = callback.strip_prefix("/auth").unwrap();
        let req = Request::get(callback)
            .header(header::COOKIE, format!("{LOGIN_COOKIE}={state}"))
            .body(Body::empty())
            .unwrap();
        router.oneshot(req).await.unwrap().status()
    }

    #[tokio::test]
    async fn an_id_token_minted_for_another_nonce_is_rejected() {
        let dex = dex::Dex::start().await;
        let provider = ProviderConfig::new(&dex.issuer, dex::CLIENT_ID, dex::REDIRECT_URL)
            .with_secret(dex::APP_SECRET);
        let oidc = Oidc::discover(
            &provider,
            Arc::new(MemorySessionStore::default()),
            Arc::new(SystemClock),
            Duration::from_secs(60),
            AuditMode::DiagnosticOnly,
            Arc::new(crate::MemoryPendingStore::new(Arc::new(SystemClock))),
            Arc::default(),
        )
        .await
        .unwrap();
        assert_eq!(login(&dex, &oidc, None).await, StatusCode::SEE_OTHER);
        assert_eq!(
            login(&dex, &oidc, Some("a-nonce-dex-never-saw")).await,
            StatusCode::BAD_REQUEST
        );
    }

    async fn plain_oidc(
        idp: &test_fake_idp::FakeIdp,
        consent_issuer: Option<&str>,
    ) -> (Arc<Oidc>, Arc<crate::MemoryPendingStore>) {
        let clock = Arc::new(crate::ManualClock::new(std::time::SystemTime::now()));
        let pending = Arc::new(crate::MemoryPendingStore::new(clock.clone()));
        let oidc = Oidc::discover(
            &ProviderConfig::new(
                &idp.issuer,
                test_fake_idp::CLIENT_ID,
                test_fake_idp::REDIRECT_URL,
            ),
            Arc::new(MemorySessionStore::default()),
            clock,
            Duration::from_secs(3600),
            AuditMode::DiagnosticOnly,
            pending.clone(),
            {
                let routes = Arc::new(ConsentRoutes::default());
                if let Some(issuer) = consent_issuer {
                    routes.composed(issuer);
                }
                routes
            },
        )
        .await
        .unwrap();
        (oidc, pending)
    }

    /// Signs in at the provider for the login `started` began, and sends
    /// its callback with the login cookie.
    async fn finish(
        idp: &test_fake_idp::FakeIdp,
        oidc: &Arc<Oidc>,
        started: http::Response<Body>,
    ) -> http::Response<Body> {
        assert_eq!(started.status(), StatusCode::SEE_OTHER);
        let cookie = started.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let callback = idp
            .sign_in(started.headers()[header::LOCATION].to_str().unwrap())
            .await;
        oidc.clone()
            .router()
            .oneshot(
                Request::get(callback.strip_prefix("/auth").unwrap())
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    /// A login `/authorize` started continues to the consent route of the
    /// handle that finishes it, read from the handle, never the request
    /// (D17); on a handle that composed no authorization server it is
    /// refused 503 before the provider is asked for anything.
    #[tokio::test]
    async fn an_authorization_login_continues_to_the_handles_consent_route_or_is_refused() {
        let key = crate::PendingKey::of(crate::PendingKind::Authorization, "an-authorization");
        let idp = test_fake_idp::FakeIdp::start().await;
        let (oidc, _) = plain_oidc(&idp, Some("https://as.test")).await;
        let response = finish(&idp, &oidc, oidc.start(None, Some(key)).await).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            response.headers()[header::LOCATION],
            "https://as.test/consent"
        );
        let idp = test_fake_idp::FakeIdp::start().await;
        let (oidc, _) = plain_oidc(&idp, None).await;
        let response = finish(&idp, &oidc, oidc.start(None, Some(key)).await).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(response.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Max-Age=0"));
        assert!(!response.headers().contains_key(header::LOCATION));
        assert_eq!(idp.token_requests(), 0, "no code exchange");
        // A plain login on the same handle signs in as before.
        let response = finish(&idp, &oidc, oidc.start(None, None).await).await;
        assert_eq!(response.headers()[header::LOCATION], "/");
    }

    /// A lifetime that is not whole seconds is told to the browser rounded
    /// up, never cut short (#233).
    #[test]
    fn a_cookies_max_age_is_rounded_up() {
        for (lifetime, max_age) in [
            (Duration::ZERO, 0),
            (Duration::from_secs(1), 1),
            (Duration::new(1, 1), 2),
            (Duration::from_millis(1_500), 2),
            (Duration::from_secs(3_600), 3_600),
        ] {
            let got = super::cookie("__Host-c", "v", lifetime);
            assert!(
                got.to_str()
                    .unwrap()
                    .ends_with(&format!("; Max-Age={max_age}")),
                "{lifetime:?}: {got:?}"
            );
        }
    }
}
