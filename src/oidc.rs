//! The OpenID Connect authorization code flow with PKCE: login, callback and
//! logout routes.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use base64::Engine as _;
use http::{header, HeaderMap, HeaderValue, StatusCode};
use openidconnect::core::{
    CoreAuthDisplay, CoreAuthenticationFlow, CoreClaimName, CoreClaimType, CoreClient,
    CoreClientAuthMethod, CoreGrantType, CoreJsonWebKey, CoreJweContentEncryptionAlgorithm,
    CoreJweKeyManagementAlgorithm, CoreJwsSigningAlgorithm, CoreResponseMode, CoreResponseType,
    CoreSubjectIdentifierType,
};
use openidconnect::{
    AdditionalProviderMetadata, AuthorizationCode, ClientId, ClientSecret, CsrfToken,
    EndpointMaybeSet, EndpointNotSet, EndpointSet, IssuerUrl, Nonce, PkceCodeChallenge,
    PkceCodeVerifier, ProviderMetadata, RedirectUrl, RequestTokenError, TokenResponse,
};
use serde::{Deserialize, Serialize};

use crate::audit::{AuditMode, AuditOutcome, AuditPoint, AuditRecord, OnFail};
use crate::clock::Clock;
use crate::config::ProviderConfig;
use crate::cookie::single_cookie;
use crate::jwks::Keys;
use crate::layer::{session_cookie, SESSION_COOKIE};
use crate::pending::{
    PendingKey, PendingKind, PendingLogin, PendingPut, PendingRow, PendingSecret, PendingStore,
    PendingTake,
};
use crate::principal::{IssuerId, Principal, SessionId, SubjectId};
use crate::session::{SessionDigest, SessionRecord, SessionStore};

/// The cookie that binds a login attempt to the browser that started it.
/// Host-bound by its `__Host-` prefix, like [`SESSION_COOKIE`]: a sibling
/// domain cannot plant a login state for the victim to complete.
pub const LOGIN_COOKIE: &str = "__Host-janiform_login";

/// How long a started login may take to come back through the callback.
pub const LOGIN_TTL: Duration = Duration::from_secs(600);

/// The memory store's default cap on live pending logins (ADR-0024).
/// Also bounds local authorization-continuation routing until consent uses
/// the shared store; this routing cap is independent of a custom store's cap.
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

/// The routes could not be built: the provider configuration or the provider
/// itself is unusable.
#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    /// `issuer_url` or `redirect_url` is not a valid URL, or a resource
    /// URI is not one a resource server can be named by (ADR-0010,
    /// ADR-0011).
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

/// The configured issuer as an [`IssuerUrl`].
pub(crate) fn issuer_url(provider: &ProviderConfig) -> Result<IssuerUrl, OidcError> {
    IssuerUrl::new(provider.issuer_url.clone()).map_err(|e| OidcError::InvalidUrl {
        field: "issuer_url",
        reason: e.to_string(),
    })
}

/// The HTTP client every request to the provider goes through: discovery,
/// the token exchange and key set fetches.
pub(crate) fn provider_client(provider: &ProviderConfig) -> Result<reqwest::Client, OidcError> {
    // Redirects are never followed: a token endpoint that redirects could
    // otherwise send the authorization code somewhere else.
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(provider.connect_timeout)
        .timeout(provider.request_timeout)
        .build()
        .map_err(|e| OidcError::HttpClient(e.to_string()))
}

/// Reads the provider's discovery document and its key set. The issuer it
/// names must be `issuer_url`.
pub(crate) async fn discover(
    issuer_url: IssuerUrl,
    http: &reqwest::Client,
) -> Result<Metadata, OidcError> {
    Metadata::discover_async(issuer_url, http)
        .await
        .map_err(|e| OidcError::Discovery(error_chain(&e)))
}

/// The one [`Oidc`] of a handle, discovered at its first use and shared by
/// [`crate::Janiform::routes`] and the authorization server's routes
/// (design page: "the handle has to build one `Oidc`"), so the callback
/// that completes a login started by `/authorize` uses the same pending
/// store and local authorization routing. Plain logins may finish on any
/// handle sharing the store; authorization continuations remain local.
#[derive(Clone)]
pub(crate) struct SharedOidc {
    cell: Arc<tokio::sync::OnceCell<Arc<Oidc>>>,
    provider: ProviderConfig,
    sessions: Arc<dyn SessionStore>,
    clock: Arc<dyn Clock>,
    session_ttl: Duration,
    audit: AuditMode,
    pending: Arc<dyn PendingStore>,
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
            pending: handle
                .pending
                .get_or_init(|| Arc::new(crate::MemoryPendingStore::new(handle.clock.clone())))
                .clone(),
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
                )
                .await?;
                log_auth_time_claim(self.max_auth_age, oidc.auth_time_claim);
                Ok(oidc)
            })
            .await
            .cloned()
    }
}

/// Local authorization routing only: no login nonce, verifier or bearer
/// state. Each login attempt retains its exact composition's destination.
struct Routed {
    started: SystemTime,
    continuation: Continuation,
}

/// Told by the callback who signed in for a pending authorization (D17,
/// D18a): the authorization endpoint's table, which binds the pending
/// authorization to that principal, or discards it when it was started
/// under another.
pub(crate) trait SignedIn: Send + Sync {
    /// `who` signed in for the pending authorization `authorization`.
    fn signed_in(&self, authorization: &str, who: &Principal);
}

/// Where a login started by `/authorize` continues (D17): the pending
/// authorization's id, which janiform made and holds, and the consent
/// route, from the configuration. Never a URL from the request, so this is
/// not the `return_to` ADR-0005 deferred.
pub(crate) struct Continuation {
    /// The pending authorization's id.
    pub(crate) authorization: String,
    /// `{issuer}/consent`.
    pub(crate) consent_url: String,
    /// The table that holds the pending authorization.
    pub(crate) table: Arc<dyn SignedIn>,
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
    continuations: Mutex<HashMap<PendingKey, Routed>>,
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
    ) -> Result<Arc<Self>, OidcError> {
        let issuer_url = issuer_url(provider)?;
        let redirect_url =
            RedirectUrl::new(provider.redirect_url.clone()).map_err(|e| OidcError::InvalidUrl {
                field: "redirect_url",
                reason: e.to_string(),
            })?;
        let http = provider_client(provider)?;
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
        let app_origin = redirect_url.url().origin().ascii_serialization();
        let auth_time_claim = AuthTimeClaim::of(metadata.claims_supported());
        let keys = Keys::new(
            metadata.jwks_uri().clone(),
            metadata.jwks().clone(),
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
            continuations: Mutex::default(),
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

    fn continuations(&self) -> std::sync::MutexGuard<'_, HashMap<PendingKey, Routed>> {
        // Every critical section is a single map operation or a retain, so a
        // panic cannot leave the map half-updated.
        self.continuations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Retains a local destination until its login finishes or expires.
    /// This cap bounds routing metadata, independently of the store's cap.
    fn route(&self, key: PendingKey, continuation: Continuation) -> Result<(), &'static str> {
        let now = self.clock.now();
        let mut map = self.continuations();
        map.retain(|_, p| !expired(p.started, now));
        if map.contains_key(&key) {
            return Err("pending_store");
        }
        if map.len() >= MAX_PENDING_LOGINS {
            return Err("too_many_pending");
        }
        map.insert(
            key,
            Routed {
                started: now,
                continuation,
            },
        );
        Ok(())
    }

    fn take_route(&self, key: PendingKey) -> Option<Continuation> {
        let now = self.clock.now();
        let mut map = self.continuations();
        map.retain(|_, p| !expired(p.started, now));
        map.remove(&key).map(|p| p.continuation)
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

fn expired(started: SystemTime, now: SystemTime) -> bool {
    now >= started + LOGIN_TTL
}

/// `err` and its sources, joined with `: `, for an error whose text
/// janiform can vouch for (a provider's, a transport's). Never for a host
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

/// 32 bytes from a CSPRNG, base64url without padding.
pub(crate) fn random_token() -> String {
    let bytes: [u8; 32] = rand::random();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// A host-bound cookie (ADR-0005): `__Host-` named by its callers,
/// `Path=/`, `HttpOnly`, `Secure`, `SameSite=Lax`, no `Domain`.
pub(crate) fn cookie(name: &str, value: &str, max_age: Duration) -> HeaderValue {
    let s = format!(
        "{name}={value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={}",
        max_age.as_secs()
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
    /// in whole seconds). With `continuation`, the callback continues to
    /// the consent route instead of `/` (D17).
    ///
    /// The answer is a redirect to the provider with the login cookie, or
    /// 503 when admission is full or the pending write fails, or the host's status when it rejects the
    /// login's audit write: the only answers that set the cookie are the
    /// redirects.
    pub(crate) async fn start(
        &self,
        max_age: Option<Duration>,
        continuation: Option<Continuation>,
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
        let authorization = continuation
            .as_ref()
            .map(|c| PendingKey::of(PendingKind::Authorization, &c.authorization));
        let routed = continuation.is_some();
        if let Some(continuation) = continuation {
            if let Err(reason) = self.route(key, continuation) {
                let decision = self
                    .audit(AuditPoint::Login, Outcome::Error(reason), None)
                    .await;
                return overrule(decision, StatusCode::SERVICE_UNAVAILABLE.into_response());
            }
        }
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
            Ok(PendingPut::Exists) | Err(_) => Some("pending_store"),
        };
        if let Some(reason) = reason {
            if routed {
                self.take_route(key);
            }
            let decision = self
                .audit(AuditPoint::Login, Outcome::Error(reason), None)
                .await;
            return overrule(decision, StatusCode::SERVICE_UNAVAILABLE.into_response());
        }
        // The event is traced after the write, so a login the host rejects
        // is traced as rejected, not as started.
        if let OnFail::Reject(status) = self.write(AuditPoint::Login, Outcome::Ok, None).await {
            trace(AuditPoint::Login, Outcome::Rejected("audit_write"), None);
            if routed {
                self.take_route(key);
            }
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

/// Why a callback was refused, and the status it answers with.
async fn reject(oidc: &Oidc, reason: &'static str, status: StatusCode) -> Response {
    let decision = oidc
        .audit(AuditPoint::Callback, Outcome::Rejected(reason), None)
        .await;
    // The login cookie is spent either way.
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
        return reject(&oidc, "missing_state", StatusCode::BAD_REQUEST).await;
    };
    // The state must come back to the browser that started the login: a
    // callback carrying someone else's state is a login CSRF attempt.
    if single_cookie(&headers, LOGIN_COOKIE) != Some(state.as_str()) {
        return reject(&oidc, "state_mismatch", StatusCode::BAD_REQUEST).await;
    }
    // Single use: the pending login is consumed by its first callback.
    let key = PendingKey::of(PendingKind::Login, &state);
    let pending = match oidc.pending.take(key).await {
        Ok(PendingTake::Taken(PendingRow::Login(pending))) => pending,
        Ok(PendingTake::Taken(PendingRow::Authorization(_))) => {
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
            let decision = oidc
                .audit(AuditPoint::Callback, Outcome::Error("pending_store"), None)
                .await;
            // The take may not have committed: leave the login cookie and
            // local routing untouched, even when the host rejects audit.
            return overrule(decision, StatusCode::SERVICE_UNAVAILABLE.into_response());
        }
    };
    let continuation = match (pending.authorization, oidc.take_route(key)) {
        (None, None) => None,
        (Some(authorization), Some(c))
            if PendingKey::of(PendingKind::Authorization, &c.authorization) == authorization =>
        {
            Some(c)
        }
        _ => {
            let decision = oidc
                .audit(AuditPoint::Callback, Outcome::Error("pending_store"), None)
                .await;
            return spent(decision, rejected_callback(StatusCode::SERVICE_UNAVAILABLE));
        }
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
            tracing::debug!(error = %err, "token endpoint refused the code");
            return reject(&oidc, "code_rejected", StatusCode::BAD_REQUEST).await;
        }
        Err(err) => {
            tracing::warn!(error = %error_chain(&err), "token exchange failed");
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
            tracing::debug!(error = %err, "ID token rejected");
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
    if oidc.sessions.save(record).await.is_err() {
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
    // (D17), and its pending authorization learns who signed in: bound to
    // that principal, or discarded if it was started under another
    // (D18a). The id came from the pending login janiform holds, never
    // from the request.
    let to = match &continuation {
        Some(c) => {
            c.table.signed_in(&c.authorization, &principal);
            c.consent_url.as_str()
        }
        None => AFTER_AUTH,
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
    if let Some(origin) = headers.get(header::ORIGIN) {
        if origin.as_bytes() != oidc.app_origin.as_bytes() {
            let decision = oidc
                .audit(AuditPoint::Logout, Outcome::Rejected("cross_origin"), None)
                .await;
            return overrule(decision, StatusCode::FORBIDDEN.into_response());
        }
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
mod test_fake_idp;

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use axum::body::Body;
    use http::{header, Request, StatusCode};
    use tower::ServiceExt;

    use super::{supports_s256, Oidc, LOGIN_COOKIE};
    use crate::{AuditMode, Clock, MemorySessionStore, PendingStore, ProviderConfig, SystemClock};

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
        )
        .await
        .unwrap();
        assert_eq!(login(&dex, &oidc, None).await, StatusCode::SEE_OTHER);
        assert_eq!(
            login(&dex, &oidc, Some("a-nonce-dex-never-saw")).await,
            StatusCode::BAD_REQUEST
        );
    }

    #[derive(Default)]
    struct Target(std::sync::Mutex<Vec<String>>);

    impl super::SignedIn for Target {
        fn signed_in(&self, authorization: &str, _who: &crate::Principal) {
            self.0.lock().unwrap().push(authorization.to_string());
        }
    }

    fn destination(target: &Arc<Target>, id: &str, url: &str) -> super::Continuation {
        super::Continuation {
            authorization: id.to_string(),
            consent_url: url.to_string(),
            table: target.clone(),
        }
    }

    async fn routed_oidc(
        idp: &test_fake_idp::FakeIdp,
        clock: Arc<crate::ManualClock>,
        pending: Arc<dyn crate::PendingStore>,
    ) -> Arc<Oidc> {
        Oidc::discover(
            &ProviderConfig::new(
                &idp.issuer,
                test_fake_idp::CLIENT_ID,
                test_fake_idp::REDIRECT_URL,
            ),
            Arc::new(MemorySessionStore::default()),
            clock,
            Duration::from_secs(3600),
            AuditMode::DiagnosticOnly,
            pending,
        )
        .await
        .unwrap()
    }

    async fn callback_for(
        idp: &test_fake_idp::FakeIdp,
        response: http::Response<Body>,
    ) -> (String, String, crate::PendingKey) {
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let cookie = response.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let key =
            crate::PendingKey::of(crate::PendingKind::Login, cookie.split_once('=').unwrap().1);
        let callback = idp
            .sign_in(response.headers()[header::LOCATION].to_str().unwrap())
            .await;
        (
            callback.strip_prefix("/auth").unwrap().to_string(),
            cookie,
            key,
        )
    }

    async fn finish(oidc: &Arc<Oidc>, path: &str, cookie: &str) -> http::Response<Body> {
        oidc.clone()
            .router()
            .oneshot(
                Request::get(path)
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn two_logins_for_one_authorization_keep_their_exact_original_targets() {
        let idp = test_fake_idp::FakeIdp::start().await;
        let clock = Arc::new(crate::ManualClock::new(std::time::SystemTime::now()));
        let pending = Arc::new(crate::MemoryPendingStore::new(clock.clone()));
        let oidc = routed_oidc(&idp, clock, pending).await;
        // Discovery precedes either continuation. Identical authorization
        // ids must still retain each login's distinct captured Arc and URL.
        let a = Arc::new(Target::default());
        let b = Arc::new(Target::default());
        let first = callback_for(
            &idp,
            oidc.start(
                None,
                Some(destination(
                    &a,
                    "same-authorization",
                    "https://first.test/as/consent",
                )),
            )
            .await,
        )
        .await;
        let second = callback_for(
            &idp,
            oidc.start(
                None,
                Some(destination(
                    &b,
                    "same-authorization",
                    "https://second.test/as/consent",
                )),
            )
            .await,
        )
        .await;
        assert_eq!(
            finish(&oidc, &first.0, &first.1).await.headers()[header::LOCATION],
            "https://first.test/as/consent"
        );
        assert_eq!(
            finish(&oidc, &second.0, &second.1).await.headers()[header::LOCATION],
            "https://second.test/as/consent"
        );
        assert_eq!(*a.0.lock().unwrap(), ["same-authorization"]);
        assert_eq!(*b.0.lock().unwrap(), ["same-authorization"]);
        assert_eq!(idp.token_requests(), 2);
    }

    #[tokio::test]
    async fn foreign_expired_and_mismatched_routing_refuse_before_the_provider() {
        for mode in [
            "foreign",
            "expired",
            "mismatch",
            "missing",
            "removed-authorization",
        ] {
            let idp = test_fake_idp::FakeIdp::start().await;
            let clock = Arc::new(crate::ManualClock::new(std::time::SystemTime::now()));
            let pending = Arc::new(crate::MemoryPendingStore::new(Arc::new(crate::SystemClock)));
            let oidc = routed_oidc(&idp, clock.clone(), pending.clone()).await;
            let target = Arc::new(Target::default());
            let (path, cookie, key) = callback_for(
                &idp,
                oidc.start(
                    None,
                    Some(destination(
                        &target,
                        "original",
                        "https://original.test/as/consent",
                    )),
                )
                .await,
            )
            .await;
            let callback_oidc = if mode == "foreign" {
                routed_oidc(&idp, clock.clone(), pending.clone()).await
            } else {
                oidc.clone()
            };
            match mode {
                "expired" => clock.advance(Duration::from_secs(600)),
                "missing" => {
                    oidc.take_route(key);
                }
                "mismatch" | "removed-authorization" => {
                    let crate::PendingTake::Taken(crate::PendingRow::Login(mut row)) =
                        pending.take(key).await.unwrap()
                    else {
                        panic!("login held");
                    };
                    row.authorization = if mode == "mismatch" {
                        Some(crate::PendingKey::of(
                            crate::PendingKind::Authorization,
                            "different",
                        ))
                    } else {
                        None
                    };
                    pending
                        .put(key, crate::PendingRow::Login(row), super::LOGIN_TTL)
                        .await
                        .unwrap();
                }
                _ => {}
            }
            let response = finish(&callback_oidc, &path, &cookie).await;
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{mode}");
            assert!(response.headers()[header::SET_COOKIE]
                .to_str()
                .unwrap()
                .contains("Max-Age=0"));
            assert!(!response.headers().contains_key(header::LOCATION));
            assert_eq!(idp.token_requests(), 0, "{mode}: no code exchange");
            assert!(target.0.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn routing_never_overwrites_an_occupied_key_or_evicts_a_live_destination() {
        let idp = test_fake_idp::FakeIdp::start().await;
        let clock = Arc::new(crate::ManualClock::new(std::time::SystemTime::now()));
        let oidc = routed_oidc(
            &idp,
            clock.clone(),
            Arc::new(crate::MemoryPendingStore::new(clock.clone())),
        )
        .await;
        let first = Arc::new(Target::default());
        let second = Arc::new(Target::default());
        let key = crate::PendingKey::of(crate::PendingKind::Login, "occupied");
        oidc.route(
            key,
            destination(&first, "original", "https://first.test/consent"),
        )
        .unwrap();
        assert_eq!(
            oidc.route(
                key,
                destination(&second, "other", "https://second.test/consent")
            ),
            Err("pending_store")
        );
        assert_eq!(
            oidc.take_route(key).unwrap().consent_url,
            "https://first.test/consent"
        );
        // Fill local routing only; the custom store has room independently.
        let now = clock.now();
        {
            let mut map = oidc.continuations();
            for i in 0..super::MAX_PENDING_LOGINS {
                map.insert(
                    crate::PendingKey::of(crate::PendingKind::Login, &format!("held-{i}")),
                    super::Routed {
                        started: now,
                        continuation: destination(&first, "held", "https://first.test/consent"),
                    },
                );
            }
        }
        assert_eq!(
            oidc.route(
                key,
                destination(&second, "new", "https://second.test/consent")
            ),
            Err("too_many_pending")
        );
        assert_eq!(oidc.continuations().len(), super::MAX_PENDING_LOGINS);
        clock.advance(Duration::from_secs(600));
        oidc.route(
            key,
            destination(&second, "new", "https://second.test/consent"),
        )
        .unwrap();
        assert_eq!(oidc.continuations().len(), 1);
    }
}
