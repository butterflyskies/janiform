//! Janiform configuration.

use std::time::Duration;

use crate::keys::SigningAlgorithm;

/// The OpenID Connect provider janiform signs users in with, and how this
/// app is registered with it.
#[derive(Clone, PartialEq, Eq)]
pub struct ProviderConfig {
    /// TLS policy for discovery, token exchange and signing-key fetches,
    /// including an external resource server's provider. See [`crate::TlsPolicy`].
    pub tls_policy: crate::TlsPolicy,
    /// The issuer identifier. Discovery reads
    /// `{issuer_url}/.well-known/openid-configuration`, and ID tokens must
    /// name exactly this issuer. An `https` URL, or an `http` one whose
    /// host is loopback (`localhost`, `127.0.0.0/8` or `[::1]`), for
    /// development; discovery refuses any other. With an `https` issuer,
    /// no request to the provider goes over plain `http`.
    ///
    /// After it changes, a stored session, code or refresh token from
    /// another provider is refused, so people log in again. The comparison is
    /// exact: adding or dropping a trailing slash is a change too. This
    /// revokes nothing. If it is changed back, the sessions and refresh
    /// tokens that have not expired work again; a code presented meanwhile
    /// is spent.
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
    /// The least time, on the host clock, between two fetches of the
    /// provider's signing keys for a key id janiform does not hold. A token
    /// that names one, at the callback or at a resource server, fetches the
    /// key set again only once this much time has passed since the last such
    /// attempt started, failed or not (ADR-0008). With an authorization
    /// server, it also spaces the reloads of janiform's own validator's copy
    /// of the key ring (D28) and the refreshes of the key set `GET
    /// {issuer}/jwks` serves (#45): that route reads the key store at most
    /// once per this interval, lowered to half the key publish lead and half
    /// the key ring deadline if longer and raised to 1 s if shorter, and is
    /// cached by clients for less than that. At a resource server for an
    /// external provider's tokens it also holds back the next attempt to
    /// refresh a key set that has reached [`Self::jwks_refresh_age`] after one
    /// that failed. That is a timer of its own: a refresh and a fetch for an
    /// unknown key id may come closer together than this. There it is lowered,
    /// if longer, to half the time between that age and
    /// [`Self::jwks_deadline`], so that a failed attempt can be tried again
    /// before the deadline, and raised to 1 s if shorter. With the two ages
    /// less than 2 s apart, that second may pass the deadline first.
    pub jwks_refetch_interval: Duration,
    /// How old the provider's key set may get at a resource server before a
    /// request fetches it again (D28). The age counts on the clock's monotonic
    /// reading ([`crate::Clock::monotonic`]) from before the last fetch that
    /// succeeded. The first request at this age fetches, whatever
    /// [`Self::jwks_refetch_interval`] is. A key the provider withdraws is
    /// accepted until a set without it comes in, so by other requests while
    /// that fetch runs too, or until [`Self::jwks_deadline`] passes. When the
    /// fetch fails, the next attempt waits for that interval. Not read at
    /// sign-in, nor for janiform's own tokens, whose keys have
    /// [`AuthorizationServerConfig::with_key_ring_deadline`].
    pub jwks_refresh_age: Duration,
    /// How old the provider's key set may get at a resource server before
    /// every token is refused, until a fetch succeeds (D28): counted as
    /// [`Self::jwks_refresh_age`] is, and longer than it. A failed fetch
    /// never resets the age, so this is also how long a provider that can't
    /// be reached is trusted. After an attempt that failed, the next is
    /// [`Self::jwks_refetch_interval`] after that one started, even if the
    /// provider is back and this age passes in between: every token is then
    /// refused until it. A resource server with no requests for this long has
    /// made no attempt either, so one failed fetch at its next request is
    /// enough.
    pub jwks_deadline: Duration,
}

/// The default [`ProviderConfig::connect_timeout`].
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// The default [`ProviderConfig::request_timeout`].
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// The default [`ProviderConfig::jwks_refetch_interval`].
pub const DEFAULT_JWKS_REFETCH_INTERVAL: Duration = Duration::from_secs(60);
/// The default [`ProviderConfig::jwks_refresh_age`]: 5 minutes (D28).
pub const DEFAULT_JWKS_REFRESH_AGE: Duration = Duration::from_secs(5 * 60);
/// The default [`ProviderConfig::jwks_deadline`]: 15 minutes (D28).
pub const DEFAULT_JWKS_DEADLINE: Duration = Duration::from_secs(15 * 60);

impl ProviderConfig {
    /// A public client (no client secret).
    pub fn new(
        issuer_url: impl Into<String>,
        client_id: impl Into<String>,
        redirect_url: impl Into<String>,
    ) -> Self {
        Self {
            tls_policy: crate::TlsPolicy::default(),
            issuer_url: issuer_url.into(),
            client_id: client_id.into(),
            secret: None,
            redirect_url: redirect_url.into(),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            jwks_refetch_interval: DEFAULT_JWKS_REFETCH_INTERVAL,
            jwks_refresh_age: DEFAULT_JWKS_REFRESH_AGE,
            jwks_deadline: DEFAULT_JWKS_DEADLINE,
        }
    }

    /// Selects the TLS policy for every HTTP request to this provider.
    pub fn with_tls_policy(mut self, policy: crate::TlsPolicy) -> Self {
        self.tls_policy = policy;
        self
    }

    /// Requires hybrid key exchange, including for development providers:
    /// a plain HTTP loopback provider is refused.
    pub fn require_hybrid(self) -> Self {
        self.with_tls_policy(crate::TlsPolicy::RequireHybrid)
    }

    /// Replaces the least time between two fetches of the provider's signing
    /// keys for an unknown key id, and, on a timer of its own, between a
    /// refresh that failed and the next
    /// ([`DEFAULT_JWKS_REFETCH_INTERVAL`] by default;
    /// [`Self::jwks_refetch_interval`]). With `Duration::ZERO`, every token
    /// that names an unknown key id may fetch, one at a time.
    pub fn with_jwks_refetch_interval(mut self, interval: Duration) -> Self {
        self.jwks_refetch_interval = interval;
        self
    }

    /// Replaces the age from which a resource server fetches the provider's
    /// key set again ([`DEFAULT_JWKS_REFRESH_AGE`] by default). Shorter than
    /// the deadline ([`Self::with_jwks_deadline`]). It alone spaces the
    /// refreshes that succeed: with `Duration::ZERO`, every request may
    /// fetch, one at a time, while the provider answers.
    pub fn with_jwks_refresh_age(mut self, age: Duration) -> Self {
        self.jwks_refresh_age = age;
        self
    }

    /// Replaces the age at which a resource server refuses every token until
    /// it has fetched the provider's key set again
    /// ([`DEFAULT_JWKS_DEADLINE`] by default). Longer than the refresh age
    /// ([`Self::with_jwks_refresh_age`]).
    pub fn with_jwks_deadline(mut self, deadline: Duration) -> Self {
        self.jwks_deadline = deadline;
        self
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
            .field("tls_policy", &self.tls_policy)
            .field("issuer_url", &self.issuer_url)
            .field("client_id", &self.client_id)
            .field("secret", &self.secret.as_ref().map(|_| "<redacted>"))
            .field("redirect_url", &self.redirect_url)
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .field("jwks_refetch_interval", &self.jwks_refetch_interval)
            .field("jwks_refresh_age", &self.jwks_refresh_age)
            .field("jwks_deadline", &self.jwks_deadline)
            .finish()
    }
}

/// Janiform configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Identity provider settings.
    pub provider: ProviderConfig,
    /// How long a new session stays valid: at least one second, since a
    /// cookie's `Max-Age` counts whole seconds.
    pub session_ttl: Duration,
}

/// The most seconds a lifetime that is added to a clock reading may be:
/// 2^52, about 142 million years, the limit #41 set for the access token
/// lifetime (#84). A clock reading up to 2^52 s plus a lifetime up to it
/// is at most 2^53 s, which the `SystemTime` of the platforms CI builds
/// for holds, so the plain `now + lifetime` of the token endpoint and
/// the session cookie cannot panic.
pub(crate) const MAX_LIFETIME_SECS: u64 = 1 << 52;

/// Whether `lifetime` is over [`MAX_LIFETIME_SECS`].
pub(crate) fn too_long(lifetime: Duration) -> bool {
    lifetime > Duration::from_secs(MAX_LIFETIME_SECS)
}

/// Checks a session's lifetime: from one second to [`MAX_LIFETIME_SECS`],
/// since it is added to a clock reading when a session is made (#84).
pub(crate) fn check_session_ttl(ttl: Duration) -> Result<(), ConfigError> {
    if ttl.is_zero() {
        return Err(ConfigError::ZeroSessionTtl);
    }
    if ttl < Duration::from_secs(1) {
        return Err(ConfigError::SessionTtlBelowOneSecond);
    }
    if too_long(ttl) {
        return Err(ConfigError::DurationTooLong {
            setting: "session_ttl",
        });
    }
    Ok(())
}

/// The configuration was rejected by [`crate::Janiform::new`] or
/// [`crate::Janiform::with_authorization_server`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ConfigError {
    /// `session_ttl` is zero, so every session would be born expired.
    #[error("session_ttl must be greater than zero")]
    ZeroSessionTtl,
    /// `session_ttl` is above zero and below one second, so a session
    /// would be over about when the browser first sends its cookie (#233).
    #[error("session_ttl must be at least one second")]
    SessionTtlBelowOneSecond,
    /// A lifetime or interval of [`AuthorizationServerConfig`] is zero.
    #[error("{setting} must be greater than zero")]
    ZeroDuration {
        /// The setting, by its builder's name, such as `access_token_ttl`.
        setting: &'static str,
    },
    /// The issuance limit's rate or capacity is zero, so `/token` would
    /// refuse every request (D12a).
    #[error("{setting} must be greater than zero")]
    ZeroIssuanceLimit {
        /// The setting: `issuance_rate` or `issuance_capacity`.
        setting: &'static str,
    },
    /// A size cap of [`crate::ClientMetadataDocuments`] is zero, so every
    /// document would be refused (D60).
    #[error("{setting} must be greater than zero")]
    ZeroSizeCap {
        /// The setting: `max_document_bytes`.
        setting: &'static str,
    },
    /// The client share is not a fraction in (0, 1]: its numerator is
    /// zero, its denominator is zero, or its numerator is larger.
    #[error("the client share {numerator}/{denominator} must be a fraction above 0 and at most 1")]
    InvalidClientShare {
        /// The numerator, as given.
        numerator: u32,
        /// The denominator, as given.
        denominator: u32,
    },
    /// The client share of the issuance capacity is less than one charge,
    /// so every client would be refused every token.
    #[error("the client share of the issuance capacity must be at least one request")]
    ClientShareBelowOne,
    /// The access token lifetime is not a whole number of seconds, so
    /// `exp − iat` could not equal it in a JWT's whole-second times.
    #[error("access_token_ttl must be a whole number of seconds")]
    FractionalAccessTokenTtl,
    /// The access token lifetime plus the 60 s a token's `exp` may lie
    /// beyond it (D28) is more than 2^52 seconds, past which a token's
    /// `exp` is not exact for a verifier and, further on, cannot be
    /// counted at all.
    #[error("access_token_ttl plus 60 s must be at most 2^52 seconds")]
    AccessTokenTtlTooLong,
    /// A lifetime that is added to a clock reading is more than 2^52
    /// seconds, past which that sum is not sure to fit the clock's time
    /// (#84).
    #[error("{setting} must be at most 2^52 seconds")]
    DurationTooLong {
        /// The setting, by its name: `session_ttl`, `refresh_token_ttl`
        /// or `grant_ttl`.
        setting: &'static str,
    },
    /// The key publish lead is not shorter than the rotation period, so a
    /// Next key would be made as soon as its Current key.
    #[error("the key publish lead must be shorter than the key rotation period")]
    PublishLeadNotBelowRotation,
    /// [`ProviderConfig::jwks_refetch_interval`], which also spaces the
    /// reloads of janiform's own validator's copy of the key ring, is not
    /// shorter than half the key ring deadline: the copy is reloaded from
    /// half its deadline, so a reload could then be held back until the
    /// copy was past its deadline, and every own token refused (D28).
    #[error("jwks_refetch_interval must be shorter than half the key ring deadline")]
    RefetchIntervalNotBelowHalfDeadline,
    /// [`ProviderConfig::jwks_refresh_age`] is not shorter than
    /// [`ProviderConfig::jwks_deadline`], so a resource server would refuse
    /// every token before it fetched the provider's keys again (D28).
    #[error("jwks_refresh_age must be shorter than jwks_deadline")]
    JwksRefreshAgeNotBelowDeadline,
    /// The authorization server's issuer is not an `https` URL with a host
    /// and no user information, query or fragment (RFC 8414, section 2),
    /// or its text holds a character a URL must encode, such as a space,
    /// or a `%` without two hex digits after it.
    #[error("invalid authorization server issuer: {reason}")]
    InvalidIssuer {
        /// Why the issuer was refused.
        reason: String,
    },
    /// The issuer's origin differs from [`ProviderConfig::redirect_url`]'s;
    /// janiform's cookies are `__Host-` cookies, bound to one origin.
    #[error("the authorization server issuer must share its origin with the redirect URL")]
    IssuerOrigin,
    /// [`ProviderConfig::redirect_url`] is not a URL, so the issuer's
    /// origin cannot be compared with it.
    #[error("invalid redirect URL: {reason}")]
    InvalidRedirectUrl {
        /// Why the redirect URL was refused.
        reason: String,
    },
    /// The issuer is the upstream provider's issuer, so a client's
    /// principal and a user's could not be told apart (ADR-0017).
    #[error("the authorization server issuer must differ from the upstream issuer")]
    IssuerIsUpstream,
    /// The authorization server names no resource to issue tokens for.
    #[error("the authorization server names no resource")]
    NoResource,
    /// A resource is not one a resource server accepts (ADR-0011).
    #[error("invalid resource {resource:?}: {reason}")]
    InvalidResource {
        /// The resource as given.
        resource: String,
        /// Why it was refused.
        reason: String,
    },
    /// A client is allowed a scope the declaration does not name
    /// (ADR-0015).
    #[error("client {client:?} is allowed the undeclared scope {scope:?}")]
    ClientScope {
        /// The client.
        client: String,
        /// The scope.
        scope: String,
    },
    /// A client is allowed a resource the authorization server does not
    /// issue for (D7).
    #[error("client {client:?} is allowed the unconfigured resource {resource:?}")]
    ClientResource {
        /// The client.
        client: String,
        /// The resource.
        resource: String,
    },
    /// [`crate::Janiform::compose`] was called on a handle with no
    /// authorization server.
    #[error("no authorization server is configured")]
    NoAuthorizationServer,
    /// [`crate::Janiform::compose`] was given an issuer with no path, such
    /// as `https://example.com`: janiform reserves the issuer's whole path,
    /// and the root would reserve every path of the app (D19b).
    #[error("the authorization server issuer has no path; compose needs one, such as https://example.com/oauth")]
    RootIssuer,
    /// [`crate::Janiform::compose`] cannot route under the issuer's path:
    /// it ends in `/`, or has a segment axum reads as route syntax.
    #[error("the authorization server issuer's path cannot be routed: {reason}")]
    IssuerPath {
        /// Why the path was refused.
        reason: String,
    },
    /// [`crate::Janiform::compose`] would reserve a path the app must
    /// answer: the issuer's path is, segment by segment, the path of
    /// [`ProviderConfig::redirect_url`] or of a resource on the issuer's
    /// origin, or a prefix of it, so the sign-in callback or the resource
    /// would be janiform's 404, never the app's.
    #[error("the authorization server issuer's path {issuer_path:?} would reserve the {what}'s path {path:?}, which the app must answer; choose an issuer path that is neither that path nor a prefix of it")]
    IssuerPathShadows {
        /// The issuer's path.
        issuer_path: String,
        /// What the shadowed path belongs to: `redirect URL` or `resource`.
        what: &'static str,
        /// The shadowed path.
        path: String,
    },
}

/// The default [`AuthorizationServerConfig::access_token_ttl`]: 5 minutes
/// (D6).
pub const DEFAULT_ACCESS_TOKEN_TTL: Duration = Duration::from_secs(5 * 60);
/// The default [`AuthorizationServerConfig::key_rotation_period`]: 6 hours
/// (D6).
pub const DEFAULT_KEY_ROTATION_PERIOD: Duration = Duration::from_secs(6 * 60 * 60);
/// The default [`AuthorizationServerConfig::key_publish_lead`]: 1 hour (D6).
pub const DEFAULT_KEY_PUBLISH_LEAD: Duration = Duration::from_secs(60 * 60);
/// The default [`AuthorizationServerConfig::key_ring_deadline`]: 5 minutes
/// (D28).
pub const DEFAULT_KEY_RING_DEADLINE: Duration = Duration::from_secs(5 * 60);
/// The default [`AuthorizationServerConfig::issuance_rate`], `I`: 100
/// token requests a second across the deployment (D12a). A token lives 5
/// minutes, so 100 a second keeps 30,000 clients or sessions refreshing
/// once per lifetime, more than one host of an embedded library serves;
/// and it holds D12a's bound on the revocation list at the defaults to 3
/// × (100 × (360 + 60) + 1,000) = 129,000 entries, counting 60 s of clock
/// skew (D35 in the authorization server guide's
/// [§ Decisions for review][guide-decisions]).
///
/// [guide-decisions]: https://github.com/butterflyskies/janiform/blob/v0.1.1/docs/authorization-server.md#decisions-for-review
pub const DEFAULT_ISSUANCE_RATE: u32 = 100;
/// The default [`AuthorizationServerConfig::issuance_capacity`], `B`: 1,000
/// token requests at once across the deployment, ten seconds of the
/// default rate, so a restart of many workers that each ask for a token
/// at once is not refused.
pub const DEFAULT_ISSUANCE_CAPACITY: u32 = 1000;
/// The default [`AuthorizationServerConfig::client_share`]: one tenth of
/// the deployment's capacity and rate for each client, 100 at once and 10
/// a second at the defaults. A service account asks once per token
/// lifetime per worker; one client, or one captured assertion replayed,
/// cannot spend more than a tenth of what the deployment issues.
pub const DEFAULT_CLIENT_SHARE: (u32, u32) = (1, 10);
/// The default [`AuthorizationServerConfig::refresh_token_ttl`]: 7 days
/// (D6).
pub const DEFAULT_REFRESH_TOKEN_TTL: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// The default [`AuthorizationServerConfig::grant_ttl`], a grant's
/// absolute lifetime: 30 days (D6).
pub const DEFAULT_GRANT_TTL: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// The default [`AuthorizationServerConfig::revocation_max_age`]: 30 s
/// (D12, "Freshness").
pub const DEFAULT_REVOCATION_MAX_AGE: Duration = Duration::from_secs(30);

/// What an instance's validator does with a revocation it has not seen
/// once its revocation list is older than
/// [`AuthorizationServerConfig::revocation_max_age`] (D12; invariant 47).
/// Either way it still refuses every entry it holds. Neither applies to
/// a list that has never been polled successfully: until the handle's
/// first refresh ([`crate::Janiform::revocations_ready`]) every bearer
/// token whose signature and claims verify, and that the list does not
/// hold, is 503 with either. The list is read only after those checks,
/// so a token they refuse is still 401.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StaleRevocations {
    /// Accept a token the list does not name, until its `exp`.
    ///
    /// While the handle's [`crate::RevocationRefresher`] runs, a
    /// revocation made on another instance reaches this one within one
    /// [`crate::RevocationRefresher::interval`] plus one poll. If it
    /// stops after its first successful poll, the list holds only what
    /// that poll read and the revocations made through this instance
    /// since, and a token revoked on another instance after it stopped is
    /// accepted until its `exp`. If it is never spawned, every token
    /// whose signature and claims verify is 503.
    #[default]
    FallBackToExp,
    /// Refuse every token whose signature and claims verify with 503,
    /// until a poll succeeds again.
    ///
    /// As with either choice, from start-up until the handle's
    /// [`crate::RevocationRefresher`] first reads the store
    /// ([`crate::Janiform::revocations_ready`]) such a token is 503; and
    /// if the refresher stops, it is 503 once the list is older than the
    /// maximum trusted age.
    FailClosed,
}

/// Janiform's authorization server: its issuer, the resources it issues
/// access tokens for, and its lifetimes. Given to
/// [`Janiform::with_authorization_server`](crate::Janiform::with_authorization_server),
/// which checks it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationServerConfig {
    issuer: String,
    resources: Vec<String>,
    access_token_ttl: Duration,
    key_rotation_period: Duration,
    key_publish_lead: Duration,
    key_ring_deadline: Duration,
    issuance_rate: u32,
    issuance_capacity: u32,
    client_share: (u32, u32),
    max_auth_age: Option<Duration>,
    refresh_token_ttl: Duration,
    grant_ttl: Duration,
    revocation_max_age: Duration,
    stale_revocations: StaleRevocations,
    signing_algorithm: Option<SigningAlgorithm>,
}

impl AuthorizationServerConfig {
    /// An authorization server with issuer `issuer`, an `https` URL on the
    /// origin of [`ProviderConfig::redirect_url`], issuing for `resources`,
    /// each the canonical URI of a resource, compared verbatim with a
    /// token's `aud` (ADR-0013). Every lifetime has its default.
    pub fn new<I, S>(issuer: impl Into<String>, resources: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            issuer: issuer.into(),
            resources: resources.into_iter().map(Into::into).collect(),
            access_token_ttl: DEFAULT_ACCESS_TOKEN_TTL,
            key_rotation_period: DEFAULT_KEY_ROTATION_PERIOD,
            key_publish_lead: DEFAULT_KEY_PUBLISH_LEAD,
            key_ring_deadline: DEFAULT_KEY_RING_DEADLINE,
            issuance_rate: DEFAULT_ISSUANCE_RATE,
            issuance_capacity: DEFAULT_ISSUANCE_CAPACITY,
            client_share: DEFAULT_CLIENT_SHARE,
            max_auth_age: None,
            refresh_token_ttl: DEFAULT_REFRESH_TOKEN_TTL,
            grant_ttl: DEFAULT_GRANT_TTL,
            revocation_max_age: DEFAULT_REVOCATION_MAX_AGE,
            stale_revocations: StaleRevocations::FallBackToExp,
            signing_algorithm: None,
        }
    }

    /// Replaces a refresh token's own lifetime
    /// ([`DEFAULT_REFRESH_TOKEN_TTL`] by default); a token also ends at
    /// its grant's absolute end (D6).
    pub fn with_refresh_token_ttl(mut self, ttl: Duration) -> Self {
        self.refresh_token_ttl = ttl;
        self
    }

    /// Replaces a grant's absolute lifetime ([`DEFAULT_GRANT_TTL`] by
    /// default), from its activation (D6).
    pub fn with_grant_ttl(mut self, ttl: Duration) -> Self {
        self.grant_ttl = ttl;
        self
    }

    /// Replaces the revocation list's maximum trusted age
    /// ([`DEFAULT_REVOCATION_MAX_AGE`] by default), measured on the
    /// clock's monotonic reading from the last successful poll (D12;
    /// invariant 47).
    pub fn with_revocation_max_age(mut self, max_age: Duration) -> Self {
        self.revocation_max_age = max_age;
        self
    }

    /// Chooses what a stale revocation list does with a revocation it has
    /// not seen ([`StaleRevocations::FallBackToExp`] by default; D12).
    ///
    /// Either way the list is kept fresh by the handle's
    /// [`crate::RevocationRefresher`], which the host spawns; each variant
    /// says what happens when it is not running.
    pub fn with_stale_revocations(mut self, stale: StaleRevocations) -> Self {
        self.stale_revocations = stale;
        self
    }

    /// A refresh token's own lifetime.
    pub fn refresh_token_ttl(&self) -> Duration {
        self.refresh_token_ttl
    }

    /// A grant's absolute lifetime.
    pub fn grant_ttl(&self) -> Duration {
        self.grant_ttl
    }

    /// The revocation list's maximum trusted age.
    pub fn revocation_max_age(&self) -> Duration {
        self.revocation_max_age
    }

    /// What a stale revocation list does with a revocation it has not
    /// seen.
    pub fn stale_revocations(&self) -> StaleRevocations {
        self.stale_revocations
    }

    /// Requires the person's upstream authentication to be at most
    /// `max_age` old when an authorization request is made (D18a, D18b):
    /// janiform asks the provider with OIDC `max_age` and verifies the
    /// signed `auth_time` of the ID token it returns, refusing one that is
    /// missing or too old. No requirement by default.
    ///
    /// The age is measured at the request's creation (D18b): an
    /// authentication exactly `max_age` old then is fresh (D40). A live
    /// session too old, or with no `auth_time`, signs in again, with
    /// `max_age` this setting in whole seconds; the consent page and its
    /// answer refuse an authentication still too old (`auth_stale`). It is
    /// checked before a remembered consent can skip the page (D13).
    pub fn with_max_auth_age(mut self, max_age: Duration) -> Self {
        self.max_auth_age = Some(max_age);
        self
    }

    /// The freshness requirement of [`Self::with_max_auth_age`], if any.
    pub fn max_auth_age(&self) -> Option<Duration> {
        self.max_auth_age
    }

    /// Replaces the access token lifetime ([`DEFAULT_ACCESS_TOKEN_TTL`] by
    /// default): `exp − iat` of every token. A whole number of seconds,
    /// not zero. It is also how long a Retired key stays published
    /// (ADR-0014).
    pub fn with_access_token_ttl(mut self, ttl: Duration) -> Self {
        self.access_token_ttl = ttl;
        self
    }

    /// Replaces how long a signing key is Current before the next one
    /// takes over ([`DEFAULT_KEY_ROTATION_PERIOD`] by default). Not zero.
    pub fn with_key_rotation_period(mut self, period: Duration) -> Self {
        self.key_rotation_period = period;
        self
    }

    /// Replaces how long a Next key is published before it signs
    /// ([`DEFAULT_KEY_PUBLISH_LEAD`] by default). Not zero, and shorter
    /// than the rotation period.
    pub fn with_key_publish_lead(mut self, lead: Duration) -> Self {
        self.key_publish_lead = lead;
        self
    }

    /// Selects the signature algorithm of each **new** signing key (ADR-0027
    /// D116). An existing key keeps its own and goes on signing or
    /// verifying with it. With no selection, the default, a new key has the
    /// algorithm of the Current key it follows, and the first key of an
    /// empty store is ML-DSA-65 (D115). A host whose tokens are checked by a
    /// server without ML-DSA, or pass a proxy that refuses a header of the
    /// size below, selects Ed25519, or RS256 for a server that knows neither
    /// (RFC 9068, section 2.1, has every one support RS256).
    ///
    /// What each choice protects against, and what it costs:
    ///
    /// | Algorithm | Protects against a quantum computer | Cost |
    /// |---|---|---|
    /// | [`SigningAlgorithm::MlDsa65`] | yes | at least about 4.8 KB on every request, the `Authorization` header; a server that checks the tokens must support ML-DSA |
    /// | [`SigningAlgorithm::MlDsa87`] | yes, with a larger margin | at least about 6.6 KB, which some proxies refuse |
    /// | [`SigningAlgorithm::Ed25519`] | **no** | at least about 0.5 KB; older servers can check the tokens |
    /// | [`SigningAlgorithm::Rs256`] | **no** | at least about 0.9 KB; nearly every server can check the tokens; a new key takes far longer to make, and the request that needs one waits for it |
    ///
    /// **The token grows with its scopes**, and those sizes are for a scope
    /// of a few bytes. With 64 workspace scopes, `workspace:000:notes:read`
    /// to `workspace:063:notes:read` (1,599 bytes), the header line is 6,933
    /// bytes with ML-DSA-65, which nginx accepts by default, and 8,691 with
    /// ML-DSA-87, which it refuses with 400. That was tested with nginx
    /// 1.28.3 on its defaults, over loopback; test the proxies you run.
    /// RS256's line is always 426 bytes longer than Ed25519's. To measure
    /// your own without logging a token, log only this number where the
    /// request is sent: `"Authorization: Bearer ".len() + token.len() + 2`.
    /// A request a proxy refuses never reaches janiform's logs.
    ///
    /// **A change can take two rotations to reach the Current key.** A
    /// rotation promotes the Next key whatever its algorithm, so a Next key
    /// made before the change signs for one period first, and the key made
    /// after it has the new algorithm. That holds for rotation by the clock
    /// and for [`Janiform::rotate_signing_key`], except with `compromised`,
    /// which drops the Next key and makes the Current one at once.
    ///
    /// **During a rollover** an otherwise valid token passes if the reader
    /// already has its signing key or fetches it successfully on that
    /// request. A reader that lacks the Next key when it starts to sign, and
    /// whose refresh for an unknown `kid` is on cooldown
    /// ([`ProviderConfig::jwks_refetch_interval`]), answers 401 to the new
    /// tokens until a successful refresh supplies the key. Janiform's own
    /// validator also refreshes periodically, which the cooldown does not
    /// hold back.
    ///
    /// **Upgrade every instance before selecting ML-DSA on an existing key
    /// store.** From the first ML-DSA key written, as Next already, a
    /// janiform that knows only Ed25519 fails to read the ring: it issues no
    /// token, and refuses them all once its copy is past
    /// [`Self::with_key_ring_deadline`]. To run such a version again, select
    /// Ed25519 and rotate until the ring holds no ML-DSA key in any state:
    /// read each key's algorithm ([`SigningKey::algorithm`]), not this
    /// setting. While instances of both kinds share a store whose ring is
    /// still empty, select Ed25519 until every one is upgraded, or the first
    /// upgraded one to issue writes an ML-DSA key. The same holds for RS256
    /// and a janiform that knows only Ed25519 and ML-DSA, 0.1.1 included
    /// (D124): upgrade every instance before selecting it.
    ///
    /// **An RS256 key is generated on tokio's blocking pool** (D125), so the
    /// handle must be used inside a tokio runtime.
    ///
    /// Instances that select differently share one ring all the same: each
    /// signs with whichever key is Current.
    ///
    /// [`Janiform::rotate_signing_key`]: crate::Janiform::rotate_signing_key
    /// [`SigningKey::algorithm`]: crate::SigningKey::algorithm
    pub fn with_signing_algorithm(mut self, algorithm: SigningAlgorithm) -> Self {
        self.signing_algorithm = Some(algorithm);
        self
    }

    /// Replaces the hard deadline of janiform's own validator's copy of the
    /// key ring ([`DEFAULT_KEY_RING_DEADLINE`] by default): measured on the
    /// clock's monotonic reading from before the last successful load
    /// began, it refuses every bearer token once the copy is that old, until
    /// a reload succeeds, and it reloads from half that age (D28). A load
    /// that takes as long as the deadline leaves no copy to accept with. Not
    /// zero, and
    /// more than twice [`ProviderConfig::jwks_refetch_interval`], which
    /// spaces those reloads.
    pub fn with_key_ring_deadline(mut self, deadline: Duration) -> Self {
        self.key_ring_deadline = deadline;
        self
    }

    /// Replaces the issuance limit's rate, `I` ([`DEFAULT_ISSUANCE_RATE`]
    /// by default): how many token requests a second the deployment's
    /// bucket regains, shared by every instance on one grant store (D12a,
    /// D35). Not zero.
    pub fn with_issuance_rate(mut self, per_second: u32) -> Self {
        self.issuance_rate = per_second;
        self
    }

    /// Replaces the issuance limit's capacity, `B`
    /// ([`DEFAULT_ISSUANCE_CAPACITY`] by default): how many token requests
    /// the deployment's bucket holds when full, its burst. Not zero.
    pub fn with_issuance_capacity(mut self, capacity: u32) -> Self {
        self.issuance_capacity = capacity;
        self
    }

    /// Replaces each client's share of the issuance limit,
    /// `numerator / denominator` ([`DEFAULT_CLIENT_SHARE`], one tenth, by
    /// default): every client has a bucket of its own with that fraction
    /// of the capacity, rounded down, and that fraction of the rate, and a
    /// request is refused when either its client's bucket or the
    /// deployment's is empty. A fraction above 0 and at most 1, whose
    /// share of the capacity is at least one request.
    pub fn with_client_share(mut self, numerator: u32, denominator: u32) -> Self {
        self.client_share = (numerator, denominator);
        self
    }

    /// The issuer, as given.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The resources tokens are issued for, as given.
    pub fn resources(&self) -> &[String] {
        &self.resources
    }

    /// The access token lifetime.
    pub fn access_token_ttl(&self) -> Duration {
        self.access_token_ttl
    }

    /// The key rotation period.
    pub fn key_rotation_period(&self) -> Duration {
        self.key_rotation_period
    }

    /// The key publish lead.
    pub fn key_publish_lead(&self) -> Duration {
        self.key_publish_lead
    }

    /// The algorithm selected for new signing keys, if any. The algorithm
    /// that signs now is the Current key's: [`KeyRing::current`] and
    /// [`SigningKey::algorithm`], of the ring the host's
    /// [`SigningKeyStore::load`] answers.
    ///
    /// [`KeyRing::current`]: crate::KeyRing::current
    /// [`SigningKey::algorithm`]: crate::SigningKey::algorithm
    /// [`SigningKeyStore::load`]: crate::SigningKeyStore::load
    pub fn signing_algorithm(&self) -> Option<SigningAlgorithm> {
        self.signing_algorithm
    }

    /// The own key ring's hard deadline.
    pub fn key_ring_deadline(&self) -> Duration {
        self.key_ring_deadline
    }

    /// The issuance limit's rate, `I`, in token requests a second.
    pub fn issuance_rate(&self) -> u32 {
        self.issuance_rate
    }

    /// The issuance limit's capacity, `B`, in token requests.
    pub fn issuance_capacity(&self) -> u32 {
        self.issuance_capacity
    }

    /// Each client's share of the issuance limit, as `(numerator,
    /// denominator)`.
    pub fn client_share(&self) -> (u32, u32) {
        self.client_share
    }
}
