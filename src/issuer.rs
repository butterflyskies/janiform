//! The issuer core (design page, "Components and boundaries"): the
//! configured authorization server, the signer's read of the key ring with
//! lazy rotation before each signing, and the host's immediate rotation
//! (ADR-0014). It speaks no HTTP.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use base64::Engine as _;
use openidconnect::url::Url;

use crate::clients::{Clients, SPIFFE_JWT};
use crate::clock::Clock;
use crate::config::{AuthorizationServerConfig, ConfigError, ProviderConfig};
use crate::grants::{GrantStore, IssuanceBucket, IssuanceLimit, MemoryGrantStore};
use crate::key_maker::KeyMaker;
use crate::keys::{
    drop_compromised, plan, rotate_away, CompareAndSet, KeyRing, KeyStoreError, Rotation,
    SigningKeyStore,
};
use crate::own_keys::OwnKeys;
use crate::published_keys::PublishedKeys;
use crate::resource::{check_resource, has_written_authority};
use crate::revocations::RevocationList;
use crate::scopes::Scopes;

/// How long a signer may take from reading the ring to signing with it,
/// on the monotonic reading. Past it, the attempt is discarded and the ring
/// read again, so a signer never signs from an over-budget snapshot
/// (ADR-0014, "a signing budget bounds staleness").
pub(crate) const SIGNING_BUDGET: Duration = Duration::from_secs(30);

/// How many times the signer, or a rotation, reads the ring before it
/// gives up: each further attempt follows a lost compare-and-set or an
/// over-budget read.
pub(crate) const MAX_ATTEMPTS: usize = 8;

/// The signing key ring could not be read, written or used.
#[derive(Debug, thiserror::Error)]
pub enum SigningKeyError {
    /// No authorization server is configured on this handle.
    #[error("no authorization server is configured")]
    NotConfigured,
    /// The key store failed.
    #[error(transparent)]
    Store(#[from] KeyStoreError),
    /// No key could be made: the random number generator failed, or the
    /// generation of an RSA key did.
    #[error("no signing key could be made")]
    Random(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// Every attempt lost a compare-and-set to another writer or overran
    /// the signing budget.
    #[error("the key ring could not be updated within {MAX_ATTEMPTS} attempts")]
    Contended,
}

impl SigningKeyError {
    /// The stable reason tag of the `Error` record a failed rotation or a
    /// failed issuance writes.
    pub(crate) fn reason(&self) -> &'static str {
        match self {
            SigningKeyError::Store(_) | SigningKeyError::Contended => "key_store",
            SigningKeyError::Random(_) => "random",
            SigningKeyError::NotConfigured => "not_configured",
        }
    }
}

/// A rotation that happened ([`crate::Janiform::rotate_signing_key`]).
/// It is a success whatever became of its audit record: the record follows
/// the rotation and never undoes it (ADR-0020 D86), and an error here would
/// invite a retry that rotates away from the key this call made.
#[derive(Debug)]
#[must_use = "`audit` says whether the rotation's record was acknowledged"]
pub struct Rotated {
    /// The `RotateSigningKey` record's write: `None` under
    /// [`crate::AuditMode::DiagnosticOnly`], which writes no record;
    /// `Some(Ok(()))` when the sink acknowledged it; `Some(Err(_))` when it
    /// did not.
    pub audit: Option<Result<(), crate::audit::AuditError>>,
}

/// Maps a failed key store call of the signer to
/// [`SigningKeyError::Store`], logging the failed `operation`, a
/// `SigningKeyStore` method name, and never the error: see
/// [`KeyStoreError`].
fn key_store_failed(operation: &'static str) -> impl Fn(KeyStoreError) -> SigningKeyError {
    move |err| {
        tracing::warn!(operation, "signing key store failed");
        SigningKeyError::Store(err)
    }
}

/// A configured authorization server, checked.
pub(crate) struct AuthorizationServer {
    pub(crate) config: AuthorizationServerConfig,
    pub(crate) scopes: Scopes,
    pub(crate) keys: Arc<dyn SigningKeyStore>,
    /// Makes this handle's new signing keys.
    pub(crate) maker: KeyMaker,
    /// The one configured upstream issuer, `ProviderConfig::issuer_url`: the
    /// only value a user token's `jf_idp` may carry (ADR-0017).
    pub(crate) upstream: String,
    /// This handle's validators' copy of the ring (D28).
    pub(crate) own_keys: Arc<OwnKeys>,
    /// The key set `/jwks` serves (#45): a snapshot of the ring's public
    /// keys, which the signer and the host's rotation keep current.
    pub(crate) published: PublishedKeys,
    /// The most `exp − now` may be for its tokens at its validators: the
    /// access token lifetime plus 60 s (D28).
    pub(crate) max_remaining: Duration,
    /// The pre-registered clients (ADR-0016).
    pub(crate) clients: Clients,
    /// The host's grant store (ADR-0012).
    pub(crate) grants: Arc<dyn GrantStore>,
    /// The issuance limit each token request is charged to (D12a, D35),
    /// from the configured rate, capacity and client share.
    pub(crate) issuance: IssuanceLimit,
    /// The issuer, as parsed when it was checked: `compose` routes its
    /// path (D19a).
    pub(crate) issuer_url: Url,
    /// The app's own URLs, each with what it is (`redirect URL` or
    /// `resource`), as parsed when they were checked: `compose` refuses an
    /// issuer path over one on the issuer's origin.
    pub(crate) app_urls: Vec<(&'static str, Url)>,
    /// This handle's copy of the revocation list (D12, D24): its
    /// validators read it, and each revocation made through the handle is
    /// added to it at once (invariant 47).
    pub(crate) revocations: Arc<RevocationList>,
}

/// The most seconds the access token lifetime plus its 60 s allowance may
/// be: 2^52, about 142 million years (#41). Under it, for any clock
/// reading up to 2^52 s: `exp` fits a `u64`; `now` plus the allowance
/// fits a `SystemTime`, which the token endpoint adds without a check;
/// and `exp` is below 2^53, so the `f64` the verifier reads it as is
/// exact and D28's bound on `exp − now` is not crossed by rounding.
const MAX_REMAINING_SECS: u64 = 1 << 52;

/// A token's `exp` for its `iat` and the access token lifetime, both in
/// whole seconds; `None` when a `u64` cannot hold it.
fn expiry(iat: u64, access_token_ttl: Duration) -> Option<u64> {
    iat.checked_add(access_token_ttl.as_secs())
}

/// An access token as signed.
pub(crate) struct Issued {
    /// The compact JWS, a bearer secret.
    pub(crate) token: String,
    /// `expires_in` for the answer that carries it, by [`expires_in`].
    pub(crate) expires_in: u64,
}

impl std::fmt::Debug for Issued {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Issued")
            .field("token", &"<redacted>")
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

/// `expires_in` (RFC 6749, section 5.1: the lifetime from when the response
/// was generated) at `now`, for a token that expires at `exp` with a
/// lifetime of `ttl` seconds: the time left, in whole seconds rounded down
/// (#234). `None` once the token has expired. It is at most the lifetime,
/// even if the host clock was set back since `iat`, and at least 1, for the
/// last part of a second: some clients read 0 as "never expires".
fn expires_in(exp: u64, ttl: u64, now: SystemTime) -> Option<u64> {
    let Ok(now) = now.duration_since(SystemTime::UNIX_EPOCH) else {
        return Some(ttl);
    };
    let left = Duration::from_secs(exp).checked_sub(now)?;
    (!left.is_zero()).then(|| left.as_secs().clamp(1, ttl))
}

/// D12a's bound on the revocation list's live entries, 3 × (`I` × `T` +
/// `B`), with `T` the access token lifetime + 60 s, in whole requests and
/// seconds; saturating, so a bound too large to count is never reached.
fn revocation_bound(config: &AuthorizationServerConfig) -> usize {
    let t = config
        .access_token_ttl()
        .as_secs()
        .saturating_add(crate::bearer::EXP_ALLOWANCE.as_secs());
    let per_window = u64::from(config.issuance_rate())
        .saturating_mul(t)
        .saturating_add(u64::from(config.issuance_capacity()));
    usize::try_from(per_window.saturating_mul(3)).unwrap_or(usize::MAX)
}

impl AuthorizationServer {
    /// Checks `config` against the upstream provider and builds the server.
    pub(crate) fn new(
        config: AuthorizationServerConfig,
        scopes: Scopes,
        keys: Arc<dyn SigningKeyStore>,
        provider: &ProviderConfig,
    ) -> Result<Self, ConfigError> {
        for (setting, d) in [
            ("access_token_ttl", config.access_token_ttl()),
            ("key_rotation_period", config.key_rotation_period()),
            ("key_publish_lead", config.key_publish_lead()),
            ("key_ring_deadline", config.key_ring_deadline()),
            ("refresh_token_ttl", config.refresh_token_ttl()),
            ("grant_ttl", config.grant_ttl()),
            ("revocation_max_age", config.revocation_max_age()),
        ] {
            if d.is_zero() {
                return Err(ConfigError::ZeroDuration { setting });
            }
        }
        if config.access_token_ttl().subsec_nanos() != 0 {
            return Err(ConfigError::FractionalAccessTokenTtl);
        }
        // Each is added to a clock reading at the token endpoint (#84).
        for (setting, d) in [
            ("refresh_token_ttl", config.refresh_token_ttl()),
            ("grant_ttl", config.grant_ttl()),
        ] {
            if crate::config::too_long(d) {
                return Err(ConfigError::DurationTooLong { setting });
            }
        }
        let max_remaining = crate::bearer::max_remaining(config.access_token_ttl())
            .filter(|most| most.as_secs() <= MAX_REMAINING_SECS)
            .ok_or(ConfigError::AccessTokenTtlTooLong)?;
        if config.key_publish_lead() >= config.key_rotation_period() {
            return Err(ConfigError::PublishLeadNotBelowRotation);
        }
        let issuance = issuance_limit(&config)?;
        // The copy is due a reload from half its deadline; a reload held
        // back by the interval past the other half would leave it stale.
        if provider.jwks_refetch_interval >= config.key_ring_deadline() / 2 {
            return Err(ConfigError::RefetchIntervalNotBelowHalfDeadline);
        }
        let (issuer_url, redirect_url) = check_issuer(config.issuer(), &provider.redirect_url)?;
        if config.issuer() == provider.issuer_url {
            return Err(ConfigError::IssuerIsUpstream);
        }
        if config.resources().is_empty() {
            return Err(ConfigError::NoResource);
        }
        let mut app_urls = vec![("redirect URL", redirect_url)];
        for resource in config.resources() {
            let checked = check_resource(resource).map_err(|e| ConfigError::InvalidResource {
                resource: resource.clone(),
                reason: e.to_string(),
            })?;
            app_urls.push(("resource", checked.url));
        }
        let own_keys = Arc::new(OwnKeys::new(
            keys.clone(),
            provider.jwks_refetch_interval,
            config.key_ring_deadline(),
        ));
        let published = PublishedKeys::new(
            keys.clone(),
            provider.jwks_refetch_interval,
            config.key_ring_deadline(),
            config.key_publish_lead(),
        );
        let revocations = Arc::new(RevocationList::new(
            config.issuer(),
            config.revocation_max_age(),
            config.stale_revocations(),
            revocation_bound(&config),
        ));
        Ok(Self {
            revocations,
            config,
            scopes,
            keys,
            maker: KeyMaker::default(),
            upstream: provider.issuer_url.clone(),
            own_keys,
            published,
            max_remaining,
            clients: Clients::default(),
            grants: Arc::new(MemoryGrantStore::default()),
            issuance,
            issuer_url,
            app_urls,
        })
    }

    /// The server with `clients` registered and `grants` as its grant store.
    pub(crate) fn with_clients(
        mut self,
        clients: Clients,
        grants: Arc<dyn GrantStore>,
    ) -> Result<Self, ConfigError> {
        let mut ids: Vec<(&str, _)> = clients.iter().collect();
        // In id order, so the error a host sees does not depend on a map.
        ids.sort_unstable_by_key(|(id, _)| *id);
        for (id, client) in ids {
            if let Some(scope) = client.scopes.iter().find(|s| !self.scopes.is_declared(s)) {
                return Err(ConfigError::ClientScope {
                    client: id.to_string(),
                    scope: scope.clone(),
                });
            }
            if let Some(resource) = client
                .resources
                .iter()
                .find(|r| !self.config.resources().contains(r))
            {
                return Err(ConfigError::ClientResource {
                    client: id.to_string(),
                    resource: resource.clone(),
                });
            }
        }
        self.clients = clients;
        self.grants = grants;
        Ok(self)
    }

    /// The authorization server metadata (RFC 8414, section 2) as a value:
    /// `issuer` verbatim, `scopes_supported` every declared name, left out
    /// when none is declared (section 3.2),
    /// `code_challenge_methods_supported` `["S256"]` (ADR-0002) and
    /// `authorization_response_iss_parameter_supported` `true` (RFC 9207).
    /// It lists the authorization, token and revocation endpoints and the
    /// key set, with `response_types_supported` `["code"]`,
    /// `response_modes_supported` `["query"]`, since every redirect to a
    /// client answers in the query, the three grants the token endpoint
    /// serves, and, for the token and the revocation endpoint each, the
    /// client authentication methods, `private_key_jwt` and `none` for a
    /// public client, with the assertion algorithms. Only the token
    /// endpoint also lists `spiffe_jwt` when enabled (ADR-0025).
    /// Without these lists a client would assume `client_secret_basic`,
    /// which neither endpoint accepts.
    /// `tls_client_certificate_bound_access_tokens` is `true` when a
    /// registered client has certificate-bound tokens, and left out
    /// otherwise (RFC 8705, section 3.3; ADR-0026).
    pub(crate) fn metadata(&self) -> serde_json::Value {
        let issuer = self.config.issuer();
        let mut token_methods = vec!["private_key_jwt", "none"];
        if self
            .clients
            .iter()
            .any(|(_, c)| c.jwt_svid.is_some() && c.client_credentials)
        {
            token_methods.push(SPIFFE_JWT);
        }
        let mut doc = serde_json::json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "revocation_endpoint": format!("{issuer}/revoke"),
            "jwks_uri": format!("{issuer}/jwks"),
            "response_types_supported": ["code"],
            "response_modes_supported": ["query"],
            "grant_types_supported": [
                "authorization_code",
                "client_credentials",
                "refresh_token",
            ],
            "token_endpoint_auth_methods_supported": token_methods,
            "token_endpoint_auth_signing_alg_values_supported": ["EdDSA"],
            "revocation_endpoint_auth_methods_supported": ["private_key_jwt", "none"],
            "revocation_endpoint_auth_signing_alg_values_supported": ["EdDSA"],
            "code_challenge_methods_supported": ["S256"],
            "authorization_response_iss_parameter_supported": true,
        });
        let scopes: Vec<_> = self.scopes.names().collect();
        if !scopes.is_empty() {
            doc["scopes_supported"] = serde_json::json!(scopes);
        }
        if self.clients.any_certificate_bound() {
            doc["tls_client_certificate_bound_access_tokens"] = serde_json::Value::Bool(true);
        }
        doc
    }

    pub(crate) fn rotation(&self) -> Rotation {
        Rotation {
            period: self.config.key_rotation_period(),
            lead: self.config.key_publish_lead(),
            retired_window: self.config.access_token_ttl(),
            algorithm: self.config.signing_algorithm(),
        }
    }

    /// The ring to sign with, and the host clock's reading taken before it
    /// was loaded, which the token's `iat` is not later than (ADR-0014): the
    /// ring is read from the store, lazy rotation writes its change by
    /// compare-and-set, and a writer that loses uses the ring that won. An
    /// attempt that overran [`SIGNING_BUDGET`] is discarded and the ring
    /// read again: making an RSA key counts towards the budget, and a key
    /// that took longer is written all the same, for the next attempt to
    /// sign with. A new key is dated once it is made, so a Next key is
    /// published for the whole lead. A failed store call is logged by its
    /// operation ([`key_store_failed`]).
    pub(crate) async fn signing_ring(
        &self,
        clock: &Arc<dyn Clock>,
    ) -> Result<(KeyRing, SystemTime), SigningKeyError> {
        for _ in 0..MAX_ATTEMPTS {
            let started = clock.monotonic();
            let now = clock.now();
            let ring = self.keys.load().await.map_err(key_store_failed("load"))?;
            // The published key set takes every ring the signer reads or
            // writes, so this instance's first key and lazy rotations are
            // published by `/jwks`'s next answer (#45). Its age counts from
            // before the read.
            self.published.take(&ring, started);
            // The plan is made again once the key it asks for is there.
            let (mut made, mut planned_at) = (None, now);
            let planned = loop {
                let make = |a| made.take().ok_or(a);
                match plan(&ring, planned_at, &self.rotation(), make) {
                    Ok(planned) => break planned,
                    Err(algorithm) => {
                        made = Some(self.maker.make(algorithm).await?);
                        planned_at = clock.now();
                    }
                }
            };
            let ring = match planned {
                None => ring,
                Some(next) => match self
                    .keys
                    .replace(ring.generation(), next.clone())
                    .await
                    .map_err(key_store_failed("replace"))?
                {
                    CompareAndSet::Replaced => {
                        tracing::info!(
                            generation = next.generation(),
                            keys = next.keys().len(),
                            "signing key ring rotated"
                        );
                        // Planned from the read at `started`; the
                        // compare-and-set shows nothing was written since.
                        self.published.take(&next, started);
                        next
                    }
                    CompareAndSet::Conflict => continue,
                },
            };
            if clock.monotonic().saturating_sub(started) > SIGNING_BUDGET {
                continue;
            }
            return Ok((ring, now));
        }
        Err(SigningKeyError::Contended)
    }

    /// Rotates away from the key Current now, at once (ADR-0014). Routinely,
    /// the Next key, or a new key, becomes Current, and the old one is
    /// retired. When `compromised`, every key in the ring first read is
    /// dropped, Retired ones too, since a compromise yields every private key
    /// in the ring (#291), and a new key, begun after this call was, becomes
    /// Current. A key this handle began before the call is dropped too, if
    /// another call writes it meanwhile; once the maker no longer holds the
    /// ids of all of those, so is every key it does not know. Returns the ring
    /// written, or `None` when the ring had no key to rotate. With
    /// `compromised` an empty ring gains a key if this handle ever began one:
    /// a call that still waits for that key would otherwise write it, and now
    /// conflicts.
    pub(crate) async fn rotate(
        &self,
        compromised: bool,
        clock: &Arc<dyn Clock>,
    ) -> Result<Option<KeyRing>, SigningKeyError> {
        // The monotonic reading before each read, for the ages of the
        // published key set (#45) and of this handle's validators' copy
        // (#304).
        let mut read_at = clock.monotonic();
        // Before the read, so that a key begun earlier is either in the ring
        // read or one the maker says may predate this.
        let boundary = compromised.then(|| self.maker.forget());
        let first = self.keys.load().await?;
        let from = match first.current() {
            Some(current) => current.kid().to_string(),
            // Only a routine rotation reads the name.
            None if compromised && self.maker.has_begun() => String::new(),
            None => return Ok(None),
        };
        let leaked: Vec<String> = first.keys().iter().map(|k| k.kid().to_string()).collect();
        let mut ring = first;
        for _ in 0..MAX_ATTEMPTS {
            let dropped: Option<Vec<String>> = boundary.map(|epoch| {
                let kids = ring.keys().iter().map(|k| k.kid().to_string());
                let earlier = kids.filter(|kid| self.maker.may_predate(epoch, kid));
                leaked.iter().cloned().chain(earlier).collect()
            });
            let mut made = None;
            let planned = loop {
                // Read again once a key is made: until the ring is written
                // the old key still signs, so a retirement dated before the
                // making could end before a token signed during it.
                let now = clock.now();
                let make = |a| made.take().ok_or(a);
                let planned = match &dropped {
                    Some(_) if ring.keys().is_empty() => plan(&ring, now, &self.rotation(), make),
                    Some(kids) => drop_compromised(&ring, kids, now, &self.rotation(), make),
                    None => rotate_away(&ring, &from, now, &self.rotation(), make),
                };
                match planned {
                    Ok(planned) => break planned,
                    Err(algorithm) => made = Some(self.maker.make(algorithm).await?),
                }
            };
            let Some(next) = planned else {
                // Another rotation already moved off the key.
                self.published.take(&ring, read_at);
                self.own_keys.take(&ring, read_at);
                return Ok(Some(ring));
            };
            match self.keys.replace(ring.generation(), next.clone()).await? {
                CompareAndSet::Replaced => {
                    tracing::info!(
                        generation = next.generation(),
                        keys = next.keys().len(),
                        compromised,
                        "signing key ring rotated by the host"
                    );
                    // Published, and taken by this handle's validators, at
                    // once (`Janiform::rotate_signing_key`).
                    self.published.take(&next, read_at);
                    self.own_keys.take(&next, read_at);
                    return Ok(Some(next));
                }
                CompareAndSet::Conflict => {
                    read_at = clock.monotonic();
                    ring = self.keys.load().await?;
                }
            }
        }
        Err(SigningKeyError::Contended)
    }
}

/// Who a token is issued to (ADR-0017).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Holder {
    /// A person, signed in through the upstream provider: `sub` is the
    /// upstream subject, and `jf_idp` names the upstream issuer. Built by
    /// the authorization code grant (#25 increment 3).
    User {
        subject: String,
        upstream: String,
        /// The grant the token belongs to, carried as `jf_grant` (D12).
        grant: String,
    },
    /// A client acting for itself: `sub` is its `client_id`, and the token
    /// carries no `jf_idp` and no `jf_grant`.
    Client {
        /// A JWT-SVID caps the issued token's lifetime (ADR-0025).
        /// The lifetime of a one-use client assertion does not.
        expires_by: Option<SystemTime>,
    },
}

/// What one access token is issued for. Every value comes from the grant
/// the caller has already checked; issuance checks again only what keeps
/// a token inside the configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TokenRequest {
    pub(crate) holder: Holder,
    pub(crate) client_id: String,
    /// The one resource the request named, verbatim (D7).
    pub(crate) resource: String,
    /// The granted scope names, unexpanded (D8).
    pub(crate) scope: Vec<String>,
    /// The subject's generation when the grant (or, for a client, the
    /// token) was made, carried as `jf_gen` (D12). Increment 1 has no
    /// generation store: the caller supplies it.
    pub(crate) generation: u64,
}

/// Why no token was issued.
#[derive(Debug, thiserror::Error)]
pub(crate) enum IssueError {
    #[error(transparent)]
    Keys(#[from] SigningKeyError),
    /// The resource is not one the server issues for (`invalid_target`).
    #[error("the resource is not configured")]
    UnknownResource,
    /// A scope name is not declared (`invalid_scope`).
    #[error("a scope is not declared")]
    UndeclaredScope,
    /// A user's upstream issuer is not a configured one (ADR-0017).
    #[error("the upstream issuer is not configured")]
    UnknownUpstream,
    /// The subject, client id or grant id is empty.
    #[error("an identifier is empty")]
    EmptyIdentifier,
    /// The host clock reads before the epoch.
    #[error("the host clock reads before 1970")]
    Clock,
    /// The token had expired once it was signed: the key ring took longer
    /// to read than the token lives, or the host clock was set forward
    /// meanwhile (#234).
    #[error("the token expired before it could be answered")]
    Expired,
}

impl IssueError {
    /// The stable reason tag of the token endpoint's `Error` record when
    /// issuance fails after the request was allowed (D27). The four
    /// request checks repeat ones the endpoint made already, so their
    /// tags mark a broken invariant, not a refusal.
    pub(crate) fn reason(&self) -> &'static str {
        match self {
            IssueError::Keys(err) => err.reason(),
            IssueError::Clock => "clock",
            IssueError::Expired => "expired",
            IssueError::UnknownResource => "unknown_resource",
            IssueError::UndeclaredScope => "undeclared_scope",
            IssueError::UnknownUpstream => "unknown_upstream",
            IssueError::EmptyIdentifier => "empty_identifier",
        }
    }
}

impl AuthorizationServer {
    /// Issues one access token (ADR-0013): a compact JWS whose header is
    /// exactly the Current key's `alg` and `kid`, and `typ` `at+jwt`, and
    /// whose claims are exactly `iss`, `sub`, `aud` (one string),
    /// `client_id`, `scope`, `iat` (the host clock, whole seconds), `exp`
    /// (`iat` plus the access token lifetime, capped at the JWT-SVID's
    /// expiry when present), `jti` (16 random bytes,
    /// base64url) and `jf_gen`, with `jf_idp` and `jf_grant` on a user's
    /// token only. The ring is read, and lazily rotated, before the
    /// signing (ADR-0014).
    ///
    /// The clock is read once more after the signing, and that one reading
    /// decides both whether the token is answered and its `expires_in`, so
    /// the two never disagree (#234). An expired token is an error.
    ///
    /// `from` is the clock's reading that the `live_until` of the grant's or
    /// subject's record was counted from. `iat` is that reading, however long
    /// the store and the attempts to read the ring took since, so
    /// `exp` + 60 s never passes `live_until` (D12a, #245). It is never later
    /// than the ring's own reading, which it would be if the clock was set
    /// back meanwhile: `exp` stays within the Retired window of the key
    /// (ADR-0014).
    ///
    /// With `leaf`, the SHA-256 thumbprint of the client's proven
    /// certificate, the token also carries `cnf` with that thumbprint as
    /// its one member, `x5t#S256` (RFC 8705, section 3.1; ADR-0026).
    ///
    /// Crate-internal: no public function mints a token (D26).
    pub(crate) async fn issue_bound(
        &self,
        req: &TokenRequest,
        clock: &Arc<dyn Clock>,
        from: SystemTime,
        leaf: Option<[u8; 32]>,
    ) -> Result<Issued, IssueError> {
        if !self.config.resources().contains(&req.resource) {
            return Err(IssueError::UnknownResource);
        }
        if !req.scope.iter().all(|s| self.scopes.is_declared(s)) {
            return Err(IssueError::UndeclaredScope);
        }
        if req.client_id.is_empty() {
            return Err(IssueError::EmptyIdentifier);
        }
        let mut claims = serde_json::Map::new();
        let subject = match &req.holder {
            Holder::User {
                subject,
                upstream,
                grant,
            } => {
                if *upstream != self.upstream {
                    return Err(IssueError::UnknownUpstream);
                }
                if subject.is_empty() || grant.is_empty() {
                    return Err(IssueError::EmptyIdentifier);
                }
                claims.insert("jf_idp".into(), upstream.clone().into());
                claims.insert("jf_grant".into(), grant.clone().into());
                subject.clone()
            }
            Holder::Client { .. } => req.client_id.clone(),
        };
        let (ring, now) = self.signing_ring(clock).await?;
        let key = ring
            .current()
            .expect("the signing ring has a Current key: an empty one gains one first");
        let iat = from
            .min(now)
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|_| IssueError::Clock)?
            .as_secs();
        // The lifetime is at most 2^52 s (`MAX_REMAINING_SECS`), so this is
        // `None` only for a clock within 2^52 s of `u64::MAX`, which no
        // Unix `SystemTime` reads.
        let exp = expiry(iat, self.config.access_token_ttl()).ok_or(IssueError::Clock)?;
        let exp = match req.holder {
            Holder::Client {
                expires_by: Some(limit),
            } => {
                // The audit, service generation and signing ring reads
                // can outlive the credential. Check again before signing,
                // as well as the common check after signing (#234).
                let cap = limit
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .map_err(|_| IssueError::Clock)?
                    .as_secs();
                if from >= limit || now >= limit || clock.now() >= limit || cap <= iat {
                    return Err(IssueError::Expired);
                }
                exp.min(cap)
            }
            _ => exp,
        };
        let jti: [u8; 16] = rand::random();
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        claims.insert("iss".into(), self.config.issuer().into());
        claims.insert("sub".into(), subject.into());
        claims.insert("aud".into(), req.resource.clone().into());
        claims.insert("client_id".into(), req.client_id.clone().into());
        claims.insert("scope".into(), req.scope.join(" ").into());
        claims.insert("iat".into(), iat.into());
        claims.insert("exp".into(), exp.into());
        claims.insert("jti".into(), b64.encode(jti).into());
        claims.insert("jf_gen".into(), req.generation.into());
        if let Some(leaf) = leaf {
            claims.insert(
                "cnf".into(),
                serde_json::json!({ "x5t#S256": b64.encode(leaf) }),
            );
        }
        let header = serde_json::json!({
            "alg": key.algorithm().name(),
            "typ": "at+jwt",
            "kid": key.kid(),
        });
        let input = format!(
            "{}.{}",
            b64.encode(header.to_string()),
            b64.encode(serde_json::Value::Object(claims).to_string())
        );
        let signature = key.sign(input.as_bytes());
        let ttl = exp - iat;
        Ok(Issued {
            token: format!("{input}.{}", b64.encode(signature)),
            expires_in: expires_in(exp, ttl, clock.now()).ok_or(IssueError::Expired)?,
        })
    }

    /// [`AuthorizationServer::issue_bound`] for a token bound to no
    /// certificate.
    #[cfg(test)]
    pub(crate) async fn issue(
        &self,
        req: &TokenRequest,
        clock: &Arc<dyn Clock>,
        from: SystemTime,
    ) -> Result<Issued, IssueError> {
        self.issue_bound(req, clock, from, None).await
    }
}

/// One second, in nanoseconds.
const SECOND_NANOS: u128 = 1_000_000_000;

/// The issuance limit `config` names (D12a, D35), checked: the
/// deployment's bucket holds `B` and regains one charge every `1 / I`
/// seconds; each client's holds `B × share`, rounded down, and regains one
/// every `1 / (I × share)` seconds. Each interval is rounded up to a whole
/// nanosecond, so no bucket refills faster than configured.
pub(crate) fn issuance_limit(
    config: &AuthorizationServerConfig,
) -> Result<IssuanceLimit, ConfigError> {
    let rate = config.issuance_rate();
    let capacity = config.issuance_capacity();
    let (numerator, denominator) = config.client_share();
    for (setting, value) in [("issuance_rate", rate), ("issuance_capacity", capacity)] {
        if value == 0 {
            return Err(ConfigError::ZeroIssuanceLimit { setting });
        }
    }
    if numerator == 0 || denominator == 0 || numerator > denominator {
        return Err(ConfigError::InvalidClientShare {
            numerator,
            denominator,
        });
    }
    // At most `capacity`, since the share is at most 1.
    let client_capacity =
        u32::try_from(u64::from(capacity) * u64::from(numerator) / u64::from(denominator))
            .expect("a share of at most 1 of a u32 fits a u32");
    if client_capacity == 0 {
        return Err(ConfigError::ClientShareBelowOne);
    }
    // Nanoseconds per charge, rounded up: 1e9 / rate, and for a client
    // 1e9 × denominator / (rate × numerator), at most 1e9 × u32::MAX.
    let interval = |per: u128, over: u128| {
        let nanos = (SECOND_NANOS * per).div_ceil(over);
        Duration::from_nanos(u64::try_from(nanos).expect("at most 1e9 × u32::MAX nanoseconds"))
    };
    Ok(IssuanceLimit {
        deployment: IssuanceBucket {
            capacity,
            interval: interval(1, u128::from(rate)),
        },
        client: IssuanceBucket {
            capacity: client_capacity,
            interval: interval(
                u128::from(denominator),
                u128::from(rate) * u128::from(numerator),
            ),
        },
    })
}

/// Whether `text` holds only what a URI may (RFC 3986, section 2):
/// reserved and unreserved characters, and `%` before two hex digits.
fn is_uri_text(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.iter().enumerate().all(|(i, &b)| match b {
        b'%' => {
            matches!(bytes.get(i + 1..i + 3), Some(hex) if hex.iter().all(u8::is_ascii_hexdigit))
        }
        _ => b.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=".contains(&b),
    })
}

/// Checks the issuer: an `https` URL with a host and no user information,
/// query or fragment (RFC 8414, section 2), on the origin of the redirect
/// URL. Answers both, parsed. The text itself holds only what a URI may:
/// the parser strips or encodes anything else, but the metadata and each
/// token's `iss` carry the text (#225).
fn check_issuer(issuer: &str, redirect_url: &str) -> Result<(Url, Url), ConfigError> {
    let invalid = |reason: &str| ConfigError::InvalidIssuer {
        reason: reason.to_string(),
    };
    if !is_uri_text(issuer) {
        return Err(invalid(
            "an issuer has no whitespace or other character a URL must encode, and two hex \
             digits after each %",
        ));
    }
    let url = Url::parse(issuer).map_err(|e| invalid(&e.to_string()))?;
    if url.scheme() != "https" || url.host().is_none() || !has_written_authority(issuer) {
        return Err(invalid("an issuer is an https URL with `://` and a host"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(invalid("an issuer has no user information"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(invalid("an issuer has no query or fragment"));
    }
    let redirect = Url::parse(redirect_url).map_err(|e| ConfigError::InvalidRedirectUrl {
        reason: e.to_string(),
    })?;
    if url.origin() != redirect.origin() {
        return Err(ConfigError::IssuerOrigin);
    }
    Ok((url, redirect))
}

#[cfg(test)]
mod algorithms;
#[cfg(test)]
mod deadline_model;
#[cfg(test)]
mod harness;
#[cfg(test)]
mod issue_model;
#[cfg(test)]
mod oracle;
#[cfg(test)]
mod ring_model;
#[cfg(test)]
mod round_trip;
#[cfg(test)]
mod rs256;
#[cfg(test)]
mod verified_clients;
#[cfg(test)]
mod verified_scopes;

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::{expiry, AuthorizationServer, MAX_REMAINING_SECS};
    use crate::config::{AuthorizationServerConfig, ConfigError, ProviderConfig};
    use crate::keys::MemorySigningKeyStore;
    use crate::scopes::{DefaultScopes, Scopes};

    fn provider() -> ProviderConfig {
        ProviderConfig::new("https://idp.test", "app", "https://app.test/auth/callback")
    }

    fn build(config: AuthorizationServerConfig) -> Result<AuthorizationServer, ConfigError> {
        AuthorizationServer::new(
            config,
            Scopes::new([], DefaultScopes::None).unwrap(),
            Arc::new(MemorySigningKeyStore::default()),
            &provider(),
        )
    }

    fn config() -> AuthorizationServerConfig {
        AuthorizationServerConfig::new("https://app.test/oauth", ["https://app.test/mcp"])
    }

    #[test]
    fn a_correct_configuration_is_accepted() {
        assert!(build(config()).is_ok());
    }

    #[test]
    fn every_zero_lifetime_is_refused() {
        let zero = Duration::ZERO;
        for (c, setting) in [
            (config().with_access_token_ttl(zero), "access_token_ttl"),
            (
                config().with_key_rotation_period(zero),
                "key_rotation_period",
            ),
            (config().with_key_publish_lead(zero), "key_publish_lead"),
            (config().with_key_ring_deadline(zero), "key_ring_deadline"),
        ] {
            assert_eq!(build(c).err(), Some(ConfigError::ZeroDuration { setting }));
        }
    }

    #[test]
    fn a_fractional_access_token_ttl_and_a_long_publish_lead_are_refused() {
        assert_eq!(
            build(config().with_access_token_ttl(Duration::from_millis(1500))).err(),
            Some(ConfigError::FractionalAccessTokenTtl)
        );
        let p = Duration::from_secs(600);
        for lead in [p, p + Duration::from_secs(1)] {
            assert_eq!(
                build(
                    config()
                        .with_key_rotation_period(p)
                        .with_key_publish_lead(lead)
                )
                .err(),
                Some(ConfigError::PublishLeadNotBelowRotation)
            );
        }
        assert!(build(
            config()
                .with_key_rotation_period(p)
                .with_key_publish_lead(p - Duration::from_secs(1))
        )
        .is_ok());
    }

    #[test]
    fn an_access_token_ttl_too_long_for_the_expiry_allowance_is_refused() {
        // With its 60 s allowance the lifetime may be 2^52 seconds and no
        // more (#41). The first two do not fit a `Duration` either; the
        // next two fit one, and were accepted before.
        let most = (1 << 52) - 60;
        for secs in [
            u64::MAX,
            u64::MAX - 59,
            u64::MAX - 60,
            i64::MAX as u64 - 60,
            most + 1,
        ] {
            assert_eq!(
                build(config().with_access_token_ttl(Duration::from_secs(secs))).err(),
                Some(ConfigError::AccessTokenTtlTooLong),
                "{secs}"
            );
        }
        assert!(build(config().with_access_token_ttl(Duration::from_secs(most))).is_ok());
    }

    #[test]
    fn a_refresh_token_or_grant_lifetime_over_the_limit_is_refused() {
        // Each is added to a clock reading at the token endpoint, as a
        // plain `SystemTime + Duration` (#84). Both were accepted before.
        let most = Duration::from_secs(crate::config::MAX_LIFETIME_SECS);
        let over = [
            most + Duration::from_nanos(1),
            Duration::from_secs(i64::MAX as u64),
            Duration::MAX,
        ];
        for d in over {
            assert_eq!(
                build(config().with_refresh_token_ttl(d)).err(),
                Some(ConfigError::DurationTooLong {
                    setting: "refresh_token_ttl"
                }),
                "{d:?}"
            );
            assert_eq!(
                build(config().with_grant_ttl(d)).err(),
                Some(ConfigError::DurationTooLong {
                    setting: "grant_ttl"
                }),
                "{d:?}"
            );
        }
        assert!(build(config().with_refresh_token_ttl(most).with_grant_ttl(most)).is_ok());
        // What the limit is for: the sum the token endpoint makes, at a
        // clock as late as the limit itself.
        let late = std::time::SystemTime::UNIX_EPOCH + most;
        assert!(late.checked_add(most).is_some());
    }

    #[test]
    fn an_expiry_is_the_issue_time_plus_the_lifetime_or_nothing() {
        assert_eq!(expiry(7, Duration::from_secs(300)), Some(307));
        // Past what a `u64` holds there is no `exp`, where the sum
        // panicked in a debug build and wrapped in a release one.
        assert_eq!(expiry(u64::MAX - 299, Duration::from_secs(300)), None);
        assert_eq!(
            expiry(u64::MAX - 300, Duration::from_secs(300)),
            Some(u64::MAX)
        );
    }

    /// What the limit is for: with the longest lifetime a host can set,
    /// and a clock as late as 2^52 s, everything downstream of the
    /// configuration can still count.
    #[test]
    fn the_longest_lifetime_leaves_every_later_sum_countable() {
        let late = 1u64 << 52;
        let longest = Duration::from_secs(MAX_REMAINING_SECS - 60);
        // `exp` fits, and reads back exactly from the `f64` a verifier
        // parses it into.
        let exp = expiry(late, longest).expect("exp fits a u64");
        assert_eq!(exp, (1 << 53) - 60);
        assert_eq!((exp as f64) as u64, exp);
        assert_eq!(((exp + 1) as f64) as u64, exp + 1);
        // The token endpoint's `now + max_remaining` (`src/token.rs`)
        // is a plain `SystemTime + Duration`: it must not overflow.
        let now = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(late);
        assert!(now
            .checked_add(Duration::from_secs(MAX_REMAINING_SECS))
            .is_some());
        // One doubling of the limit is already inexact for a verifier.
        let past = (1u64 << 53) + 1;
        assert_ne!((past as f64) as u64, past);
    }

    #[test]
    fn a_refetch_interval_not_below_half_the_key_ring_deadline_is_refused() {
        let with = |interval: Duration, deadline: Duration| {
            AuthorizationServer::new(
                config().with_key_ring_deadline(deadline),
                Scopes::new([], DefaultScopes::None).unwrap(),
                Arc::new(MemorySigningKeyStore::default()),
                &provider().with_jwks_refetch_interval(interval),
            )
        };
        let d = Duration::from_secs(300);
        for interval in [d / 2, d / 2 + Duration::from_nanos(1), d, d * 2] {
            assert_eq!(
                with(interval, d).err(),
                Some(ConfigError::RefetchIntervalNotBelowHalfDeadline),
                "{interval:?}"
            );
        }
        for interval in [d / 2 - Duration::from_nanos(1), Duration::ZERO] {
            assert!(with(interval, d).is_ok(), "{interval:?}");
        }
        // The defaults, 60 s against 300 s, are accepted.
        assert!(with(
            crate::config::DEFAULT_JWKS_REFETCH_INTERVAL,
            crate::config::DEFAULT_KEY_RING_DEADLINE
        )
        .is_ok());
    }

    #[test]
    fn the_issuer_is_https_on_the_redirect_urls_origin_and_not_the_upstream() {
        for bad in [
            "http://app.test/oauth",
            "https://app.test/oauth?x=1",
            "https://app.test/oauth#f",
            "https://u@app.test/oauth",
            "not a url",
            // The parser reads each as `https://app.test/oauth`; the
            // metadata and `iss` would carry the text.
            "https:/app.test/oauth",
            "https:app.test/oauth",
            "https:///app.test/oauth",
            // The parser strips or encodes these; the metadata would not.
            "https://app.test/oauth ",
            " https://app.test/oauth",
            "https://app.test/oauth\n",
            "https://app.test/oa\tuth",
            "https://app.test/oa uth",
            "https://app.test/oa\"uth",
            "https://app.test/oäuth",
            "https://bücher.test/oauth",
            "https://app.test/o%zz",
            "https://app.test/oauth%2",
            "https://app.test/oauth%",
        ] {
            let got = build(AuthorizationServerConfig::new(
                bad,
                ["https://app.test/mcp"],
            ));
            assert!(
                matches!(got, Err(ConfigError::InvalidIssuer { .. })),
                "{bad}"
            );
        }
        assert!(build(AuthorizationServerConfig::new(
            "https://app.test/o%20a%C3%a4uth",
            ["https://app.test/mcp"],
        ))
        .is_ok());
        for other_origin in [
            "https://other.test/oauth",
            "https://app.test:8443/oauth",
            "https://sub.app.test/oauth",
        ] {
            assert_eq!(
                build(AuthorizationServerConfig::new(
                    other_origin,
                    ["https://app.test/mcp"]
                ))
                .err(),
                Some(ConfigError::IssuerOrigin),
                "{other_origin}"
            );
        }
        let upstream_here = ProviderConfig::new(
            "https://app.test/oauth",
            "app",
            "https://app.test/auth/callback",
        );
        let got = AuthorizationServer::new(
            config(),
            Scopes::new([], DefaultScopes::None).unwrap(),
            Arc::new(MemorySigningKeyStore::default()),
            &upstream_here,
        );
        assert_eq!(got.err(), Some(ConfigError::IssuerIsUpstream));
    }

    #[test]
    fn the_resources_are_checked_as_a_resource_server_checks_them() {
        let none: [&str; 0] = [];
        assert_eq!(
            build(AuthorizationServerConfig::new(
                "https://app.test/oauth",
                none
            ))
            .err(),
            Some(ConfigError::NoResource)
        );
        for bad in [
            "http://app.test/mcp",
            "https://app.test/mcp?x",
            "https://app.test/mcp ",
            "urn:x",
        ] {
            let got = build(AuthorizationServerConfig::new(
                "https://app.test/oauth",
                ["https://app.test/ok", bad],
            ));
            assert!(
                matches!(&got, Err(ConfigError::InvalidResource { resource, .. }) if resource == bad),
                "{bad}"
            );
        }
    }

    /// With nothing configured, the issuance limit is the documented
    /// default, written out here: the deployment holds 1,000 requests and
    /// regains one every 10 ms (100 a second); each client holds 100 and
    /// regains one every 100 ms (10 a second).
    #[test]
    fn the_issuance_limit_defaults_to_100_a_second_1000_at_once_and_a_tenth_per_client() {
        use crate::grants::{IssuanceBucket, IssuanceLimit};
        let c = config();
        assert_eq!(c.issuance_rate(), 100);
        assert_eq!(c.issuance_capacity(), 1000);
        assert_eq!(c.client_share(), (1, 10));
        assert_eq!(
            build(c).unwrap().issuance,
            IssuanceLimit {
                deployment: IssuanceBucket {
                    capacity: 1000,
                    interval: Duration::from_millis(10),
                },
                client: IssuanceBucket {
                    capacity: 100,
                    interval: Duration::from_millis(100),
                },
            }
        );
    }

    /// The configured limit, worked by hand: a rate that does not divide a
    /// second is rounded up to whole nanoseconds, never down, so no bucket
    /// refills faster than configured; a client's capacity is rounded
    /// down.
    #[test]
    fn the_issuance_limit_is_rounded_toward_fewer_requests() {
        use crate::grants::{IssuanceBucket, IssuanceLimit};
        let got = build(
            config()
                .with_issuance_rate(3)
                .with_issuance_capacity(10)
                .with_client_share(1, 3),
        )
        .unwrap()
        .issuance;
        assert_eq!(
            got,
            IssuanceLimit {
                // 1e9 / 3 = 333,333,333.3 ns, rounded up.
                deployment: IssuanceBucket {
                    capacity: 10,
                    interval: Duration::from_nanos(333_333_334),
                },
                // 10 / 3 = 3.3, rounded down; 1 / (3 × 1/3) = 1 s.
                client: IssuanceBucket {
                    capacity: 3,
                    interval: Duration::from_secs(1),
                },
            }
        );
        // A share of the whole: the client's bucket is the deployment's.
        let whole = build(config().with_client_share(7, 7)).unwrap().issuance;
        assert_eq!(whole.client, whole.deployment);
        // The largest values fit.
        assert!(build(
            config()
                .with_issuance_rate(1)
                .with_issuance_capacity(u32::MAX)
                .with_client_share(1, u32::MAX)
        )
        .is_ok());
    }

    #[test]
    fn a_zero_issuance_limit_or_a_share_outside_zero_to_one_is_refused() {
        assert_eq!(
            build(config().with_issuance_rate(0)).err(),
            Some(ConfigError::ZeroIssuanceLimit {
                setting: "issuance_rate"
            })
        );
        assert_eq!(
            build(config().with_issuance_capacity(0)).err(),
            Some(ConfigError::ZeroIssuanceLimit {
                setting: "issuance_capacity"
            })
        );
        for (numerator, denominator) in [(0, 10), (1, 0), (0, 0), (11, 10), (2, 1)] {
            assert_eq!(
                build(config().with_client_share(numerator, denominator)).err(),
                Some(ConfigError::InvalidClientShare {
                    numerator,
                    denominator
                }),
                "{numerator}/{denominator}"
            );
        }
        for (numerator, denominator) in [(1, 1), (10, 10), (1, 1000)] {
            assert!(
                build(config().with_client_share(numerator, denominator)).is_ok(),
                "{numerator}/{denominator}"
            );
        }
    }

    /// A share whose part of the capacity rounds down to nothing would
    /// refuse every request of every client: refused, and one request
    /// exactly is accepted.
    #[test]
    fn a_client_share_below_one_request_is_refused() {
        let c = || config().with_issuance_capacity(10);
        assert_eq!(
            build(c().with_client_share(1, 11)).err(),
            Some(ConfigError::ClientShareBelowOne)
        );
        assert!(build(c().with_client_share(1, 10)).is_ok());
    }

    /// Each issuance failure's audit tag, as the CHANGELOG and AGENTS.md
    /// document them: these strings are what a host matches on, so each
    /// variant is pinned to its own.
    #[test]
    fn each_issuance_failure_has_its_documented_tag() {
        use super::{IssueError, SigningKeyError};
        use crate::keys::KeyStoreError;
        let boxed = || -> Box<dyn std::error::Error + Send + Sync> { "down".into() };
        for (err, tag) in [
            (
                IssueError::Keys(SigningKeyError::Store(KeyStoreError::Backend(boxed()))),
                "key_store",
            ),
            (IssueError::Keys(SigningKeyError::Contended), "key_store"),
            (IssueError::Keys(SigningKeyError::Random(boxed())), "random"),
            (
                IssueError::Keys(SigningKeyError::NotConfigured),
                "not_configured",
            ),
            (IssueError::Clock, "clock"),
            (IssueError::UnknownResource, "unknown_resource"),
            (IssueError::UndeclaredScope, "undeclared_scope"),
            (IssueError::UnknownUpstream, "unknown_upstream"),
            (IssueError::EmptyIdentifier, "empty_identifier"),
        ] {
            assert_eq!(err.reason(), tag, "{err:?}");
        }
    }
}
