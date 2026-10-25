//! The issuer core (design page, "Components and boundaries"): the
//! configured authorization server, the signer's read of the key ring with
//! lazy rotation before each signing, and the host's immediate rotation
//! (ADR-0014). It speaks no HTTP.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use openidconnect::url::Url;

use crate::clock::Clock;
use crate::config::{AuthorizationServerConfig, ConfigError, ProviderConfig};
use crate::keys::{
    fresh_seed, plan, rotate_away, CompareAndSet, KeyRing, KeyStoreError, Rotation, SigningKeyStore,
};
use crate::resource::check_resource;
use crate::scopes::Scopes;

/// How long a signer may take from reading the ring to signing with it,
/// on the monotonic reading. Past it, the attempt is discarded and the ring
/// read again, so a signer never signs from an over-budget snapshot
/// (ADR-0014, "a signing budget bounds staleness").
#[allow(dead_code)] // inc1-later: read by issuance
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
    /// The operating system's random number generator failed, so no key
    /// could be made.
    #[error("the random number generator failed")]
    Random(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// Every attempt lost a compare-and-set to another writer or overran
    /// the signing budget.
    #[error("the key ring could not be updated within {MAX_ATTEMPTS} attempts")]
    Contended,
}

/// A configured authorization server, checked.
#[allow(dead_code)] // inc1-later: `scopes` and `upstream` are read by issuance
pub(crate) struct AuthorizationServer {
    pub(crate) config: AuthorizationServerConfig,
    pub(crate) scopes: Scopes,
    pub(crate) keys: Arc<dyn SigningKeyStore>,
    /// The one configured upstream issuer, `ProviderConfig::issuer_url`: the
    /// only value a user token's `jf_idp` may carry (ADR-0017).
    pub(crate) upstream: String,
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
        ] {
            if d.is_zero() {
                return Err(ConfigError::ZeroDuration { setting });
            }
        }
        if config.access_token_ttl().subsec_nanos() != 0 {
            return Err(ConfigError::FractionalAccessTokenTtl);
        }
        if config.key_publish_lead() >= config.key_rotation_period() {
            return Err(ConfigError::PublishLeadNotBelowRotation);
        }
        check_issuer(config.issuer(), &provider.redirect_url)?;
        if config.issuer() == provider.issuer_url {
            return Err(ConfigError::IssuerIsUpstream);
        }
        if config.resources().is_empty() {
            return Err(ConfigError::NoResource);
        }
        for resource in config.resources() {
            check_resource(resource).map_err(|e| ConfigError::InvalidResource {
                resource: resource.clone(),
                reason: e.to_string(),
            })?;
        }
        Ok(Self {
            config,
            scopes,
            keys,
            upstream: provider.issuer_url.clone(),
        })
    }

    pub(crate) fn rotation(&self) -> Rotation {
        Rotation {
            period: self.config.key_rotation_period(),
            lead: self.config.key_publish_lead(),
            retired_window: self.config.access_token_ttl(),
        }
    }

    /// The ring to sign with, and the host clock's reading taken before it
    /// was loaded, which the token's `iat` is read from (ADR-0014): the
    /// ring is read from the store, lazy rotation writes its change by
    /// compare-and-set, and a writer that loses uses the ring that won. An
    /// attempt that overran [`SIGNING_BUDGET`] is discarded and the ring
    /// read again.
    #[allow(dead_code)] // inc1-later: called by issuance
    pub(crate) async fn signing_ring(
        &self,
        clock: &Arc<dyn Clock>,
    ) -> Result<(KeyRing, SystemTime), SigningKeyError> {
        for _ in 0..MAX_ATTEMPTS {
            let started = clock.monotonic();
            let now = clock.now();
            let ring = self.keys.load().await?;
            let ring = match plan(&ring, now, &self.rotation(), seed()?) {
                None => ring,
                Some(next) => match self.keys.replace(ring.generation(), next.clone()).await? {
                    CompareAndSet::Replaced => {
                        tracing::info!(
                            generation = next.generation(),
                            keys = next.keys().len(),
                            "signing key ring rotated"
                        );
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

    /// Rotates away from the key Current now, at once: the Next key, or a
    /// new key, becomes Current, and the old one is retired, or dropped
    /// when `compromised` (ADR-0014). Returns the ring written, or `None`
    /// when the ring had no key to rotate.
    pub(crate) async fn rotate(
        &self,
        compromised: bool,
        clock: &Arc<dyn Clock>,
    ) -> Result<Option<KeyRing>, SigningKeyError> {
        let first = self.keys.load().await?;
        let Some(from) = first.current().map(|k| k.kid().to_string()) else {
            return Ok(None);
        };
        let mut ring = first;
        for _ in 0..MAX_ATTEMPTS {
            let now = clock.now();
            let Some(next) = rotate_away(&ring, &from, compromised, now, &self.rotation(), seed()?)
            else {
                // Another rotation already moved off the key.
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
                    return Ok(Some(next));
                }
                CompareAndSet::Conflict => ring = self.keys.load().await?,
            }
        }
        Err(SigningKeyError::Contended)
    }
}

fn seed() -> Result<[u8; 32], SigningKeyError> {
    fresh_seed().map_err(|e| SigningKeyError::Random(Box::new(e)))
}

/// Checks the issuer: an `https` URL with a host and no user information,
/// query or fragment (RFC 8414, section 2), on the origin of the redirect
/// URL.
fn check_issuer(issuer: &str, redirect_url: &str) -> Result<(), ConfigError> {
    let invalid = |reason: &str| ConfigError::InvalidIssuer {
        reason: reason.to_string(),
    };
    let url = Url::parse(issuer).map_err(|e| invalid(&e.to_string()))?;
    if url.scheme() != "https" || url.host().is_none() {
        return Err(invalid("an issuer is an https URL with a host"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(invalid("an issuer has no user information"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(invalid("an issuer has no query or fragment"));
    }
    let redirect = Url::parse(redirect_url).map_err(|_| ConfigError::IssuerOrigin)?;
    if url.origin() != redirect.origin() {
        return Err(ConfigError::IssuerOrigin);
    }
    Ok(())
}

#[cfg(test)]
mod ring_model;

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::AuthorizationServer;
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
    fn the_issuer_is_https_on_the_redirect_urls_origin_and_not_the_upstream() {
        for bad in [
            "http://app.test/oauth",
            "https://app.test/oauth?x=1",
            "https://app.test/oauth#f",
            "https://u@app.test/oauth",
            "not a url",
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
        for bad in ["http://app.test/mcp", "https://app.test/mcp?x", "urn:x"] {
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
}
