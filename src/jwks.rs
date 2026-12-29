//! The provider's signing keys, and their refresh when a token names a key
//! id janiform does not hold (ADR-0008).

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwap;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use openidconnect::core::{CoreIdToken, CoreIdTokenClaims, CoreIdTokenVerifier, CoreJsonWebKeySet};
use openidconnect::{
    ClaimsVerificationError, ClientId, DiscoveryError, HttpClientError, IssuerUrl, JsonWebKey as _,
    JsonWebKeySetUrl, Nonce,
};
use serde::Deserialize;

use crate::clock::Clock;
use crate::oidc::{error_chain, ASYMMETRIC_ALGS};
use crate::BoxFut;

/// Why a key set could not be fetched.
pub(crate) type FetchError = DiscoveryError<HttpClientError<reqwest::Error>>;

/// The keys read from a `jwks_uri`, in the type their reader verifies with:
/// openidconnect's key set for ID tokens ([`Keys`]), and [`RemoteKeys`] for
/// an external authorization server's bearer tokens (ADR-0027 D119).
///
/// [`RemoteKeys`]: crate::remote_keys::RemoteKeys
pub(crate) trait FetchedKeys: Sized {
    /// Fetches the key set at `uri`, in one request.
    fn fetch<'a>(
        uri: &'a JsonWebKeySetUrl,
        http: &'a reqwest::Client,
    ) -> BoxFut<'a, Result<Self, FetchError>>;

    /// How many keys it holds.
    fn count(&self) -> usize;

    /// Whether it holds a key with id `kid`, whatever its type.
    fn holds(&self, kid: &str) -> bool;
}

impl FetchedKeys for CoreJsonWebKeySet {
    fn fetch<'a>(
        uri: &'a JsonWebKeySetUrl,
        http: &'a reqwest::Client,
    ) -> BoxFut<'a, Result<Self, FetchError>> {
        Box::pin(CoreJsonWebKeySet::fetch_async(uri, http))
    }

    fn count(&self) -> usize {
        self.keys().len()
    }

    fn holds(&self, kid: &str) -> bool {
        self.keys()
            .iter()
            .any(|k| k.key_id().is_some_and(|id| id.as_str() == kid))
    }
}

/// The cached key set and where it came from. A refetch replaces it, at
/// most once per interval and one fetch at a time (ADR-0008).
pub(crate) struct KeySet<S> {
    /// The `jwks_uri` from discovery. Refetches go here only; discovery is
    /// never run again.
    uri: JsonWebKeySetUrl,
    /// The key set tokens are verified against. A refetch replaces it.
    set: ArcSwap<S>,
    /// When a refetch was last attempted, failed or not. The lock is held
    /// across the decision and the fetch, so one fetch runs at a time.
    last_attempt: tokio::sync::Mutex<Option<SystemTime>>,
    interval: Duration,
}

/// The cached key set, and what one ID token must match.
pub(crate) struct Keys {
    set: KeySet<CoreJsonWebKeySet>,
    client_id: ClientId,
    issuer: IssuerUrl,
}

/// The only header field read here. It is attacker-controlled, so it decides
/// only whether a fetch may be worth making, and it is never logged.
#[derive(Deserialize)]
struct Header {
    kid: Option<String>,
}

impl<S: FetchedKeys> KeySet<S> {
    pub(crate) fn new(uri: JsonWebKeySetUrl, set: S, interval: Duration) -> Self {
        Self {
            uri,
            set: ArcSwap::from_pointee(set),
            last_attempt: tokio::sync::Mutex::new(None),
            interval,
        }
    }

    /// The key set as it is now.
    pub(crate) fn load(&self) -> Arc<S> {
        self.set.load_full()
    }

    /// Fetches the key set again, unless another request already brought
    /// `kid` in while this one waited, or the interval since the last
    /// attempt has not passed. Returns whether the set may now verify the
    /// token: it was replaced, or found holding `kid`.
    pub(crate) async fn refresh(
        &self,
        kid: &str,
        http: &reqwest::Client,
        clock: &Arc<dyn Clock>,
    ) -> bool {
        let mut last = self.last_attempt.lock().await;
        if self.set.load().holds(kid) {
            return true;
        }
        let now = clock.now();
        if last.is_some_and(|at| !elapsed(at, now, self.interval)) {
            return false;
        }
        // Stamped before the fetch is awaited: a request dropped while the
        // fetch is in flight has still used up the interval.
        *last = Some(now);
        let before = self.set.load().count();
        match S::fetch(&self.uri, http).await {
            Ok(set) => {
                let after = set.count();
                self.set.store(Arc::new(set));
                tracing::info!(
                    outcome = "replaced",
                    keys_before = before,
                    keys_after = after,
                    "signing key set refetched"
                );
                true
            }
            Err(err) => {
                tracing::debug!(error = %error_chain(&err), "signing key set fetch failed");
                tracing::info!(
                    outcome = "failed",
                    keys_before = before,
                    keys_after = before,
                    "signing key set refetched"
                );
                false
            }
        }
    }
}

impl Keys {
    pub(crate) fn new(
        uri: JsonWebKeySetUrl,
        set: CoreJsonWebKeySet,
        interval: Duration,
        client_id: ClientId,
        issuer: IssuerUrl,
    ) -> Self {
        Self {
            set: KeySet::new(uri, set, interval),
            client_id,
            issuer,
        }
    }

    /// The verifier for one ID token: this client id and issuer, `set`'s
    /// keys, asymmetric algorithms only, and the host clock for expiry.
    fn verifier(
        &self,
        set: &CoreJsonWebKeySet,
        clock: &Arc<dyn Clock>,
    ) -> CoreIdTokenVerifier<'static> {
        let clock = clock.clone();
        // A public-client verifier: no client secret is needed, because
        // ASYMMETRIC_ALGS admits no HMAC algorithm that would use one.
        CoreIdTokenVerifier::new_public_client(
            self.client_id.clone(),
            self.issuer.clone(),
            set.clone(),
        )
        .set_time_fn(move || DateTime::<Utc>::from(clock.now()))
        .set_allowed_algs(ASYMMETRIC_ALGS)
    }

    /// Verifies `id_token` against the cached keys. When its header names a
    /// key id the cached set lacks and its unverified claims could pass, the
    /// key set is fetched again (at most once per interval, one fetch at a
    /// time) and the token is verified once more. Any other failure is
    /// returned as it is.
    pub(crate) async fn verify<'t>(
        &self,
        id_token: &'t CoreIdToken,
        nonce: &Nonce,
        http: &reqwest::Client,
        clock: &Arc<dyn Clock>,
    ) -> Result<&'t CoreIdTokenClaims, ClaimsVerificationError> {
        let cached = self.set.load();
        let err = match id_token.claims(&self.verifier(&cached, clock), nonce) {
            Ok(claims) => return Ok(claims),
            Err(err) => err,
        };
        // The header decides, not the error: a known kid whose key has the
        // wrong type or algorithm fails with the same error as an unknown
        // kid, and fetching again cannot help it.
        let Some(kid) = header_kid(id_token) else {
            return Err(err);
        };
        if cached.holds(&kid) {
            return Err(err);
        }
        if !self.could_pass(id_token, nonce, clock) {
            return Err(err);
        }
        tracing::debug!("unknown signing key id; refreshing the key set");
        if !self.set.refresh(&kid, http, clock).await {
            return Err(err);
        }
        id_token.claims(&self.verifier(&self.set.load(), clock), nonce)
    }

    /// Whether `id_token`'s unverified claims could pass: an asymmetric
    /// algorithm, this issuer and audience, unexpired on the host clock,
    /// and this login's nonce. Reject-only: it decides whether a fetch is
    /// worth making, and full verification still runs after. Its result is
    /// never used as claims.
    fn could_pass(&self, id_token: &CoreIdToken, nonce: &Nonce, clock: &Arc<dyn Clock>) -> bool {
        if !id_token
            .signing_alg()
            .is_ok_and(|alg| ASYMMETRIC_ALGS.contains(alg))
        {
            return false;
        }
        let clock = clock.clone();
        let unverified = CoreIdTokenVerifier::new_public_client(
            self.client_id.clone(),
            self.issuer.clone(),
            CoreJsonWebKeySet::new(Vec::new()),
        )
        .insecure_disable_signature_check()
        .set_time_fn(move || DateTime::<Utc>::from(clock.now()));
        id_token.claims(&unverified, nonce).is_ok()
    }
}

/// Whether `at` is at least `interval` before `now`. A clock that has
/// stepped back past `at` counts as elapsed; the attempt it allows stamps
/// the new time, so it counts once.
fn elapsed(at: SystemTime, now: SystemTime, interval: Duration) -> bool {
    now.duration_since(at).map_or(true, |d| d >= interval)
}

/// The `kid` of `id_token`'s JOSE header, if it has one.
/// openidconnect does not expose the header, so it is read from the
/// compact form, whose first segment is the header as received.
fn header_kid(id_token: &CoreIdToken) -> Option<String> {
    let compact = id_token.to_string();
    let header = compact.split('.').next()?;
    let json = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(header)
        .ok()?;
    serde_json::from_slice::<Header>(&json).ok()?.kid
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use super::elapsed;

    #[test]
    fn the_interval_elapses_at_its_end_and_when_the_clock_steps_back() {
        let at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let i = Duration::from_secs(60);
        assert!(!elapsed(at, at, i));
        assert!(!elapsed(at, at + i - Duration::from_nanos(1), i));
        assert!(elapsed(at, at + i, i));
        assert!(elapsed(at, at - Duration::from_secs(1), i));
    }
}
