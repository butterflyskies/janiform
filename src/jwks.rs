//! The provider's signing keys, their refresh when a token names a key id
//! janiform does not hold (ADR-0008), and, for bearer tokens, the age past
//! which they are fetched again and then refused (D28).
//!
//! The age counts on the clock's monotonic reading from before the last
//! fetch that succeeded, so time spent fetching counts, and a failed fetch
//! never resets it. Only a resource server asks for it ([`KeySet::fresh`]).
//! Sign-in does not: its ID tokens come straight from the provider's token
//! endpoint.
//!
//! One fetch runs at a time, in a task of its own that ends by the
//! provider's request timeout: a request dropped while it waits does not
//! stop it, so dropped requests can't keep a new set out.
//!
//! A bearer request whose key is known never waits for a fetch another
//! request runs while the set is within its deadline: it uses the set as it
//! is, so a provider that hangs holds only the request that fetches. Past the
//! deadline it waits, since no token can be accepted before that fetch ends,
//! and a server that was idle would otherwise refuse all but the first of a
//! burst of valid requests. A request whose token names an unknown `kid`
//! waits too, as ADR-0008 has it.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwap;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use http::StatusCode;
use openidconnect::core::{CoreIdToken, CoreIdTokenClaims, CoreIdTokenVerifier, CoreJsonWebKeySet};
use openidconnect::{
    ClaimsVerificationError, ClientId, DiscoveryError, HttpClientError, IssuerUrl, JsonWebKey as _,
    JsonWebKeySetUrl, Nonce,
};
use serde::Deserialize;
use tokio::sync::{Mutex, OwnedMutexGuard};
use tracing::instrument::{Instrument as _, WithSubscriber as _};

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
pub(crate) trait FetchedKeys: Sized + Send + Sync + 'static {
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

/// The least time from an attempt to refresh a key set that failed to the
/// next, whatever the settings, so that a provider that fails is not asked
/// again by every request.
const MIN_REFRESH_INTERVAL: Duration = Duration::from_secs(1);

/// How old a key set may get before it is fetched again, and before every
/// token is refused (D28).
#[derive(Clone, Copy)]
pub(crate) struct AgeLimit {
    pub(crate) refresh: Duration,
    /// Longer than `refresh` ([`crate::Janiform::new`] checks it).
    pub(crate) deadline: Duration,
}

/// The last attempt of each kind of refetch, on the host clock. The next one
/// of that kind waits for an interval from it, except a periodic one after any
/// fetch that succeeded, which clears that stamp.
#[derive(Default)]
struct Attempts {
    /// The refetch from the refresh age. `None` again once any fetch has
    /// succeeded: the new set's age alone then says when the next is due.
    periodic: Option<SystemTime>,
    /// The refetch for a token whose key id the set lacks.
    unknown_kid: Option<SystemTime>,
}

/// One fetched key set.
struct Snapshot<S> {
    set: Arc<S>,
    /// The monotonic reading before the fetch that brought it in.
    loaded_at: Duration,
}

/// The cached key set and where it came from. A refetch replaces it, one
/// fetch at a time (ADR-0008). Refetches for an unknown key id are at least an
/// interval apart, and so is a periodic one from the last that failed.
pub(crate) struct KeySet<S> {
    /// The `jwks_uri` from discovery. Refetches go here only; discovery is
    /// never run again.
    uri: JsonWebKeySetUrl,
    /// The key set tokens are verified against, and its age. A refetch
    /// replaces both at once.
    snapshot: ArcSwap<Snapshot<S>>,
    /// When each kind of refetch was last attempted, failed or not. The
    /// lock is held across the decision and the fetch, so one fetch of
    /// either kind runs at a time, and one kind may wait for the other's to
    /// end. The stamps are separate, so neither kind spends the other's
    /// interval.
    last_attempt: Arc<Mutex<Attempts>>,
    /// How many fetches have ended: with a new set, a failure or a panic.
    /// Counted before the lock is released.
    ended: AtomicUsize,
    interval: Duration,
}

/// The cached key set, and what one ID token must match.
pub(crate) struct Keys {
    set: Arc<KeySet<CoreJsonWebKeySet>>,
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
    /// `set` was fetched from `uri` by discovery, which started at the
    /// monotonic reading `loaded_at`.
    pub(crate) fn new(
        uri: JsonWebKeySetUrl,
        set: S,
        loaded_at: Duration,
        interval: Duration,
    ) -> Arc<Self> {
        Arc::new(Self {
            uri,
            snapshot: ArcSwap::from_pointee(Snapshot {
                set: Arc::new(set),
                loaded_at,
            }),
            last_attempt: Arc::default(),
            ended: AtomicUsize::new(0),
            interval,
        })
    }

    /// The key set as it is now, whatever its age.
    pub(crate) fn load(&self) -> Arc<S> {
        self.snapshot.load().set.clone()
    }

    /// The key set as it is now, or `None` when it is `deadline` old or
    /// more: then every token is refused.
    pub(crate) fn within(&self, deadline: Duration, clock: &Arc<dyn Clock>) -> Option<Arc<S>> {
        let snapshot = self.snapshot.load();
        (age(&snapshot, clock) < deadline).then(|| snapshot.set.clone())
    }

    /// The key set to verify a token against, fetched again first when it
    /// has reached its refresh age, or `None` when it is past its deadline.
    ///
    /// Within the deadline a request never waits for a fetch another request
    /// is running: it uses the set as it is. Past the deadline there is no set
    /// to use, so it waits for that fetch and is judged by what it brought.
    pub(crate) async fn fresh(
        self: &Arc<Self>,
        limit: AgeLimit,
        http: &reqwest::Client,
        clock: &Arc<dyn Clock>,
    ) -> Option<Arc<S>> {
        let due = || age(&self.snapshot.load(), clock) >= limit.refresh;
        if due() {
            let ended = self.ended.load(Ordering::Acquire);
            let lock = self.last_attempt.clone();
            let held = match lock.clone().try_lock_owned() {
                Ok(held) => Some(held),
                Err(_) => {
                    // This reading is the answer when there is one: a second
                    // could find the set just past the deadline, and refuse
                    // the token with no wait.
                    if let Some(set) = self.within(limit.deadline, clock) {
                        return Some(set);
                    }
                    let held = lock.lock_owned().await;
                    // A fetch that ended during the wait is this request's
                    // answer, whatever it brought and however long it took.
                    // Otherwise each request that waited could fetch again in
                    // turn. A holder that did not fetch answers nothing.
                    (self.ended.load(Ordering::Acquire) == ended).then_some(held)
                }
            };
            if let Some(mut last) = held {
                // An interval as long as the time between the refresh age
                // and the deadline would hold the next attempt back until
                // the set was past it, so it is lowered to half that time.
                // That may be next to nothing, so it is never below
                // `MIN_REFRESH_INTERVAL`.
                let interval = self
                    .interval
                    .min(limit.deadline.saturating_sub(limit.refresh) / 2)
                    .max(MIN_REFRESH_INTERVAL);
                let now = clock.now();
                // Another request may have fetched since the age was read.
                if due() && last.periodic.is_none_or(|at| elapsed(at, now, interval)) {
                    last.periodic = Some(now);
                    self.fetch(last, http, clock).await;
                }
            }
        }
        self.within(limit.deadline, clock)
    }

    /// Fetches the key set again, unless another request already brought
    /// `kid` in while this one waited, or the interval since the last
    /// attempt for an unknown key id has not passed. Returns whether the set
    /// may now verify the token: it was replaced, or found holding `kid`.
    pub(crate) async fn refresh(
        self: &Arc<Self>,
        kid: &str,
        http: &reqwest::Client,
        clock: &Arc<dyn Clock>,
    ) -> bool {
        let mut last = self.last_attempt.clone().lock_owned().await;
        if self.load().holds(kid) {
            return true;
        }
        let now = clock.now();
        if last
            .unknown_kid
            .is_some_and(|at| !elapsed(at, now, self.interval))
        {
            return false;
        }
        // Stamped before the fetch starts: the interval counts from there,
        // however long the fetch takes.
        last.unknown_kid = Some(now);
        self.fetch(last, http, clock).await
    }

    /// Runs [`KeySet::replace`] in a task of its own and waits for it. The
    /// caller has stamped its attempt in `last`, and the task holds that lock
    /// until the fetch ends, whether or not the caller is still waiting. A
    /// task that panics is a fetch that failed. Returns whether it succeeded.
    async fn fetch(
        self: &Arc<Self>,
        last: OwnedMutexGuard<Attempts>,
        http: &reqwest::Client,
        clock: &Arc<dyn Clock>,
    ) -> bool {
        let fetch = self.clone().replace(last, http.clone(), clock.clone());
        // The request's span and subscriber go with it.
        let task = tokio::spawn(fetch.in_current_span().with_current_subscriber());
        task.await.unwrap_or_else(|err| {
            tracing::warn!(
                panicked = err.is_panic(),
                "signing key set fetch did not finish"
            );
            false
        })
    }

    /// Fetches the key set and, on success, replaces the cached one and its
    /// age. On failure both stay as they were. Returns whether the fetch
    /// succeeded.
    async fn replace(
        self: Arc<Self>,
        last: OwnedMutexGuard<Attempts>,
        http: reqwest::Client,
        clock: Arc<dyn Clock>,
    ) -> bool {
        let mut fetch = Fetch {
            keys: self.clone(),
            last,
        };
        let loaded_at = clock.monotonic();
        let before = self.load().count();
        match S::fetch(&self.uri, &http).await {
            Ok(set) => {
                let after = set.count();
                self.snapshot.store(Arc::new(Snapshot {
                    set: Arc::new(set),
                    loaded_at,
                }));
                fetch.last.periodic = None;
                tracing::info!(
                    outcome = "replaced",
                    keys_before = before,
                    keys_after = after,
                    "signing key set refetched"
                );
                true
            }
            Err(err) => {
                tracing::warn!(
                    outcome = "failed",
                    error = %fetch_error(&err),
                    keys_before = before,
                    keys_after = before,
                    "signing key set could not be fetched"
                );
                false
            }
        }
    }
}

/// Why a fetch failed, never in the parser's words or the answer's: the
/// parser quotes the value it could not read, which can be key material or a
/// key id, and an unexpected `Content-Type` is quoted too.
fn fetch_error<RE: std::error::Error + 'static>(err: &DiscoveryError<RE>) -> String {
    match err {
        DiscoveryError::Parse(parse) => {
            let at = parse.inner();
            format!(
                "the provider's key set does not parse: {:?} error, line {} column {}",
                at.classify(),
                at.line(),
                at.column(),
            )
        }
        DiscoveryError::Response(status, ..) if *status != StatusCode::OK => {
            format!("the provider answered with HTTP status {}", status.as_u16())
        }
        DiscoveryError::Response(..) => "the provider's key set is not sent as JSON".into(),
        _ => error_chain(err),
    }
}

/// A fetch that is running, and the lock it holds. Dropped when it ends, by a
/// panic too: counted first, then the lock is released.
struct Fetch<S> {
    keys: Arc<KeySet<S>>,
    last: OwnedMutexGuard<Attempts>,
}

impl<S> Drop for Fetch<S> {
    fn drop(&mut self) {
        self.keys.ended.fetch_add(1, Ordering::Release);
    }
}

impl Keys {
    pub(crate) fn new(
        uri: JsonWebKeySetUrl,
        set: CoreJsonWebKeySet,
        loaded_at: Duration,
        interval: Duration,
        client_id: ClientId,
        issuer: IssuerUrl,
    ) -> Self {
        Self {
            set: KeySet::new(uri, set, loaded_at, interval),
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

/// How old `snapshot` is on the monotonic reading.
fn age<S>(snapshot: &Snapshot<S>, clock: &Arc<dyn Clock>) -> Duration {
    clock.monotonic().saturating_sub(snapshot.loaded_at)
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
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, OnceLock};
    use std::time::{Duration, SystemTime};

    use openidconnect::core::CoreJsonWebKeySet;
    use openidconnect::{HttpRequest, HttpResponse, JsonWebKeySetUrl};

    use super::{elapsed, fetch_error, AgeLimit, FetchError, FetchedKeys, KeySet, Snapshot};
    use crate::clock::{Clock, ManualClock};
    use crate::config::ProviderConfig;
    use crate::oidc::{issuer_url, provider_client};
    use crate::BoxFut;

    /// What is logged for a key set request answered with `status`,
    /// `content_type` and `body`.
    async fn error_for(status: u16, content_type: &str, body: &str) -> String {
        let http = |_: HttpRequest| {
            let answer: HttpResponse = http::Response::builder()
                .status(status)
                .header("content-type", content_type)
                .body(body.as_bytes().to_vec())
                .unwrap();
            async move { Ok::<_, std::io::Error>(answer) }
        };
        let uri = JsonWebKeySetUrl::new("https://idp.example/jwks".into()).unwrap();
        let err = CoreJsonWebKeySet::fetch_async(&uri, &http)
            .await
            .expect_err("a key set was read");
        fetch_error(&err)
    }

    #[tokio::test]
    async fn a_failed_fetch_says_why_and_never_quotes_the_answer() {
        const JSON: &str = "application/json";
        const QUOTED: &str = "not-for-the-log";
        assert_eq!(
            error_for(503, JSON, QUOTED).await,
            "the provider answered with HTTP status 503"
        );
        assert_eq!(
            error_for(200, &format!("text/plain; note={QUOTED}"), "{}").await,
            "the provider's key set is not sent as JSON"
        );
        let wrong_type = error_for(200, JSON, &format!(r#"{{"keys":"{QUOTED}"}}"#)).await;
        assert!(
            wrong_type.starts_with("the provider's key set does not parse: Data error, line 1"),
            "{wrong_type}"
        );
        assert!(!wrong_type.contains(QUOTED), "{wrong_type}");
        assert_eq!(
            error_for(200, JSON, "").await,
            "the provider's key set does not parse: Eof error, line 1 column 0"
        );
    }

    #[tokio::test]
    async fn a_fetch_that_got_no_answer_says_what_stopped_it() {
        let http = |_: HttpRequest| async {
            Err::<HttpResponse, _>(std::io::Error::other("connection refused"))
        };
        let uri = JsonWebKeySetUrl::new("https://idp.example/jwks".into()).unwrap();
        let err = CoreJsonWebKeySet::fetch_async(&uri, &http)
            .await
            .expect_err("a key set was read");
        assert_eq!(fetch_error(&err), "Request failed: connection refused");
    }

    /// A key set that panics when it is fetched.
    struct Panics;

    impl FetchedKeys for Panics {
        fn fetch<'a>(
            _: &'a JsonWebKeySetUrl,
            _: &'a reqwest::Client,
        ) -> BoxFut<'a, Result<Self, FetchError>> {
            Box::pin(async { panic!("a fetch that panics") })
        }
        fn count(&self) -> usize {
            0
        }
        fn holds(&self, _: &str) -> bool {
            false
        }
    }

    /// The default ages (D28).
    const LIMIT: AgeLimit = AgeLimit {
        refresh: Duration::from_secs(300),
        deadline: Duration::from_secs(900),
    };

    /// A key set fetched at 0 on the monotonic reading, and a client.
    fn key_set<S: FetchedKeys>(set: S) -> (Arc<KeySet<S>>, reqwest::Client) {
        let provider = ProviderConfig::new("http://127.0.0.1:1", "app", "http://127.0.0.1/cb");
        let http = provider_client(&provider, &issuer_url(&provider).unwrap()).unwrap();
        let uri = JsonWebKeySetUrl::new("http://127.0.0.1:1/jwks".into()).unwrap();
        let keys = KeySet::new(uri, set, Duration::ZERO, Duration::from_secs(60));
        (keys, http)
    }

    /// A clock whose monotonic reading is 900 s, and during which another
    /// request's fetch brings a new set in.
    #[derive(Default)]
    struct Overtaken(OnceLock<Arc<KeySet<Panics>>>);

    impl Clock for Overtaken {
        fn now(&self) -> SystemTime {
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000)
        }
        fn monotonic(&self) -> Duration {
            let at = Duration::from_secs(900);
            if let Some(keys) = self.0.get() {
                keys.snapshot.store(Arc::new(Snapshot {
                    set: Arc::new(Panics),
                    loaded_at: at,
                }));
            }
            at
        }
    }

    /// The age is read again under the lock: another request's fetch may
    /// have ended in between, on another thread.
    #[tokio::test]
    async fn a_set_replaced_before_the_lock_is_taken_is_not_fetched_again() {
        let (keys, http) = key_set(Panics);
        let overtaken = Arc::new(Overtaken::default());
        assert!(overtaken.0.set(keys.clone()).is_ok());
        let clock: Arc<dyn Clock> = overtaken;
        assert!(keys.fresh(LIMIT, &http, &clock).await.is_some());
        assert_eq!(keys.last_attempt.try_lock().unwrap().periodic, None);
    }

    /// The set reaches its deadline just after a request found it young
    /// enough not to wait for a running fetch: the request still uses it.
    #[tokio::test]
    async fn a_set_that_reaches_the_deadline_after_it_was_read_is_used() {
        let (keys, http) = key_set(Panics);
        let _fetching = keys.last_attempt.clone().lock_owned().await;
        // One reading finds the fetch due, and one the set usable.
        let clock: Arc<dyn Clock> = Arc::new(crate::clock::Crossing {
            limit: LIMIT.deadline,
            before: 2.into(),
        });
        assert!(keys.fresh(LIMIT, &http, &clock).await.is_some());
        assert_eq!(clock.monotonic(), LIMIT.deadline, "the clock did cross it");
    }

    /// A request that waited past the deadline for a lock whose holder did
    /// not fetch has no answer yet, so it fetches.
    #[tokio::test]
    async fn a_request_that_waited_for_no_fetch_fetches_itself() {
        let (keys, http) = key_set(Panics);
        let manual = Arc::new(ManualClock::new(SystemTime::UNIX_EPOCH));
        manual.advance(LIMIT.deadline);
        let clock: Arc<dyn Clock> = manual;
        let holder = keys.last_attempt.clone().lock_owned().await;
        let waiting = tokio::spawn({
            let (keys, clock) = (keys.clone(), clock.clone());
            async move { keys.fresh(LIMIT, &http, &clock).await.is_some() }
        });
        tokio::task::yield_now().await;
        drop(holder);
        assert!(!waiting.await.unwrap());
        let last = keys.last_attempt.try_lock().unwrap();
        assert_eq!(last.periodic, Some(clock.now()));
    }

    static FETCHES: AtomicUsize = AtomicUsize::new(0);
    static RELEASED: AtomicBool = AtomicBool::new(false);

    /// A key set whose fetch panics once it is released.
    struct PanicsLate;

    impl FetchedKeys for PanicsLate {
        fn fetch<'a>(
            _: &'a JsonWebKeySetUrl,
            _: &'a reqwest::Client,
        ) -> BoxFut<'a, Result<Self, FetchError>> {
            Box::pin(async {
                FETCHES.fetch_add(1, Ordering::SeqCst);
                while !RELEASED.load(Ordering::SeqCst) {
                    tokio::task::yield_now().await;
                }
                panic!("a fetch that panics late")
            })
        }
        fn count(&self) -> usize {
            0
        }
        fn holds(&self, _: &str) -> bool {
            false
        }
    }

    /// A fetch that panics answers those who waited for it, as one that
    /// fails does, even when it took longer than the interval.
    #[tokio::test]
    async fn a_slow_fetch_that_panics_is_not_repeated_by_those_who_waited() {
        let (keys, http) = key_set(PanicsLate);
        let manual = Arc::new(ManualClock::new(SystemTime::UNIX_EPOCH));
        manual.advance(LIMIT.deadline);
        let clock: Arc<dyn Clock> = manual.clone();
        let burst: Vec<_> = (0..5)
            .map(|_| {
                let (keys, http, clock) = (keys.clone(), http.clone(), clock.clone());
                tokio::spawn(async move { keys.fresh(LIMIT, &http, &clock).await.is_some() })
            })
            .collect();
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        assert_eq!(FETCHES.load(Ordering::SeqCst), 1);
        manual.advance(Duration::from_secs(61));
        RELEASED.store(true, Ordering::SeqCst);
        for request in burst {
            assert!(!request.await.unwrap());
        }
        assert_eq!(FETCHES.load(Ordering::SeqCst), 1);
    }

    /// A fetch that panics is one that failed: the request goes on with the
    /// set as it is, the lock is free again, the attempt is stamped, and the
    /// deadline stays where it was.
    #[tokio::test]
    async fn a_fetch_that_panics_counts_as_failed() {
        let secs = Duration::from_secs;
        let manual = Arc::new(ManualClock::new(SystemTime::UNIX_EPOCH + secs(1_000_000)));
        let clock: Arc<dyn Clock> = manual.clone();
        let provider = ProviderConfig::new("http://127.0.0.1:1", "app", "http://127.0.0.1/cb");
        let http = provider_client(&provider, &issuer_url(&provider).unwrap()).unwrap();
        let uri = JsonWebKeySetUrl::new("http://127.0.0.1:1/jwks".into()).unwrap();
        let keys = KeySet::new(uri, Panics, clock.monotonic(), secs(60));
        let limit = AgeLimit {
            refresh: secs(300),
            deadline: secs(900),
        };
        manual.advance(secs(300));
        assert!(keys.fresh(limit, &http, &clock).await.is_some());
        assert!(!keys.refresh("kid", &http, &clock).await);
        let last = keys.last_attempt.try_lock().expect("the lock is free");
        assert_eq!(last.periodic, Some(clock.now()));
        assert_eq!(last.unknown_kid, Some(clock.now()));
        drop(last);
        manual.advance(secs(600));
        assert!(keys.fresh(limit, &http, &clock).await.is_none());
    }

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
