//! The resolver: a `client_id` to a validated document, through the
//! cache, the attempt interval, shared fetches and the in-flight cap
//! (invariants 33 and 35; D60, D61).

use std::sync::Arc;
use std::time::Duration;

use super::document::{DocRefusal, Document};
use super::transport::{FetchError, Transport};
use crate::clock::Clock;

/// The resolver's limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Settings {
    pub(crate) attempt_interval: Duration,
    pub(crate) default_ttl: Duration,
    pub(crate) floor: Duration,
    pub(crate) ceiling: Duration,
    pub(crate) capacity: usize,
    pub(crate) max_in_flight: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            attempt_interval: super::ATTEMPT_INTERVAL,
            default_ttl: super::DEFAULT_CACHE_TTL,
            floor: super::CACHE_FLOOR,
            ceiling: super::CACHE_CEILING,
            capacity: super::CACHE_CAPACITY,
            max_in_flight: super::MAX_IN_FLIGHT,
        }
    }
}

/// Why no document was resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResolveError {
    /// The fetch failed.
    Fetch(FetchError),
    /// The document was refused.
    Document(DocRefusal),
    /// Nothing reusable, and an attempt for this id was made within the
    /// attempt interval.
    Throttled,
    /// The instance already runs its most fetches at once.
    Overloaded,
}

impl ResolveError {
    /// The status `/authorize` answers on its error page (invariant 36).
    pub(crate) fn status(self) -> http::StatusCode {
        match self {
            Self::Fetch(f) if f.transient() => http::StatusCode::SERVICE_UNAVAILABLE,
            Self::Throttled | Self::Overloaded => http::StatusCode::SERVICE_UNAVAILABLE,
            Self::Fetch(_) | Self::Document(_) => http::StatusCode::BAD_REQUEST,
        }
    }
}

/// How long a document may be reused, from its response's
/// `Cache-Control` (D61): `None` for "do not reuse".
pub(crate) fn lifetime(cache_control: Option<&str>, settings: &Settings) -> Option<Duration> {
    let _ = (cache_control, settings);
    todo!("#25 increment 4: cache lifetimes (D61)")
}

/// Resolves `client_id`s to documents for one instance.
pub(crate) struct Resolver {
    transport: Arc<dyn Transport>,
    clock: Arc<dyn Clock>,
    settings: Settings,
}

impl Resolver {
    pub(crate) fn new(
        transport: Arc<dyn Transport>,
        clock: Arc<dyn Clock>,
        settings: Settings,
    ) -> Self {
        Self {
            transport,
            clock,
            settings,
        }
    }

    /// The document for `client_id`, which has passed the syntax check.
    pub(crate) async fn resolve(&self, client_id: &str) -> Result<Arc<Document>, ResolveError> {
        let _ = (client_id, &self.transport, &self.clock, &self.settings);
        todo!("#25 increment 4: the resolver (invariants 33, 35)")
    }

    /// How many documents the cache holds.
    #[cfg(test)]
    pub(crate) fn cached(&self) -> usize {
        todo!("#25 increment 4: the cache (invariant 35)")
    }
}

/// Invariants 33 and 35: lifetimes, the attempt interval, errors, the
/// capacity, and shared, dropped and over-cap fetches, on `ManualClock`
/// over the fake transport. The model test in `cache_model.rs` drives
/// random sequences of the same.
#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::{Duration, SystemTime};

    use super::{lifetime, ResolveError, Resolver, Settings};
    use crate::cimd::document::DocRefusal;
    use crate::cimd::fake::{document, FakeTransport};
    use crate::cimd::transport::FetchError;
    use crate::clock::{Clock, ManualClock};

    const ID: &str = "https://client.example/app";

    fn t0() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000)
    }

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    struct Rig {
        fake: Arc<FakeTransport>,
        clock: Arc<ManualClock>,
        resolver: Arc<Resolver>,
    }

    fn rig(settings: Settings) -> Rig {
        let fake = FakeTransport::new();
        let clock = Arc::new(ManualClock::new(t0()));
        let dyn_clock: Arc<dyn Clock> = clock.clone();
        let resolver = Arc::new(Resolver::new(fake.clone(), dyn_clock, settings));
        Rig {
            fake,
            clock,
            resolver,
        }
    }

    fn serve(r: &Rig, id: &str, name: &str, cache_control: Option<&str>) {
        r.fake.serve(
            id,
            document(id, name, &["https://client.example/cb"]),
            cache_control,
        );
    }

    /// Waits, without sleeping, until `n` fetches have started.
    async fn started(fake: &FakeTransport, n: usize) {
        for _ in 0..10_000 {
            if fake.all_calls() >= n {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("{} fetches started, not {n}", fake.all_calls());
    }

    #[test]
    fn lifetimes_from_cache_control() {
        let s = Settings::default();
        for (cc, want) in [
            (None, Some(300)),
            (Some("max-age=120"), Some(120)),
            (Some("public, max-age=900"), Some(900)),
            (Some("MAX-AGE=120"), Some(120)),
            (Some("s-maxage=200, max-age=120"), Some(200)),
            (Some("max-age=120, s-maxage=200"), Some(200)),
            (Some("no-store"), None),
            (Some("max-age=600, no-store"), None),
            (Some("private, max-age=600"), None),
            (Some("no-cache"), None),
            (Some("no-cache, max-age=600"), None),
            // The floor and the ceiling (D61).
            (Some("max-age=0"), Some(60)),
            (Some("max-age=59"), Some(60)),
            (Some("max-age=60"), Some(60)),
            (Some("max-age=3600"), Some(3600)),
            (Some("max-age=3601"), Some(3600)),
            (Some("max-age=99999999999999999999"), Some(3600)),
            // Nothing usable: the default.
            (Some("max-age=soon"), Some(300)),
            (Some("public"), Some(300)),
        ] {
            assert_eq!(lifetime(cc, &s), want.map(secs), "{cc:?}");
        }
    }

    #[tokio::test]
    async fn max_age_s_maxage_and_no_store() {
        let r = rig(Settings::default());
        serve(&r, ID, "Notes", Some("max-age=120"));
        assert!(r.resolver.resolve(ID).await.is_ok());
        r.clock.advance(secs(119));
        assert!(r.resolver.resolve(ID).await.is_ok());
        assert_eq!(r.fake.calls(ID), 1, "reused while younger than max-age");
        r.clock.advance(secs(1));
        assert!(r.resolver.resolve(ID).await.is_ok());
        assert_eq!(r.fake.calls(ID), 2, "expired at max-age exactly");

        let r = rig(Settings::default());
        serve(&r, ID, "Notes", Some("s-maxage=200, max-age=120"));
        r.resolver.resolve(ID).await.unwrap();
        r.clock.advance(secs(199));
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.fake.calls(ID), 1, "s-maxage wins over max-age");

        for cc in ["no-store", "private, max-age=600", "no-cache"] {
            let r = rig(Settings::default());
            serve(&r, ID, "Notes", Some(cc));
            r.resolver.resolve(ID).await.unwrap();
            // Within the attempt interval: nothing to reuse, and no fetch.
            r.clock.advance(secs(9));
            assert_eq!(
                r.resolver.resolve(ID).await,
                Err(ResolveError::Throttled),
                "{cc}"
            );
            assert_eq!(r.fake.calls(ID), 1, "{cc}");
            r.clock.advance(secs(1));
            r.resolver.resolve(ID).await.unwrap();
            assert_eq!(r.fake.calls(ID), 2, "{cc}: not reused");
            assert_eq!(r.resolver.cached(), 0, "{cc}: never cached");
        }
    }

    #[tokio::test]
    async fn floor_and_ceiling() {
        let r = rig(Settings::default());
        serve(&r, ID, "Notes", Some("max-age=5"));
        r.resolver.resolve(ID).await.unwrap();
        r.clock.advance(secs(59));
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.fake.calls(ID), 1, "held to the floor");
        r.clock.advance(secs(1));
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.fake.calls(ID), 2);

        let r = rig(Settings::default());
        serve(&r, ID, "Notes", Some("max-age=86400"));
        r.resolver.resolve(ID).await.unwrap();
        r.clock.advance(secs(3599));
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.fake.calls(ID), 1);
        r.clock.advance(secs(1));
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.fake.calls(ID), 2, "cut to the ceiling");

        // No header: the default.
        let r = rig(Settings::default());
        serve(&r, ID, "Notes", None);
        r.resolver.resolve(ID).await.unwrap();
        r.clock.advance(secs(299));
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.fake.calls(ID), 1);
        r.clock.advance(secs(1));
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.fake.calls(ID), 2);
    }

    #[tokio::test]
    async fn errors_are_not_cached_and_do_not_evict() {
        // A failure is not cached: once the interval has passed, the next
        // request fetches again, and gets the now-valid document.
        let r = rig(Settings::default());
        r.fake.fail(ID, FetchError::Timeout);
        assert_eq!(
            r.resolver.resolve(ID).await,
            Err(ResolveError::Fetch(FetchError::Timeout))
        );
        assert_eq!(r.resolver.cached(), 0);
        r.clock.advance(secs(5));
        assert_eq!(
            r.resolver.resolve(ID).await,
            Err(ResolveError::Throttled),
            "a failure stamps the interval"
        );
        assert_eq!(r.fake.calls(ID), 1);
        r.clock.advance(secs(5));
        serve(&r, ID, "Notes", None);
        assert_eq!(r.resolver.resolve(ID).await.unwrap().client_name, "Notes");
        assert_eq!(r.fake.calls(ID), 2);

        // An invalid document is refused and not cached either.
        let r = rig(Settings::default());
        r.fake.serve(
            ID,
            document(
                "https://client.example/other",
                "Notes",
                &["https://client.example/cb"],
            ),
            None,
        );
        assert_eq!(
            r.resolver.resolve(ID).await,
            Err(ResolveError::Document(DocRefusal::ClientId))
        );
        assert_eq!(r.resolver.cached(), 0);

        // Another id's failure does not evict a valid entry.
        let other = "https://client.example/other";
        let r = rig(Settings::default());
        serve(&r, ID, "Notes", None);
        r.resolver.resolve(ID).await.unwrap();
        r.fake.fail(other, FetchError::Status(500));
        assert!(r.resolver.resolve(other).await.is_err());
        r.resolver.resolve(ID).await.unwrap();
        assert_eq!(r.fake.calls(ID), 1);

        // An expired entry is not used when its refetch fails (the draft,
        // section 6.1): the failure is the answer.
        let r = rig(Settings::default());
        serve(&r, ID, "Notes", Some("max-age=60"));
        r.resolver.resolve(ID).await.unwrap();
        r.clock.advance(secs(60));
        r.fake.fail(ID, FetchError::Connect);
        assert_eq!(
            r.resolver.resolve(ID).await,
            Err(ResolveError::Fetch(FetchError::Connect))
        );
        assert_eq!(
            ResolveError::Fetch(FetchError::Connect).status(),
            http::StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    async fn a_changed_redirect_uris_is_seen_after_expiry_and_not_before() {
        let r = rig(Settings::default());
        r.fake.serve(
            ID,
            document(ID, "Notes", &["https://client.example/old"]),
            Some("max-age=120"),
        );
        r.resolver.resolve(ID).await.unwrap();
        r.fake.serve(
            ID,
            document(ID, "Notes", &["https://client.example/new"]),
            Some("max-age=120"),
        );
        r.clock.advance(secs(119));
        assert_eq!(
            r.resolver.resolve(ID).await.unwrap().redirect_uris,
            ["https://client.example/old"]
        );
        r.clock.advance(secs(1));
        assert_eq!(
            r.resolver.resolve(ID).await.unwrap().redirect_uris,
            ["https://client.example/new"]
        );
    }

    #[tokio::test]
    async fn capacity_bound() {
        let r = rig(Settings {
            capacity: 3,
            ..Settings::default()
        });
        for i in 0..5 {
            let id = format!("https://client.example/app{i}");
            serve(&r, &id, "Notes", None);
            assert!(r.resolver.resolve(&id).await.is_ok(), "{id}");
            assert!(
                r.resolver.cached() <= 3,
                "after {id}: {}",
                r.resolver.cached()
            );
        }
        assert_eq!(r.resolver.cached(), 3);
    }

    #[tokio::test]
    async fn n_concurrent_requests_make_one_fetch() {
        let r = rig(Settings::default());
        serve(&r, ID, "Notes", Some("no-store"));
        r.fake.hold();
        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let resolver = r.resolver.clone();
                tokio::spawn(async move { resolver.resolve(ID).await })
            })
            .collect();
        started(&r.fake, 1).await;
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        r.fake.release();
        for t in tasks {
            assert_eq!(t.await.unwrap().unwrap().client_name, "Notes");
        }
        assert_eq!(r.fake.calls(ID), 1, "one fetch shared, even for no-store");
    }

    #[tokio::test]
    async fn a_dropped_fetch_still_uses_the_interval() {
        let r = rig(Settings::default());
        serve(&r, ID, "Notes", None);
        r.fake.hold();
        let resolver = r.resolver.clone();
        let task = tokio::spawn(async move { resolver.resolve(ID).await });
        started(&r.fake, 1).await;
        task.abort();
        let _ = task.await;
        r.fake.release();
        assert_eq!(r.resolver.resolve(ID).await, Err(ResolveError::Throttled));
        assert_eq!(r.fake.calls(ID), 1, "stamped before the await");
        r.clock.advance(secs(10));
        assert!(r.resolver.resolve(ID).await.is_ok());
        assert_eq!(r.fake.calls(ID), 2);
    }

    #[tokio::test]
    async fn in_flight_cap_answers_503() {
        let r = rig(Settings::default());
        let ids: Vec<String> = (0..=16)
            .map(|i| format!("https://client.example/app{i}"))
            .collect();
        for id in &ids {
            serve(&r, id, "Notes", None);
        }
        r.fake.hold();
        let tasks: Vec<_> = ids[..16]
            .iter()
            .cloned()
            .map(|id| {
                let resolver = r.resolver.clone();
                tokio::spawn(async move { resolver.resolve(&id).await })
            })
            .collect();
        started(&r.fake, 16).await;
        let over = r.resolver.resolve(&ids[16]).await;
        assert_eq!(over, Err(ResolveError::Overloaded));
        assert_eq!(
            ResolveError::Overloaded.status(),
            http::StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(r.fake.all_calls(), 16, "no seventeenth fetch");
        r.fake.release();
        for t in tasks {
            assert!(t.await.unwrap().is_ok());
        }
        // Over the cap took no attempt: the same id fetches at once.
        assert!(r.resolver.resolve(&ids[16]).await.is_ok());
        assert_eq!(r.fake.all_calls(), 17);
    }
}
