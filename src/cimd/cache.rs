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
