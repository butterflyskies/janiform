//! The metadata fetch (invariants 32 and 33; D59, D60, D62) and its test
//! seam (D70).
//!
//! [`Transport`] is crate-internal: the resolver fetches through it, and
//! the tests give it [`super::fake::FakeTransport`]. [`HttpTransport`] is
//! the real one. Its only constructor in a release build applies the
//! address policy and requires `https`; [`HttpTransport::allowing_loopback`],
//! which lets the transport's own tests reach a plain-HTTP server on a
//! loopback socket, exists only under `cfg(test)`. No public hook can
//! switch the address policy off.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use openidconnect::url::Url;

use crate::BoxFut;

/// A response janiform will read as a document: status 200 and a JSON
/// content type, within the bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Fetched {
    /// The response's `Cache-Control`, for the cache (D61).
    pub(crate) cache_control: Option<String>,
    /// The body, at most the size cap.
    pub(crate) body: Vec<u8>,
}

/// Why a fetch gave no document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FetchError {
    /// The host, or an address it resolved to, is refused (D59).
    Address,
    /// The name did not resolve, or no connection could be made.
    Connect,
    /// A 3xx: never followed (D62).
    Redirect,
    /// Any other status but 200.
    Status(u16),
    /// Not `application/json` or a `+json` type.
    ContentType,
    /// A `Content-Length` over the cap, or a body that reached it before
    /// it ended.
    TooLarge,
    /// Past the connect or the total timeout.
    Timeout,
}

impl FetchError {
    /// Whether the failure may pass on its own: answered 503, not 400
    /// (invariant 36).
    pub(crate) fn transient(self) -> bool {
        matches!(self, Self::Connect | Self::Timeout) || matches!(self, Self::Status(s) if s >= 500)
    }

    /// The failure's stable tag, for `tracing`.
    pub(crate) fn tag(self) -> &'static str {
        match self {
            Self::Address => "fetch_address",
            Self::Connect => "fetch_connect",
            Self::Redirect => "fetch_redirect",
            Self::Status(_) => "fetch_status",
            Self::ContentType => "fetch_content_type",
            Self::TooLarge => "fetch_too_large",
            Self::Timeout => "fetch_timeout",
        }
    }
}

/// Fetches a metadata document.
pub(crate) trait Transport: Send + Sync + 'static {
    /// One `GET` of `url`, with no retry.
    fn fetch<'a>(&'a self, url: &'a Url) -> BoxFut<'a, Result<Fetched, FetchError>>;
}

/// A fetch's limits (D60).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Bounds {
    pub(crate) max_bytes: usize,
    pub(crate) connect: Duration,
    pub(crate) total: Duration,
}

/// Resolves a host name to its addresses: the system's resolver in the
/// product, a scripted one in the transport's tests.
pub(crate) trait Resolve: Send + Sync + 'static {
    /// Every address of `host`.
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFut<'a, std::io::Result<Vec<IpAddr>>>;
}

/// The real transport: the address policy on every resolved address, the
/// connection to the address that was checked, no redirect, no proxy, no
/// cookie, and the bounds.
pub(crate) struct HttpTransport {
    bounds: Bounds,
    resolver: Arc<dyn Resolve>,
    /// Loopback addresses and plain `http` allowed, for the transport's
    /// own tests only (D70).
    #[cfg(test)]
    allow_loopback: bool,
}

impl HttpTransport {
    /// The transport of the product: `https` only, the system resolver,
    /// every address checked against the table.
    pub(crate) fn new(bounds: Bounds) -> Self {
        let _ = bounds;
        todo!("#25 increment 4: the real transport (D60)")
    }

    /// A transport that may reach loopback addresses over plain `http`,
    /// through `resolver`; every other address is still checked. It does
    /// not exist outside `cfg(test)`.
    #[cfg(test)]
    pub(crate) fn allowing_loopback(bounds: Bounds, resolver: Arc<dyn Resolve>) -> Self {
        Self {
            bounds,
            resolver,
            allow_loopback: true,
        }
    }
}

impl Transport for HttpTransport {
    fn fetch<'a>(&'a self, url: &'a Url) -> BoxFut<'a, Result<Fetched, FetchError>> {
        Box::pin(async move {
            let _ = (url, &self.bounds, &self.resolver);
            todo!("#25 increment 4: the bounded fetch (invariants 32, 33)")
        })
    }
}
