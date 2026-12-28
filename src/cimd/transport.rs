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
    /// The response's `ETag` and `Last-Modified`, for a later
    /// conditional request (D72).
    pub(crate) validators: Validators,
    /// The body, at most the size cap.
    pub(crate) body: Vec<u8>,
}

/// The longest validator kept, in bytes (D72). An `ETag` is usually tens
/// of bytes and an HTTP date 29, so this holds every ordinary one, and
/// 1,000 cached entries hold at most about half a megabyte of them. A
/// longer one is dropped, and the document is fetched whole next time.
pub(crate) const MAX_VALIDATOR_BYTES: usize = 256;

/// A response's validators (RFC 9110, section 8.8), each the header's
/// value as sent: one header, visible ASCII, at most
/// [`MAX_VALIDATOR_BYTES`]. A header given twice, or one that breaks
/// those rules, is not kept.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Validators {
    pub(crate) etag: Option<String>,
    pub(crate) last_modified: Option<String>,
}

impl Validators {
    /// Whether neither is held, so no conditional request can be made.
    pub(crate) fn is_empty(&self) -> bool {
        self.etag.is_none() && self.last_modified.is_none()
    }

    /// The validators a response's headers carry.
    fn read(headers: &http::HeaderMap) -> Self {
        Self {
            etag: one_header(headers, http::header::ETAG),
            last_modified: one_header(headers, http::header::LAST_MODIFIED),
        }
    }
}

/// The value of `name` when it is given once, as visible ASCII, and at
/// most [`MAX_VALIDATOR_BYTES`].
fn one_header(headers: &http::HeaderMap, name: http::header::HeaderName) -> Option<String> {
    let mut values = headers.get_all(name).iter();
    match (values.next(), values.next()) {
        (Some(v), None) if v.len() <= MAX_VALIDATOR_BYTES => v.to_str().ok().map(str::to_string),
        _ => None,
    }
}

/// What a fetch answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Answer {
    /// A document's response, status 200.
    Document(Fetched),
    /// `304 Not Modified` to a conditional request: the stored document is
    /// still current. Its `Cache-Control` and validators replace the
    /// stored ones where given (RFC 9111, section 4.3.4).
    NotModified {
        cache_control: Option<String>,
        validators: Validators,
    },
}

/// Why a fetch gave no document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FetchError {
    /// The host, or an address it resolved to, is refused (D59).
    Address,
    /// The name did not resolve, no lookup could start because every
    /// lookup thread was busy (D60), or no connection could be made.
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
    /// A 304 to a conditional request whose `Cache-Control` says
    /// `no-store` or `private`, forbidding the reuse it would allow
    /// (D72). The stored document is dropped and the next fetch is
    /// whole, so the failure may pass on its own.
    NotModifiedNoStore,
}

impl FetchError {
    /// Whether the failure may pass on its own: answered 503, not 400
    /// (invariant 36).
    pub(crate) fn transient(self) -> bool {
        matches!(
            self,
            Self::Connect | Self::Timeout | Self::NotModifiedNoStore
        ) || matches!(self, Self::Status(s) if s >= 500)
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
            Self::NotModifiedNoStore => "fetch_not_modified_no_store",
        }
    }
}

/// Fetches a metadata document.
pub(crate) trait Transport: Send + Sync + 'static {
    /// One `GET` of `url`, with no retry, conditional on `validators`
    /// when it holds any (D72): `If-None-Match` from the `ETag`,
    /// `If-Modified-Since` from `Last-Modified`, both when both are held
    /// (RFC 9111, section 4.3.1). A `304` is [`Answer::NotModified`] only
    /// when a condition was sent; to a request with none it is
    /// `FetchError::Status(304)`.
    fn fetch_if<'a>(
        &'a self,
        url: &'a Url,
        validators: &'a Validators,
    ) -> BoxFut<'a, Result<Answer, FetchError>>;

    /// One unconditional `GET` of `url`, for the transport's own tests.
    #[cfg(test)]
    fn fetch<'a>(&'a self, url: &'a Url) -> BoxFut<'a, Result<Fetched, FetchError>> {
        Box::pin(async move {
            let none = Validators::default();
            match self.fetch_if(url, &none).await? {
                Answer::Document(fetched) => Ok(fetched),
                Answer::NotModified { .. } => Err(FetchError::Status(304)),
            }
        })
    }

    /// The bounds the transport was built with, for the tests that read
    /// back what [`super::Setup::new`] gave it; `None` for a fake.
    #[cfg(test)]
    fn bounds(&self) -> Option<Bounds> {
        None
    }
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

/// The system's resolver, `getaddrinfo` through the standard library, on a
/// thread of its own so the lookup never blocks the runtime. The caller's
/// connect and total timeouts bound how long it waits; a lookup the
/// system leaves hanging ends its thread when the system gives up, and
/// holds one of [`Lookups`]' permits until then, so the threads alive at
/// once stay within the bound whatever callers go away (D60).
struct SystemResolver {
    lookups: Lookups,
    /// The lookups that reached `getaddrinfo`, for the tests only.
    #[cfg(test)]
    ran: Arc<std::sync::atomic::AtomicUsize>,
}

impl SystemResolver {
    /// The product's resolver: at most [`super::MAX_IN_FLIGHT`] lookup
    /// threads alive at once.
    fn bounded() -> Self {
        Self {
            lookups: Lookups::new(super::MAX_IN_FLIGHT),
            #[cfg(test)]
            ran: Arc::default(),
        }
    }
}

impl Resolve for SystemResolver {
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFut<'a, std::io::Result<Vec<IpAddr>>> {
        let host = host.to_string();
        #[cfg(test)]
        let ran = self.ran.clone();
        self.lookups.run(move || {
            #[cfg(test)]
            ran.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            use std::net::ToSocketAddrs as _;
            (host.as_str(), 0)
                .to_socket_addrs()
                .map(|addrs| addrs.map(|a| a.ip()).collect())
        })
    }
}

/// Blocking lookups, each on a thread of its own, at most `bound` threads
/// alive at once (D60). A thread takes its permit before it is spawned and
/// gives it back only when it ends, not when its caller stops waiting, so
/// a caller cancelled by a timeout or a request that went away cannot free
/// room for another thread while its own lookup still runs.
struct Lookups {
    live: Arc<std::sync::atomic::AtomicUsize>,
    bound: usize,
}

/// One live lookup thread's share of [`Lookups`]' bound, given back when
/// it is dropped: at the end of the thread's closure, or with the closure
/// if the thread could not be spawned.
struct Permit(Arc<std::sync::atomic::AtomicUsize>);

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

impl Lookups {
    fn new(bound: usize) -> Self {
        Self {
            live: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            bound,
        }
    }

    /// A permit, or none when `bound` threads hold one.
    fn permit(&self) -> Option<Permit> {
        use std::sync::atomic::Ordering;
        let mut n = self.live.load(Ordering::Acquire);
        loop {
            if n >= self.bound {
                return None;
            }
            match self
                .live
                .compare_exchange_weak(n, n + 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Some(Permit(self.live.clone())),
                Err(now) => n = now,
            }
        }
    }

    /// Runs `lookup` on a thread of its own and waits for its answer. With
    /// every permit held it fails at once, without waiting: the connector
    /// reports it as no connection, `FetchError::Connect`, which is
    /// transient (invariant 36).
    fn run<T, F>(&self, lookup: F) -> BoxFut<'static, std::io::Result<T>>
    where
        T: Send + 'static,
        F: FnOnce() -> std::io::Result<T> + Send + 'static,
    {
        let permit = self.permit();
        Box::pin(async move {
            let Some(permit) = permit else {
                return Err(std::io::Error::other("every lookup thread is busy (D60)"));
            };
            let (tx, rx) = tokio::sync::oneshot::channel();
            std::thread::Builder::new()
                .name("janiform-cimd-dns".into())
                .spawn(move || {
                    // Dropped when the closure ends, after the answer is
                    // sent or on unwinding, never before.
                    let _permit = permit;
                    let _ = tx.send(lookup());
                })?;
            rx.await
                .unwrap_or_else(|_| Err(std::io::Error::other("the lookup thread ended")))
        })
    }

    /// The permits held: threads alive, or about to be spawned.
    #[cfg(test)]
    fn live(&self) -> usize {
        self.live.load(std::sync::atomic::Ordering::Acquire)
    }
}

/// A resolved address the table refuses: the error the connector's
/// resolver returns, found again in the request's error chain.
#[derive(Debug)]
struct Refused;

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a resolved address is refused (D59)")
    }
}

impl std::error::Error for Refused {}

/// Whether the transport may connect to `ip`.
fn allowed(ip: IpAddr, allow_loopback: bool) -> bool {
    (allow_loopback && ip.to_canonical().is_loopback()) || !super::address::refused(ip)
}

/// The connector's resolver: one lookup per connection, every address
/// checked, and the connection made only to the addresses checked, so a
/// name cannot answer one address for the check and another for the
/// connection (invariant 32).
struct Checked {
    resolver: Arc<dyn Resolve>,
    allow_loopback: bool,
}

impl reqwest::dns::Resolve for Checked {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let resolver = self.resolver.clone();
        let allow_loopback = self.allow_loopback;
        let host = name.as_str().to_string();
        Box::pin(async move {
            let ips = resolver.resolve(&host).await?;
            if ips.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "the name has no address",
                )
                .into());
            }
            // One refused address refuses the name.
            if !ips.iter().all(|ip| allowed(*ip, allow_loopback)) {
                return Err(Refused.into());
            }
            // Port 0: the connector puts the URL's port in.
            let addrs: reqwest::dns::Addrs = Box::new(
                ips.into_iter()
                    .map(|ip| std::net::SocketAddr::new(ip, 0))
                    .collect::<Vec<_>>()
                    .into_iter(),
            );
            Ok(addrs)
        })
    }
}

/// The real transport: the address policy on every resolved address, the
/// connection to the address that was checked, no redirect, no proxy, no
/// cookie, and the bounds.
pub(crate) struct HttpTransport {
    bounds: Bounds,
    /// The client, or why it could not be built; built once.
    client: Result<reqwest::Client, String>,
    /// Loopback addresses and plain `http` allowed, for the transport's
    /// own tests only (D70).
    #[cfg(test)]
    allow_loopback: bool,
}

impl HttpTransport {
    /// The transport of the product: `https` only, the system resolver,
    /// every address checked against the table.
    ///
    /// At most [`super::MAX_IN_FLIGHT`] lookup threads alive at once. The
    /// bound is the transport's, so every composition of the
    /// [`super::Setup`] that built it shares it, though each composition
    /// has an in-flight cap of its own of the same number. A fetch makes
    /// one connection and so one lookup (no redirect followed, no
    /// connection kept), and its thread holds a permit until the thread
    /// ends. So a lookup is refused whenever 16 threads hold one, whoever
    /// started them: fetches of other compositions, fetches cancelled
    /// while their lookups still run, or fetches whose lookup has sent its
    /// answer and whose thread has not yet ended.
    pub(crate) fn new(bounds: Bounds, policy: crate::TlsPolicy) -> Self {
        let resolver = SystemResolver::bounded();
        Self {
            bounds,
            client: client(bounds, Arc::new(resolver), false, policy),
            #[cfg(test)]
            allow_loopback: false,
        }
    }

    /// A transport that may reach loopback addresses over plain `http`,
    /// through `resolver`; every other address is still checked. It does
    /// not exist outside `cfg(test)`.
    #[cfg(test)]
    pub(crate) fn allowing_loopback(bounds: Bounds, resolver: Arc<dyn Resolve>) -> Self {
        Self::allowing_loopback_with_policy(bounds, resolver, crate::TlsPolicy::default())
    }

    #[cfg(test)]
    pub(crate) fn allowing_loopback_with_policy(
        bounds: Bounds,
        resolver: Arc<dyn Resolve>,
        policy: crate::TlsPolicy,
    ) -> Self {
        Self {
            bounds,
            client: client(bounds, resolver, true, policy),
            allow_loopback: true,
        }
    }

    fn allow_loopback(&self) -> bool {
        #[cfg(test)]
        return self.allow_loopback;
        #[cfg(not(test))]
        false
    }
}

/// The fetch's client (invariants 32 and 33): redirects never followed
/// (D62), no proxy whatever the environment says, no cookie store, no
/// `Referer`, no decompression and so no `Accept-Encoding` (D60), no idle
/// connection kept, so each fetch resolves and checks again, and the
/// connect and total timeouts, the body included.
fn client(
    bounds: Bounds,
    resolver: Arc<dyn Resolve>,
    allow_loopback: bool,
    policy: crate::TlsPolicy,
) -> Result<reqwest::Client, String> {
    let builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .referer(false)
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        .pool_max_idle_per_host(0)
        .connect_timeout(bounds.connect)
        .timeout(bounds.total)
        .dns_resolver(Arc::new(Checked {
            resolver,
            allow_loopback,
        }));
    crate::tls::configure(builder, policy, !allow_loopback)?
        .build()
        .map_err(|e| crate::oidc::error_chain(&e))
}

/// A failed request's [`FetchError`]: a refused address the resolver
/// found, a timeout, or otherwise no connection.
fn failure(e: &reqwest::Error) -> FetchError {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = source {
        if err.is::<Refused>() {
            return FetchError::Address;
        }
        source = err.source();
    }
    if e.is_timeout() {
        FetchError::Timeout
    } else {
        FetchError::Connect
    }
}

/// Whether a `Content-Type` value names JSON: `application/json`, or an
/// `application/…+json` type, its parameters ignored, in any case.
fn json_type(value: &str) -> bool {
    let essence = value
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    essence == "application/json"
        || essence
            .strip_prefix("application/")
            .and_then(|sub| sub.strip_suffix("+json"))
            .is_some_and(|name| !name.is_empty() && !name.contains(['/', ' ']))
}

/// The value a stored validator is sent as, or `None` if it cannot be.
fn header_value(v: Option<&String>) -> Option<http::HeaderValue> {
    v.and_then(|v| http::HeaderValue::from_str(v).ok())
}

impl Transport for HttpTransport {
    fn fetch_if<'a>(
        &'a self,
        url: &'a Url,
        validators: &'a Validators,
    ) -> BoxFut<'a, Result<Answer, FetchError>> {
        Box::pin(async move {
            let allow_loopback = self.allow_loopback();
            if url.scheme() != "https" && !(allow_loopback && url.scheme() == "http") {
                return Err(FetchError::Address);
            }
            // An IP literal never reaches the resolver, so it is checked
            // here.
            if url.host().is_none() {
                return Err(FetchError::Address);
            }
            if super::address::literal(url).is_some_and(|ip| !allowed(ip, allow_loopback)) {
                return Err(FetchError::Address);
            }
            let client = match &self.client {
                Ok(client) => client,
                Err(reason) => {
                    tracing::warn!(reason = %reason, "client metadata document fetch: no HTTP client");
                    return Err(FetchError::Connect);
                }
            };
            let mut request = client
                .get(url.clone())
                .header(http::header::ACCEPT, "application/json");
            // Whether a condition went out: only then may a 304 mean the
            // stored document (D72).
            let mut conditional = false;
            if let Some(v) = header_value(validators.etag.as_ref()) {
                request = request.header(http::header::IF_NONE_MATCH, v);
                conditional = true;
            }
            if let Some(v) = header_value(validators.last_modified.as_ref()) {
                request = request.header(http::header::IF_MODIFIED_SINCE, v);
                conditional = true;
            }
            let mut resp = request.send().await.map_err(|e| failure(&e))?;
            let status = resp.status();
            let cache_control: Vec<&str> = resp
                .headers()
                .get_all(http::header::CACHE_CONTROL)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .collect();
            let cache_control = (!cache_control.is_empty()).then(|| cache_control.join(", "));
            let validators = Validators::read(resp.headers());
            if status == http::StatusCode::NOT_MODIFIED {
                // A 304 carries no body, so nothing below applies to it;
                // one to a request that asked nothing is an error.
                if !conditional {
                    return Err(FetchError::Status(304));
                }
                return Ok(Answer::NotModified {
                    cache_control,
                    validators,
                });
            }
            if status.is_redirection() {
                return Err(FetchError::Redirect);
            }
            if status != http::StatusCode::OK {
                return Err(FetchError::Status(status.as_u16()));
            }
            let mut types = resp.headers().get_all(http::header::CONTENT_TYPE).iter();
            match (types.next(), types.next()) {
                (Some(t), None) if t.to_str().is_ok_and(json_type) => {}
                _ => return Err(FetchError::ContentType),
            }
            let max = self.bounds.max_bytes;
            // Refused unread when the head says it is too large; the read
            // below holds the cap whatever the head says.
            if resp
                .content_length()
                .is_some_and(|n| n > u64::try_from(max).unwrap_or(u64::MAX))
            {
                return Err(FetchError::TooLarge);
            }
            let mut body = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(|e| failure(&e))? {
                if body.len() + chunk.len() > max {
                    return Err(FetchError::TooLarge);
                }
                body.extend_from_slice(&chunk);
            }
            Ok(Answer::Document(Fetched {
                cache_control,
                validators,
                body,
            }))
        })
    }

    #[cfg(test)]
    fn bounds(&self) -> Option<Bounds> {
        Some(self.bounds)
    }
}

/// Invariants 32 and 33, the transport half (tier 1), against real
/// loopback sockets through [`HttpTransport::allowing_loopback`] (D70).
/// The server below speaks just enough HTTP/1.1 to script each case; the
/// resolver answers what each test tells it, and counts its calls.
///
/// Time: the fetch's timeouts are tokio timers, so each bound is short (a
/// second) and every timing assertion has a wide margin. The four tests that
/// assert an elapsed time run on a paused tokio clock and measure with
/// `tokio::time::Instant` (#68): a stalled runner then costs no virtual
/// time, so a bound fails only if the transport waited on its timers past
/// it, which is what it proves. Their server runs on the test's own
/// runtime and the resolver answers at once, so the only real waits are
/// loopback I/O, which tokio does not treat as idle once its readiness is
/// reported. `content_length_over_the_cap_is_refused_unread` is the one
/// that an unreported read could still turn into `Timeout`; if it ever
/// does, put that test back on the real clock rather than widen a bound.
///
/// Mutants to record once the transport is built: the cap checked only
/// on `Content-Length` (`chunked_over_the_cap_is_refused`); the name
/// resolved again for the connection (`rebinding_resolver_is_pinned_to_the_first_answer`);
/// redirects followed (`a_302_is_an_error_and_no_second_request_is_made`);
/// the environment's proxy honoured (`env_proxy_is_ignored`); a lookup's
/// permit given back when its caller goes away rather than when its thread
/// ends (`cancelled_lookups_never_hold_more_threads_than_the_bound`), or
/// never (`a_permit_comes_back_when_its_thread_ends`).
#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::net::{IpAddr, SocketAddr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    use openidconnect::url::Url;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::{
        Answer, Bounds, FetchError, HttpTransport, Lookups, Resolve, SystemResolver, Transport,
        Validators,
    };
    use crate::BoxFut;

    const CAP: usize = 64;

    fn bounds() -> Bounds {
        Bounds {
            max_bytes: CAP,
            connect: Duration::from_secs(1),
            total: Duration::from_secs(1),
        }
    }

    /// What the server does on each connection, after reading the
    /// request's head.
    #[derive(Clone)]
    enum Script {
        /// Writes these bytes and closes.
        Respond(Vec<u8>),
        /// Writes these bytes and keeps the connection open, silent.
        ThenHang(Vec<u8>),
        /// Writes nothing and keeps the connection open.
        Hang,
        /// Writes the head, then the body one byte at a time, with a pause
        /// before each.
        Drip(Vec<u8>, Vec<u8>, Duration),
    }

    struct Server {
        addr: SocketAddr,
        heads: Arc<Mutex<Vec<String>>>,
    }

    impl Server {
        async fn start(script: Script) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let heads = Arc::new(Mutex::new(Vec::new()));
            let seen = heads.clone();
            tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        return;
                    };
                    let script = script.clone();
                    let seen = seen.clone();
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 1024];
                        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            match sock.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                            }
                        }
                        seen.lock()
                            .unwrap()
                            .push(String::from_utf8_lossy(&buf).into_owned());
                        match script {
                            Script::Respond(bytes) => {
                                let _ = sock.write_all(&bytes).await;
                            }
                            Script::ThenHang(bytes) => {
                                let _ = sock.write_all(&bytes).await;
                                tokio::time::sleep(Duration::from_secs(30)).await;
                            }
                            Script::Hang => tokio::time::sleep(Duration::from_secs(30)).await,
                            Script::Drip(head, body, pause) => {
                                let _ = sock.write_all(&head).await;
                                for b in body {
                                    tokio::time::sleep(pause).await;
                                    if sock.write_all(&[b]).await.is_err() {
                                        return;
                                    }
                                }
                            }
                        }
                    });
                }
            });
            Self { addr, heads }
        }

        fn requests(&self) -> usize {
            self.heads.lock().unwrap().len()
        }

        fn head(&self, i: usize) -> String {
            self.heads.lock().unwrap()[i].clone()
        }

        /// The document's URL on this server, under a name the resolver
        /// answers.
        fn url(&self, path: &str) -> Url {
            Url::parse(&format!("http://doc.test:{}{path}", self.addr.port())).unwrap()
        }
    }

    /// Answers each call with the next of its answers, then the last one
    /// again.
    struct Scripted {
        answers: Mutex<VecDeque<Vec<IpAddr>>>,
        calls: AtomicUsize,
    }

    impl Scripted {
        fn new(answers: &[&[&str]]) -> Arc<Self> {
            Arc::new(Self {
                answers: Mutex::new(
                    answers
                        .iter()
                        .map(|a| a.iter().map(|s| s.parse().unwrap()).collect())
                        .collect(),
                ),
                calls: AtomicUsize::new(0),
            })
        }

        fn loopback() -> Arc<Self> {
            Self::new(&[&["127.0.0.1"]])
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl Resolve for Scripted {
        fn resolve<'a>(&'a self, _host: &'a str) -> BoxFut<'a, std::io::Result<Vec<IpAddr>>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let mut q = self.answers.lock().unwrap();
            let answer = if q.len() > 1 {
                q.pop_front().unwrap()
            } else {
                q[0].clone()
            };
            Box::pin(async move { Ok(answer) })
        }
    }

    fn transport(resolver: Arc<Scripted>) -> HttpTransport {
        HttpTransport::allowing_loopback(bounds(), resolver)
    }

    fn response(status: &str, headers: &[&str], body: &[u8]) -> Vec<u8> {
        let mut r = format!("HTTP/1.1 {status}\r\n");
        for h in headers {
            r.push_str(h);
            r.push_str("\r\n");
        }
        r.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        ));
        let mut r = r.into_bytes();
        r.extend_from_slice(body);
        r
    }

    /// A JSON body of exactly `n` bytes.
    fn json_of(n: usize) -> Vec<u8> {
        let pad = n - r#"{"p":""}"#.len();
        format!(r#"{{"p":"{}"}}"#, "x".repeat(pad)).into_bytes()
    }

    const JSON: &str = "Content-Type: application/json";

    #[tokio::test]
    async fn a_302_is_an_error_and_no_second_request_is_made() {
        let s = Server::start(Script::Respond(response(
            "302 Found",
            &["Location: /elsewhere", JSON],
            b"",
        )))
        .await;
        let got = transport(Scripted::loopback())
            .fetch(&s.url("/client"))
            .await;
        assert_eq!(got, Err(FetchError::Redirect));
        assert_eq!(s.requests(), 1, "the redirect was not followed");
    }

    #[tokio::test]
    async fn every_status_but_200_is_an_error() {
        for (status, code) in [
            ("201 Created", 201),
            ("204 No Content", 204),
            ("404 Not Found", 404),
            ("500 Internal Server Error", 500),
            ("503 Service Unavailable", 503),
        ] {
            let s = Server::start(Script::Respond(response(status, &[JSON], b"{}"))).await;
            let got = transport(Scripted::loopback())
                .fetch(&s.url("/client"))
                .await;
            assert_eq!(got, Err(FetchError::Status(code)), "{status}");
        }
        for status in [
            "301 Moved Permanently",
            "303 See Other",
            "307 Temporary Redirect",
            "308 Permanent Redirect",
        ] {
            let s = Server::start(Script::Respond(response(
                status,
                &["Location: /x", JSON],
                b"",
            )))
            .await;
            let got = transport(Scripted::loopback())
                .fetch(&s.url("/client"))
                .await;
            assert_eq!(got, Err(FetchError::Redirect), "{status}");
            assert_eq!(s.requests(), 1);
        }
    }

    #[test]
    fn a_5xx_status_is_transient_and_a_4xx_is_not() {
        // Invariant 36: 503 for what may pass on its own, 400 otherwise.
        for (s, transient) in [
            (400, false),
            (404, false),
            (499, false),
            (500, true),
            (502, true),
            (503, true),
            (599, true),
        ] {
            assert_eq!(FetchError::Status(s).transient(), transient, "{s}");
        }
        assert!(FetchError::Connect.transient() && FetchError::Timeout.transient());
        assert!(FetchError::NotModifiedNoStore.transient());
        for e in [
            FetchError::Address,
            FetchError::Redirect,
            FetchError::ContentType,
            FetchError::TooLarge,
        ] {
            assert!(!e.transient(), "{e:?}");
        }
    }

    #[tokio::test]
    async fn every_cache_control_header_is_read() {
        // Two headers are one list (RFC 9110, section 5.3): a `private` in
        // the second must reach the cache.
        let s = Server::start(Script::Respond(response(
            "200 OK",
            &[JSON, "Cache-Control: max-age=600", "Cache-Control: private"],
            b"{}",
        )))
        .await;
        let got = transport(Scripted::loopback())
            .fetch(&s.url("/client"))
            .await
            .unwrap();
        assert_eq!(got.cache_control.as_deref(), Some("max-age=600, private"));
        let settings = crate::cimd::cache::Settings::default();
        assert_eq!(
            crate::cimd::cache::reuse_from(got.cache_control.as_deref(), &settings),
            crate::cimd::cache::Reuse::Never,
            "not reused"
        );
    }

    /// The values of every `name` header in a request's head, in order.
    fn header_values(head: &str, name: &str) -> Vec<String> {
        head.lines()
            .filter_map(|l| l.split_once(':'))
            .filter(|(n, _)| n.trim().eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim().to_string())
            .collect()
    }

    #[tokio::test]
    async fn etag_and_last_modified_are_read_from_a_200() {
        const LM: &str = "Wed, 21 Oct 2026 07:28:00 GMT";
        let s = Server::start(Script::Respond(response(
            "200 OK",
            &[JSON, "ETag: W/\"v1\"", &format!("Last-Modified: {LM}")],
            b"{}",
        )))
        .await;
        let got = transport(Scripted::loopback())
            .fetch(&s.url("/client"))
            .await
            .unwrap();
        assert_eq!(
            got.validators,
            Validators {
                etag: Some("W/\"v1\"".into()),
                last_modified: Some(LM.into()),
            }
        );
        // Neither header: nothing kept, so the next fetch is plain.
        let s = Server::start(Script::Respond(response("200 OK", &[JSON], b"{}"))).await;
        let got = transport(Scripted::loopback())
            .fetch(&s.url("/client"))
            .await
            .unwrap();
        assert_eq!(got.validators, Validators::default());
    }

    #[tokio::test]
    async fn a_validator_given_twice_or_too_long_is_not_kept() {
        let at_cap = format!("\"{}\"", "x".repeat(super::MAX_VALIDATOR_BYTES - 2));
        let over = format!("\"{}\"", "x".repeat(super::MAX_VALIDATOR_BYTES - 1));
        for (etag_headers, kept) in [
            (vec!["ETag: \"a\"".to_string()], Some("\"a\"".to_string())),
            (vec!["ETag: \"a\"".into(), "ETag: \"b\"".into()], None),
            (vec![format!("ETag: {at_cap}")], Some(at_cap.clone())),
            (vec![format!("ETag: {over}")], None),
        ] {
            let mut headers = vec![JSON];
            headers.extend(etag_headers.iter().map(String::as_str));
            let s = Server::start(Script::Respond(response("200 OK", &headers, b"{}"))).await;
            let got = transport(Scripted::loopback())
                .fetch(&s.url("/client"))
                .await
                .unwrap();
            assert_eq!(got.validators.etag, kept, "{etag_headers:?}");
        }
    }

    #[tokio::test]
    async fn a_conditional_fetch_sends_both_validators_and_reads_a_304() {
        const LM: &str = "Wed, 21 Oct 2026 07:28:00 GMT";
        let s = Server::start(Script::Respond(response(
            "304 Not Modified",
            &["ETag: \"v2\"", "Cache-Control: max-age=120"],
            b"",
        )))
        .await;
        let validators = Validators {
            etag: Some("\"v1\"".into()),
            last_modified: Some(LM.into()),
        };
        let got = transport(Scripted::loopback())
            .fetch_if(&s.url("/client"), &validators)
            .await;
        assert_eq!(
            got,
            Ok(Answer::NotModified {
                cache_control: Some("max-age=120".into()),
                validators: Validators {
                    etag: Some("\"v2\"".into()),
                    last_modified: None,
                },
            })
        );
        let head = s.head(0);
        assert_eq!(header_values(&head, "if-none-match"), ["\"v1\""], "{head}");
        assert_eq!(header_values(&head, "if-modified-since"), [LM], "{head}");
        // Only one of them: only its header goes.
        let s = Server::start(Script::Respond(response("304 Not Modified", &[], b""))).await;
        let only_date = Validators {
            etag: None,
            last_modified: Some(LM.into()),
        };
        let got = transport(Scripted::loopback())
            .fetch_if(&s.url("/client"), &only_date)
            .await;
        assert!(matches!(got, Ok(Answer::NotModified { .. })), "{got:?}");
        let head = s.head(0);
        assert!(header_values(&head, "if-none-match").is_empty(), "{head}");
        assert_eq!(header_values(&head, "if-modified-since"), [LM], "{head}");
    }

    #[tokio::test]
    async fn a_304_to_a_request_with_no_validator_is_an_error() {
        let s = Server::start(Script::Respond(response("304 Not Modified", &[], b""))).await;
        let got = transport(Scripted::loopback())
            .fetch_if(&s.url("/client"), &Validators::default())
            .await;
        assert_eq!(got, Err(FetchError::Status(304)));
        let head = s.head(0);
        for name in ["if-none-match", "if-modified-since"] {
            assert!(!has_header(&head, name), "{name} in {head}");
        }
    }

    #[tokio::test]
    async fn body_at_the_cap_passes_and_one_more_byte_fails() {
        let s = Server::start(Script::Respond(response(
            "200 OK",
            &[JSON, "Cache-Control: max-age=120"],
            &json_of(CAP),
        )))
        .await;
        let got = transport(Scripted::loopback())
            .fetch(&s.url("/client"))
            .await
            .unwrap();
        assert_eq!(got.body, json_of(CAP));
        assert_eq!(got.cache_control.as_deref(), Some("max-age=120"));
        let s = Server::start(Script::Respond(response(
            "200 OK",
            &[JSON],
            &json_of(CAP + 1),
        )))
        .await;
        let got = transport(Scripted::loopback())
            .fetch(&s.url("/client"))
            .await;
        assert_eq!(got, Err(FetchError::TooLarge));
    }

    #[tokio::test(start_paused = true)]
    async fn content_length_over_the_cap_is_refused_unread() {
        // The head promises more than the cap and the body never comes:
        // only a transport that trusts the head's length answers before
        // its timeout.
        let head = format!("HTTP/1.1 200 OK\r\n{JSON}\r\nContent-Length: 100000\r\n\r\n");
        let s = Server::start(Script::ThenHang(head.into_bytes())).await;
        let started = tokio::time::Instant::now();
        let got = transport(Scripted::loopback())
            .fetch(&s.url("/client"))
            .await;
        assert_eq!(got, Err(FetchError::TooLarge));
        assert!(
            started.elapsed() < Duration::from_millis(800),
            "{:?}",
            started.elapsed()
        );
    }

    fn chunked(chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut r = format!(
            "HTTP/1.1 200 OK\r\n{JSON}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        )
        .into_bytes();
        for c in chunks {
            r.extend_from_slice(format!("{:x}\r\n", c.len()).as_bytes());
            r.extend_from_slice(c);
            r.extend_from_slice(b"\r\n");
        }
        r.extend_from_slice(b"0\r\n\r\n");
        r
    }

    #[tokio::test]
    async fn chunked_over_the_cap_is_refused() {
        let body = json_of(CAP + 1);
        let (a, b) = body.split_at(40);
        let s = Server::start(Script::Respond(chunked(&[a.to_vec(), b.to_vec()]))).await;
        let got = transport(Scripted::loopback())
            .fetch(&s.url("/client"))
            .await;
        assert_eq!(got, Err(FetchError::TooLarge));
        // Control: at the cap, chunked, it passes.
        let body = json_of(CAP);
        let (a, b) = body.split_at(40);
        let s = Server::start(Script::Respond(chunked(&[a.to_vec(), b.to_vec()]))).await;
        let got = transport(Scripted::loopback())
            .fetch(&s.url("/client"))
            .await
            .unwrap();
        assert_eq!(got.body, body);
    }

    #[tokio::test(start_paused = true)]
    async fn slow_body_hits_the_total_timeout() {
        // 40 bytes, one each 100 ms: four seconds, against a total of one.
        let body = json_of(40);
        let head = format!("HTTP/1.1 200 OK\r\n{JSON}\r\nContent-Length: 40\r\n\r\n");
        let s = Server::start(Script::Drip(
            head.into_bytes(),
            body,
            Duration::from_millis(100),
        ))
        .await;
        let started = tokio::time::Instant::now();
        let got = transport(Scripted::loopback())
            .fetch(&s.url("/client"))
            .await;
        assert_eq!(got, Err(FetchError::Timeout));
        assert!(
            started.elapsed() < Duration::from_millis(2500),
            "{:?}",
            started.elapsed()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn hung_before_headers_hits_the_timeout() {
        let s = Server::start(Script::Hang).await;
        let started = tokio::time::Instant::now();
        let got = transport(Scripted::loopback())
            .fetch(&s.url("/client"))
            .await;
        assert_eq!(got, Err(FetchError::Timeout));
        assert!(
            started.elapsed() < Duration::from_millis(2500),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(s.requests(), 1);
    }

    fn has_header(head: &str, name: &str) -> bool {
        head.lines().any(|l| {
            l.split_once(':')
                .is_some_and(|(n, _)| n.trim().eq_ignore_ascii_case(name))
        })
    }

    #[tokio::test]
    async fn no_cookie_authorization_or_referer_is_sent() {
        let s = Server::start(Script::Respond(response("200 OK", &[JSON], b"{}"))).await;
        transport(Scripted::loopback())
            .fetch(&s.url("/client"))
            .await
            .unwrap();
        let head = s.head(0);
        for name in [
            "cookie",
            "authorization",
            "proxy-authorization",
            "referer",
            "origin",
        ] {
            assert!(!has_header(&head, name), "{name} in {head}");
        }
        // No decompression (D60): nothing compressed is asked for.
        assert!(
            head.lines()
                .all(|l| !l.to_ascii_lowercase().starts_with("accept-encoding")
                    || !["gzip", "br", "deflate", "zstd"]
                        .iter()
                        .any(|e| l.to_ascii_lowercase().contains(e))),
            "{head}"
        );
        assert!(head.starts_with("GET /client HTTP/1.1\r\n"), "{head}");
    }

    #[tokio::test]
    async fn accept_is_application_json() {
        let s = Server::start(Script::Respond(response("200 OK", &[JSON], b"{}"))).await;
        transport(Scripted::loopback())
            .fetch(&s.url("/client"))
            .await
            .unwrap();
        let head = s.head(0);
        let accept: Vec<&str> = head
            .lines()
            .filter_map(|l| l.split_once(':'))
            .filter(|(n, _)| n.trim().eq_ignore_ascii_case("accept"))
            .map(|(_, v)| v.trim())
            .collect();
        assert_eq!(accept, ["application/json"], "{head}");
    }

    #[tokio::test]
    async fn rebinding_resolver_is_pinned_to_the_first_answer() {
        // The first answer passes the check (loopback, allowed here only);
        // a second lookup would get a refused address. The fetch must
        // connect to what it checked, resolving once.
        let s = Server::start(Script::Respond(response("200 OK", &[JSON], b"{}"))).await;
        let resolver = Scripted::new(&[&["127.0.0.1"], &["10.0.0.1"]]);
        let got = transport(resolver.clone()).fetch(&s.url("/client")).await;
        assert!(got.is_ok(), "{got:?}");
        assert_eq!(resolver.calls(), 1);
        assert_eq!(s.requests(), 1);
    }

    #[tokio::test]
    async fn special_addresses_are_refused_without_connecting() {
        let s = Server::start(Script::Respond(response("200 OK", &[JSON], b"{}"))).await;
        // A name whose only address is refused.
        let got = transport(Scripted::new(&[&["10.0.0.1"]]))
            .fetch(&s.url("/client"))
            .await;
        assert_eq!(got, Err(FetchError::Address));
        // A name with one refused address among allowed ones is refused
        // whole (invariant 32: every address of a name).
        let got = transport(Scripted::new(&[&["127.0.0.1", "169.254.169.254"]]))
            .fetch(&s.url("/client"))
            .await;
        assert_eq!(got, Err(FetchError::Address));
        assert_eq!(s.requests(), 0, "nothing connected");
        // IP literals skip the resolver and are checked all the same.
        let port = s.addr.port();
        for host in [
            "10.0.0.1",
            "[::ffff:10.0.0.1]",
            "[fd00::1]",
            "169.254.169.254",
        ] {
            let resolver = Scripted::loopback();
            let url = Url::parse(&format!("http://{host}:{port}/client")).unwrap();
            let got = transport(resolver.clone()).fetch(&url).await;
            assert_eq!(got, Err(FetchError::Address), "{host}");
            assert_eq!(resolver.calls(), 0, "{host}");
        }
        // Control: the same server through an allowed address.
        let got = transport(Scripted::loopback())
            .fetch(&s.url("/client"))
            .await;
        assert!(got.is_ok(), "{got:?}");
    }

    #[tokio::test]
    async fn non_json_content_type_is_refused() {
        for (ct, ok) in [
            (Some("application/json"), true),
            (Some("application/json; charset=utf-8"), true),
            (Some("Application/JSON"), true),
            (Some("application/oauth-client+json"), true),
            (Some("text/html"), false),
            (Some("text/json"), false),
            (Some("application/jsonx"), false),
            (Some("text/plain; x=application/json"), false),
            (None, false),
        ] {
            let header = ct.map(|c| format!("Content-Type: {c}"));
            let headers: Vec<&str> = header.iter().map(String::as_str).collect();
            let s = Server::start(Script::Respond(response("200 OK", &headers, b"{}"))).await;
            let got = transport(Scripted::loopback())
                .fetch(&s.url("/client"))
                .await;
            if ok {
                assert!(got.is_ok(), "{ct:?}: {got:?}");
            } else {
                assert_eq!(got, Err(FetchError::ContentType), "{ct:?}");
            }
        }
    }

    /// Sets the proxy variables for its life, and puts back what was
    /// there. The environment is the process's: `NO_PROXY` keeps every
    /// loopback name and address off the proxy, so another test that
    /// builds a client meanwhile, against Dex or the controlled provider
    /// on 127.0.0.1, is not routed through it.
    struct ProxyEnv(Vec<(&'static str, Option<std::ffi::OsString>)>);

    impl ProxyEnv {
        fn set(proxy: &str) -> Self {
            let vars = [
                ("HTTP_PROXY", proxy),
                ("http_proxy", proxy),
                ("HTTPS_PROXY", proxy),
                ("https_proxy", proxy),
                ("ALL_PROXY", proxy),
                ("all_proxy", proxy),
                ("NO_PROXY", "127.0.0.1,localhost,::1"),
                ("no_proxy", "127.0.0.1,localhost,::1"),
            ];
            let saved = vars
                .iter()
                .map(|(k, _)| (*k, std::env::var_os(k)))
                .collect();
            for (k, v) in vars {
                std::env::set_var(k, v);
            }
            Self(saved)
        }
    }

    impl Drop for ProxyEnv {
        fn drop(&mut self) {
            for (k, v) in &self.0 {
                match v {
                    Some(v) => std::env::set_var(k, v),
                    None => std::env::remove_var(k),
                }
            }
        }
    }

    #[tokio::test]
    async fn env_proxy_is_ignored() {
        let origin = Server::start(Script::Respond(response("200 OK", &[JSON], b"{}"))).await;
        let proxy = Server::start(Script::Respond(response("502 Bad Gateway", &[], b""))).await;
        let _env = ProxyEnv::set(&format!("http://{}", proxy.addr));
        // Control: a default client built now does go to the proxy, so the
        // variables are in effect and the assertion below can fail.
        let _ = reqwest::Client::builder()
            .build()
            .unwrap()
            .get(origin.url("/client"))
            .send()
            .await;
        assert_eq!(proxy.requests(), 1, "the control client used the proxy");
        let got = transport(Scripted::loopback())
            .fetch(&origin.url("/client"))
            .await;
        assert!(got.is_ok(), "{got:?}");
        assert_eq!(proxy.requests(), 1, "the transport did not");
        assert_eq!(origin.requests(), 1);
    }

    /// A resolver that never answers within any test.
    struct Silent;

    impl Resolve for Silent {
        fn resolve<'a>(&'a self, _host: &'a str) -> BoxFut<'a, std::io::Result<Vec<IpAddr>>> {
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(60)).await;
                Ok(Vec::new())
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_connect_timeout_ends_a_fetch_that_never_connects() {
        // The connect timeout, the lookup included, and not the total one,
        // ends a fetch that gets no connection: 300 ms against a total of
        // ten seconds.
        let bounds = Bounds {
            max_bytes: CAP,
            connect: Duration::from_millis(300),
            total: Duration::from_secs(10),
        };
        let started = tokio::time::Instant::now();
        let got = HttpTransport::allowing_loopback(bounds, Arc::new(Silent))
            .fetch(&Url::parse("http://doc.test:9/client").unwrap())
            .await;
        assert_eq!(got, Err(FetchError::Timeout));
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
    }

    /// A server that answers every request a connection carries and keeps
    /// it open, and counts the connections it accepts.
    async fn keep_alive_server() -> (SocketAddr, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                count.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 1024];
                    loop {
                        while let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            buf.drain(..end + 4);
                            let r = format!(
                                "HTTP/1.1 200 OK\r\n{JSON}\r\nContent-Length: 2\r\n\r\n{{}}"
                            );
                            if sock.write_all(r.as_bytes()).await.is_err() {
                                return;
                            }
                        }
                        match sock.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                });
            }
        });
        (addr, accepted)
    }

    #[tokio::test]
    async fn no_connection_is_kept_between_fetches() {
        // Control: a pooling client reuses one connection to this server,
        // so the count below can show a kept one.
        let (addr, accepted) = keep_alive_server().await;
        let pooled = reqwest::Client::builder().no_proxy().build().unwrap();
        for _ in 0..2 {
            let r = pooled
                .get(format!("http://{addr}/client"))
                .send()
                .await
                .unwrap();
            assert_eq!(r.bytes().await.unwrap().as_ref(), b"{}");
        }
        assert_eq!(accepted.load(Ordering::SeqCst), 1, "the control reused it");
        // The transport keeps none: each fetch resolves, checks and
        // connects again (invariant 32).
        let (addr, accepted) = keep_alive_server().await;
        let resolver = Scripted::loopback();
        let t = transport(resolver.clone());
        let url = Url::parse(&format!("http://doc.test:{}/client", addr.port())).unwrap();
        for _ in 0..2 {
            assert!(t.fetch(&url).await.is_ok());
        }
        assert_eq!(resolver.calls(), 2, "resolved and checked each time");
        assert_eq!(accepted.load(Ordering::SeqCst), 2, "a connection each");
    }

    /// Closed until `open` is called; lookup threads wait on it.
    #[derive(Default)]
    struct Gate {
        open: Mutex<bool>,
        opened: Condvar,
    }

    impl Gate {
        fn wait(&self) {
            let mut open = self.open.lock().unwrap();
            while !*open {
                open = self.opened.wait(open).unwrap();
            }
        }

        fn open(&self) {
            *self.open.lock().unwrap() = true;
            self.opened.notify_all();
        }
    }

    /// A lookup that blocks until `gate` opens, counting in `started` the
    /// threads that began it.
    fn gated(
        lookups: &Lookups,
        gate: &Arc<Gate>,
        started: &Arc<AtomicUsize>,
    ) -> BoxFut<'static, std::io::Result<()>> {
        let gate = gate.clone();
        let started = started.clone();
        lookups.run(move || {
            started.fetch_add(1, Ordering::SeqCst);
            gate.wait();
            Ok(())
        })
    }

    /// Waits, up to five seconds, until `done` holds.
    async fn wait_until(what: &str, done: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !done() {
            assert!(Instant::now() < deadline, "never: {what}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Starts twice `bound` gated lookups, each caller cancelled by a
    /// timeout while its lookup blocks, and returns how many were refused.
    async fn cancel_twice_the_bound(
        lookups: &Lookups,
        bound: usize,
        gate: &Arc<Gate>,
        started: &Arc<AtomicUsize>,
    ) -> usize {
        let mut refused = 0;
        for _ in 0..2 * bound {
            let lookup = gated(lookups, gate, started);
            match tokio::time::timeout(Duration::from_millis(20), lookup).await {
                Err(_cancelled) => {}
                Ok(Err(e)) => {
                    assert!(e.to_string().contains("busy"), "{e}");
                    refused += 1;
                }
                Ok(Ok(())) => panic!("a lookup ended while its gate was held"),
            }
        }
        refused
    }

    #[tokio::test]
    async fn cancelled_lookups_never_hold_more_threads_than_the_bound() {
        // A cancelled caller's lookup thread keeps its permit, so callers
        // past the bound are refused at once, and no more than the bound's
        // threads ever start, however many callers went away (D60).
        const BOUND: usize = 4;
        let lookups = Lookups::new(BOUND);
        let gate = Arc::new(Gate::default());
        let started = Arc::new(AtomicUsize::new(0));
        let refused = cancel_twice_the_bound(&lookups, BOUND, &gate, &started).await;
        assert_eq!(refused, BOUND, "every caller past the bound");
        wait_until("the bound's threads start", || {
            started.load(Ordering::SeqCst) == BOUND
        })
        .await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(started.load(Ordering::SeqCst), BOUND, "and no more");
        assert_eq!(lookups.live(), BOUND);
        // Another lookup is refused without waiting for a permit.
        let another = gated(&lookups, &gate, &started);
        match tokio::time::timeout(Duration::from_secs(1), another).await {
            Ok(Err(e)) => assert!(e.to_string().contains("busy"), "{e}"),
            other => panic!("not refused at once: {other:?}"),
        }
        assert_eq!(started.load(Ordering::SeqCst), BOUND);
        gate.open();
        wait_until("the threads end", || lookups.live() == 0).await;
    }

    #[test]
    fn the_products_resolver_allows_sixteen_live_lookup_threads() {
        assert_eq!(super::super::MAX_IN_FLIGHT, 16);
        assert_eq!(SystemResolver::bounded().lookups.bound, 16);
    }

    #[tokio::test]
    async fn a_permit_comes_back_when_its_thread_ends() {
        // Once the blocked threads end, every permit is free again: the
        // bound's lookups all run at once.
        const BOUND: usize = 2;
        let lookups = Lookups::new(BOUND);
        let gate = Arc::new(Gate::default());
        let started = Arc::new(AtomicUsize::new(0));
        let refused = cancel_twice_the_bound(&lookups, BOUND, &gate, &started).await;
        assert_eq!(refused, BOUND);
        assert_eq!(lookups.live(), BOUND, "held while the threads block");
        gate.open();
        wait_until("the threads end", || lookups.live() == 0).await;
        // Each `run` takes its permit when it is called, so both are taken
        // before either thread ends.
        let first = lookups.run(|| Ok(1));
        let second = lookups.run(|| Ok(2));
        let (first, second) = tokio::join!(first, second);
        assert_eq!((first.unwrap(), second.unwrap()), (1, 2));
        wait_until("the new threads end", || lookups.live() == 0).await;
    }

    #[tokio::test]
    async fn a_lookup_with_no_permit_free_is_a_transient_fetch_error() {
        // The system resolver with no permit to give refuses the lookup
        // before `getaddrinfo` runs, and the fetch fails as no connection,
        // answered 503, not 400 (invariant 36). A name that does not
        // resolve fails as no connection too, so the test counts the
        // lookups that ran: none.
        let resolver = Arc::new(SystemResolver {
            lookups: Lookups::new(0),
            ran: Arc::default(),
        });
        let got = HttpTransport::allowing_loopback(bounds(), resolver.clone())
            .fetch(&Url::parse("http://doc.test:9/client").unwrap())
            .await;
        assert_eq!(got, Err(FetchError::Connect));
        assert_eq!(resolver.ran.load(Ordering::SeqCst), 0, "no lookup ran");
        assert!(FetchError::Connect.transient());
    }

    /// Not a check: a measurement for #68, where on some CI runs every
    /// test in this module took about 16 s, passing ones included. It
    /// times each phase of one fetch on its own, in a process of its own
    /// as nextest runs every test, and prints one line per phase. CI runs
    /// it in a step of its own before the tests (`--run-ignored only`), so
    /// a stalled run shows where the time went. It never fails on a time.
    #[tokio::test]
    #[ignore = "a measurement for #68, run by its own CI step"]
    async fn timing_probe() {
        fn line(phase: &str, t: Instant, outcome: &str) {
            println!("TIMING-68 {phase} {:?} {outcome}", t.elapsed());
        }
        let t = Instant::now();
        let r = tokio::net::lookup_host("localhost:80").await;
        line(
            "system-lookup-localhost",
            t,
            &format!("{:?}", r.map(|a| a.count())),
        );
        let t = Instant::now();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let r = std::net::TcpStream::connect(l.local_addr().unwrap());
        line("bare-connect-127.0.0.1", t, &format!("ok={}", r.is_ok()));
        let t = Instant::now();
        let s = Server::start(Script::Respond(response("200 OK", &[JSON], &json_of(10)))).await;
        line("server-start", t, "ok");
        let t = Instant::now();
        let tr = transport(Scripted::loopback());
        line("client-build", t, "ok");
        let t = Instant::now();
        let got = tr.fetch(&s.url("/client")).await;
        line("first-fetch", t, &format!("ok={}", got.is_ok()));
        let t = Instant::now();
        let got = tr.fetch(&s.url("/client")).await;
        line("second-fetch", t, &format!("ok={}", got.is_ok()));
    }
}
