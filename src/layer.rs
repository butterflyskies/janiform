//! The principal layer, the `VerifiedPrincipal` extractor, and the layer
//! that requires a principal for a whole subtree.

use std::sync::Arc;
use std::task::{Context, Poll};

use axum::extract::FromRequestParts;
use axum::response::{IntoResponse, Response};
use http::header::AUTHORIZATION;
use http::request::Parts;
use http::{Extensions, HeaderMap, Request};
use tower::{Layer, Service};

use crate::bearer::Bearer;
use crate::clock::Clock;
use crate::cookie::single_cookie;
use crate::oidc::is_foreign_origin;
use crate::peer::PeerLeaf;
use crate::principal::{IssuerId, SessionId, VerifiedPrincipal};
use crate::resource::{Challenge, PrincipalRejection};
use crate::session::{SessionDigest, SessionStore};
use crate::BoxFut;

/// The name of the session cookie the layer reads.
///
/// The `__Host-` prefix makes browsers accept the cookie only when it is
/// `Secure`, has `Path=/` and has no `Domain`. A page on a sibling domain
/// therefore cannot plant one for this host.
pub const SESSION_COOKIE: &str = "__Host-janiform_session";

/// A tower layer that attaches a [`VerifiedPrincipal`] to the request
/// extensions when the request authenticates, and attaches nothing
/// otherwise. It never rejects a request; handlers that need a caller take
/// [`VerifiedPrincipal`] as an extractor, and pass it to
/// [`Janiform::check`](crate::Janiform::check). In cookie mode the
/// extractor's rejection is a bare 401. In bearer mode it is the resource's
/// challenge: 401 when the token is missing or refused, 403 with
/// `insufficient_scope` when a valid token lacks the scope (ADR-0011).
///
/// It runs in one of three modes, chosen by how it is made:
///
/// - [`Janiform::layer`](crate::Janiform::layer): the session cookie must
///   map to a stored, unexpired session from the configured provider.
/// - [`ResourceServer::layer`](crate::ResourceServer::layer), from
///   [`Janiform::resource_server`](crate::Janiform::resource_server): the
///   `Authorization: Bearer` header must carry a valid access token for
///   this resource (ADR-0010, ADR-0011). The session cookie is not read.
///   A token bound to a TLS client certificate is valid only on a request
///   whose [`PeerLeaf`](crate::PeerLeaf) extension, put there by the host
///   outside this layer, is that certificate (ADR-0026). No header is ever
///   read as proof of one.
/// - [`ResourceServer::layer_or_session`](crate::ResourceServer::layer_or_session):
///   a request with an `Authorization` header is judged as in bearer mode,
///   and only one without is judged by its session cookie. A request it did
///   not authenticate is answered with the resource's challenge.
#[derive(Clone)]
pub struct PrincipalLayer {
    source: PrincipalSource,
    clock: Arc<dyn Clock>,
}

/// Where a layer's principals come from.
#[derive(Clone)]
enum PrincipalSource {
    /// The session cookie, looked up in the host's store. Only a session
    /// from the configured provider, the issuer beside the store, counts.
    Sessions(Arc<dyn SessionStore>, IssuerId),
    /// The bearer access token, verified against the issuer's keys.
    Bearer(Arc<Bearer>),
    /// The bearer access token when the request has an `Authorization`
    /// header, whatever it holds; the session cookie only when it has none.
    BearerOrSession(Arc<Bearer>, SessionSource),
}

/// The sessions a [`ResourceServer`](crate::ResourceServer) can also take,
/// those of the [`Janiform`](crate::Janiform) that built it.
#[derive(Clone)]
pub(crate) struct SessionSource {
    pub(crate) sessions: Arc<dyn SessionStore>,
    /// Only a session from this provider counts.
    pub(crate) provider: IssuerId,
    /// The app's own origin: a cookie on a request from another is not read.
    pub(crate) app_origin: String,
}

impl PrincipalLayer {
    pub(crate) fn new(
        sessions: Arc<dyn SessionStore>,
        provider: IssuerId,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            source: PrincipalSource::Sessions(sessions, provider),
            clock,
        }
    }

    pub(crate) fn bearer(bearer: Arc<Bearer>, clock: Arc<dyn Clock>) -> Self {
        Self {
            source: PrincipalSource::Bearer(bearer),
            clock,
        }
    }

    pub(crate) fn bearer_or_session(
        bearer: Arc<Bearer>,
        session: SessionSource,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            source: PrincipalSource::BearerOrSession(bearer, session),
            clock,
        }
    }

    /// The bearer validator, for tests that read a refusal's tag.
    #[cfg(test)]
    pub(crate) fn validator(&self) -> Option<Arc<Bearer>> {
        match &self.source {
            PrincipalSource::Bearer(b) | PrincipalSource::BearerOrSession(b, _) => Some(b.clone()),
            PrincipalSource::Sessions(..) => None,
        }
    }
}

impl<S> Layer<S> for PrincipalLayer {
    type Service = PrincipalService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        PrincipalService {
            inner,
            source: self.source.clone(),
            clock: self.clock.clone(),
        }
    }
}

/// The service [`PrincipalLayer`] wraps around an inner service.
#[derive(Clone)]
pub struct PrincipalService<S> {
    inner: S,
    source: PrincipalSource,
    clock: Arc<dyn Clock>,
}

impl<S, B> Service<Request<B>> for PrincipalService<S>
where
    S: Service<Request<B>> + Clone + Send + 'static,
    S::Future: Send,
    B: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = BoxFut<'static, Result<S::Response, S::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<B>) -> Self::Future {
        // The clone is not ready; keep the ready service for this call.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let source = self.source.clone();
        let clock = self.clock.clone();
        Box::pin(async move {
            // This layer owns the VerifiedPrincipal extension: one attached
            // by an earlier layer was not authenticated by this lookup, so
            // it never survives. The same holds for the challenge a refusal
            // answers with.
            req.extensions_mut().remove::<VerifiedPrincipal>();
            req.extensions_mut().remove::<Challenge>();
            let principal = match &source {
                PrincipalSource::Sessions(sessions, provider) => {
                    resolve(&**sessions, provider, &*clock, req.headers()).await
                }
                PrincipalSource::Bearer(bearer) => by_bearer(bearer, &mut req, &clock).await,
                PrincipalSource::BearerOrSession(bearer, session) => {
                    // Whether the header is there, not what it holds: a
                    // refused credential never falls back to the cookie,
                    // also when a bearer layer further out removed it.
                    let came_with_header = req.headers().contains_key(AUTHORIZATION)
                        || req.extensions().get::<HeaderTaken>().is_some();
                    let by_session = if came_with_header {
                        None
                    } else {
                        session.resolve(&*clock, req.headers()).await
                    };
                    match by_session {
                        Some(principal) => Some(principal),
                        // With no `Authorization` header this finds no
                        // token, and leaves the challenge that says so.
                        None => by_bearer(bearer, &mut req, &clock).await,
                    }
                }
            };
            if let Some(principal) = principal {
                req.extensions_mut().insert(principal);
            }
            inner.call(req).await
        })
    }
}

/// Marks a request whose `Authorization` header a bearer layer removed, so
/// that a layer further in does not take it for one that came without.
#[derive(Clone, Copy)]
struct HeaderTaken;

/// Judges the request by its `Authorization` header alone, and leaves the
/// challenge to answer with when that yields no principal.
async fn by_bearer<B>(
    bearer: &Bearer,
    req: &mut Request<B>,
    clock: &Arc<dyn Clock>,
) -> Option<VerifiedPrincipal> {
    // The host's proof for this connection, never a header (ADR-0026).
    let peer = req.extensions().get::<PeerLeaf>();
    let outcome = bearer.principal(req.headers(), peer, clock).await;
    // The token is janiform's to read and no one's to pass on: the inner
    // service gets the VerifiedPrincipal instead.
    if req.headers_mut().remove(AUTHORIZATION).is_some() {
        req.extensions_mut().insert(HeaderTaken);
    }
    match outcome {
        Ok(principal) => Some(principal),
        Err(challenge) => {
            req.extensions_mut().insert(challenge);
            None
        }
    }
}

impl SessionSource {
    /// The principal of the request's session cookie, which is not read when
    /// the request comes from another origin than the app's own: a browser
    /// sends the cookie for a page on a sibling domain too.
    async fn resolve(&self, clock: &dyn Clock, headers: &HeaderMap) -> Option<VerifiedPrincipal> {
        if is_foreign_origin(headers, &self.app_origin) {
            tracing::debug!("request from another origin; session cookie not read");
            return None;
        }
        resolve(&*self.sessions, &self.provider, clock, headers).await
    }
}

async fn resolve(
    sessions: &dyn SessionStore,
    provider: &IssuerId,
    clock: &dyn Clock,
    headers: &HeaderMap,
) -> Option<VerifiedPrincipal> {
    let id = session_cookie(headers)?;
    // The store is handed the cookie's digest, never the cookie (ADR-0021
    // D92).
    let rec = match sessions.load(SessionDigest::of(&id)).await {
        Ok(Some(rec)) => rec,
        Ok(None) => {
            tracing::debug!("session cookie names no stored session");
            return None;
        }
        Err(_) => {
            tracing::warn!(
                operation = "load",
                "session store load failed; no principal attached"
            );
            return None;
        }
    };
    if !rec.is_live_at(clock.now()) {
        tracing::debug!("stored session expired");
        return None;
    }
    if rec.issuer != *provider {
        tracing::debug!("stored session is from another provider than the configured one");
        return None;
    }
    Some(VerifiedPrincipal::by_session(rec.principal(&id)))
}

/// The session id from the request's cookies, if there is exactly one.
pub(crate) fn session_cookie(headers: &HeaderMap) -> Option<SessionId> {
    single_cookie(headers, SESSION_COOKIE).map(SessionId::new)
}

/// The principal on a request, or the rejection both the extractor and
/// [`RequirePrincipalLayer`] answer with, so the two cannot drift: a bare
/// 401, or in bearer mode the challenge the layer left (ADR-0011).
fn attached(extensions: &Extensions) -> Result<&VerifiedPrincipal, PrincipalRejection> {
    extensions
        .get::<VerifiedPrincipal>()
        .ok_or_else(|| PrincipalRejection::new(extensions.get::<Challenge>()))
}

/// The caller the layer attached, or the layer's rejection: a bare 401, or
/// in bearer mode the resource's challenge (ADR-0011).
impl<S: Send + Sync> FromRequestParts<S> for VerifiedPrincipal {
    type Rejection = PrincipalRejection;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        attached(&parts.extensions).cloned()
    }
}

/// The layer that refuses any request carrying no [`VerifiedPrincipal`],
/// with the [`VerifiedPrincipal`] extractor's own response, a
/// [`PrincipalRejection`], and passes every other request through
/// unchanged. Under
/// [`Janiform::layer`](crate::Janiform::layer) that is a bare 401; under a
/// bearer layer, the resource's `WWW-Authenticate` challenge, with 401, or
/// 403 for a token that lacks the required scope (ADR-0011).
///
/// A host puts it on a whole subtree, so that a nested service or a handler
/// that never asks for a [`VerifiedPrincipal`] is not served to anyone: a host
/// should not be able to forget a route (ADR-0009). [`PrincipalLayer`]
/// itself still never rejects (ADR-0001), and routes outside the subtree
/// stay public.
///
/// It must sit inside [`Janiform::layer`](crate::Janiform::layer), so that
/// it runs after the principal layer has attached or stripped the
/// principal. With axum, assemble the protected subtree completely, add
/// `route_layer(require_principal())` as the last call on that builder,
/// then merge or nest the subtree into the router that
/// [`Janiform::layer`](crate::Janiform::layer) wraps:
///
/// ```
/// # use std::convert::Infallible;
/// # use axum::{body::Body, http::Request, response::Response, routing::get, Router};
/// # fn host(jf: &janiform::Janiform) -> Router {
/// # let mcp = tower::service_fn(|_: Request<Body>| async {
/// #     Ok::<_, Infallible>(Response::new(Body::empty()))
/// # });
/// let guarded = Router::new()
///     .nest_service("/mcp", mcp)
///     .route("/admin", get(|| async { "admin" }))
///     // Last: it wraps only the routes already on this builder.
///     .route_layer(janiform::require_principal());
/// Router::new()
///     .route("/health", get(|| async { "ok" }))
///     .merge(guarded)
///     .layer(jf.layer())
/// # }
/// ```
///
/// The order is the contract. In axum, `route_layer` (like `layer`) wraps
/// the routes present when it is called, and no others: a route added to
/// the same builder after it is served to anyone. The guard does not
/// protect routes added later; add every route first.
///
/// `route_layer` guards the subtree's routes, not its fallback. A fallback
/// set on the subtree is served without the guard, and `merge` carries it
/// into the whole router. A host that needs a guarded fallback wraps the
/// fallback service itself, for example
/// `.fallback_service(require_principal().layer(service))` with
/// [`tower::Layer::layer`]. With `layer` in place of `route_layer`, the
/// subtree's default fallback is guarded too, and `merge` carries that
/// guarded fallback into the whole router, so every unmatched path answers
/// 401 rather than 404.
///
/// Placed outside `layer()`, it runs before any principal is attached and
/// refuses every request, a live session included. Do not rely on that as a
/// failure mode: if something further out attached a `VerifiedPrincipal`
/// (another principal layer), the guard would let the request through and
/// the principal layer would then strip it, so the inner service would be
/// served with no principal.
///
/// [`require_principal`] is the only way to make one.
#[derive(Clone, Copy, Debug)]
pub struct RequirePrincipalLayer {
    _private: (),
}

/// The layer that refuses requests carrying no [`VerifiedPrincipal`]; see
/// [`RequirePrincipalLayer`] for where it goes.
pub fn require_principal() -> RequirePrincipalLayer {
    RequirePrincipalLayer { _private: () }
}

impl<S> Layer<S> for RequirePrincipalLayer {
    type Service = RequirePrincipalService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        RequirePrincipalService { inner }
    }
}

/// The service [`RequirePrincipalLayer`] wraps around an inner service.
#[derive(Clone, Debug)]
pub struct RequirePrincipalService<S> {
    inner: S,
}

impl<S, B> Service<Request<B>> for RequirePrincipalService<S>
where
    S: Service<Request<B>>,
    S::Response: IntoResponse,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
{
    type Response = Response;
    type Error = S::Error;
    type Future = BoxFut<'static, Result<Response, S::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<B>) -> Self::Future {
        if let Err(rejection) = attached(req.extensions()) {
            // The inner service is not called, so the readiness it reported
            // carries over to the next call.
            return Box::pin(std::future::ready(Ok(rejection.into_response())));
        }
        let fut = self.inner.call(req);
        Box::pin(async move { fut.await.map(IntoResponse::into_response) })
    }
}
