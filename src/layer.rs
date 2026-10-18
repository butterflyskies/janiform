//! The principal layer and the `Principal` extractor.

use std::sync::Arc;
use std::task::{Context, Poll};

use axum::extract::FromRequestParts;
use http::request::Parts;
use http::{header, HeaderMap, Request, StatusCode};
use tower::{Layer, Service};

use crate::clock::Clock;
use crate::principal::{Principal, SessionId};
use crate::session::SessionStore;
use crate::BoxFut;

/// The name of the session cookie the layer reads.
pub const SESSION_COOKIE: &str = "janiform_session";

/// A tower layer that attaches a [`Principal`] to the request extensions
/// when the session cookie maps to a stored, unexpired session, and
/// attaches nothing otherwise. It never rejects a request; handlers that
/// need a caller take [`Principal`] as an extractor, which answers 401.
#[derive(Clone)]
pub struct PrincipalLayer {
    sessions: Arc<dyn SessionStore>,
    clock: Arc<dyn Clock>,
}

impl PrincipalLayer {
    pub(crate) fn new(sessions: Arc<dyn SessionStore>, clock: Arc<dyn Clock>) -> Self {
        Self { sessions, clock }
    }
}

impl<S> Layer<S> for PrincipalLayer {
    type Service = PrincipalService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        PrincipalService {
            inner,
            sessions: self.sessions.clone(),
            clock: self.clock.clone(),
        }
    }
}

/// The service [`PrincipalLayer`] wraps around an inner service.
#[derive(Clone)]
pub struct PrincipalService<S> {
    inner: S,
    sessions: Arc<dyn SessionStore>,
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
        let sessions = self.sessions.clone();
        let clock = self.clock.clone();
        Box::pin(async move {
            // This layer owns the Principal extension: a principal attached by an
            // earlier layer was not authenticated by this lookup, so it never survives.
            req.extensions_mut().remove::<Principal>();
            if let Some(principal) = resolve(&*sessions, &*clock, req.headers()).await {
                req.extensions_mut().insert(principal);
            }
            inner.call(req).await
        })
    }
}

async fn resolve(
    sessions: &dyn SessionStore,
    clock: &dyn Clock,
    headers: &HeaderMap,
) -> Option<Principal> {
    let id = session_cookie(headers)?;
    let rec = match sessions.load(id).await {
        Ok(Some(rec)) => rec,
        Ok(None) => {
            tracing::debug!("session cookie names no stored session");
            return None;
        }
        Err(err) => {
            tracing::warn!(error = %err, "session store load failed; no principal attached");
            return None;
        }
    };
    if !rec.is_live_at(clock.now()) {
        tracing::debug!("stored session expired");
        return None;
    }
    Some(rec.principal())
}

/// The session id from the request's cookies. More than one session
/// cookie is ambiguous (for example, one tossed from a sibling domain),
/// so it yields none.
fn session_cookie(headers: &HeaderMap) -> Option<SessionId> {
    let mut found = None;
    let cookies = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'));
    for pair in cookies {
        let Some((name, value)) = pair.trim().split_once('=') else {
            continue;
        };
        if name != SESSION_COOKIE {
            continue;
        }
        // Count every session cookie, empty ones included, before judging values:
        // two of them are ambiguous whatever they hold.
        if found.is_some() {
            tracing::debug!("multiple session cookies; no principal attached");
            return None;
        }
        found = Some(value);
    }
    found.filter(|v| !v.is_empty()).map(SessionId::new)
}

impl<S: Send + Sync> FromRequestParts<S> for Principal {
    type Rejection = StatusCode;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Principal>()
            .cloned()
            .ok_or(StatusCode::UNAUTHORIZED)
    }
}
