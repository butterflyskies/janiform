//! The authorization server's token routes, mounted in front of the host's
//! app by [`crate::Janiform::compose`] (D19a): the token endpoint for the
//! client credentials, authorization code and refresh token grants (RFC
//! 6749, sections 4.4, 4.1 and 6), token revocation (RFC 7009), the
//! published key set, and the authorization server metadata (RFC 8414).
//! [`issuer_router`] also mounts `/authorize` and the consent routes,
//! whose handlers live in [`crate::consent`]; [`Endpoint`] holds the state
//! they all share. A confidential client authenticates with
//! `private_key_jwt` (RFC 7523, D21) or, for client credentials only,
//! `spiffe_jwt` (draft-ietf-oauth-spiffe-client-auth-03; ADR-0025). The
//! request's `client_assertion_type` alone selects between the two.
//!
//! A token request is checked in this order, and the first failure answers:
//!
//! 0. its shape: a body read whole within axum's default limit of 2 MiB
//!    (`invalid_request`, answered with the status axum gives the failure:
//!    413 over the limit), a form body, no parameter twice, a `grant_type`
//!    (`invalid_request`), and one janiform serves (`unsupported_grant_type`);
//! 1. client authentication ([`authenticate`] or [`authenticate_workload`];
//!    `invalid_client`, 401), which charges every verified request to the
//!    issuance limit (D35; over the limit, 503 with `Retry-After` and no
//!    body). Only `private_key_jwt` then records the assertion's `jti`;
//! 2. the client is registered for the grant (`unauthorized_client`);
//! 3. exactly one `resource`, configured and allowed to the client
//!    (`invalid_target`);
//! 4. every requested scope declared and allowed to the client, directly
//!    or through the declared implications (`invalid_scope`), or with
//!    none, the declared default's names the client is allowed so (D9);
//! 5. the audit record is written, then the token is issued and answered.
//!
//! The authorization code grant (#25 increment 3) has its own steps after
//! step 0, listed at [`authorization_code`]: client authentication, the
//! take, the code's checks, then the write, the grant's activation, and
//! issuance. The refresh token grant (#25 increment 5) has its own too,
//! listed at [`refresh_token`]: client authentication, the token's read,
//! reuse, expiry, scope and resource, then the write, the rotation and
//! issuance. A redemption answers a refresh token beside the access token
//! when its code may (D11, D74), and every refresh answers a new one.
//!
//! A client registered with certificate binding (ADR-0026) must also come
//! over a connection whose certificate the host proved, by the request's
//! [`PeerLeaf`]: without one it is `invalid_request`, after client
//! authentication, which charges the issuance limit and spends the
//! assertion's `jti`. Retry with a fresh assertion after supplying proof.
//! A missing proof leaves a fresh code and a live unused refresh token
//! unspent, and prevents service issuance. A spent refresh is different:
//! reuse revokes its grant before proof is checked. An issued token carries
//! this request's certificate thumbprint. Revocation asks for no such proof.
//!
//! None of these routes reads a cookie (design invariant 27): the route
//! table removes the `Cookie` headers before they run (D45). Every answer
//! of the metadata, key set and token handlers, and of the preflights,
//! carries `Access-Control-Allow-Origin: *` and no credentials (D20), and
//! every answer of the token handler, to a `POST`, carries `Cache-Control:
//! no-store` and `Pragma: no-cache` (RFC 6749, section 5.1). The key set
//! is served from a snapshot that reads the key store at most once per
//! refresh period: the refresh interval, at most half the publish lead and
//! half the key ring deadline, at least 1 s (#45,
//! `src/published_keys.rs`); its answer carries
//! `Cache-Control: public, max-age=N`, with `N` below that period, and its
//! 500 carries `Cache-Control: no-store`. Two answers
//! carry none of these headers: axum's 405 for another method on a route,
//! and the fallback's 404 for another path under the issuer. A preflight
//! of the token endpoint, which holds no token, carries no cache header.
//! An error is `{"error": code}`, no description; the detail goes to
//! `tracing` at `debug` (AGENTS.md section 5.3).

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{FromRequestParts, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, MethodRouter};
use axum::Router;
use base64::Engine as _;
use openidconnect::url::form_urlencoded;
use serde::Deserialize;

use crate::audit::{AuditMode, AuditOutcome, AuditPoint, AuditRecord, OnFail};
use crate::clients::Registered;
use crate::clock::Clock;
use crate::grants::{
    AssertionUse, CodeRecord, CodeTake, GrantActivation, GrantId, IssuanceCharge, IssuanceShare,
    RefreshIssue, RefreshRotation, Revocation, TokenDigest,
};
use crate::issuer::{AuthorizationServer, Holder, IssueError, SigningKeyError, TokenRequest};
use crate::peer::PeerLeaf;
use crate::principal::{ClientId, IssuerId, SubjectId};

/// The longest an assertion may still have to live when it arrives: its
/// `exp` may be at most this far after the host clock. RFC 7523, section
/// 3, item 4, lets a server refuse an `exp` "unreasonably far in the
/// future", and section 5 leaves the maximum to agreement. Proposed for
/// review: 5 minutes, the default access token lifetime (D6). A `jti` is
/// held for at most this long plus [`crate::ASSERTION_KEPT_AFTER_EXP`],
/// which bounds `use_assertion`'s entries.
pub(crate) const MAX_ASSERTION_LIFETIME: Duration = Duration::from_secs(300);

/// RFC 7523, section 2.2.
const JWT_BEARER: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// draft-ietf-oauth-spiffe-client-auth-03, section 3.2.
const JWT_SPIFFE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-spiffe";

/// The RFC 8414 well-known path; the issuer's path follows it (section 3.1).
pub(crate) const AUTHORIZATION_SERVER_METADATA_PATH: &str =
    "/.well-known/oauth-authorization-server";

/// What the routes share.
pub(crate) struct Endpoint {
    pub(crate) server: Arc<AuthorizationServer>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) audit: AuditMode,
    /// When this instance last warned that the grant store disputed its
    /// clock, on the monotonic reading ([`Clock::monotonic`]): at most one
    /// warning per [`crate::MAX_CLOCK_SKEW`] of real time, however the
    /// host's wall clock is stepped.
    pub(crate) clock_warned: std::sync::Mutex<Option<Duration>>,
    /// This instance, to the grant store's issuance limit: made once, when
    /// the endpoint is composed, so every charge it makes names it (D35).
    pub(crate) instance: crate::grants::InstanceId,
    /// The host's sessions, which `/authorize` and the consent routes read
    /// (#25 increment 3; never the token routes, invariant 27).
    pub(crate) sessions: Arc<dyn crate::session::SessionStore>,
    /// The handle's one OpenID Connect client, which `/authorize` starts
    /// the upstream login through (D17).
    pub(crate) oidc: crate::oidc::SharedOidc,
    /// The handle's pending store, which holds the pending authorizations
    /// (D3; ADR-0024).
    pub(crate) pending: Arc<dyn crate::PendingStore>,
    /// The host's consent page, if it gave one (D14).
    pub(crate) renderer: Option<Arc<dyn crate::consent::ConsentRenderer>>,
    /// Client registration by metadata document, when the host turned it
    /// on (D58): this instance's resolver and the host's ceiling.
    pub(crate) cimd: Option<Arc<crate::cimd::Cimd>>,
}

impl Endpoint {
    /// Whether a clock dispute at the monotonic reading `now` should be
    /// logged at `warn`: the first, then at most one per
    /// [`crate::MAX_CLOCK_SKEW`]. The wall clock is the one in dispute, and
    /// may be flapping, so the limit is not kept on it.
    fn warn_clock_now(&self, now: Duration) -> bool {
        // A panic while holding the lock cannot leave it half-written: the
        // critical section is one read and one write of an `Option`.
        let mut last = self
            .clock_warned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let due = match *last {
            None => true,
            Some(at) => now.saturating_sub(at) >= crate::MAX_CLOCK_SKEW,
        };
        if due {
            *last = Some(now);
        }
        due
    }
}

/// The route table of janiform's authorization server (D20; design
/// invariants 27 and 29; D45). Every route is added through one of its two
/// methods, which says whether the route reads cookies:
///
/// - [`Routes::cookie_free`]: the request's `Cookie` headers are removed
///   before the handler runs, so it cannot read one, and it may answer
///   CORS, through [`cors`];
/// - [`Routes::reads_cookies`]: every `Access-Control-*` header is removed
///   from its answers, whatever its handler wrote.
///
/// So a cookie route never answers CORS and a CORS route never reads a
/// cookie, by construction: `Routes` keeps its router private, and has no
/// other way in. What the type cannot hold at compile time (no `trybuild`
/// here, D45) is that no handler of this module is registered elsewhere;
/// [`cors`] is private to this module, so the consent handlers, in
/// `consent.rs`, cannot call it.
struct Routes(Router<Arc<Endpoint>>);

impl Routes {
    fn new() -> Self {
        Self(Router::new())
    }

    /// A route that reads no cookie and may answer CORS.
    fn cookie_free(self, path: &str, route: MethodRouter<Arc<Endpoint>>) -> Self {
        Self(
            self.0
                .route(path, route.layer(axum::middleware::map_request(no_cookies))),
        )
    }

    /// A route that reads the session or pending-authorization cookie,
    /// and so never answers CORS.
    fn reads_cookies(self, path: &str, route: MethodRouter<Arc<Endpoint>>) -> Self {
        Self(
            self.0
                .route(path, route.layer(axum::middleware::map_response(no_cors))),
        )
    }

    /// The router, answering 404 for every other path under it.
    fn finish(self, endpoint: Arc<Endpoint>) -> Router {
        self.0
            .fallback(|| async { StatusCode::NOT_FOUND })
            .with_state(endpoint)
    }
}

/// A cookie-free route's request, with every `Cookie` header removed.
async fn no_cookies(mut req: axum::extract::Request) -> axum::extract::Request {
    req.headers_mut().remove(header::COOKIE);
    req
}

/// A cookie route's answer, with every `Access-Control-*` header removed.
async fn no_cors(mut resp: Response) -> Response {
    let names: Vec<_> = resp
        .headers()
        .keys()
        .filter(|k| k.as_str().starts_with("access-control-"))
        .cloned()
        .collect();
    for name in names {
        resp.headers_mut().remove(name);
    }
    resp
}

/// The router `compose` nests at the issuer's path: the token and
/// revocation endpoints and the key set, `/authorize` and the consent
/// routes, and a 404 for every other path under it, so the whole prefix
/// is janiform's (D19a).
pub(crate) fn issuer_router(endpoint: Arc<Endpoint>) -> Router {
    Routes::new()
        .cookie_free("/token", post(token).options(preflight))
        .cookie_free("/revoke", post(revoke).options(preflight))
        .cookie_free("/jwks", get(jwks).options(preflight))
        .reads_cookies("/authorize", get(crate::consent::authorize))
        .reads_cookies(
            "/consent",
            get(crate::consent::consent_page).post(crate::consent::consent_answer),
        )
        .finish(endpoint)
}

/// The metadata route, at `metadata_path`.
pub(crate) fn metadata_router(endpoint: Arc<Endpoint>, metadata_path: &str) -> Router {
    Routes::new()
        .cookie_free(metadata_path, get(metadata).options(preflight))
        .0
        .with_state(endpoint)
}

/// D20: any origin, never credentials. Only the handlers of cookie-free
/// routes, all in this module, call it.
fn cors(mut resp: Response) -> Response {
    resp.headers_mut().insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    resp
}

/// A CORS preflight: any origin, the methods of these routes, and the
/// `Authorization` and `Content-Type` request headers (D20).
async fn preflight() -> Response {
    let mut resp = cors(StatusCode::NO_CONTENT.into_response());
    let h = resp.headers_mut();
    h.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Authorization, Content-Type"),
    );
    h.insert(
        header::ACCESS_CONTROL_MAX_AGE,
        HeaderValue::from_static("600"),
    );
    resp
}

fn json(status: StatusCode, body: &serde_json::Value) -> Response {
    json_text(status, body.to_string())
}

/// A response whose body is already JSON text.
fn json_text(status: StatusCode, body: impl IntoResponse) -> Response {
    let mut resp = (status, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp
}

/// The metadata, with `client_id_metadata_document_supported: true`
/// exactly when CIMD is on (D58; invariant 41).
async fn metadata(State(e): State<Arc<Endpoint>>) -> Response {
    let mut m = e.server.metadata();
    if e.cimd.is_some() {
        m["client_id_metadata_document_supported"] = serde_json::Value::Bool(true);
    }
    cors(json(StatusCode::OK, &m))
}

/// The key set from the snapshot (`src/published_keys.rs`), never a key
/// store read per request (#45). It is cached by any client for less than
/// the refresh period; a 500, when no snapshot is younger than both the
/// own key ring's deadline and the publish lead, is not cached.
async fn jwks(State(e): State<Arc<Endpoint>>) -> Response {
    match e.server.published.current(&e.clock).await {
        Some(served) => {
            let mut resp = cors(json_text(StatusCode::OK, served.body));
            resp.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_str(&format!("public, max-age={}", served.max_age))
                    .expect("a decimal number is a valid header value"),
            );
            resp
        }
        None => {
            // A failed refresh is logged at `warn` where it happens, at most
            // once per refresh period; each request answered from it only here.
            tracing::debug!("key set has no snapshot within the key ring deadline");
            let mut resp = cors(StatusCode::INTERNAL_SERVER_ERROR.into_response());
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
    }
}

/// Why a token request was refused: its RFC 6749 error code, which is also
/// its stable audit tag, and its status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refused {
    InvalidRequest,
    /// The body could not be read: `invalid_request`, with the status of
    /// axum's rejection (413 over the body limit, 400 otherwise).
    Body(StatusCode),
    UnsupportedGrantType,
    /// With the scheme of an `Authorization` header the client sent, when
    /// it is one of [`SCHEMES`], for `WWW-Authenticate` (RFC 6749, section
    /// 5.2).
    InvalidClient(Option<&'static str>),
    UnauthorizedClient,
    InvalidTarget,
    InvalidScope,
    /// `invalid_grant`, recorded with this tag: `invalid_grant` itself, or
    /// one that says more (`code_reused`, `grant_capacity`,
    /// `grant_revoked`).
    InvalidGrant(&'static str),
}

/// The schemes a challenge can name: the IANA registry of HTTP
/// authentication schemes, as of 2026-12-30
/// (<https://www.iana.org/assignments/http-authschemes>). The answer holds
/// the name written here, never the client's bytes, which may be a token
/// sent without its scheme. Any other value of `Authorization` is `None` in
/// [`Refused::InvalidClient`], answered as no header at all.
const SCHEMES: [&str; 14] = [
    "Basic",
    "Bearer",
    "Concealed",
    "Digest",
    "DPoP",
    "GNAP",
    "HOBA",
    "Mutual",
    "Negotiate",
    "OAuth",
    "PrivateToken",
    "SCRAM-SHA-1",
    "SCRAM-SHA-256",
    "vapid",
];

impl Refused {
    fn code(self) -> &'static str {
        match self {
            Refused::InvalidRequest | Refused::Body(_) => "invalid_request",
            Refused::UnsupportedGrantType => "unsupported_grant_type",
            Refused::InvalidClient(_) => "invalid_client",
            Refused::UnauthorizedClient => "unauthorized_client",
            Refused::InvalidTarget => "invalid_target",
            Refused::InvalidScope => "invalid_scope",
            Refused::InvalidGrant(_) => "invalid_grant",
        }
    }

    /// The audit tag: the error code, or for `invalid_grant` the tag it
    /// was refused with.
    fn tag(self) -> &'static str {
        match self {
            Refused::InvalidGrant(tag) => tag,
            other => other.code(),
        }
    }

    fn response(self) -> Response {
        let status = match self {
            Refused::InvalidClient(_) => StatusCode::UNAUTHORIZED,
            Refused::Body(status) => status,
            Refused::InvalidRequest
            | Refused::UnsupportedGrantType
            | Refused::UnauthorizedClient
            | Refused::InvalidTarget
            | Refused::InvalidScope
            | Refused::InvalidGrant(_) => StatusCode::BAD_REQUEST,
        };
        let mut resp = json(status, &serde_json::json!({ "error": self.code() }));
        if let Refused::InvalidClient(Some(scheme)) = self {
            // A `Basic` challenge must carry a realm (RFC 7617, section 2).
            let challenge = format!("{scheme} realm=\"janiform\"");
            if let Ok(value) = HeaderValue::try_from(challenge) {
                resp.headers_mut().insert(header::WWW_AUTHENTICATE, value);
            }
        }
        resp
    }
}

/// Every answer of the token handler: `Cache-Control: no-store` and
/// `Pragma: no-cache` (RFC 6749, section 5.1), and CORS.
fn finish(resp: Response) -> Response {
    let mut resp = cors(resp);
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    resp
}

/// Log only a fixed diagnostic. The client sees the same refusal for
/// every failure, regardless of the method or whether its ID exists.
fn bad_credentials(why: &'static str) -> Failure {
    tracing::debug!(why, "client authentication failed");
    Failure::Refused(Refused::InvalidClient(None))
}

/// A bearer credential. Keep it out of the ordinary parameter lookup
/// and never derive `Debug` for it.
struct JwtSvid(String);

/// The request's parameters: each name once, except `resource`, which RFC
/// 8707 lets repeat and whose count is checked at step 3. A parameter sent
/// with no value is omitted (RFC 6749, section 3.2), except for method
/// selection under ADR-0025: an empty or missing SVID must not fall back to
/// another method, and even an empty secret conflicts with an SVID.
struct Params {
    one: HashMap<String, String>,
    resources: Vec<String>,
    /// The `client_assertion` of a request whose `client_assertion_type` is
    /// [`JWT_SPIFFE`], empty when it sent none. It is not in `one`.
    jwt_svid: Option<JwtSvid>,
    mixed_svid: bool,
}

impl Params {
    fn get(&self, name: &str) -> Option<&str> {
        self.one.get(name).map(String::as_str)
    }

    /// The only choices for code redemption, refresh and revocation:
    /// `none` or `private_key_jwt`. Reject the SVID before either path can
    /// charge, consume an assertion or change a grant.
    fn is_public_request(&self, headers: &HeaderMap) -> Result<bool, Failure> {
        if self.jwt_svid.is_some() {
            refuse_authorization(headers)?;
            return Err(Refused::InvalidClient(None).into());
        }
        Ok(self.get("client_assertion").is_none() && self.get("client_assertion_type").is_none())
    }
}

fn params(headers: &HeaderMap, body: &[u8]) -> Result<Params, Refused> {
    let form = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|m| {
            m.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        });
    if !form {
        return Err(Refused::InvalidRequest);
    }
    let mut one = HashMap::new();
    let mut resources = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (name, value) in form_urlencoded::parse(body) {
        // A name given twice is refused even when one copy is empty: the
        // two copies disagree, whichever is read.
        if name != "resource" && !seen.insert(name.to_string()) {
            return Err(Refused::InvalidRequest);
        }
        if value.is_empty() {
            continue;
        }
        if name == "resource" {
            resources.push(value.into_owned());
        } else {
            one.insert(name.into_owned(), value.into_owned());
        }
    }
    // Only once the form is read whole: the two fields come in any order.
    let jwt_svid = (one.get("client_assertion_type").map(String::as_str) == Some(JWT_SPIFFE))
        .then(|| JwtSvid(one.remove("client_assertion").unwrap_or_default()));
    let mixed_svid = jwt_svid.is_some() && seen.contains("client_secret");
    Ok(Params {
        one,
        resources,
        jwt_svid,
        mixed_svid,
    })
}

/// What a token request has proved so far, for its audit record.
#[derive(Default)]
struct Seen {
    client: Option<String>,
    grant: Option<&'static str>,
    /// The grant's person: her subject and the upstream issuer that vouched
    /// for it. Set once `/token` takes her code, or once a refresh token is
    /// matched to the client that presents it, at `/token` only while its
    /// grant is not revoked. Every record after that names her (the client
    /// is in `client`).
    person: Option<(SubjectId, IssuerId)>,
    scope: Option<String>,
    audience: Option<String>,
}

impl Seen {
    /// The subject and issuer that the record and its event name: the
    /// grant's person, her token's `sub`, once `person` is set; otherwise
    /// the client, a client token's `sub`, with janiform's own `issuer`
    /// (ADR-0017).
    fn who<'a>(&'a self, issuer: &'a str) -> Option<(&'a str, &'a str)> {
        match &self.person {
            Some((subject, upstream)) => Some((subject.as_str(), upstream.as_str())),
            None => self.client.as_deref().map(|client| (client, issuer)),
        }
    }
}

/// The certificate the host proved for the request's connection, if any:
/// the [`PeerLeaf`] extension only, never a header (ADR-0026).
struct Peer(Option<PeerLeaf>);

impl<S: Send + Sync> FromRequestParts<S> for Peer {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(parts.extensions.get::<PeerLeaf>().cloned()))
    }
}

/// The body is taken as a `Result`, so that a body axum could not read, one
/// over its limit included, is refused here and audited like any other
/// refusal, instead of answered by axum before this handler runs.
async fn token(
    State(e): State<Arc<Endpoint>>,
    Peer(peer): Peer,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let mut facts = Seen::default();
    let checked = match &body {
        Ok(body) => check(&e, &headers, body, peer.as_ref(), &mut facts).await,
        Err(rejection) => {
            tracing::debug!(error = %rejection, "token request body could not be read");
            Err(Refused::Body(rejection.status()).into())
        }
    };
    let Granted {
        mut req,
        then,
        leaf,
    } = match checked {
        Ok(ok) => ok,
        Err(Failure::Refused(r)) => {
            tracing::debug!(reason = r.tag(), "token request refused");
            let decision = e.audit(Outcome::Rejected(r.tag()), &facts).await;
            return finish(overrule(decision, r.response()));
        }
        Err(Failure::Store) => {
            let decision = e.audit(Outcome::Error("grant_store"), &facts).await;
            return finish(overrule(
                decision,
                StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            ));
        }
        Err(Failure::Limited(retry_after)) => {
            let decision = e.audit(Outcome::Rejected("issuance_limit"), &facts).await;
            return finish(overrule(decision, limited(retry_after)));
        }
        Err(Failure::ClockDisputed(retry_after)) => {
            let decision = e.audit(Outcome::Rejected("issuance_clock"), &facts).await;
            return finish(overrule(decision, limited(retry_after)));
        }
        Err(Failure::Spent(tag)) => {
            let decision = e.audit(Outcome::Rejected(tag), &facts).await;
            return finish(overrule(
                decision,
                StatusCode::SERVICE_UNAVAILABLE.into_response(),
            ));
        }
    };
    // Validate, write, then issue and answer ("Audit" on the design page):
    // on `Reject` nothing is signed, a grant the code reserved is revoked
    // (D48), and a refresh token presented is left unspent, since the
    // rotation has not run (invariants 28 and 44).
    if let OnFail::Reject(status) = e.write(Outcome::Ok, &facts).await {
        e.trace_at(AuditPoint::Token, Outcome::Rejected("audit_write"), &facts);
        if let AfterAudit::Activate { grant, .. } = &then {
            abandon(&e, grant).await;
        }
        return finish(status.into_response());
    }
    e.trace_at(AuditPoint::Token, Outcome::Ok, &facts);
    let store_failed = |e: Arc<Endpoint>, facts: Seen| async move {
        let decision = e.audit(Outcome::Error("grant_store"), &facts).await;
        finish(overrule(
            decision,
            StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        ))
    };
    let now = e.clock.now();
    let live_until = now + e.server.max_remaining;
    // The refresh token this answer hands out, if any, and the grant an
    // issuance that fails now revokes.
    let (refresh, issued_for) = match &then {
        // A service account's token has no grant: its generation is read,
        // and its subject's `live_until` raised, in one store step, which
        // orders the issuance against `revoke_subject` ("Two boundaries";
        // D12, D12a). Its subject is the client id at janiform's own
        // issuer (ADR-0017).
        AfterAudit::Sign => {
            let issuer = IssuerId::new(e.server.config.issuer());
            let subject = SubjectId::new(req.client_id.as_str());
            match e
                .server
                .grants
                .issue_service(&issuer, &subject, live_until)
                .await
            {
                Ok(generation) => req.generation = generation,
                Err(_) => {
                    tracing::warn!(operation = "issue_service", "grant store failed");
                    return store_failed(e.clone(), facts).await;
                }
            }
            (None, None)
        }
        // The authorization code grant: `Pending → Active` before anything
        // is signed, storing the first refresh token in the same step
        // (design page, check 8). A replay that revoked the grant since
        // the take wins: no token (invariant 11).
        AfterAudit::Activate { grant, refresh } => {
            let first = refresh.then(|| {
                let ends = now + e.server.config.grant_ttl();
                new_refresh(now + e.server.config.refresh_token_ttl(), ends)
            });
            match e
                .server
                .grants
                .activate_grant(grant, first.as_ref().map(|(_, issue)| *issue), live_until)
                .await
            {
                Ok(GrantActivation::Activated) => {}
                Ok(GrantActivation::Revoked) => {
                    tracing::debug!("the grant was revoked before it activated");
                    let refused = Refused::InvalidGrant("grant_revoked");
                    let decision = e.audit(Outcome::Rejected(refused.tag()), &facts).await;
                    return finish(overrule(decision, refused.response()));
                }
                Err(_) => {
                    tracing::warn!(operation = "activate_grant", "grant store failed");
                    // Whether the step happened is unknown: the grant is
                    // revoked either way, so it never issues (D48).
                    abandon(&e, grant).await;
                    return store_failed(e.clone(), facts).await;
                }
            }
            (first.map(|(token, _)| token), Some(grant.clone()))
        }
        // A refresh: `rotate_refresh` after the write (design page, step
        // 6). Its next token ends no later than the grant (D6).
        AfterAudit::Rotate {
            presented,
            grant,
            ends_at,
        } => {
            let (token, next) = new_refresh(now + e.server.config.refresh_token_ttl(), *ends_at);
            match e
                .server
                .grants
                .rotate_refresh(presented, next, now, live_until)
                .await
            {
                Ok(RefreshRotation::Rotated(_)) => {}
                Ok(RefreshRotation::Reused { entry, .. }) => {
                    // Another request rotated between the read and here:
                    // the store revoked the grant in the same step, and
                    // answers its entry for this instance's list
                    // (invariant 47). A second record follows (ADR-0006).
                    tracing::debug!("a refresh token was reused across a rotation");
                    e.server.revocations.add_all(entry, now);
                    let refused = Refused::InvalidGrant("refresh_reused");
                    let decision = e.audit(Outcome::Rejected(refused.tag()), &facts).await;
                    return finish(overrule(decision, refused.response()));
                }
                Ok(RefreshRotation::Unknown) => {
                    // Revoked, expired or forgotten since the read.
                    tracing::debug!("the refresh token was no longer current at its rotation");
                    let refused = Refused::InvalidGrant("invalid_grant");
                    let decision = e.audit(Outcome::Rejected(refused.tag()), &facts).await;
                    return finish(overrule(decision, refused.response()));
                }
                Err(_) => {
                    tracing::warn!(operation = "rotate_refresh", "grant store failed");
                    return store_failed(e.clone(), facts).await;
                }
            }
            (Some(token), Some(grant.clone()))
        }
    };
    match e.server.issue_bound(&req, &e.clock, now, leaf).await {
        Ok(issued) => {
            let mut body = serde_json::json!({
                "access_token": issued.token,
                "token_type": "Bearer",
                "expires_in": issued.expires_in,
                "scope": req.scope.join(" "),
            });
            if let Some(refresh) = refresh {
                body["refresh_token"] = serde_json::Value::String(refresh);
            }
            finish(json(StatusCode::OK, &body))
        }
        Err(err) => {
            issue_failed(&err);
            // The grant activated, or rotated, and issued nothing: revoked
            // (D48). After a rotation the presented token is spent, so the
            // client could only meet a reuse with it.
            if let Some(grant) = &issued_for {
                abandon(&e, grant).await;
            }
            // A second record, as the callback writes when its save fails
            // (ADR-0006): the first said the request was allowed. Its tag
            // names the failure: `key_store` for the key ring, `clock` for
            // a host clock before 1970, and so on (`IssueError::reason`).
            let decision = e.audit(Outcome::Error(err.reason()), &facts).await;
            finish(overrule(
                decision,
                StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            ))
        }
    }
}

/// Logs an issuance that failed after the request was allowed. A key
/// store failure is logged by its reason tag only, never the error: see
/// [`crate::KeyStoreError`]; `signing_ring` logged the operation that
/// failed. Every other failure's text is janiform's own, or the operating
/// system's random number generator's.
fn issue_failed(err: &IssueError) {
    match err {
        IssueError::Keys(SigningKeyError::Store(_)) => {
            tracing::warn!(reason = err.reason(), "access token could not be issued");
        }
        IssueError::Keys(
            SigningKeyError::NotConfigured
            | SigningKeyError::Random(_)
            | SigningKeyError::Contended,
        )
        | IssueError::UnknownResource
        | IssueError::UndeclaredScope
        | IssueError::UnknownUpstream
        | IssueError::EmptyIdentifier
        | IssueError::Clock
        | IssueError::Expired => {
            tracing::warn!(
                error = %crate::oidc::error_chain(err),
                "access token could not be issued"
            );
        }
    }
}

/// Maps a failed grant store call to [`Failure::Store`], logging the
/// failed `operation`, a `GrantStore` method name, and never the error:
/// see [`crate::GrantStoreError`].
fn store_failure(operation: &'static str) -> impl Fn(crate::GrantStoreError) -> Failure {
    move |_| {
        tracing::warn!(operation, "grant store failed");
        Failure::Store
    }
}

enum Failure {
    Refused(Refused),
    /// The grant store failed: 500, never a refusal (ADR-0012).
    Store,
    /// The issuance limit, the deployment's or the client's share, holds
    /// no charge (D12a, D35): 503, retry after this long.
    Limited(Duration),
    /// The grant store disputes this instance's clock (D35): 503, retry
    /// after this long.
    ClockDisputed(Duration),
    /// A public client's charge refused after its code was taken (D49),
    /// over the limit or disputed, audited with this tag: 503 with no
    /// `Retry-After`, since the code is spent and the same request would
    /// be refused as `code_reused`.
    Spent(&'static str),
}

/// The answer over the issuance limit (D12a): 503 with `Retry-After` in
/// whole seconds, rounded up and at least 1, and no body, as the grant
/// store's 500 has none. It is not an RFC 6749 error: the request was
/// not wrong, and the same one may succeed later.
fn limited(retry_after: Duration) -> Response {
    let secs = (retry_after.as_secs() + u64::from(retry_after.subsec_nanos() > 0)).max(1);
    let mut resp = StatusCode::SERVICE_UNAVAILABLE.into_response();
    resp.headers_mut().insert(
        header::RETRY_AFTER,
        HeaderValue::from_str(&secs.to_string()).expect("a decimal number is a valid header value"),
    );
    resp
}

impl From<Refused> for Failure {
    fn from(r: Refused) -> Self {
        Failure::Refused(r)
    }
}

/// What a request that passed its checks is granted: the token to issue,
/// and what the store does after the write and before it is signed.
struct Granted {
    req: TokenRequest,
    then: AfterAudit,
    /// The thumbprint of the certificate to bind the token to, for a client
    /// registered with certificate binding (ADR-0026).
    leaf: Option<[u8; 32]>,
}

/// The store step between the audit write and the signing.
enum AfterAudit {
    /// None: client credentials.
    Sign,
    /// Activate the grant the code reserved, with a first refresh token
    /// when the code may answer one (design page, check 8).
    Activate { grant: GrantId, refresh: bool },
    /// Rotate the presented refresh token of `grant`, whose absolute end
    /// is `ends_at` (design page, refresh step 6).
    Rotate {
        presented: TokenDigest,
        grant: GrantId,
        ends_at: SystemTime,
    },
}

/// A new refresh token, 256 bits from the CSPRNG (invariant 13), and what
/// the store is given of it: its digest, its expiry, the earlier of
/// `expires` and the grant's end `ends_at` (D6), and that end.
fn new_refresh(expires: SystemTime, ends_at: SystemTime) -> (String, RefreshIssue) {
    let token = crate::oidc::random_token();
    let issue = RefreshIssue {
        digest: TokenDigest::of(&token),
        expires_at: expires.min(ends_at),
        grant_ends_at: ends_at,
    };
    (token, issue)
}

/// The thumbprint the token of the authenticated client `id` is bound to
/// (ADR-0026): none for a client without certificate binding, whatever
/// certificate its connection has, and `invalid_request` for one with it
/// whose request carries no proven certificate.
fn leaf_to_bind(
    e: &Endpoint,
    id: &str,
    peer: Option<&PeerLeaf>,
) -> Result<Option<[u8; 32]>, Refused> {
    if !e.server.clients.is_certificate_bound(id) {
        return Ok(None);
    }
    match peer {
        Some(peer) => Ok(Some(peer.thumbprint())),
        None => {
            tracing::debug!("no proven certificate to bind the token to");
            Err(Refused::InvalidRequest)
        }
    }
}

/// Step 0, then the grant's own steps.
async fn check(
    e: &Endpoint,
    headers: &HeaderMap,
    body: &[u8],
    peer: Option<&PeerLeaf>,
    facts: &mut Seen,
) -> Result<Granted, Failure> {
    let p = params(headers, body)?;
    match p.get("grant_type") {
        None => Err(Refused::InvalidRequest.into()),
        Some("client_credentials") => {
            facts.grant = Some("client_credentials");
            let req = client_credentials(e, headers, &p, facts).await?;
            let leaf = leaf_to_bind(e, &req.client_id, peer)?;
            Ok(Granted {
                req,
                then: AfterAudit::Sign,
                leaf,
            })
        }
        Some("authorization_code") => {
            facts.grant = Some("authorization_code");
            authorization_code(e, headers, &p, peer, facts).await
        }
        Some("refresh_token") => {
            facts.grant = Some("refresh_token");
            refresh_token(e, headers, &p, peer, facts).await
        }
        Some(_) => Err(Refused::UnsupportedGrantType.into()),
    }
}

/// The refresh token grant (#25 increment 5; design page, "Refresh with
/// rotation"), steps 1 to 5 in order; step 6, the write and then
/// `rotate_refresh`, follows in [`token`] (invariant 44):
///
/// 1. client authentication, as for the authorization code grant;
/// 2. the token's digest is read: unknown, of a revoked grant, or of
///    another client, `invalid_grant`;
/// 3. a used token revokes its grant, `refresh_reused`, whether or not it
///    has expired;
/// 4. the token's own expiry, on the host clock, and its provider, which must
///    be the configured one;
/// 5. `scope`, if given, within the grant's, and `resource`, if given, the
///    grant's (`invalid_scope`, `invalid_target`), checked against the
///    current configuration too (D76, proposed).
///
/// A public client is charged only after steps 2, 4 and 5, once, to the
/// deployment's bucket and its own share, or for a CIMD client its
/// principal's (D75, proposed; D57); a reuse is never charged.
///
/// A pre-registered client no longer registered for the grant is
/// `unauthorized_client` at step 1 (RFC 6749, section 5.2).
///
/// A client with certificate binding needs its proven certificate after
/// step 4 (ADR-0026): a reuse revokes its grant with or without one, and a
/// live token presented without one is `invalid_request` and unspent. The
/// new access token is bound to this request's certificate, which need not
/// be the one an earlier token was bound to.
async fn refresh_token(
    e: &Endpoint,
    headers: &HeaderMap,
    p: &Params,
    peer: Option<&PeerLeaf>,
    facts: &mut Seen,
) -> Result<Granted, Failure> {
    // 1. As for the authorization code grant; a client no longer
    // registered is `invalid_client` here (D76).
    let public = p.is_public_request(headers)?;
    let (id, taken) = if public {
        public_client(e, headers, p)?
    } else {
        (authenticate(e, headers, p).await?.0, TakenAs::PreRegistered)
    };
    facts.client = Some(id.clone());
    // What the client may have now, on this instance's configuration
    // (D76): its registration, or a CIMD client's ceiling.
    let (allowed_scopes, allowed_resources): (Vec<String>, Vec<String>) = match taken {
        TakenAs::PreRegistered => {
            let client = e
                .server
                .clients
                .get(&id)
                .expect("step 1 found the client registered");
            if !client.refresh_token {
                return Err(Refused::UnauthorizedClient.into());
            }
            (client.scopes.clone(), client.resources.clone())
        }
        TakenAs::MetadataDocument => {
            let ceiling = e
                .cimd
                .as_ref()
                .expect("step 1 takes a CIMD id only with CIMD on")
                .ceiling();
            (ceiling.scopes.clone(), ceiling.resources.clone())
        }
    };
    let Some(presented) = p.get("refresh_token") else {
        return Err(Refused::InvalidRequest.into());
    };
    let digest = TokenDigest::of(presented);
    let now = e.clock.now();
    let invalid = || Failure::Refused(Refused::InvalidGrant("invalid_grant"));
    // 2. Unknown, of a revoked grant, or of another client: neither spent
    // nor revoked.
    let view = e
        .server
        .grants
        .refresh(&digest)
        .await
        .map_err(store_failure("refresh"))?
        .ok_or_else(invalid)?;
    if view.revoked || view.client_id.as_str() != id {
        return Err(invalid());
    }
    facts.person = Some((view.subject.clone(), view.issuer.clone()));
    // 3. Before the expiry: a used token revokes its grant, even expired
    // (invariant 20), and is charged nothing. Past the grant's absolute
    // end its tokens are all dead and nothing is left to revoke (D6), so
    // it is refused at step 4.
    if view.used && now < view.grant_ends_at {
        let entry = e
            .server
            .grants
            .revoke_grant(&view.grant, now)
            .await
            .map_err(store_failure("revoke_grant"))?;
        e.server.revocations.add_all(entry, now);
        return Err(Refused::InvalidGrant("refresh_reused").into());
    }
    // 4. Dead at its expiry, the earlier of its own and the grant's end.
    if now >= view.expires_at {
        return Err(invalid());
    }
    // Nor can a person of another provider than the configured one be issued
    // a token (ADR-0017): the provider changed since the grant (#318).
    if view.issuer.as_str() != e.server.upstream {
        return Err(invalid());
    }
    // The certificate to bind to, before anything is spent (ADR-0026).
    let leaf = leaf_to_bind(e, &id, peer)?;
    // 5. Never wider than the grant: an asked name outside it is
    // `invalid_scope`, another resource `invalid_target`.
    let mut scope: Vec<String> = Vec::new();
    match p.get("scope") {
        None => scope.clone_from(&view.scope),
        Some(asked) => {
            // RFC 6749, section 3.3: scope-tokens separated by single
            // spaces.
            for name in asked.split(' ') {
                if !view.scope.iter().any(|g| g == name) {
                    return Err(Refused::InvalidScope.into());
                }
                if !scope.iter().any(|s| s == name) {
                    scope.push(name.to_string());
                }
            }
        }
    }
    if !p.resources.is_empty() && p.resources[..] != [view.resource.clone()] {
        return Err(Refused::InvalidTarget.into());
    }
    // D76: the grant's resource is one this instance still issues for and
    // the client may still have, and the scope narrows, with no error, to
    // the names still declared and still allowed it.
    if !e.server.config.resources().contains(&view.resource)
        || !allowed_resources.contains(&view.resource)
    {
        return Err(Refused::InvalidTarget.into());
    }
    let scopes = &e.server.scopes;
    let allowed: Vec<&str> = allowed_scopes.iter().map(String::as_str).collect();
    scope.retain(|name| scopes.is_declared(name) && scopes.satisfies(&allowed, &[name.as_str()]));
    // D75: a public client's charge, once steps 2, 4 and 5 have passed.
    // Refused, the token is unspent, so the 503 carries `Retry-After`.
    if public {
        let client = ClientId::new(id.as_str());
        let share = match taken {
            TakenAs::MetadataDocument => IssuanceShare::Principal {
                issuer: view.issuer.clone(),
                subject: view.subject.clone(),
            },
            TakenAs::PreRegistered => IssuanceShare::Client(client.clone()),
        };
        charge(e, &client, &share, now).await?;
    }
    facts.scope = Some(scope.join(" "));
    facts.audience = Some(view.resource.clone());
    Ok(Granted {
        req: TokenRequest {
            holder: Holder::User {
                subject: view.subject.as_str().to_string(),
                upstream: view.issuer.as_str().to_string(),
                grant: view.grant.as_str().to_string(),
            },
            client_id: id,
            resource: view.resource,
            scope,
            // The generation the grant's take recorded (D12).
            generation: view.generation,
        },
        then: AfterAudit::Rotate {
            presented: digest,
            grant: view.grant,
            ends_at: view.grant_ends_at,
        },
        leaf,
    })
}

/// `POST {issuer}/revoke` (RFC 7009; #25 increment 5; design page,
/// "Revocation"): the client authenticates as at the token endpoint; a
/// refresh token of its own revokes its grant, an access token of
/// janiform's own issuer, live and its own, is added to the revocation
/// list, and anything else changes nothing. Every answer to a request
/// that authenticated and carries a `token` is 200 with an empty body,
/// whatever the token is (invariant 22). That includes a token issued to
/// another client, which RFC 7009, section 2.1, has the server refuse
/// with an error: janiform departs from it on purpose, so that the answer
/// tells a client nothing of another client's tokens, and changes
/// nothing. A missing or empty `token` is
/// `invalid_request`, 400, after client authentication (RFC 7009,
/// section 2.1, where `token` is REQUIRED; RFC 6749, section 5.2). Every
/// answer carries `Cache-Control: no-store` (invariant 26). The `Revoke`
/// record is written after the revocation (invariant 28), so
/// a host's `Reject` replaces the answer and undoes nothing.
///
/// A confidential client is charged at client authentication, as at
/// `/token` (D35); a public client only for an access token found to be
/// janiform's, live and its own, and over the limit it answers 503 with
/// `Retry-After` and has revoked nothing (D75, proposed; D12a). The
/// `token_type_hint` is not read: a refresh token is looked for first,
/// then an access token (RFC 7009, section 2.1, lets the server search
/// across types).
async fn revoke(
    State(e): State<Arc<Endpoint>>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let mut facts = Seen::default();
    let done = match &body {
        Ok(body) => revocation(&e, &headers, body, &mut facts).await,
        Err(rejection) => {
            tracing::debug!(error = %rejection, "revocation request body could not be read");
            Err(Refused::Body(rejection.status()).into())
        }
    };
    let revoke = AuditPoint::Revoke;
    let resp = match done {
        // Revoke, then write, as logout does: a failing sink cannot keep a
        // grant alive (D27).
        Ok(()) => {
            let decision = e.audit_at(revoke, Outcome::Ok, &facts).await;
            overrule(decision, StatusCode::OK.into_response())
        }
        Err(Failure::Refused(r)) => {
            tracing::debug!(reason = r.tag(), "revocation request refused");
            let decision = e.audit_at(revoke, Outcome::Rejected(r.tag()), &facts).await;
            overrule(decision, r.response())
        }
        Err(Failure::Store) => {
            let decision = e
                .audit_at(revoke, Outcome::Error("grant_store"), &facts)
                .await;
            overrule(decision, StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
        Err(Failure::Limited(retry_after)) => {
            let decision = e
                .audit_at(revoke, Outcome::Rejected("issuance_limit"), &facts)
                .await;
            overrule(decision, limited(retry_after))
        }
        Err(Failure::ClockDisputed(retry_after)) => {
            let decision = e
                .audit_at(revoke, Outcome::Rejected("issuance_clock"), &facts)
                .await;
            overrule(decision, limited(retry_after))
        }
        // Only a redemption spends a code.
        Err(Failure::Spent(tag)) => {
            let decision = e.audit_at(revoke, Outcome::Rejected(tag), &facts).await;
            overrule(decision, StatusCode::SERVICE_UNAVAILABLE.into_response())
        }
    };
    finish(resp)
}

/// The revocation's checks and its store steps: `Ok` once whatever the
/// token names is revoked, or when it names nothing this client may
/// revoke; `invalid_request` when there is no token.
async fn revocation(
    e: &Endpoint,
    headers: &HeaderMap,
    body: &[u8],
    facts: &mut Seen,
) -> Result<(), Failure> {
    let p = params(headers, body)?;
    let public = p.is_public_request(headers)?;
    let (id, taken) = if public {
        public_client(e, headers, &p)?
    } else {
        (
            authenticate(e, headers, &p).await?.0,
            TakenAs::PreRegistered,
        )
    };
    facts.client = Some(id.clone());
    // `token` is REQUIRED (RFC 7009, section 2.1): none, or an empty one
    // (`params` omits a parameter sent with no value), is
    // `invalid_request` (RFC 6749, section 5.2), after client
    // authentication.
    let Some(token) = p.get("token") else {
        return Err(Refused::InvalidRequest.into());
    };
    let grants = &e.server.grants;
    let now = e.clock.now();
    // A refresh token: its grant is revoked, with every token in it; one
    // of another client is left as it was.
    if let Some(view) = grants
        .refresh(&TokenDigest::of(token))
        .await
        .map_err(store_failure("refresh"))?
    {
        if view.client_id.as_str() == id {
            facts.person = Some((view.subject.clone(), view.issuer.clone()));
            let entry = grants
                .revoke_grant(&view.grant, now)
                .await
                .map_err(store_failure("revoke_grant"))?;
            e.server.revocations.add_all(entry, now);
        }
        return Ok(());
    }
    // An access token of janiform's own issuer, live and this client's
    // (D12, D12a); anything else changes nothing.
    let issuer = e.server.config.issuer();
    let Some(own) = crate::bearer::own_token_of(
        &e.server.own_keys,
        issuer,
        e.server.max_remaining,
        &id,
        token,
        &e.clock,
    )
    .await
    else {
        return Ok(());
    };
    // D75: a public client's charge, once the token is found to be
    // janiform's, live and its own; refused, nothing is revoked.
    if public {
        let client = ClientId::new(id.as_str());
        // A CIMD client's is its principal's share, never one keyed by its
        // id (D57): the token's subject at the upstream that vouched.
        let share = match taken {
            TakenAs::MetadataDocument => IssuanceShare::Principal {
                issuer: IssuerId::new(own.upstream.as_deref().unwrap_or(issuer)),
                subject: SubjectId::new(own.subject.as_str()),
            },
            TakenAs::PreRegistered => IssuanceShare::Client(client.clone()),
        };
        charge(e, &client, &share, now).await?;
    }
    // Kept until the token's `exp` + 60 s (D12; invariant 46).
    let until = own
        .exp
        .checked_add(crate::bearer::EXP_ALLOWANCE)
        .unwrap_or(own.exp);
    let issuer = IssuerId::new(issuer);
    grants
        .revoke_token(&issuer, &own.jti, until, now)
        .await
        .map_err(store_failure("revoke_token"))?;
    e.server.revocations.add_all(
        [Revocation::Token {
            issuer,
            jti: own.jti,
            until,
        }],
        now,
    );
    Ok(())
}

/// The authorization code grant (#25 increment 3; design page, "`POST
/// {issuer}/token` with `grant_type=authorization_code`"), checks 1 to 7
/// in order; check 8, the activation, follows the audit write in
/// [`token`]:
///
/// 1. client authentication: a confidential client by its assertion, as
///    for client credentials, and charged to the issuance limit there
///    (D35); a public client by `client_id` alone, with no `Authorization`
///    header and no secret (`invalid_client`), and charged nothing there
///    (D49);
/// 2. `take_code` with a new grant id: `Unknown` is `invalid_grant`; a
///    code redeemed before has its grant revoked (`code_reused`); one at
///    the grant cap is spent (`grant_capacity`);
/// 3. the code's client is this one;
/// 4. `redirect_uri` is the code's;
/// 5. the host clock is before the code's expiry, and the provider it was
///    issued under is the configured one;
/// 6. the verifier is 43 to 128 characters of RFC 7636's alphabet, and
///    its S256 hash is the code's challenge, compared in constant time
///    (3 to 6: `invalid_grant`);
/// 7. `resource`, if given, is the code's alone (`invalid_target`).
///
/// A public client is charged, to the deployment's bucket and its own
/// share together (D49), or for a CIMD client its principal's share
/// (D57), only once checks 3 to 7 have passed; over the
/// limit, or with its clock disputed, it answers 503 with no
/// `Retry-After`, the code spent and its grant revoked, audited
/// `issuance_limit_code_spent` or `issuance_clock_code_spent`.
///
/// The code is taken before checks 3 to 7, so a code presented wrongly is
/// spent; its grant is revoked, best-effort, and never activated (D48).
///
/// A client with certificate binding needs its proven certificate between
/// steps 1 and 2 (ADR-0026). Without one it is `invalid_request` and the
/// code is not looked up: a fresh code survives, and a spent one replayed
/// so revokes nothing.
async fn authorization_code(
    e: &Endpoint,
    headers: &HeaderMap,
    p: &Params,
    peer: Option<&PeerLeaf>,
    facts: &mut Seen,
) -> Result<Granted, Failure> {
    // 1.
    let public = p.is_public_request(headers)?;
    let (id, taken) = if public {
        public_client(e, headers, p)?
    } else {
        (authenticate(e, headers, p).await?.0, TakenAs::PreRegistered)
    };
    facts.client = Some(id.clone());
    let leaf = leaf_to_bind(e, &id, peer)?;
    let Some(code) = p.get("code") else {
        return Err(Refused::InvalidRequest.into());
    };
    // 2. The take: at most one request gets the code.
    let grant = GrantId::new(crate::oidc::random_token());
    let now = e.clock.now();
    let grants = &e.server.grants;
    let (rec, generation) = match grants.take_code(&TokenDigest::of(code), &grant, now).await {
        Ok(CodeTake::Fresh { code, generation }) => (code, generation),
        Ok(CodeTake::Unknown) => return Err(Refused::InvalidGrant("invalid_grant").into()),
        Ok(CodeTake::AtCapacity) => return Err(Refused::InvalidGrant("grant_capacity").into()),
        Ok(CodeTake::Redeemed { grant: first }) => {
            // RFC 6749, section 4.1.2: a code used twice revokes what the
            // first use reserved; sticky on a `Pending` grant. Its entry,
            // if the grant had issued, is held here at once.
            let entry = grants
                .revoke_grant(&first, now)
                .await
                .map_err(store_failure("revoke_grant"))?;
            e.server.revocations.add_all(entry, now);
            return Err(Refused::InvalidGrant("code_reused").into());
        }
        Err(err) => return Err(store_failure("take_code")(err)),
    };
    facts.person = Some((rec.subject.clone(), rec.issuer.clone()));
    // 3 to 7. A refusal revokes the grant the take reserved, so it stops
    // counting toward the cap now rather than at its expiry (D47, D48).
    if let Err(refused) = after_take(p, &id, &e.server.upstream, &rec, now) {
        abandon(e, &grant).await;
        return Err(refused.into());
    }
    // A public client's charge, to the deployment's bucket and its share
    // together, once the request has shown a live code of this client and
    // passed steps 3 to 7 (D49): a request with no such code spends no
    // bucket. Refused here, the code is spent and its grant revoked (D48),
    // so the 503 carries no `Retry-After`: a retry would meet the spent
    // code. A pre-registered client is charged its own share. A CIMD id
    // costs nothing to mint, so its redemption is charged the share of
    // the principal the code was issued to (D57): one principal holds one
    // share however many ids it names, and no bucket is keyed by an id.
    if public {
        let client = ClientId::new(id.as_str());
        let share = match taken {
            TakenAs::MetadataDocument => IssuanceShare::Principal {
                issuer: rec.issuer.clone(),
                subject: rec.subject.clone(),
            },
            TakenAs::PreRegistered => IssuanceShare::Client(client.clone()),
        };
        if let Err(failure) = charge(e, &client, &share, now).await {
            abandon(e, &grant).await;
            return Err(match failure {
                Failure::Limited(_) => Failure::Spent("issuance_limit_code_spent"),
                Failure::ClockDisputed(_) => Failure::Spent("issuance_clock_code_spent"),
                other => other,
            });
        }
    }
    facts.scope = Some(rec.scope.join(" "));
    facts.audience = Some(rec.resource.clone());
    // A refresh token where the code may answer one (D74: what
    // `/authorize` saw), and a pre-registered client is still registered
    // for the grant (D11).
    let refresh = rec.refresh_token
        && match taken {
            TakenAs::MetadataDocument => true,
            TakenAs::PreRegistered => e.server.clients.get(&id).is_some_and(|c| c.refresh_token),
        };
    Ok(Granted {
        req: TokenRequest {
            holder: Holder::User {
                subject: rec.subject.as_str().to_string(),
                upstream: rec.issuer.as_str().to_string(),
                grant: grant.as_str().to_string(),
            },
            client_id: id,
            resource: rec.resource,
            scope: rec.scope,
            // The generation the take read in its own step (D12).
            generation,
        },
        then: AfterAudit::Activate { grant, refresh },
        leaf,
    })
}

/// Checks 3 to 7 of [`authorization_code`], on the code `rec` the take
/// returned, for the client `id`.
fn after_take(
    p: &Params,
    id: &str,
    provider: &str,
    rec: &CodeRecord,
    now: SystemTime,
) -> Result<(), Refused> {
    let bad = || Refused::InvalidGrant("invalid_grant");
    // 3.
    if rec.client_id.as_str() != id {
        return Err(bad());
    }
    // 4.
    if p.get("redirect_uri") != Some(rec.redirect_uri.as_str()) {
        return Err(bad());
    }
    // 5. Dead at its expiry.
    if now >= rec.expires_at {
        return Err(bad());
    }
    // So is one of another provider than the configured one (#318).
    if rec.issuer.as_str() != provider {
        return Err(bad());
    }
    // 6.
    let verifier_ok = p.get("code_verifier").is_some_and(|v| {
        use sha2::Digest as _;
        (43..=128).contains(&v.len())
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
            && crate::consent::constant_time_eq(
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(sha2::Sha256::digest(v.as_bytes()))
                    .as_bytes(),
                rec.code_challenge.as_bytes(),
            )
    });
    if !verifier_ok {
        return Err(bad());
    }
    // 7.
    if !p.resources.is_empty() && p.resources[..] != [rec.resource.clone()] {
        return Err(Refused::InvalidTarget);
    }
    Ok(())
}

/// Revokes `grant`, which a redemption's take reserved and which will
/// issue nothing, on a refusal or a failure after the take (D48):
/// best-effort, since the answer is already decided and stays as it is.
/// A grant this misses stops counting toward the cap at its code's expiry
/// plus 60 s, or its `live_until` (D47).
///
/// An entry the store answers is held by this instance's list at once
/// (invariant 47).
async fn abandon(e: &Endpoint, grant: &GrantId) {
    let now = e.clock.now();
    match e.server.grants.revoke_grant(grant, now).await {
        Ok(entry) => e.server.revocations.add_all(entry, now),
        Err(_) => tracing::warn!(
            operation = "revoke_grant",
            "grant store failed revoking a grant that issued nothing; it stops counting at its expiry (D47)"
        ),
    }
}

/// Client authentication of a public client (`token_endpoint_auth_method`
/// `none`): no `Authorization` header and no `client_secret`, and a
/// `client_id` naming a registered public client; otherwise
/// `invalid_client`. Nothing is charged here (D49): anyone can name a
/// public client, so its request is charged, to the deployment's bucket
/// and its share together, only once its code is taken fresh and checks
/// 3 to 7 have passed, in [`authorization_code`].
///
/// With CIMD on, a `client_id` that names no pre-registered client and
/// passes the syntax check is a public client too, and nothing is fetched
/// for it (D63, invariant 38): the code was issued to that id after its
/// document was validated at `/authorize`, which step 3 and PKCE prove.
///
/// Answers the id, and how it was taken: as a pre-registered client, or
/// by that path, a CIMD client (D71: a pre-registered id wins).
fn public_client(
    e: &Endpoint,
    headers: &HeaderMap,
    p: &Params,
) -> Result<(String, TakenAs), Failure> {
    let bad = bad_credentials;
    refuse_authorization(headers)?;
    if p.get("client_secret").is_some() {
        return Err(bad("a client secret"));
    }
    let id = p.get("client_id").ok_or_else(|| bad("no client_id"))?;
    let taken = match e.server.clients.get(id) {
        Some(client) if client.public => TakenAs::PreRegistered,
        // A confidential client uses only its registered method (D21).
        Some(_) => return Err(bad("a confidential client without its assertion")),
        None if e.cimd.is_some()
            && crate::cimd::id::check(id, &crate::cimd::Cimd::context(&e.server)).is_ok() =>
        {
            TakenAs::MetadataDocument
        }
        None => return Err(bad("an unknown client")),
    };
    Ok((id.to_string(), taken))
}

/// Refuses a request with an `Authorization` header, which no client
/// authenticates with here, public or confidential: `invalid_client`, with
/// the scheme it used for `WWW-Authenticate` (RFC 6749, section 5.2): the
/// one of [`SCHEMES`] that the bytes before the first space name, in any
/// case. What follows it is not read.
fn refuse_authorization(headers: &HeaderMap) -> Result<(), Failure> {
    let Some(auth) = headers.get(header::AUTHORIZATION) else {
        return Ok(());
    };
    let sent = auth.as_bytes().split(|b| *b == b' ').next();
    let scheme = SCHEMES
        .into_iter()
        .find(|s| sent.is_some_and(|sent| sent.eq_ignore_ascii_case(s.as_bytes())));
    tracing::debug!(
        why = "an Authorization header",
        "client authentication failed"
    );
    Err(Refused::InvalidClient(scheme).into())
}

/// How `/token` took a client's id, which picks the issuance share its
/// redemption is charged to (D57).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TakenAs {
    /// A registered client, public or confidential: charged its own share.
    PreRegistered,
    /// A CIMD client's id: charged its principal's share.
    MetadataDocument,
}

/// The client credentials grant: steps 1 to 4 of the module's list.
async fn client_credentials(
    e: &Endpoint,
    headers: &HeaderMap,
    p: &Params,
    facts: &mut Seen,
) -> Result<TokenRequest, Failure> {
    let (id, client, expires_by) = match &p.jwt_svid {
        Some(svid) => {
            let (id, client, expiry) = authenticate_workload(e, headers, p, svid).await?;
            (id, client, Some(expiry))
        }
        None => {
            let (id, client) = authenticate(e, headers, p).await?;
            (id, client, None)
        }
    };
    facts.client = Some(id.clone());
    if !client.client_credentials {
        return Err(Refused::UnauthorizedClient.into());
    }
    let [resource] = &p.resources[..] else {
        return Err(Refused::InvalidTarget.into());
    };
    if !e.server.config.resources().contains(resource) || !client.resources.contains(resource) {
        return Err(Refused::InvalidTarget.into());
    }
    let scope = granted(e, client, p.get("scope"))?;
    facts.scope = Some(scope.join(" "));
    facts.audience = Some(resource.clone());
    Ok(TokenRequest {
        holder: Holder::Client { expires_by },
        client_id: id,
        resource: resource.clone(),
        scope,
        // Read by `GrantStore::issue_service` after the audit write, in
        // the step that raises the subject's `live_until` (D12a).
        generation: 0,
    })
}

/// ADR-0025: only the static registration selects a domain and maps its
/// verified identity to a client. Each use costs one issuance charge,
/// but unlike an assertion, a cached SVID is not consumed.
///
/// With no `client_id`, the client is the one registered under the SVID's
/// SPIFFE ID (draft-ietf-oauth-spiffe-client-auth-03, section 3.1). The
/// unverified `sub` only picks it: the SVID is then checked against that
/// client's own binding, as for a client the request names.
async fn authenticate_workload<'e>(
    e: &'e Endpoint,
    headers: &HeaderMap,
    p: &Params,
    svid: &JwtSvid,
) -> Result<(String, &'e Registered, SystemTime), Failure> {
    refuse_authorization(headers)?;
    if p.mixed_svid {
        return Err(bad_credentials("mixed SVID credentials"));
    }
    let id = match p.get("client_id") {
        Some(id) => id.to_owned(),
        None => crate::spiffe::unverified_subject(&svid.0)
            .ok_or_else(|| bad_credentials("no client_id and no SVID subject"))?,
    };
    let client = e
        .server
        .clients
        .get(&id)
        .ok_or_else(|| bad_credentials("an unknown client"))?;
    let binding = client
        .jwt_svid
        .as_ref()
        .ok_or_else(|| bad_credentials("not an SVID client"))?;
    let (now, expiry) = binding
        .trust
        .verify(
            &binding.spiffe_id,
            e.server.config.issuer(),
            &svid.0,
            || e.clock.now(),
        )
        .ok_or(Refused::InvalidClient(None))?;
    let client_id = ClientId::new(id.as_str());
    let share = IssuanceShare::Client(client_id.clone());
    charge(e, &client_id, &share, now).await?;
    Ok((id, client, expiry))
}

/// Step 4: the granted names, in the order asked, each once. A name is
/// allowed to the client when its allowed names satisfy it through the
/// declared implications, [`crate::Scopes::satisfies`], the one function
/// that decides it (ADR-0015): a client allowed `admin`, which implies
/// `notes:read`, may be granted `notes:read`.
fn granted(e: &Endpoint, client: &Registered, asked: Option<&str>) -> Result<Vec<String>, Refused> {
    let scopes = &e.server.scopes;
    let allowed: Vec<&str> = client.scopes.iter().map(String::as_str).collect();
    let Some(asked) = asked else {
        // D9: the declared default's names that the client's allowed
        // names satisfy.
        return Ok(scopes
            .default_scopes()
            .iter()
            .filter(|s| scopes.satisfies(&allowed, &[s.as_str()]))
            .cloned()
            .collect());
    };
    let mut out: Vec<String> = Vec::new();
    // RFC 6749, section 3.3: scope-tokens separated by single spaces.
    for name in asked.split(' ') {
        if name.is_empty() || !scopes.is_declared(name) {
            return Err(Refused::InvalidScope);
        }
        if !scopes.satisfies(&allowed, &[name]) {
            return Err(Refused::InvalidScope);
        }
        if !out.iter().any(|o| o == name) {
            out.push(name.to_string());
        }
    }
    Ok(out)
}

/// The JOSE header of a client assertion. `alg` and `typ` are read as JSON
/// values so that a wrong type is a refusal, not a parse error. An optional
/// member is `None` only when absent: one given as `null` is present, and
/// refused as the wrong type.
#[derive(Deserialize)]
struct AssertionHeader {
    alg: serde_json::Value,
    #[serde(default, deserialize_with = "present")]
    typ: Option<serde_json::Value>,
    #[serde(default, deserialize_with = "present")]
    kid: Option<serde_json::Value>,
}

/// The claims of a client assertion, each read as a JSON value and checked
/// for its type below; as in the header, `null` is a present value.
#[derive(Deserialize)]
struct AssertionClaims {
    #[serde(default, deserialize_with = "present")]
    iss: Option<serde_json::Value>,
    #[serde(default, deserialize_with = "present")]
    sub: Option<serde_json::Value>,
    #[serde(default, deserialize_with = "present")]
    aud: Option<serde_json::Value>,
    #[serde(default, deserialize_with = "present")]
    exp: Option<serde_json::Value>,
    #[serde(default, deserialize_with = "present")]
    nbf: Option<serde_json::Value>,
    #[serde(default, deserialize_with = "present")]
    jti: Option<serde_json::Value>,
}

/// A member that is in the object, whatever its value: `null` included,
/// which serde's `Option` would read as absent. An absent member is `None`
/// by `#[serde(default)]`.
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<serde_json::Value>, D::Error> {
    serde_json::Value::deserialize(d).map(Some)
}

/// Step 1, client authentication by `private_key_jwt` only (D21), in order:
///
/// - one method: no `Authorization` header and no `client_secret` (RFC
///   6749, section 2.3); `client_assertion_type` is RFC 7523's;
/// - the assertion is a compact JWS whose header and claims are JSON
///   objects with no member twice, `alg` `EdDSA`, `typ` absent, `JWT` or
///   `client-authentication+jwt` (draft-ietf-oauth-rfc7523bis-11, section
///   4), no `crit`, and a `kid`, when present, a string (RFC 7515, section
///   4.1.4);
/// - `sub` names a registered client, `iss` equals it, and so does
///   `client_id` when given;
/// - the signature verifies, with `verify_strict`, under the one key of
///   that client the header's `kid` names, or its only key with no `kid`;
/// - `aud` is the issuer as its sole value, a string or a one-member list;
/// - `exp` is after the host clock and at most [`MAX_ASSERTION_LIFETIME`]
///   after it, and `nbf`, when present, a NumericDate (RFC 7519, section
///   4.1.5) not after it;
/// - `jti` is a non-empty string of at most [`crate::MAX_JTI_BYTES`] bytes;
/// - the request is charged to the issuance limit,
///   [`crate::GrantStore::charge_issuance`] (D35): here, once the
///   assertion has verified, so a sender with no registered key cannot
///   spend the deployment's limit or a client's share, and before
///   `use_assertion`, so a replayed assertion is charged too and the
///   store's `jti` entries are bounded by the limit;
/// - and [`crate::GrantStore::use_assertion`] finds the `jti` fresh.
async fn authenticate<'e>(
    e: &'e Endpoint,
    headers: &HeaderMap,
    p: &Params,
) -> Result<(String, &'e Registered), Failure> {
    let bad = bad_credentials;
    refuse_authorization(headers)?;
    if p.get("client_secret").is_some() {
        return Err(bad("a client secret"));
    }
    if p.get("client_assertion_type") != Some(JWT_BEARER) {
        return Err(bad("the assertion type"));
    }
    let assertion = p
        .get("client_assertion")
        .ok_or_else(|| bad("no assertion"))?;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let mut parts = assertion.split('.');
    let (Some(h), Some(c), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(bad("not a compact JWS"));
    };
    let (header, header_names): (AssertionHeader, _) = b64
        .decode(h)
        .ok()
        .and_then(|j| crate::bearer::object(&j))
        .ok_or_else(|| bad("the header"))?;
    if header.alg != serde_json::json!("EdDSA") {
        return Err(bad("the algorithm"));
    }
    let typ_ok = match &header.typ {
        None => true,
        Some(serde_json::Value::String(t)) => {
            let t = t.to_ascii_lowercase();
            let t = t.strip_prefix("application/").unwrap_or(&t);
            t == "jwt" || t == "client-authentication+jwt"
        }
        Some(_) => false,
    };
    if !typ_ok {
        return Err(bad("the type"));
    }
    if header_names.contains("crit") {
        return Err(bad("crit"));
    }
    let kid = match &header.kid {
        None => None,
        Some(serde_json::Value::String(k)) => Some(k.as_str()),
        Some(_) => return Err(bad("the key id")),
    };
    let (claims, _): (AssertionClaims, _) = b64
        .decode(c)
        .ok()
        .and_then(|j| crate::bearer::object(&j))
        .ok_or_else(|| bad("the claims"))?;
    let text = |v: &Option<serde_json::Value>| match v {
        Some(serde_json::Value::String(s)) if !s.is_empty() => Some(s.clone()),
        _ => None,
    };
    let id = text(&claims.sub).ok_or_else(|| bad("sub"))?;
    let client = e
        .server
        .clients
        .get(&id)
        .ok_or_else(|| bad("an unknown client"))?;
    if text(&claims.iss).as_deref() != Some(id.as_str()) {
        return Err(bad("iss"));
    }
    if p.get("client_id").is_some_and(|c| c != id) {
        return Err(bad("client_id"));
    }
    // The client's one key the header names, or its only key.
    let mut fit = client
        .keys
        .iter()
        .filter(|k| kid.is_none() || k.kid.as_deref() == kid);
    let key = match (fit.next(), fit.next()) {
        (Some(k), None) => k,
        _ => return Err(bad("no single key")),
    };
    let signature = b64.decode(s).map_err(|_| bad("the signature"))?;
    let signing_input = &assertion.as_bytes()[..h.len() + 1 + c.len()];
    if !crate::keys::verify_ed25519_strict(&key.public, signing_input, &signature) {
        return Err(bad("the signature"));
    }
    let issuer = e.server.config.issuer();
    let aud_ok = match &claims.aud {
        Some(serde_json::Value::String(a)) => a == issuer,
        Some(serde_json::Value::Array(list)) => {
            matches!(&list[..], [serde_json::Value::String(a)] if a == issuer)
        }
        _ => false,
    };
    if !aud_ok {
        return Err(bad("aud"));
    }
    let now = e.clock.now();
    let exp = date(&claims.exp).ok_or_else(|| bad("exp"))?;
    // Live exactly while now < exp, as a session is (ADR-0004).
    if now >= exp {
        return Err(bad("expired"));
    }
    if exp
        .duration_since(now)
        .is_ok_and(|left| left > MAX_ASSERTION_LIFETIME)
    {
        return Err(bad("exp too far ahead"));
    }
    if claims.nbf.is_some() {
        let nbf = date(&claims.nbf).ok_or_else(|| bad("nbf"))?;
        if now < nbf {
            return Err(bad("not yet valid"));
        }
    }
    let jti = text(&claims.jti).ok_or_else(|| bad("jti"))?;
    // Checked here, with the other claims after the signature: no `jti`
    // over the cap reaches the store, which may not hold a longer key.
    if jti.len() > crate::MAX_JTI_BYTES {
        return Err(bad("jti too long"));
    }
    let client_id = ClientId::new(id.as_str());
    let share = IssuanceShare::Client(client_id.clone());
    charge(e, &client_id, &share, now).await?;
    match e
        .server
        .grants
        .use_assertion(&client_id, &jti, exp, now)
        .await
    {
        Ok(AssertionUse::Fresh) => Ok((id, client)),
        Ok(AssertionUse::Replayed) => Err(bad("a replayed jti")),
        Err(_) => {
            tracing::warn!(operation = "use_assertion", "grant store failed");
            Err(Failure::Store)
        }
    }
}

/// Charges a request of `client` to the issuance limit, against `share`
/// (D35, D57): `Ok` when charged, the 503 over the limit, or the grant
/// store's 500. `client` is only logged.
async fn charge(
    e: &Endpoint,
    client: &ClientId,
    share: &IssuanceShare,
    now: SystemTime,
) -> Result<(), Failure> {
    match e
        .server
        .grants
        .charge_issuance(share, &e.server.issuance, &e.instance, now)
        .await
    {
        Ok(IssuanceCharge::Charged) => Ok(()),
        Ok(IssuanceCharge::Exhausted { retry_after }) => {
            tracing::debug!(
                client = %crate::cimd::loggable(client.as_str()),
                "issuance limit reached"
            );
            Err(Failure::Limited(retry_after))
        }
        Ok(IssuanceCharge::ClockDisputed {
            behind,
            retry_after,
        }) => {
            if e.warn_clock_now(e.clock.monotonic()) {
                tracing::warn!(
                    behind_secs = behind.as_secs(),
                    "issuance clock disputed: this instance's clock is more than 60 s behind the grant store's, so token requests answer 503 (D35)"
                );
            }
            Err(Failure::ClockDisputed(retry_after))
        }
        Err(_) => {
            tracing::warn!(operation = "charge_issuance", "grant store failed");
            Err(Failure::Store)
        }
    }
}

/// A JWT NumericDate as an instant: a non-negative finite number, read
/// as janiform's own tokens' dates are ([`crate::bearer::instant`]).
fn date(v: &Option<serde_json::Value>) -> Option<SystemTime> {
    crate::bearer::instant(v.as_ref()?.as_f64()?)
}

#[derive(Clone, Copy)]
enum Outcome {
    Ok,
    Rejected(&'static str),
    Error(&'static str),
}

impl Endpoint {
    async fn audit(&self, outcome: Outcome, facts: &Seen) -> OnFail {
        self.audit_at(AuditPoint::Token, outcome, facts).await
    }

    async fn write(&self, outcome: Outcome, facts: &Seen) -> OnFail {
        self.write_at(AuditPoint::Token, outcome, facts).await
    }

    /// The event and the record at `point`, `Token` or `Revoke`.
    async fn audit_at(&self, point: AuditPoint, outcome: Outcome, facts: &Seen) -> OnFail {
        self.trace_at(point, outcome, facts);
        self.write_at(point, outcome, facts).await
    }

    async fn write_at(&self, point: AuditPoint, outcome: Outcome, facts: &Seen) -> OnFail {
        let AuditMode::Required { sink, on_fail } = &self.audit else {
            return OnFail::Proceed;
        };
        let (kind, reason) = match outcome {
            Outcome::Ok => (AuditOutcome::Ok, None),
            Outcome::Rejected(r) => (AuditOutcome::Rejected, Some(r)),
            Outcome::Error(r) => (AuditOutcome::Error, Some(r)),
        };
        let mut rec = AuditRecord::new(point, kind, self.clock.now());
        rec.reason = reason;
        rec.client_id = facts.client.clone().map(ClientId::new);
        rec.grant_type = facts.grant;
        if let Some((subject, issuer)) = facts.who(self.server.config.issuer()) {
            rec.subject = Some(SubjectId::new(subject));
            rec.issuer = Some(IssuerId::new(issuer));
        }
        if matches!(outcome, Outcome::Ok) {
            rec.scope = facts.scope.clone();
            rec.audience = facts.audience.clone();
        }
        match sink.write(rec).await {
            Ok(()) => OnFail::Proceed,
            Err(err) => {
                tracing::warn!(operation = "write", point = ?point, "audit write failed");
                on_fail.decide(point, &err)
            }
        }
    }

    /// The `janiform::audit` event for one token or revocation request. The
    /// client id is set before the code is checked, so a CIMD id of up to
    /// 2,048 bytes may reach here with a junk code: it is logged cut and
    /// escaped (invariant 42). The audit record keeps it whole.
    fn trace_at(&self, point: AuditPoint, outcome: Outcome, facts: &Seen) {
        let point = match point {
            AuditPoint::Revoke => "revoke",
            _ => "token",
        };
        let client = facts.client.as_deref().map(crate::cimd::loggable);
        let client = client.as_deref();
        // Where the client is the subject, its id is cut here too.
        let who = facts.who(self.server.config.issuer());
        let subject = match facts.person {
            Some(_) => who.map(|(subject, _)| subject),
            None => client,
        };
        let issuer = who.map(|(_, issuer)| issuer);
        match outcome {
            Outcome::Ok => tracing::info!(
                target: "janiform::audit",
                point,
                outcome = "ok",
                subject,
                issuer,
                client,
                grant_type = facts.grant,
            ),
            Outcome::Rejected(reason) => tracing::warn!(
                target: "janiform::audit",
                point,
                outcome = "rejected",
                reason,
                subject,
                issuer,
                client,
                grant_type = facts.grant,
            ),
            Outcome::Error(reason) => tracing::error!(
                target: "janiform::audit",
                point,
                outcome = "error",
                reason,
                subject,
                issuer,
                client,
                grant_type = facts.grant,
            ),
        }
    }
}

/// On a host `Reject`, its status replaces janiform's answer (ADR-0006).
fn overrule(decision: OnFail, resp: Response) -> Response {
    match decision {
        OnFail::Proceed => resp,
        OnFail::Reject(status) => status.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use axum::http::{header, StatusCode};

    /// `Retry-After` is whole seconds, rounded up so a client that waits
    /// it is not refused again, and at least 1, so a store that answers
    /// a wait of zero does not invite an immediate retry.
    #[test]
    fn a_retry_after_is_whole_seconds_rounded_up_and_at_least_1() {
        for (wait, want) in [
            (Duration::ZERO, "1"),
            (Duration::from_nanos(1), "1"),
            (Duration::from_secs(1), "1"),
            (Duration::from_millis(1500), "2"),
            (Duration::from_secs(2), "2"),
            (Duration::from_secs(2) + Duration::from_nanos(1), "3"),
        ] {
            let resp = super::limited(wait);
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(
                resp.headers().get(header::RETRY_AFTER).unwrap(),
                want,
                "{wait:?}"
            );
        }
    }
}
