//! The authorization server's routes (#25 increment 2): the token endpoint
//! for the client credentials grant (RFC 6749, section 4.4) with
//! `private_key_jwt` client authentication (RFC 7523, D21), the published
//! key set, and the authorization server metadata (RFC 8414), mounted in
//! front of the host's app by [`crate::Janiform::compose`] (D19a).
//!
//! A token request is checked in this order, and the first failure answers:
//!
//! 0. its shape: a body read whole within axum's default limit of 2 MiB
//!    (`invalid_request`, answered with the status axum gives the failure:
//!    413 over the limit), a form body, no parameter twice, a `grant_type`
//!    (`invalid_request`), and one janiform serves (`unsupported_grant_type`);
//! 1. client authentication ([`authenticate`]; `invalid_client`, 401),
//!    which charges every request whose assertion verifies to the
//!    issuance limit before its `jti` is recorded (D35; over the limit,
//!    503 with `Retry-After` and no body);
//! 2. the client is registered for the grant (`unauthorized_client`);
//! 3. exactly one `resource`, configured and allowed to the client
//!    (`invalid_target`);
//! 4. every requested scope declared and allowed to the client, directly
//!    or through the declared implications (`invalid_scope`), or with
//!    none, the declared default's names the client is allowed so (D9);
//! 5. the audit record is written, then the token is issued and answered.
//!
//! None of these routes reads a cookie (design invariant 27). Every answer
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
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use base64::Engine as _;
use openidconnect::url::form_urlencoded;
use serde::Deserialize;

use crate::audit::{AuditMode, AuditOutcome, AuditPoint, AuditRecord, OnFail};
use crate::clients::Registered;
use crate::clock::Clock;
use crate::grants::{AssertionUse, IssuanceCharge};
use crate::issuer::{AuthorizationServer, Holder, TokenRequest};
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

/// The router `compose` nests at the issuer's path: the token endpoint and
/// the key set, and a 404 for every other path under it, so the whole
/// prefix is janiform's (D19a).
pub(crate) fn issuer_router(endpoint: Arc<Endpoint>) -> Router {
    Router::new()
        .route("/token", post(token).options(preflight))
        .route("/jwks", get(jwks).options(preflight))
        .fallback(|| async { StatusCode::NOT_FOUND })
        .with_state(endpoint)
}

/// The metadata route, at `metadata_path`.
pub(crate) fn metadata_router(endpoint: Arc<Endpoint>, metadata_path: &str) -> Router {
    Router::new()
        .route(metadata_path, get(metadata).options(preflight))
        .with_state(endpoint)
}

/// D20: any origin, never credentials.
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
    let mut resp = (status, body.to_string()).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp
}

async fn metadata(State(e): State<Arc<Endpoint>>) -> Response {
    cors(json(StatusCode::OK, &e.server.metadata()))
}

/// The key set from the snapshot (`src/published_keys.rs`), never a key
/// store read per request (#45). It is cached by any client for less than
/// the refresh period; a 500, when no snapshot is younger than both the
/// own key ring's deadline and the publish lead, is not cached.
async fn jwks(State(e): State<Arc<Endpoint>>) -> Response {
    match e.server.published.current(&e.clock).await {
        Some(served) => {
            let mut resp = cors((StatusCode::OK, served.body).into_response());
            let h = resp.headers_mut();
            h.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            h.insert(
                header::CACHE_CONTROL,
                HeaderValue::from_str(&format!("public, max-age={}", served.max_age))
                    .expect("a decimal number is a valid header value"),
            );
            resp
        }
        None => {
            // A failed refresh is logged at `warn` where it happens, at most
            // once per interval; each request answered from it only here.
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
    /// With the scheme of an `Authorization` header the client sent, if
    /// any, for `WWW-Authenticate` (RFC 6749, section 5.2).
    InvalidClient(Option<Scheme>),
    UnauthorizedClient,
    InvalidTarget,
    InvalidScope,
}

/// An `Authorization` scheme the client used, when it is one of these:
/// only a known token is echoed in a header. Any other scheme is `None`
/// in [`Refused::InvalidClient`], answered as no header at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scheme {
    Basic,
    Bearer,
}

impl Refused {
    fn code(self) -> &'static str {
        match self {
            Refused::InvalidRequest | Refused::Body(_) => "invalid_request",
            Refused::UnsupportedGrantType => "unsupported_grant_type",
            Refused::InvalidClient(_) => "invalid_client",
            Refused::UnauthorizedClient => "unauthorized_client",
            Refused::InvalidTarget => "invalid_target",
            Refused::InvalidScope => "invalid_scope",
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
            | Refused::InvalidScope => StatusCode::BAD_REQUEST,
        };
        let mut resp = json(status, &serde_json::json!({ "error": self.code() }));
        let scheme = match self {
            Refused::InvalidClient(Some(Scheme::Basic)) => Some("Basic"),
            Refused::InvalidClient(Some(Scheme::Bearer)) => Some("Bearer"),
            Refused::InvalidClient(None)
            | Refused::InvalidRequest
            | Refused::Body(_)
            | Refused::UnsupportedGrantType
            | Refused::UnauthorizedClient
            | Refused::InvalidTarget
            | Refused::InvalidScope => None,
        };
        if let Some(s) = scheme {
            resp.headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static(s));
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

/// The request's parameters: each name once, except `resource`, which RFC
/// 8707 lets repeat and whose count is checked at step 3. A parameter sent
/// with no value is omitted (RFC 6749, section 3.2).
struct Params {
    one: HashMap<String, String>,
    resources: Vec<String>,
}

impl Params {
    fn get(&self, name: &str) -> Option<&str> {
        self.one.get(name).map(String::as_str)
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
    Ok(Params { one, resources })
}

/// What a client credentials request has proved so far, for its audit
/// record.
#[derive(Default)]
struct Seen {
    client: Option<String>,
    grant: Option<&'static str>,
    scope: Option<String>,
    audience: Option<String>,
}

/// The body is taken as a `Result`, so that a body axum could not read, one
/// over its limit included, is refused here and audited like any other
/// refusal, instead of answered by axum before this handler runs.
async fn token(
    State(e): State<Arc<Endpoint>>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let mut facts = Seen::default();
    let checked = match &body {
        Ok(body) => check(&e, &headers, body, &mut facts).await,
        Err(rejection) => {
            tracing::debug!(error = %rejection, "token request body could not be read");
            Err(Refused::Body(rejection.status()).into())
        }
    };
    let req = match checked {
        Ok(ok) => ok,
        Err(Failure::Refused(r)) => {
            tracing::debug!(reason = r.code(), "token request refused");
            let decision = e.audit(Outcome::Rejected(r.code()), &facts).await;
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
    };
    // Validate, write, then issue and answer ("Audit" on the design page):
    // on `Reject` nothing is signed.
    if let OnFail::Reject(status) = e.write(Outcome::Ok, &facts).await {
        trace(Outcome::Rejected("audit_write"), &facts);
        return finish(status.into_response());
    }
    trace(Outcome::Ok, &facts);
    match e.server.issue(&req, &e.clock).await {
        Ok(token) => {
            let body = serde_json::json!({
                "access_token": token,
                "token_type": "Bearer",
                "expires_in": e.server.config.access_token_ttl().as_secs(),
                "scope": req.scope.join(" "),
            });
            finish(json(StatusCode::OK, &body))
        }
        Err(err) => {
            tracing::warn!(error = %crate::oidc::error_chain(&err), "access token could not be issued");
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

/// Steps 0 to 4.
async fn check(
    e: &Endpoint,
    headers: &HeaderMap,
    body: &[u8],
    facts: &mut Seen,
) -> Result<TokenRequest, Failure> {
    let p = params(headers, body)?;
    match p.get("grant_type") {
        None => return Err(Refused::InvalidRequest.into()),
        Some("client_credentials") => facts.grant = Some("client_credentials"),
        Some(_) => return Err(Refused::UnsupportedGrantType.into()),
    }
    let (id, client) = authenticate(e, headers, &p).await?;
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
        holder: Holder::Client,
        client_id: id,
        resource: resource.clone(),
        scope,
        // No subject generation exists before increment 5 (D12); every
        // service token carries generation 0 until then.
        generation: 0,
    })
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
    let bad = |why: &'static str| {
        tracing::debug!(why, "client authentication failed");
        Failure::Refused(Refused::InvalidClient(None))
    };
    if let Some(auth) = headers.get(header::AUTHORIZATION) {
        let scheme = auth
            .to_str()
            .ok()
            .and_then(|v| v.split(' ').next())
            .and_then(|s| {
                if s.eq_ignore_ascii_case("basic") {
                    Some(Scheme::Basic)
                } else if s.eq_ignore_ascii_case("bearer") {
                    Some(Scheme::Bearer)
                } else {
                    None
                }
            });
        tracing::debug!(
            why = "an Authorization header",
            "client authentication failed"
        );
        return Err(Refused::InvalidClient(scheme).into());
    }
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
    if !crate::bearer::verify_ed25519_strict(&key.public, signing_input, &signature) {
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
    charge(e, &client_id, now).await?;
    match e
        .server
        .grants
        .use_assertion(&client_id, &jti, exp, now)
        .await
    {
        Ok(AssertionUse::Fresh) => Ok((id, client)),
        Ok(AssertionUse::Replayed) => Err(bad("a replayed jti")),
        Err(err) => {
            tracing::warn!(error = %crate::oidc::error_chain(&err), "grant store failed");
            Err(Failure::Store)
        }
    }
}

/// Charges a request of `client` to the issuance limit (D35): `Ok` when
/// charged, the 503 over the limit, or the grant store's 500.
async fn charge(e: &Endpoint, client: &ClientId, now: SystemTime) -> Result<(), Failure> {
    match e
        .server
        .grants
        .charge_issuance(client, &e.server.issuance, &e.instance, now)
        .await
    {
        Ok(IssuanceCharge::Charged) => Ok(()),
        Ok(IssuanceCharge::Exhausted { retry_after }) => {
            tracing::debug!(client = client.as_str(), "issuance limit reached");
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
        Err(err) => {
            tracing::warn!(error = %crate::oidc::error_chain(&err), "grant store failed");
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
        trace(outcome, facts);
        self.write(outcome, facts).await
    }

    async fn write(&self, outcome: Outcome, facts: &Seen) -> OnFail {
        let AuditMode::Required { sink, on_fail } = &self.audit else {
            return OnFail::Proceed;
        };
        let (kind, reason) = match outcome {
            Outcome::Ok => (AuditOutcome::Ok, None),
            Outcome::Rejected(r) => (AuditOutcome::Rejected, Some(r)),
            Outcome::Error(r) => (AuditOutcome::Error, Some(r)),
        };
        let mut rec = AuditRecord::new(AuditPoint::Token, kind, self.clock.now());
        rec.reason = reason;
        rec.client_id = facts.client.clone().map(ClientId::new);
        rec.grant_type = facts.grant;
        if let Some(client) = &facts.client {
            rec.subject = Some(SubjectId::new(client.clone()));
            rec.issuer = Some(IssuerId::new(self.server.config.issuer()));
        }
        if matches!(outcome, Outcome::Ok) {
            rec.scope = facts.scope.clone();
            rec.audience = facts.audience.clone();
        }
        match sink.write(rec).await {
            Ok(()) => OnFail::Proceed,
            Err(err) => {
                tracing::warn!(error = %err, point = ?AuditPoint::Token, "audit write failed");
                on_fail.decide(AuditPoint::Token, &err)
            }
        }
    }
}

/// The `janiform::audit` event for one token request.
fn trace(outcome: Outcome, facts: &Seen) {
    let client = facts.client.as_deref();
    match outcome {
        Outcome::Ok => tracing::info!(
            target: "janiform::audit",
            point = "token",
            outcome = "ok",
            client,
            grant_type = facts.grant,
        ),
        Outcome::Rejected(reason) => tracing::warn!(
            target: "janiform::audit",
            point = "token",
            outcome = "rejected",
            reason,
            client,
            grant_type = facts.grant,
        ),
        Outcome::Error(reason) => tracing::error!(
            target: "janiform::audit",
            point = "token",
            outcome = "error",
            reason,
            client,
            grant_type = facts.grant,
        ),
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
