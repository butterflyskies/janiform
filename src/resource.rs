//! A resource server's public face (ADR-0011): its protected resource
//! metadata (RFC 9728), served at the well-known URL formed from the
//! resource (RFC 9728, section 3.1), and the
//! `WWW-Authenticate` challenge its refusals carry.

use std::sync::Arc;

use axum::response::{IntoResponse, Response};
use axum::routing::get;
use http::{header, HeaderValue, StatusCode};
use openidconnect::url::{Host, Position, Url};

use crate::bearer::Bearer;
use crate::clock::Clock;
use crate::layer::{PrincipalLayer, SessionSource};
use crate::oidc::{app_origin, redirect_url, OidcError};
use crate::principal::IssuerId;
use crate::session::SessionStore;

/// The well-known path of protected resource metadata (RFC 9728, section
/// 3). A resource with a path has its metadata at this path followed by
/// the resource's path; only a resource named by a bare origin has its
/// metadata at this path alone.
pub const RESOURCE_METADATA_PATH: &str = "/.well-known/oauth-protected-resource";

/// What a resource server is: its canonical URI and, optionally, the one
/// scope a token must grant. Passed to
/// [`Janiform::resource_server`](crate::Janiform::resource_server).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtectedResource {
    resource: String,
    scope: Option<String>,
    certificate_binding: bool,
}

impl ProtectedResource {
    /// A resource named by its canonical URI, for example
    /// `https://mcp.example.com/mcp`, with no required scope: any token
    /// for it from the configured issuer is accepted (ADR-0010).
    ///
    /// The URI is checked when the resource server is built: it must be an
    /// `https` URL, or an `http` one whose host is loopback (`localhost`,
    /// `127.0.0.0/8` or `[::1]`), for local development, with a host and no
    /// user information, query or fragment, no `"` or `\` in its host, and no path segment that begins
    /// with `:` or `*` (ADR-0011). A path that
    /// ends in `/` is kept as written, and its metadata is served at the
    /// well-known path with the same trailing slash. A bare origin may be
    /// written with or without its terminating slash. The URI is compared
    /// with a token's `aud` verbatim, and published verbatim as the
    /// metadata's `resource`, so write it exactly as clients connect to it.
    pub fn new(resource: impl Into<String>) -> Self {
        Self {
            resource: resource.into(),
            scope: None,
            certificate_binding: false,
        }
    }

    /// Requires every token to grant `scope`: its `scope` claim, a list of
    /// scopes separated by spaces, must contain it. A valid token that
    /// does not is answered 403 with `error="insufficient_scope"`. The
    /// scope is published in the metadata's `scopes_supported` and in every
    /// challenge's `scope` (ADR-0011).
    ///
    /// The scope must be a non-empty RFC 6749 scope token, and must not be
    /// `offline_access`, which names no access to a resource.
    pub fn with_scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }

    /// Requires every token to be bound to the TLS client certificate it is
    /// presented with (RFC 8705, section 3; ADR-0026): a token with no
    /// `cnf` is refused with `error="invalid_token"`. Off by default, and
    /// then an unbound token is accepted as before.
    ///
    /// A token that does carry `cnf` is held to it either way: it is
    /// accepted only on a request whose [`crate::PeerLeaf`], which the host
    /// put there for the connection, is the certificate it names. Turn this
    /// on only once every caller presents bound tokens.
    pub fn require_certificate_binding(mut self) -> Self {
        self.certificate_binding = true;
        self
    }

    /// The resource's canonical URI, as given.
    pub fn resource(&self) -> &str {
        &self.resource
    }

    /// The scope a token must grant, if one is required.
    pub fn scope(&self) -> Option<&str> {
        self.scope.as_deref()
    }

    /// Whether a token bound to no certificate is refused.
    pub(crate) fn requires_certificate_binding(&self) -> bool {
        self.certificate_binding
    }
}

/// A resource server in bearer mode: the layer that authenticates its
/// requests, and the metadata that tells a client where to get a token.
/// Built by [`Janiform::resource_server`](crate::Janiform::resource_server).
#[derive(Clone)]
pub struct ResourceServer {
    pub(crate) layer: PrincipalLayer,
    pub(crate) bearer: Arc<Bearer>,
    /// Whether the resource refuses a token bound to no certificate.
    pub(crate) certificate_binding: bool,
    // What `layer_or_session` reads sessions with: the handle's own.
    pub(crate) sessions: Arc<dyn SessionStore>,
    pub(crate) provider: IssuerId,
    pub(crate) redirect_url: String,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) metadata: axum::Router,
    pub(crate) metadata_url: String,
}

impl ResourceServer {
    /// The principal layer for this resource, in bearer mode (ADR-0010).
    /// It never rejects. Inside it, [`require_principal`](crate::require_principal)
    /// and the [`VerifiedPrincipal`](crate::VerifiedPrincipal) extractor
    /// answer a request it did not authenticate with this resource's
    /// challenge (ADR-0011).
    pub fn layer(&self) -> PrincipalLayer {
        self.layer.clone()
    }

    /// A principal layer for a path that both token clients and browsers
    /// call. A request with an `Authorization` header is authenticated by
    /// that header alone, and only a request with none by its session
    /// cookie. A session is let in **without the resource's required
    /// scope** ([`ProtectedResource::with_scope`]): the scope limits what an
    /// app was granted, and a person's own login is not such a grant.
    /// [`ResourceServer::layer`] still takes tokens only.
    ///
    /// - **With an `Authorization` header**, whatever it holds, the request
    ///   is judged and answered exactly as under [`ResourceServer::layer`].
    ///   An empty, doubled, unreadable or non-`Bearer` header yields no
    ///   principal, and a refused token never falls back to the cookie.
    ///   Inside another bearer layer, which has removed the header, such a
    ///   request yields no principal: mount one layer per path.
    /// - **Without one**, the session cookie is judged as under
    ///   [`Janiform::layer`](crate::Janiform::layer), with the sessions,
    ///   provider and clock of the [`Janiform`](crate::Janiform) that built
    ///   this resource server. The cookie is not read when the request has
    ///   an `Origin` other than the app's own, which is the origin of
    ///   [`ProviderConfig::redirect_url`](crate::ProviderConfig::redirect_url);
    ///   `null` is another origin, and is what a browser sends with a form
    ///   on the app's own page under `Referrer-Policy: no-referrer`, so
    ///   serve pages with `same-origin` instead.
    /// - **Without one and with no live session**, the answer is the
    ///   challenge for a missing token, with no `error`.
    ///
    /// Like the others, the layer never rejects, and it removes the
    /// `Authorization` header before the inner service runs (ADR-0010).
    ///
    /// # Cross-site requests
    ///
    /// A browser sends the session cookie by itself, and `SameSite=Lax`
    /// does not stop every request another site can cause. Two duties are
    /// left to the host:
    ///
    /// - **A `GET` or `HEAD` must not change anything.** A link on any site
    ///   sends the cookie, usually with no `Origin`.
    /// - **Refuse a write that came by cookie and has no `Origin`.** The
    ///   layer lets a missing `Origin` through, since a browser sends none
    ///   on an ordinary `GET`. The principal's
    ///   [`session`](crate::Principal::session) is `Some` only for a caller
    ///   who came by cookie. A write that came by token needs no such check.
    ///
    /// ```
    /// # use std::convert::Infallible;
    /// # use axum::{body::Body, Router};
    /// use axum::extract::Request;
    /// use axum::middleware::{from_fn, Next};
    /// use axum::response::{IntoResponse, Response};
    /// use http::{header::ORIGIN, StatusCode};
    /// use janiform::{require_principal, ProtectedResource, VerifiedPrincipal};
    ///
    /// async fn writes_name_their_origin(req: Request, next: Next) -> Response {
    ///     let by_cookie = req
    ///         .extensions()
    ///         .get::<VerifiedPrincipal>()
    ///         .is_some_and(|who| who.session.is_some());
    ///     if by_cookie && !req.method().is_safe() && !req.headers().contains_key(ORIGIN) {
    ///         return StatusCode::FORBIDDEN.into_response();
    ///     }
    ///     next.run(req).await
    /// }
    ///
    /// # async fn host(jf: &janiform::Janiform) -> Result<Router, janiform::OidcError> {
    /// # let mcp = tower::service_fn(|_: Request<Body>| async {
    /// #     Ok::<_, Infallible>(Response::new(Body::empty()))
    /// # });
    /// let rs = jf
    ///     .resource_server(&ProtectedResource::new("https://app.example.com/mcp"))
    ///     .await?;
    /// let guarded = Router::new()
    ///     .nest_service("/mcp", mcp)
    ///     .route_layer(from_fn(writes_name_their_origin))
    ///     .route_layer(require_principal());
    /// Ok(Router::new()
    ///     .merge(rs.metadata())
    ///     .merge(guarded)
    ///     .layer(rs.layer_or_session()?)) // last, so it runs first
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// [`OidcError::CertificateBindingRequired`] when the resource has
    /// [`ProtectedResource::require_certificate_binding`]: a cookie is bound
    /// to no certificate, so it would defeat that rule.
    /// [`OidcError::InvalidUrl`] when the redirect URL is not a URL, or has
    /// no origin to compare `Origin` with.
    pub fn layer_or_session(&self) -> Result<PrincipalLayer, OidcError> {
        if self.certificate_binding {
            return Err(OidcError::CertificateBindingRequired);
        }
        let redirect_url = redirect_url(&self.redirect_url)?;
        if !redirect_url.url().origin().is_tuple() {
            return Err(OidcError::InvalidUrl {
                field: "redirect_url",
                reason: "it has no origin to compare a request's `Origin` with".into(),
            });
        }
        let session = SessionSource {
            sessions: self.sessions.clone(),
            provider: self.provider.clone(),
            app_origin: app_origin(&redirect_url),
        };
        Ok(PrincipalLayer::bearer_or_session(
            self.bearer.clone(),
            session,
            self.clock.clone(),
        ))
    }

    /// The router that serves this resource's metadata, with `GET`, at the
    /// path of [`ResourceServer::metadata_url`], and nowhere else. Merge it
    /// at the root of the host's router, outside `require_principal()`: a
    /// client fetches it before it has a token.
    ///
    /// The path follows RFC 9728, section 3.1: for a resource with a path,
    /// such as `https://mcp.example.com/mcp`, it is
    /// [`RESOURCE_METADATA_PATH`] followed by that path, and
    /// [`RESOURCE_METADATA_PATH`] alone is not this resource's metadata.
    /// Only a resource named by a bare origin, such as
    /// `https://mcp.example.com`, is served at [`RESOURCE_METADATA_PATH`]
    /// alone. So the metadata routers of several resources with different
    /// paths on one origin merge into one router, and so do those of a
    /// bare-origin resource and path resources. Two bare-origin resources
    /// on one origin are one origin named twice: their routes overlap, and
    /// merging both panics in axum, as any overlapping route does. One
    /// origin is one bare-origin resource (ADR-0011).
    pub fn metadata(&self) -> axum::Router {
        self.metadata.clone()
    }

    /// The URL of this resource's metadata, named in every challenge as
    /// `resource_metadata`: [`RESOURCE_METADATA_PATH`] inserted between the
    /// resource's host and its path (RFC 9728, section 3.1).
    pub fn metadata_url(&self) -> &str {
        &self.metadata_url
    }
}

/// A checked resource: its parsed URL, its metadata URL, and the path of
/// that URL.
pub(crate) struct Checked {
    /// The resource URI as parsed when it was checked.
    pub(crate) url: Url,
    pub(crate) metadata_url: String,
    /// The one path its metadata is served at: [`RESOURCE_METADATA_PATH`]
    /// followed by the resource's path, or alone when the resource has no
    /// path.
    pub(crate) metadata_path: String,
}

/// Checks the resource URI and derives its metadata URL.
///
/// The resource must be an absolute `http` or `https` URL with a host and
/// no user information, query or fragment (RFC 8707, section 2; RFC 9728,
/// section 1.2). The URI itself is not normalized, since `aud` is compared
/// with it verbatim; the metadata URL is built from its parsed form.
pub(crate) fn check_resource(resource: &str) -> Result<Checked, OidcError> {
    let invalid = |reason: &str| OidcError::InvalidUrl {
        field: "resource",
        reason: reason.to_string(),
    };
    // The parser drops a space or control character at either end, and a
    // tab or newline anywhere, but `aud` and the document carry the text:
    // no client's `resource` would equal it (#225).
    if resource.trim_matches(|c| c <= ' ') != resource || resource.contains(['\t', '\n', '\r']) {
        return Err(invalid(
            "a resource URI has no whitespace around it, and no tab or newline",
        ));
    }
    let url = Url::parse(resource).map_err(|e| invalid(&e.to_string()))?;
    if url.fragment().is_some() {
        return Err(invalid("a resource URI has no fragment"));
    }
    if url.query().is_some() {
        return Err(invalid("a resource URI has no query"));
    }
    if !matches!(url.scheme(), "https" | "http")
        || url.host().is_none()
        || !has_written_authority(resource)
    {
        return Err(invalid(
            "a resource URI is an http or https URL with `://` and a host",
        ));
    }
    // RFC 9728 names `https`; plain `http` is kept for local development,
    // where the host is this machine.
    if url.scheme() == "http" && !url.host().is_some_and(|h| is_loopback(&h)) {
        return Err(invalid(
            "a resource URI uses https, or http only with a loopback host \
             (localhost, 127.0.0.0/8 or [::1])",
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(invalid("a resource URI has no user information"));
    }
    // A path that ends in `/` is kept: `/mcp` and `/mcp/` are distinct
    // resources, and a client compares the metadata's `resource` with the
    // URL it connected to (RFC 9728, section 3.3).
    // The slash that ends a bare host is removed before the well-known
    // path is inserted (RFC 9728, section 3.1).
    let path = match url.path() {
        "/" => None,
        path => Some(path.to_string()),
    };
    let metadata_path = match path {
        Some(p) => format!("{RESOURCE_METADATA_PATH}{p}"),
        None => RESOURCE_METADATA_PATH.to_string(),
    };
    let metadata_url = format!("{}{}", &url[..Position::BeforePath], metadata_path);
    // The metadata URL goes into the challenge as a quoted string. Parsing
    // percent-encodes the path, but a host may still hold `"` (the URL
    // standard does not forbid it in a domain), which would end the quoted
    // string and let the configuration add parameters of its own. Such a
    // URI is refused rather than escaped: no client could use a URL that
    // needs escaping, and a refusal at build says so where it is made.
    // The metadata path becomes an axum route, and axum reads a segment
    // that begins with `:` or `*`, or one holding `{` or `}`, as route
    // syntax: it would panic or capture instead of matching the path as
    // written. axum offers no way to register such a segment literally
    // (only `{{` and `}}` escape braces), so these paths are refused.
    // Parsing percent-encodes `{` and `}`, so only `:` and `*` reach here
    // in practice; braces are checked so the rule does not rest on that.
    if has_route_syntax(&metadata_path) {
        return Err(invalid(
            "a resource path has no segment that begins with ':' or '*' or holds '{' or '}'",
        ));
    }
    if !metadata_url.bytes().all(is_quotable) {
        return Err(invalid(
            "a resource URI's metadata URL is visible ASCII with no '\"' or '\\'",
        ));
    }
    Ok(Checked {
        url,
        metadata_url,
        metadata_path,
    })
}

/// Whether `path` has a segment axum reads as route syntax: one that begins
/// with `:` or `*`, or holds `{` or `}`.
pub(crate) fn has_route_syntax(path: &str) -> bool {
    path.split('/')
        .any(|segment| segment.starts_with([':', '*']) || segment.contains(['{', '}']))
}

/// Whether the text of an `http` or `https` URL has `://` and then its
/// host. The parser reads `https:/host`, `https:host` and `https:///host`
/// as `https://host` too, and `\\` as `/`, but where the text itself is
/// compared or published, those are other strings.
pub(crate) fn has_written_authority(text: &str) -> bool {
    text.split_once(':')
        .and_then(|(_, rest)| rest.strip_prefix("//"))
        .is_some_and(|rest| !rest.starts_with(['/', '\\']))
}

/// Whether `host` is this machine: the name `localhost`, an IPv4 address
/// in `127.0.0.0/8`, or `::1`. Parsing has already lowercased a domain and
/// turned numeric hosts into addresses; no other name, such as
/// `localhost.example.com`, counts.
pub(crate) fn is_loopback(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(d) => *d == "localhost",
        Host::Ipv4(a) => a.is_loopback(),
        Host::Ipv6(a) => a.is_loopback(),
    }
}

/// Whether `b` may stand in a quoted string as it is, and in a URL: visible
/// ASCII other than `"` and `\` (RFC 9110, section 5.6.4: `qdtext` without
/// the space, tab and non-ASCII it also allows).
fn is_quotable(b: u8) -> bool {
    (0x21..=0x7E).contains(&b) && b != b'"' && b != b'\\'
}

/// Checks a required scope: a non-empty RFC 6749 scope token (RFC 6749,
/// section 3.3: `%x21 / %x23-5B / %x5D-7E`, so no space, `"` or `\`),
/// other than `offline_access`.
pub(crate) fn check_scope(scope: &str) -> Result<(), OidcError> {
    let invalid = |reason: &str| OidcError::InvalidScope {
        reason: reason.to_string(),
    };
    if scope.is_empty() {
        return Err(invalid("a scope is not empty"));
    }
    if !scope
        .bytes()
        .all(|b| b == 0x21 || (0x23..=0x5B).contains(&b) || (0x5D..=0x7E).contains(&b))
    {
        return Err(invalid("a scope is visible ASCII with no '\"' or '\\'"));
    }
    if scope == "offline_access" {
        return Err(invalid(
            "offline_access asks for a refresh token, not access to a resource",
        ));
    }
    Ok(())
}

/// The metadata document (RFC 9728, section 2): the resource verbatim, the
/// issuer as its one authorization server, the header as the one way to
/// send a token, and `scopes`, if any: the required scope for an external
/// authorization server (ADR-0011), the advertised declared scopes for
/// janiform's own (ADR-0015).
pub(crate) fn metadata_document(resource: &str, issuer: &str, scopes: &[&str]) -> Vec<u8> {
    let mut doc = serde_json::json!({
        "resource": resource,
        "authorization_servers": [issuer],
        "bearer_methods_supported": ["header"],
    });
    if !scopes.is_empty() {
        doc["scopes_supported"] = serde_json::json!(scopes);
    }
    serde_json::to_vec(&doc).expect("a JSON value of strings serializes")
}

/// The router serving `document` at the resource's own well-known path
/// only (RFC 9728, section 3.1): [`RESOURCE_METADATA_PATH`] alone belongs
/// to a bare-origin resource, never to a resource with a path.
pub(crate) fn metadata_router(checked: &Checked, document: Vec<u8>) -> axum::Router {
    let document = axum::body::Bytes::from(document);
    let serve = get(move || {
        let document = document.clone();
        async move { ([(header::CONTENT_TYPE, "application/json")], document) }
    });
    axum::Router::new().route(&checked.metadata_path, serve)
}

/// The challenges one resource server answers with, rendered once.
#[derive(Clone)]
pub(crate) struct Challenges {
    /// No bearer token was presented.
    missing: Challenge,
    /// A bearer token was presented and refused.
    invalid: Challenge,
    /// A valid token lacks the required scope.
    insufficient: Challenge,
}

impl Challenges {
    pub(crate) fn new(metadata_url: &str, scope: Option<&str>) -> Self {
        let make = |status, error| Challenge {
            status,
            value: HeaderValue::from_str(&www_authenticate(metadata_url, scope, error))
                .expect("a URL and a scope token are visible ASCII"),
            sent: true,
        };
        Self {
            missing: make(StatusCode::UNAUTHORIZED, None),
            invalid: make(StatusCode::UNAUTHORIZED, Some("invalid_token")),
            insufficient: make(StatusCode::FORBIDDEN, Some("insufficient_scope")),
        }
    }

    /// The validator cannot judge revocations: its list is stale and the
    /// host chose fail-closed (invariant 47). 503 with no challenge, so a
    /// client is not sent to sign in again, which would not help.
    pub(crate) fn unavailable(&self) -> Challenge {
        Challenge {
            status: StatusCode::SERVICE_UNAVAILABLE,
            sent: false,
            ..self.missing.clone()
        }
    }

    pub(crate) fn missing(&self) -> Challenge {
        self.missing.clone()
    }

    pub(crate) fn invalid(&self) -> Challenge {
        self.invalid.clone()
    }

    pub(crate) fn insufficient(&self) -> Challenge {
        self.insufficient.clone()
    }
}

/// The `WWW-Authenticate` value: the `Bearer` scheme, then
/// `resource_metadata`, `scope` when one is required, and `error` when
/// there is one, each once, as quoted strings (RFC 6750, section 3; RFC
/// 9728, section 5.1). No value should hold `"` or `\`: the metadata URL
/// is checked by [`check_resource`], a scope by [`check_scope`], and the
/// error codes are janiform's own. Each value is still escaped by
/// [`quoted`], so that a value those checks missed stays inside its quoted
/// string instead of adding a parameter.
fn www_authenticate(metadata_url: &str, scope: Option<&str>, error: Option<&str>) -> String {
    let mut value = format!("Bearer resource_metadata={}", quoted(metadata_url));
    if let Some(scope) = scope {
        value.push_str(&format!(", scope={}", quoted(scope)));
    }
    if let Some(error) = error {
        value.push_str(&format!(", error={}", quoted(error)));
    }
    value
}

/// `value` as a quoted string, with `"` and `\` escaped as quoted pairs
/// (RFC 9110, section 5.6.4).
fn quoted(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// Why a bearer-mode request carries no principal, put on the request by
/// the principal layer for the refusal to answer with. Only the layer
/// inserts it, and it removes any it did not insert.
#[derive(Clone, Debug)]
pub(crate) struct Challenge {
    pub(crate) status: StatusCode,
    pub(crate) value: HeaderValue,
    /// Whether `value` is sent as `WWW-Authenticate`: not on a 503
    /// (invariant 47).
    pub(crate) sent: bool,
}

/// The answer to a request that carries no
/// [`VerifiedPrincipal`](crate::VerifiedPrincipal):
/// the rejection of both the extractor and
/// [`require_principal`](crate::require_principal), so the two cannot
/// drift (ADR-0009).
///
/// From the cookie layer it is a bare 401. From a bearer layer, or one from
/// [`ResourceServer::layer_or_session`], it carries the resource's
/// `WWW-Authenticate` challenge: 401 when there was no token or it was
/// refused, 403 with `error="insufficient_scope"` when a valid token lacks
/// the required scope (ADR-0011). With janiform's own authorization server,
/// a bearer layer whose revocation list is stale
/// under fail-closed answers 503 with no challenge (invariant 47). It never
/// has a body.
#[derive(Clone, Debug)]
pub struct PrincipalRejection {
    status: StatusCode,
    challenge: Option<HeaderValue>,
}

impl PrincipalRejection {
    pub(crate) fn new(challenge: Option<&Challenge>) -> Self {
        match challenge {
            Some(c) => Self {
                status: c.status,
                challenge: c.sent.then(|| c.value.clone()),
            },
            None => Self {
                status: StatusCode::UNAUTHORIZED,
                challenge: None,
            },
        }
    }

    /// The status the rejection answers with: 401, or 403 for a token
    /// that lacks the required scope, or 503 for a stale revocation list
    /// under fail-closed.
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// The `WWW-Authenticate` value the rejection carries, if any.
    pub fn www_authenticate(&self) -> Option<&HeaderValue> {
        self.challenge.as_ref()
    }
}

impl IntoResponse for PrincipalRejection {
    fn into_response(self) -> Response {
        match self.challenge {
            Some(value) => (self.status, [(header::WWW_AUTHENTICATE, value)]).into_response(),
            None => self.status.into_response(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{check_resource, check_scope, quoted, www_authenticate, Challenges};

    #[test]
    fn a_quote_in_the_host_is_refused_and_cannot_add_a_parameter() {
        // A `"` survives URL parsing in a host, where it would end the
        // quoted metadata URL and add a parameter of the configuration's
        // choosing to every challenge.
        for bad in [
            "https://x\",error=\"y/mcp",
            "https://x\"/mcp",
            "https://x\"",
        ] {
            assert!(check_resource(bad).is_err(), "{bad}");
        }
        // Near neighbours: the same host without the quote, and a quote
        // in the path, which parsing percent-encodes.
        assert_eq!(
            check_resource("https://x/mcp").unwrap().metadata_url,
            "https://x/.well-known/oauth-protected-resource/mcp"
        );
        assert_eq!(
            check_resource("https://x/\",error=\"y")
                .unwrap()
                .metadata_url,
            "https://x/.well-known/oauth-protected-resource/%22,error=%22y"
        );
    }

    #[test]
    fn a_path_ending_in_a_slash_keeps_it_and_a_bare_origins_slash_is_removed() {
        assert_eq!(
            check_resource("https://x/mcp/").unwrap().metadata_path,
            "/.well-known/oauth-protected-resource/mcp/"
        );
        assert_eq!(
            check_resource("https://x/a/mcp/").unwrap().metadata_path,
            "/.well-known/oauth-protected-resource/a/mcp/"
        );
        assert_eq!(
            check_resource("https://x/mcp//").unwrap().metadata_path,
            "/.well-known/oauth-protected-resource/mcp//"
        );
        assert_eq!(
            check_resource("https://x//").unwrap().metadata_path,
            "/.well-known/oauth-protected-resource//"
        );
        assert_eq!(
            check_resource("https://x/mcp").unwrap().metadata_path,
            "/.well-known/oauth-protected-resource/mcp"
        );
        for origin in ["https://x/", "https://x"] {
            assert_eq!(
                check_resource(origin).unwrap().metadata_path,
                "/.well-known/oauth-protected-resource",
                "{origin}"
            );
        }
    }

    #[test]
    fn a_resource_is_written_with_two_slashes_before_its_host() {
        // The parser reads each as `https://h/mcp`, but `aud` and the
        // metadata carry the text, which no client's `resource` equals.
        for bad in [
            "https:/h/mcp",
            "https:h/mcp",
            "https:///h/mcp",
            "https:\\\\h/mcp",
            "https:/\\h/mcp",
            "https://\\h/mcp",
            "http:/localhost/mcp",
        ] {
            assert!(check_resource(bad).is_err(), "{bad}");
        }
        for ok in ["https://h/mcp", "HTTPS://h/mcp", "https://h//mcp"] {
            assert!(check_resource(ok).is_ok(), "{ok}");
        }
    }

    #[test]
    fn http_is_accepted_only_for_a_loopback_host() {
        for ok in [
            "http://localhost/mcp",
            "http://localhost:8080/mcp",
            "http://LOCALHOST:8080/mcp",
            "http://127.0.0.1:3000/mcp",
            "http://127.255.0.9/mcp",
            "http://[::1]:3000/mcp",
            "https://localhost/mcp",
            "https://127.0.0.1/mcp",
            "https://[::1]/mcp",
            "https://mcp.example.com/mcp",
        ] {
            assert!(check_resource(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://mcp.example.com/mcp",
            "http://localhost.example.com/mcp",
            "http://localhost./mcp",
            "http://mylocalhost/mcp",
            "http://128.0.0.1/mcp",
            "http://10.0.0.1/mcp",
            "http://[::2]/mcp",
            "http://[::ffff:127.0.0.1]/mcp",
        ] {
            assert!(check_resource(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_path_segment_axum_reads_as_route_syntax_is_refused() {
        for bad in [
            "https://h/:mcp",
            "https://h/*mcp",
            "https://h/a/:b",
            "https://h/a/*",
            "https://h/:",
        ] {
            assert!(check_resource(bad).is_err(), "{bad}");
        }
        // Near neighbours: `:` or `*` inside a segment, not at its start,
        // and braces, which parsing percent-encodes.
        for ok in [
            "https://h/mcp:",
            "https://h/m:cp",
            "https://h/m*cp",
            "https://h/a/b:c",
            "https://h/{mcp}",
        ] {
            assert!(check_resource(ok).is_ok(), "{ok}");
        }
    }

    mod literal_route {
        //! Property: every accepted resource path is served at its metadata
        //! path as written, and building its router never panics. Paths
        //! are drawn from characters that are route syntax to axum, or
        //! that parsing changes.
        //!
        //! Mutant checked by hand (ADR-0003): the route-syntax refusal
        //! removed (axum panics on a segment that begins with `:` or `*`).

        use axum::body::Body;
        use http::{Request, StatusCode};
        use proptest::prelude::*;
        use tower::ServiceExt;

        use super::super::{check_resource, metadata_router};

        const CHARS: &[char] = &[
            'a', 'z', ':', '*', '{', '}', '/', '%', '.', '-', '_', '~', '"', ' ', '\\',
        ];

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(2048))]

            #[test]
            fn an_accepted_path_routes_literally(
                path in prop::collection::vec(prop::sample::select(CHARS.to_vec()), 0..10)
                    .prop_map(|v| v.into_iter().collect::<String>())
            ) {
                let resource = format!("https://h/{path}");
                let Ok(checked) = check_resource(&resource) else {
                    return Ok(());
                };
                let router = std::panic::catch_unwind(|| {
                    metadata_router(&checked, b"{}".to_vec())
                });
                prop_assert!(router.is_ok(), "{} panicked", checked.metadata_path);
                let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
                let status = rt.block_on(async {
                    router
                        .unwrap()
                        .oneshot(
                            Request::get(checked.metadata_path.as_str())
                                .body(Body::empty())
                                .unwrap(),
                        )
                        .await
                        .unwrap()
                        .status()
                });
                prop_assert_eq!(status, StatusCode::OK, "{}", checked.metadata_path);
            }
        }
    }

    #[test]
    fn a_quoted_string_escapes_quotes_and_backslashes() {
        assert_eq!(quoted("abc"), "\"abc\"");
        assert_eq!(quoted("a\"b\\c"), "\"a\\\"b\\\\c\"");
        assert_eq!(quoted(""), "\"\"");
        // Escaping alone keeps an unchecked value inside its parameter.
        assert_eq!(
            www_authenticate("https://x\",error=\"y", None, None),
            "Bearer resource_metadata=\"https://x\\\",error=\\\"y\""
        );
    }

    mod challenge_shape {
        //! Property: for any resource URI that is accepted, the challenge
        //! parses, by RFC 9110's auth-param grammar, to exactly the
        //! parameters janiform meant, in order, with the values it meant:
        //! no host or path can add, remove or reshape a parameter. Hosts
        //! and paths are drawn from characters that matter to a quoted
        //! string or a parameter list.
        //!
        //! Mutants checked by hand (ADR-0003): the quotable check removed
        //! together with the escaping in `quoted` fails here, on a `"` in
        //! the host. Either one removed alone does not fail here, since the
        //! other still keeps the shape: the check alone is pinned by
        //! `a_quote_in_the_host_is_refused_and_cannot_add_a_parameter`, the
        //! escaping alone by `a_quoted_string_escapes_quotes_and_backslashes`.

        use proptest::prelude::*;

        use super::super::{check_resource, www_authenticate};

        /// Parses `Bearer name="value", name="value", ...`, undoing quoted
        /// pairs; `None` if the value is not of that shape.
        fn params(header: &str) -> Option<Vec<(String, String)>> {
            let mut rest = header.strip_prefix("Bearer ")?;
            let mut out = Vec::new();
            loop {
                let eq = rest.find('=')?;
                let name = &rest[..eq];
                if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    return None;
                }
                let mut chars = rest[eq + 1..].char_indices();
                if chars.next()?.1 != '"' {
                    return None;
                }
                let mut value = String::new();
                let end = loop {
                    let (i, c) = chars.next()?;
                    match c {
                        '\\' => value.push(chars.next()?.1),
                        '"' => break eq + 1 + i + 1,
                        c => value.push(c),
                    }
                };
                out.push((name.to_string(), value));
                rest = &rest[end..];
                if rest.is_empty() {
                    return Some(out);
                }
                rest = rest.strip_prefix(", ")?;
            }
        }

        const CHARS: &[char] = &[
            'a', 'z', '0', '.', '-', '"', '\\', ',', '=', ' ', ':', '*', '{', '}', '%', '/', '@',
            '\'', ';', 'é', '\t',
        ];

        fn part() -> impl Strategy<Value = String> {
            prop::collection::vec(prop::sample::select(CHARS.to_vec()), 0..10)
                .prop_map(|v| v.into_iter().collect())
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(4096))]

            #[test]
            fn the_challenge_has_exactly_the_parameters_meant(
                host in part(),
                path in part(),
                scope in prop::option::of(Just("mcp:tools")),
                error in prop::option::of(Just("invalid_token")),
            ) {
                let resource = format!("https://h{host}/{path}");
                let Ok(checked) = check_resource(&resource) else {
                    return Ok(());
                };
                let header = www_authenticate(&checked.metadata_url, scope, error);
                let mut expected = vec![("resource_metadata".to_string(), checked.metadata_url.clone())];
                expected.extend(scope.map(|s| ("scope".to_string(), s.to_string())));
                expected.extend(error.map(|e| ("error".to_string(), e.to_string())));
                prop_assert_eq!(params(&header), Some(expected), "{}", header);
                prop_assert!(http::HeaderValue::from_str(&header).is_ok(), "{}", header);
            }
        }

        #[test]
        fn the_parser_reads_the_written_out_shape() {
            assert_eq!(
                params("Bearer a=\"1\", b_c=\"x\\\"y\""),
                Some(vec![
                    ("a".into(), "1".into()),
                    ("b_c".into(), "x\"y".into())
                ])
            );
            for bad in [
                "Bearer a=1",
                "Bearer a=\"1\",b=\"2\"",
                "Bearer a=\"1",
                "Basic a=\"1\"",
            ] {
                assert_eq!(params(bad), None, "{bad}");
            }
        }
    }

    #[test]
    fn the_challenge_is_quoted_auth_params_in_a_fixed_order() {
        let url = "https://mcp.test/.well-known/oauth-protected-resource/mcp";
        assert_eq!(
            www_authenticate(url, None, None),
            "Bearer resource_metadata=\"https://mcp.test/.well-known/oauth-protected-resource/mcp\""
        );
        assert_eq!(
            www_authenticate(url, Some("mcp:tools"), Some("invalid_token")),
            "Bearer resource_metadata=\"https://mcp.test/.well-known/oauth-protected-resource/mcp\", \
             scope=\"mcp:tools\", error=\"invalid_token\""
        );
        let c = Challenges::new(url, Some("mcp"));
        assert_eq!(c.insufficient().status, http::StatusCode::FORBIDDEN);
        assert_eq!(
            c.insufficient().value,
            "Bearer resource_metadata=\"https://mcp.test/.well-known/oauth-protected-resource/mcp\", \
             scope=\"mcp\", error=\"insufficient_scope\""
        );
    }

    #[test]
    fn the_metadata_url_inserts_the_well_known_path_after_the_host() {
        let url = |r| check_resource(r).unwrap().metadata_url;
        assert_eq!(
            url("https://mcp.example.com/mcp"),
            "https://mcp.example.com/.well-known/oauth-protected-resource/mcp"
        );
        assert_eq!(
            url("https://mcp.example.com/server/mcp"),
            "https://mcp.example.com/.well-known/oauth-protected-resource/server/mcp"
        );
        assert_eq!(
            url("https://mcp.example.com:8443"),
            "https://mcp.example.com:8443/.well-known/oauth-protected-resource"
        );
        // The slash that ends a bare host is removed (RFC 9728, 3.1).
        assert_eq!(
            url("https://mcp.example.com/"),
            "https://mcp.example.com/.well-known/oauth-protected-resource"
        );
        assert_eq!(
            url("http://127.0.0.1:3000/mcp"),
            "http://127.0.0.1:3000/.well-known/oauth-protected-resource/mcp"
        );
        // A character a quoted string cannot hold is percent-encoded.
        assert_eq!(
            url("https://mcp.example.com/a\"b\\c d"),
            "https://mcp.example.com/.well-known/oauth-protected-resource/a%22b/c%20d"
        );
    }

    #[test]
    fn a_resource_is_an_http_url_with_a_host_and_no_query_fragment_or_user() {
        for ok in [
            "https://mcp.example.com/mcp",
            "https://mcp.example.com",
            "http://localhost:8080/mcp",
        ] {
            assert!(check_resource(ok).is_ok(), "{ok}");
        }
        for bad in [
            "/mcp",
            "mcp.example.com",
            "https://mcp.example.com/mcp#x",
            "https://mcp.example.com/mcp#",
            "https://mcp.example.com/mcp?x=1",
            "https://mcp.example.com/mcp?",
            "https://user@mcp.example.com/mcp",
            "https://user:pw@mcp.example.com/mcp",
            "urn:example:mcp",
            "ftp://mcp.example.com/mcp",
        ] {
            assert!(check_resource(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_scope_is_one_scope_token_and_never_offline_access() {
        for ok in ["mcp", "mcp:tools", "files.read", "!#[]~", "offline_accessx"] {
            assert!(check_scope(ok).is_ok(), "{ok}");
        }
        for bad in ["", "a b", "a\"b", "a\\b", "a\tb", "é", "offline_access"] {
            assert!(check_scope(bad).is_err(), "{bad:?}");
        }
    }
}
