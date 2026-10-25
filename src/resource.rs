//! A resource server's public face (ADR-0011): its protected resource
//! metadata (RFC 9728), served at the well-known URL formed from the
//! resource (RFC 9728, section 3.1), and the
//! `WWW-Authenticate` challenge its refusals carry.

use axum::response::{IntoResponse, Response};
use axum::routing::get;
use http::{header, HeaderValue, StatusCode};
use openidconnect::url::{Position, Url};

use crate::layer::PrincipalLayer;
use crate::oidc::OidcError;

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
}

impl ProtectedResource {
    /// A resource named by its canonical URI, for example
    /// `https://mcp.example.com/mcp`, with no required scope: any token
    /// for it from the configured issuer is accepted (ADR-0010).
    ///
    /// The URI is checked when the resource server is built: it must be an
    /// `http` or `https` URL with a host and no user information, query or
    /// fragment. It is compared with a token's `aud` verbatim, and
    /// published verbatim as the metadata's `resource`, so write it the way
    /// clients name it, without a trailing slash.
    pub fn new(resource: impl Into<String>) -> Self {
        Self {
            resource: resource.into(),
            scope: None,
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

    /// The resource's canonical URI, as given.
    pub fn resource(&self) -> &str {
        &self.resource
    }

    /// The scope a token must grant, if one is required.
    pub fn scope(&self) -> Option<&str> {
        self.scope.as_deref()
    }
}

/// A resource server in bearer mode: the layer that authenticates its
/// requests, and the metadata that tells a client where to get a token.
/// Built by [`Janiform::resource_server`](crate::Janiform::resource_server).
#[derive(Clone)]
pub struct ResourceServer {
    pub(crate) layer: PrincipalLayer,
    pub(crate) metadata: axum::Router,
    pub(crate) metadata_url: String,
}

impl ResourceServer {
    /// The principal layer for this resource, in bearer mode (ADR-0010).
    /// It never rejects. Inside it, [`require_principal`](crate::require_principal)
    /// and the [`Principal`](crate::Principal) extractor answer a request
    /// it did not authenticate with this resource's challenge (ADR-0011).
    pub fn layer(&self) -> PrincipalLayer {
        self.layer.clone()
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

/// A checked resource: its metadata URL, and the path of that URL.
pub(crate) struct Checked {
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
    let url = Url::parse(resource).map_err(|e| invalid(&e.to_string()))?;
    if url.fragment().is_some() {
        return Err(invalid("a resource URI has no fragment"));
    }
    if url.query().is_some() {
        return Err(invalid("a resource URI has no query"));
    }
    if !matches!(url.scheme(), "https" | "http") || url.host().is_none() {
        return Err(invalid(
            "a resource URI is an http or https URL with a host",
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(invalid("a resource URI has no user information"));
    }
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
    Ok(Checked {
        metadata_url,
        metadata_path,
    })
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
/// configured issuer as its one authorization server, the header as the
/// one way to send a token, and the required scope, if any.
pub(crate) fn metadata_document(resource: &str, issuer: &str, scope: Option<&str>) -> Vec<u8> {
    let mut doc = serde_json::json!({
        "resource": resource,
        "authorization_servers": [issuer],
        "bearer_methods_supported": ["header"],
    });
    if let Some(scope) = scope {
        doc["scopes_supported"] = serde_json::json!([scope]);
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
        };
        Self {
            missing: make(StatusCode::UNAUTHORIZED, None),
            invalid: make(StatusCode::UNAUTHORIZED, Some("invalid_token")),
            insufficient: make(StatusCode::FORBIDDEN, Some("insufficient_scope")),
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
/// 9728, section 5.1). No value can hold `"` or `\`: a serialized URL has
/// neither, a scope is checked by [`check_scope`], and the error codes are
/// janiform's own.
fn www_authenticate(metadata_url: &str, scope: Option<&str>, error: Option<&str>) -> String {
    let mut value = format!("Bearer resource_metadata=\"{metadata_url}\"");
    if let Some(scope) = scope {
        value.push_str(&format!(", scope=\"{scope}\""));
    }
    if let Some(error) = error {
        value.push_str(&format!(", error=\"{error}\""));
    }
    value
}

/// Why a bearer-mode request carries no principal, put on the request by
/// the principal layer for the refusal to answer with. Only the layer
/// inserts it, and it removes any it did not insert.
#[derive(Clone, Debug)]
pub(crate) struct Challenge {
    pub(crate) status: StatusCode,
    pub(crate) value: HeaderValue,
}

/// The answer to a request that carries no [`Principal`](crate::Principal):
/// the rejection of both the extractor and
/// [`require_principal`](crate::require_principal), so the two cannot
/// drift (ADR-0009).
///
/// From the cookie layer it is a bare 401. From a bearer layer it carries
/// the resource's `WWW-Authenticate` challenge: 401 when there was no
/// token or it was refused, 403 with `error="insufficient_scope"` when a
/// valid token lacks the required scope (ADR-0011). It never has a body.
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
                challenge: Some(c.value.clone()),
            },
            None => Self {
                status: StatusCode::UNAUTHORIZED,
                challenge: None,
            },
        }
    }

    /// The status the rejection answers with: 401, or 403 for a token
    /// that lacks the required scope.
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
    use super::{check_resource, check_scope, www_authenticate, Challenges};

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
