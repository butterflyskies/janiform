//! What a metadata document must hold (invariant 34; D65, D66; the
//! draft, sections 4, 4.1, 5 and 6). The fetch has already checked the
//! status and the content type; this reads the body.

/// A document janiform accepted: the facts the flow uses, and nothing
/// else from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Document {
    /// Equal to the requested `client_id`, as a string.
    pub(crate) client_id: String,
    /// The client's own name for itself, untrusted (D67).
    pub(crate) client_name: String,
    /// The redirect URIs, each valid under D65.
    pub(crate) redirect_uris: Vec<String>,
}

/// Why a document is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DocRefusal {
    /// Not JSON.
    NotJson,
    /// JSON, but not an object.
    NotObject,
    /// A member given twice (as in ADR-0010).
    DuplicateMember,
    /// `client_id` missing, not a string, or not the requested id.
    ClientId,
    /// `redirect_uris` missing, empty, too many, or one not valid (D65).
    RedirectUris,
    /// `client_name` missing, not a string, or empty.
    ClientName,
    /// `client_secret` or `client_secret_expires_at` present.
    ClientSecret,
    /// A key in `jwks` with a private member.
    PrivateKey,
    /// Both `jwks` and `jwks_uri`.
    JwksAndJwksUri,
    /// A shared-secret authentication method declared.
    SharedSecretMethod,
    /// The declared methods do not include `none`.
    AuthMethod,
    /// No grant type left after filtering to `authorization_code`.
    GrantTypes,
    /// No response type left after filtering to `code`.
    ResponseTypes,
}

impl DocRefusal {
    /// The refusal's stable tag, for `tracing`.
    pub(crate) fn tag(self) -> &'static str {
        match self {
            Self::NotJson => "document_not_json",
            Self::NotObject => "document_not_object",
            Self::DuplicateMember => "document_duplicate_member",
            Self::ClientId => "document_client_id",
            Self::RedirectUris => "document_redirect_uris",
            Self::ClientName => "document_client_name",
            Self::ClientSecret => "document_client_secret",
            Self::PrivateKey => "document_private_key",
            Self::JwksAndJwksUri => "document_jwks_and_jwks_uri",
            Self::SharedSecretMethod => "document_shared_secret_method",
            Self::AuthMethod => "document_auth_method",
            Self::GrantTypes => "document_grant_types",
            Self::ResponseTypes => "document_response_types",
        }
    }
}

/// The document `body` fetched for `id`, if janiform accepts it.
pub(crate) fn validate(id: &str, body: &[u8]) -> Result<Document, DocRefusal> {
    let _ = (id, body);
    todo!("#25 increment 4: document validation (invariant 34)")
}
