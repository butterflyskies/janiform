//! The `client_id` syntax check (D64; the draft, sections 3 and 10.1).
//! Janiform never normalizes an id: one that does not read back as its
//! own parse is refused, not rewritten.

use openidconnect::url::Url;

/// What an id is compared with: the authorization server's issuer and
/// the configured upstream issuer.
pub(crate) struct IdContext<'a> {
    pub(crate) issuer: &'a str,
    pub(crate) upstream: &'a str,
}

/// Why an id is not a Client Identifier URL janiform fetches. The checks
/// run in this order, and an id is refused with the first that fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdRefusal {
    /// Over [`super::MAX_CLIENT_ID_BYTES`].
    TooLong,
    /// Not an absolute URL.
    NotUrl,
    /// Not `https`.
    NotHttps,
    /// A userinfo component.
    Userinfo,
    /// A fragment, empty or not.
    Fragment,
    /// A query, empty or not (the draft: SHOULD NOT; D64: refused).
    Query,
    /// No path, or the path `/`.
    NoPath,
    /// A `.` or `..` segment, also percent-encoded, in any case.
    DotSegment,
    /// The id differs from its own parse, such as an uppercase host or
    /// `:443`.
    NotAsParsed,
    /// The issuer itself.
    OwnIssuer,
    /// On the issuer's origin.
    IssuerOrigin,
    /// The upstream issuer.
    Upstream,
}

impl IdRefusal {
    /// The refusal's stable tag, for `tracing`.
    pub(crate) fn tag(self) -> &'static str {
        match self {
            Self::TooLong => "client_id_too_long",
            Self::NotUrl => "client_id_not_url",
            Self::NotHttps => "client_id_not_https",
            Self::Userinfo => "client_id_userinfo",
            Self::Fragment => "client_id_fragment",
            Self::Query => "client_id_query",
            Self::NoPath => "client_id_no_path",
            Self::DotSegment => "client_id_dot_segment",
            Self::NotAsParsed => "client_id_not_as_parsed",
            Self::OwnIssuer => "client_id_own_issuer",
            Self::IssuerOrigin => "client_id_issuer_origin",
            Self::Upstream => "client_id_upstream",
        }
    }
}

/// The URL to fetch for `id`, or why there is none.
pub(crate) fn check(id: &str, cx: &IdContext<'_>) -> Result<Url, IdRefusal> {
    let _ = (id, cx.issuer, cx.upstream);
    todo!("#25 increment 4: the client_id syntax check (D64)")
}
