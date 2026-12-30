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
    /// A host given as an IP literal in D59's refused table, refused
    /// here so it is never stamped or fetched.
    Address,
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
            Self::Address => "client_id_address",
            Self::OwnIssuer => "client_id_own_issuer",
            Self::IssuerOrigin => "client_id_issuer_origin",
            Self::Upstream => "client_id_upstream",
        }
    }
}

/// The URL to fetch for `id`, or why there is none.
pub(crate) fn check(id: &str, cx: &IdContext<'_>) -> Result<Url, IdRefusal> {
    // First, so an id of any size costs no parse.
    if id.len() > super::MAX_CLIENT_ID_BYTES {
        return Err(IdRefusal::TooLong);
    }
    let url = Url::parse(id).map_err(|_| IdRefusal::NotUrl)?;
    if url.scheme() != "https" {
        return Err(IdRefusal::NotHttps);
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(IdRefusal::Userinfo);
    }
    if url.fragment().is_some() {
        return Err(IdRefusal::Fragment);
    }
    if url.query().is_some() {
        return Err(IdRefusal::Query);
    }
    // The path as written, not as parsed: the parser removes dot segments,
    // so `/..` would read as `/`.
    let path = written_path(id).unwrap_or_else(|| url.path());
    if path.is_empty() || path == "/" {
        return Err(IdRefusal::NoPath);
    }
    if path.split('/').any(dot_segment) {
        return Err(IdRefusal::DotSegment);
    }
    if url.as_str() != id {
        return Err(IdRefusal::NotAsParsed);
    }
    // D59 for an IP literal, before anything is recorded or fetched: such
    // an id costs no DNS, so the fetch's own check would refuse it only
    // after the resolver had stamped it (the transport keeps that check).
    if super::address::literal(&url).is_some_and(super::address::refused) {
        return Err(IdRefusal::Address);
    }
    if id == cx.issuer {
        return Err(IdRefusal::OwnIssuer);
    }
    if Url::parse(cx.issuer).is_ok_and(|issuer| same_place(&issuer, &url)) {
        return Err(IdRefusal::IssuerOrigin);
    }
    if id == cx.upstream {
        return Err(IdRefusal::Upstream);
    }
    Ok(url)
}

/// Whether two `https` URLs name one host and port. A name's trailing dot
/// is left out: DNS resolves `app.test.` and `app.test` alike, though the
/// URL standard gives them two origins.
fn same_place(a: &Url, b: &Url) -> bool {
    let host = |u: &Url| {
        u.host_str()
            .map(|h| h.strip_suffix('.').unwrap_or(h).to_string())
    };
    host(a) == host(b) && a.port_or_known_default() == b.port_or_known_default()
}

/// The path of `id` as written: from the first `/` after `scheme://` to
/// the end (a query and a fragment are refused before this is read).
/// `None` when `id` has no `://`, which the parser may still read as a
/// URL; it then differs from its parse, and is refused for that.
fn written_path(id: &str) -> Option<&str> {
    let (_, rest) = id.split_once("://")?;
    Some(rest.find('/').map_or("", |i| &rest[i..]))
}

/// Whether a path segment is `.` or `..`, percent-encoded or not, in any
/// case (the URL standard's single- and double-dot segments).
fn dot_segment(seg: &str) -> bool {
    let seg = seg.to_ascii_lowercase();
    matches!(
        seg.as_str(),
        "." | "%2e" | ".." | ".%2e" | "%2e." | "%2e%2e"
    )
}

/// Invariants 32, 41 and 42, the id half: one case per rule of the
/// draft's section 3 and of D64, each beside a valid control, so a
/// table that refused everything would fail too.
#[cfg(test)]
mod tests {
    use super::{check, IdContext, IdRefusal};

    const CX: IdContext<'static> = IdContext {
        issuer: "https://app.test/oauth",
        upstream: "https://idp.test/realms/staff",
    };

    #[test]
    fn client_id_syntax() {
        use IdRefusal::*;
        let long_ok = format!("https://client.example/{}", "a".repeat(2048 - 23));
        let long_bad = format!("{long_ok}a");
        assert_eq!(long_ok.len(), 2048);
        let cases: &[(&str, Option<IdRefusal>)] = &[
            // Controls.
            ("https://client.example/app", None),
            ("https://client.example/app/metadata.json", None),
            ("https://client.example:8443/app", None), // a port MAY be present
            ("https://sub.client.example/a/b/c", None),
            ("https://client.example/app/", None),
            ("https://app.test.example/app", None), // not the issuer's origin
            ("https://idp.test/realms/other", None), // the upstream's origin, not its issuer
            (&long_ok, None),
            // The draft, section 3.
            ("http://client.example/app", Some(NotHttps)),
            ("ftp://client.example/app", Some(NotHttps)),
            ("spiffe://client.example/app", Some(NotHttps)),
            ("https://user@client.example/app", Some(Userinfo)),
            ("https://user:pw@client.example/app", Some(Userinfo)),
            ("https://:pw@client.example/app", Some(Userinfo)), // a password alone
            ("https://client.example/app#frag", Some(Fragment)),
            ("https://client.example/app#", Some(Fragment)),
            ("https://client.example", Some(NoPath)),
            ("https://client.example/", Some(NoPath)),
            ("https://client.example/a/../b", Some(DotSegment)),
            ("https://client.example/a/./b", Some(DotSegment)),
            ("https://client.example/a/%2e%2e/b", Some(DotSegment)),
            ("https://client.example/a/%2E/b", Some(DotSegment)),
            ("https://client.example/..", Some(DotSegment)),
            // D64: a query (the draft: SHOULD NOT).
            ("https://client.example/app?x=1", Some(Query)),
            ("https://client.example/app?", Some(Query)),
            // D64: never normalized, so an id that is not its own parse.
            ("https://Client.Example/app", Some(NotAsParsed)),
            ("HTTPS://client.example/app", Some(NotAsParsed)),
            ("https://client.example:443/app", Some(NotAsParsed)),
            ("https://client.example/app ", Some(NotAsParsed)),
            ("https://client.example/a b", Some(NotAsParsed)),
            // D59: an IP literal in the refused table, beside global ones.
            ("https://8.8.8.8/app", None),
            ("https://[2606:4700::1]/app", None),
            ("https://10.0.0.1/app", Some(Address)),
            ("https://127.0.0.1/app", Some(Address)),
            ("https://169.254.169.254/latest", Some(Address)),
            ("https://[::1]/app", Some(Address)),
            ("https://[fc00::1]/app", Some(Address)),
            // An IPv4 address inside IPv6: mapped loopback, NAT64 private.
            ("https://[::ffff:7f00:1]/app", Some(Address)),
            ("https://[64:ff9b::a00:1]/app", Some(Address)),
            // D64: the length cap, checked first.
            (&long_bad, Some(TooLong)),
            // Not a URL at all.
            ("client.example/app", Some(NotUrl)),
            ("", Some(NotUrl)),
            // The draft, section 10.1, and D64.
            ("https://app.test/oauth", Some(OwnIssuer)),
            ("https://app.test/somewhere", Some(IssuerOrigin)),
            ("https://app.test/oauth/client", Some(IssuerOrigin)),
            // The same host in DNS, written as a rooted name. Another
            // port is another origin, with the dot or without.
            ("https://app.test./somewhere", Some(IssuerOrigin)),
            ("https://app.test.:8443/somewhere", None),
            ("https://client.example./app", None),
            ("https://idp.test/realms/staff", Some(Upstream)),
        ];
        for (id, want) in cases {
            let got = check(id, &CX).err();
            assert_eq!(got, *want, "{id:?}");
        }
        // An accepted id is fetched as written.
        assert_eq!(
            check("https://client.example/app", &CX).unwrap().as_str(),
            "https://client.example/app"
        );
    }

    #[test]
    fn the_length_cap_is_checked_before_parsing() {
        // Over the cap and not a URL: the length is what refuses it, so a
        // huge id costs no parse.
        let junk = "x".repeat(super::super::MAX_CLIENT_ID_BYTES + 1);
        assert_eq!(check(&junk, &CX), Err(IdRefusal::TooLong));
    }
}
