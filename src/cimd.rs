//! Client registration by Client ID Metadata Documents (CIMD, #25
//! increment 4; ADR-0016, D55 to D72): a `client_id` that is an `https`
//! URL names a document the client publishes there, which janiform fetches
//! under bounds and validates before `/authorize` trusts it.
//!
//! "The draft" below is draft-ietf-oauth-client-id-metadata-document-03.
//!
//! - [`id`]: the `client_id` syntax check (D64).
//! - [`address`]: the addresses a fetch may reach (D59).
//! - [`transport`]: the fetch itself, its bounds and its seam (D60, D70).
//! - [`document`]: what a document must hold (D65, D66).
//! - [`cache`]: the resolver over the transport: the cache and its
//!   revalidation, the attempt interval, the per-client fetch cap, shared
//!   and capped fetches (D60, D61, D72).
//!
//! [`Cimd`] is one instance's share: `/authorize` resolves an id through
//! it, and `/token` only checks an id's syntax with it, never fetching
//! (D63). The invariants are 32 to 43 of `docs/authorization-server.md`.

pub(crate) mod address;
pub(crate) mod cache;
pub(crate) mod document;
pub(crate) mod id;
pub(crate) mod transport;

#[cfg(test)]
mod cache_model;
#[cfg(test)]
pub(crate) mod fake;
#[cfg(test)]
mod flow;

use std::sync::Arc;
use std::time::Duration;

use crate::clients::Registered;
use crate::clock::Clock;
use crate::issuer::AuthorizationServer;

/// The most characters of a `client_id` a log line carries (D69).
const LOGGED_ID_CHARS: usize = 128;

/// `id` as a log line carries it (invariant 42, D69): at most
/// [`LOGGED_ID_CHARS`] characters, the rest marked cut, every character
/// outside printable ASCII escaped.
///
/// Borrowed, with no allocation, when `id` is already so: at most
/// [`LOGGED_ID_CHARS`] bytes of printable ASCII, none of them a quote or a
/// backslash, which `escape_default` would escape.
pub(crate) fn loggable(id: &str) -> std::borrow::Cow<'_, str> {
    let plain = |c: char| matches!(c, ' '..='~') && !matches!(c, '"' | '\'' | '\\');
    if id.len() <= LOGGED_ID_CHARS && id.chars().all(plain) {
        return std::borrow::Cow::Borrowed(id);
    }
    let mut out: String = id
        .chars()
        .take(LOGGED_ID_CHARS)
        .flat_map(char::escape_default)
        .collect();
    if id.chars().nth(LOGGED_ID_CHARS).is_some() {
        out.push_str("...");
    }
    std::borrow::Cow::Owned(out)
}

/// The most bytes of a document janiform reads by default, the draft's
/// recommended maximum (section 10.11; D60).
pub const DEFAULT_MAX_DOCUMENT_BYTES: usize = 5_120;

/// The longest `client_id` janiform accepts, in bytes (D64): it keys the
/// store, the consent records and the audit records.
pub(crate) const MAX_CLIENT_ID_BYTES: usize = 2_048;

/// A fetch's connect timeout (D60).
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// A fetch's total time, its body included (D60).
pub(crate) const TOTAL_TIMEOUT: Duration = Duration::from_secs(5);

/// The most fetches one instance runs at once (D60).
pub(crate) const MAX_IN_FLIGHT: usize = 16;

/// At most one attempt per `client_id` in this long, on the host clock
/// (D60).
pub(crate) const ATTEMPT_INTERVAL: Duration = Duration::from_secs(10);

/// The most attempts one instance remembers for the attempt interval and
/// the fetch cap (D60, D72): past it the oldest is forgotten, so the
/// memory and the work per request stay bounded whatever ids arrive.
pub(crate) const ATTEMPT_CAPACITY: usize = 1_000;

/// The most fetches of one `client_id`'s document per attempt interval,
/// revalidations included, whatever its headers ask (D72; the draft,
/// section 6.2). Fifty in 10 s is five a second: more than a handful of
/// people signing in to one client at once, whose requests also share a
/// fetch in flight, and a flood of `/authorize` for one id reaches its
/// host at most that often. Past it, `Throttled`.
pub(crate) const FETCH_CAP: usize = 50;

/// A document's cache lifetime when its response names none (D61).
pub(crate) const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(300);

/// The shortest cache lifetime (D61).
pub(crate) const CACHE_FLOOR: Duration = Duration::from_secs(60);

/// The longest cache lifetime (D61).
pub(crate) const CACHE_CEILING: Duration = Duration::from_secs(3_600);

/// The most documents one instance caches (D61).
pub(crate) const CACHE_CAPACITY: usize = 1_000;

/// The most redirect URIs a document may list, and the longest each may
/// be, in bytes (D65).
pub(crate) const MAX_REDIRECT_URIS: usize = 16;
pub(crate) const MAX_REDIRECT_URI_BYTES: usize = 2_048;

/// The host's policy for clients registered by metadata document (D55,
/// D58; name provisional). CIMD is off unless the host gives one to
/// [`Janiform::with_client_metadata_documents`](crate::Janiform::with_client_metadata_documents).
///
/// The ceiling has no default: a CIMD client may have exactly the scopes
/// and resources named here, whatever its document says (invariant 39).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientMetadataDocuments {
    pub(crate) tls_policy: crate::TlsPolicy,
    pub(crate) scopes: Vec<String>,
    pub(crate) resources: Vec<String>,
    pub(crate) max_document_bytes: usize,
}

impl ClientMetadataDocuments {
    /// A policy with an empty ceiling: no scope and no resource, so every
    /// request is refused until the host names some.
    pub fn new() -> Self {
        Self {
            tls_policy: crate::TlsPolicy::default(),
            scopes: Vec::new(),
            resources: Vec::new(),
            max_document_bytes: DEFAULT_MAX_DOCUMENT_BYTES,
        }
    }

    /// Selects the TLS policy for metadata-document fetches. This is
    /// independent of [`crate::ProviderConfig::tls_policy`].
    pub fn with_tls_policy(mut self, policy: crate::TlsPolicy) -> Self {
        self.tls_policy = policy;
        self
    }

    /// Requires TLS 1.3 hybrid key exchange from metadata-document hosts.
    /// Classical-only hosts cannot register through CIMD under this policy.
    pub fn require_hybrid(self) -> Self {
        self.with_tls_policy(crate::TlsPolicy::RequireHybrid)
    }

    /// The scopes any CIMD client may be granted. Each must be declared.
    pub fn scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// The resources any CIMD client may be issued tokens for. Each must
    /// be one the authorization server is configured with.
    pub fn resources<I, S>(mut self, resources: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.resources = resources.into_iter().map(Into::into).collect();
        self
    }

    /// The most bytes of a document janiform reads (default
    /// [`DEFAULT_MAX_DOCUMENT_BYTES`]); a document of exactly this many
    /// bytes is read, and a longer one is refused, unread when its
    /// `Content-Length` says so. Not zero: the builder refuses it with
    /// [`crate::ConfigError::ZeroSizeCap`].
    pub fn max_document_bytes(mut self, bytes: usize) -> Self {
        self.max_document_bytes = bytes;
        self
    }
}

impl Default for ClientMetadataDocuments {
    fn default() -> Self {
        Self::new()
    }
}

/// How a handle turns CIMD on: the host's policy and the transport its
/// fetches go through, kept until [`crate::Janiform::compose`] builds an
/// instance's [`Cimd`] from them.
#[derive(Clone)]
pub(crate) struct Setup {
    pub(crate) policy: ClientMetadataDocuments,
    pub(crate) transport: Arc<dyn transport::Transport>,
}

impl Setup {
    /// The real transport under `policy`'s size cap and D60's timeouts.
    pub(crate) fn new(policy: ClientMetadataDocuments) -> Self {
        Self::build(policy, transport::HttpTransport::new)
    }

    /// Exercise the same policy handoff on a loopback peer (D70).
    #[cfg(test)]
    pub(crate) fn allowing_loopback(
        policy: ClientMetadataDocuments,
        resolver: Arc<dyn transport::Resolve>,
    ) -> Self {
        Self::build(policy, |bounds, tls| {
            transport::HttpTransport::allowing_loopback_with_policy(bounds, resolver, tls)
        })
    }

    fn build(
        policy: ClientMetadataDocuments,
        make: impl FnOnce(transport::Bounds, crate::TlsPolicy) -> transport::HttpTransport,
    ) -> Self {
        let bounds = transport::Bounds {
            max_bytes: policy.max_document_bytes,
            connect: CONNECT_TIMEOUT,
            total: TOTAL_TIMEOUT,
        };
        let transport = Arc::new(make(bounds, policy.tls_policy));
        Self { policy, transport }
    }
}

/// What one instance holds for CIMD: its resolver, with its own cache and
/// bounds, and the host's ceiling.
pub(crate) struct Cimd {
    pub(crate) resolver: cache::Resolver,
    ceiling: ClientMetadataDocuments,
}

impl Cimd {
    pub(crate) fn new(setup: &Setup, clock: Arc<dyn Clock>) -> Self {
        Self {
            resolver: cache::Resolver::new(
                setup.transport.clone(),
                clock,
                cache::Settings::default(),
            ),
            ceiling: setup.policy.clone(),
        }
    }

    /// The host's ceiling of scopes and resources for every CIMD client:
    /// all `/token` knows of what such a client may have, since it fetches
    /// no document (D63, D76).
    pub(crate) fn ceiling(&self) -> &ClientMetadataDocuments {
        &self.ceiling
    }

    /// What a `client_id` is checked against for `server` (D64).
    pub(crate) fn context(server: &AuthorizationServer) -> id::IdContext<'_> {
        id::IdContext {
            issuer: server.config.issuer(),
            upstream: &server.upstream,
        }
    }

    /// The client `document` describes, as `/authorize` and the consent
    /// routes read a client: public, its document's redirect URIs, and the
    /// host's ceiling of scopes and resources, never anything the document
    /// claims for itself (invariant 39).
    pub(crate) fn client(&self, document: &document::Document) -> Registered {
        Registered {
            keys: Vec::new(),
            jwt_svid: None,
            scopes: self.ceiling.scopes.clone(),
            resources: self.ceiling.resources.clone(),
            client_credentials: false,
            redirect_uris: document.redirect_uris.clone(),
            public: true,
            // D74: from the document's `grant_types`.
            refresh_token: document.refresh_token,
        }
    }
}

/// The client name a consent page shows (D67): controls (Cc), every
/// format and default-ignorable character, the bidirectional formatting
/// ones among them, and the line and paragraph separators removed, white
/// space trimmed from both ends, then cut to [`MAX_SHOWN_NAME_CHARS`]
/// characters. It is still the client's
/// own claim, and still escaped wherever it is placed.
pub(crate) fn shown_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|c| !c.is_control() && !invisible(*c))
        .collect();
    // White space at either end shows nothing. The start is trimmed before
    // the cut, so it does not count toward it; the end after, which takes
    // both the name's own end and a cut that ends on a space.
    let cut: String = cleaned
        .trim_start()
        .chars()
        .take(MAX_SHOWN_NAME_CHARS)
        .collect();
    cut.trim_end().to_string()
}

/// Whether a shown name would read as no name (D67): nothing in it but
/// white space, the Braille pattern blank U+2800, which draws no dot, and
/// marks (General_Category M), which only combine with a base the name
/// lacks. The document check refuses such a name; nothing is removed for
/// it, so a mark on a letter is shown as written.
pub(crate) fn blank(shown: &str) -> bool {
    use icu_properties::props::{GeneralCategory, GeneralCategoryGroup};
    let category = icu_properties::CodePointMapData::<GeneralCategory>::new();
    shown.chars().all(|c| {
        c.is_whitespace() || c == '\u{2800}' || GeneralCategoryGroup::Mark.contains(category.get(c))
    })
}

/// The characters a name may hold that show nothing, or change how what
/// is around them looks, without being controls: General_Category Cf
/// (UnicodeData.txt) and Default_Ignorable_Code_Point
/// (DerivedCoreProperties.txt), Unicode 16.0.0, the two merged into
/// ranges (read from the tables `ucd-generate` 0.3.1 made from UCD 16.0.0
/// for regex-syntax 0.8.11: `FORMAT` and `DEFAULT_IGNORABLE_CODE_POINT`).
/// Among them: every bidirectional formatting character of Unicode
/// Standard Annex #9, table 1 (the marks U+061C, U+200E and U+200F, the
/// embeddings and overrides U+202A to U+202E, the isolates U+2066 to
/// U+2069), the soft hyphen, the zero-width characters, the Arabic
/// number marks, the Mongolian vowel separator and variation selectors,
/// the invisible operators, the Hangul fillers, the interlinear
/// annotation marks, the variation selectors and the tag block. Beside
/// them, the line and paragraph separators (Zl, Zp), which break a name's
/// line. A character assigned after 16.0.0 is kept until this is
/// updated.
fn invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF0}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E0FFF}'
    ) || matches!(c, '\u{2028}' | '\u{2029}')
}

/// The most characters of a client's name a consent page shows (D67).
const MAX_SHOWN_NAME_CHARS: usize = 64;

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use openidconnect::url::Url;

    use super::transport::{Bounds, FetchError};
    use super::{
        invisible, loggable, shown_name, ClientMetadataDocuments, Setup, DEFAULT_MAX_DOCUMENT_BYTES,
    };

    /// D67: every bidirectional formatting character of UAX #9, table 1,
    /// each at both ends of its range, is removed from a shown name; the
    /// characters just outside each range are kept.
    #[test]
    fn every_bidi_formatting_character_is_removed_from_a_shown_name() {
        for c in [
            '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}',
            '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
        ] {
            assert_eq!(shown_name(&format!("a{c}b")), "ab", "U+{:04X}", c as u32);
        }
        // U+2065 and U+206A, beside the isolates, are default-ignorable
        // and go too; the kept neighbours are in the test below.
        for c in ['\u{061B}', '\u{061D}', '\u{202F}'] {
            let name = format!("a{c}b");
            assert_eq!(shown_name(&name), name, "U+{:04X}", c as u32);
        }
    }

    /// D67: the strip table is exactly Cf, Default_Ignorable_Code_Point,
    /// Zl and Zp, over every code point, against `regex`'s own Unicode
    /// tables (regex-syntax 0.8.11, Unicode 16.0.0), written apart from
    /// the hand-merged ranges. It fails when either moves: a range's inside
    /// dropped, or a Unicode update the table has not followed.
    #[test]
    fn the_strip_table_is_cf_default_ignorable_and_the_separators() {
        let class =
            regex::Regex::new(r"^[\p{Cf}\p{Default_Ignorable_Code_Point}\p{Zl}\p{Zp}]$").unwrap();
        let mut buf = [0u8; 4];
        let mut stripped = 0;
        for c in (0..=u32::from(char::MAX)).filter_map(char::from_u32) {
            let want = class.is_match(c.encode_utf8(&mut buf));
            assert_eq!(invisible(c), want, "U+{:04X}", u32::from(c));
            stripped += usize::from(want);
        }
        // 4,206 of Cf and Default_Ignorable, and the two separators.
        assert_eq!(stripped, 4_208);
    }

    /// D67: every format (Cf) and default-ignorable character goes, each
    /// range at both ends; the assigned character just outside each range
    /// stays, so the class is no wider than Unicode's.
    #[test]
    fn every_format_and_default_ignorable_character_is_removed_from_a_shown_name() {
        for c in [
            '\u{00AD}',
            '\u{034F}',
            '\u{0600}',
            '\u{0605}',
            '\u{06DD}',
            '\u{070F}',
            '\u{0890}',
            '\u{0891}',
            '\u{08E2}',
            '\u{115F}',
            '\u{1160}',
            '\u{17B4}',
            '\u{17B5}',
            '\u{180B}',
            '\u{180E}',
            '\u{180F}',
            '\u{200B}',
            '\u{200F}',
            '\u{2028}',
            '\u{2029}',
            '\u{2060}',
            '\u{2061}',
            '\u{2064}',
            '\u{2065}',
            '\u{206A}',
            '\u{206F}',
            '\u{3164}',
            '\u{FE00}',
            '\u{FE0F}',
            '\u{FEFF}',
            '\u{FFA0}',
            '\u{FFF0}',
            '\u{FFF9}',
            '\u{FFFB}',
            '\u{110BD}',
            '\u{110CD}',
            '\u{13430}',
            '\u{1343F}',
            '\u{1BCA0}',
            '\u{1BCA3}',
            '\u{1D173}',
            '\u{1D17A}',
            '\u{E0000}',
            '\u{E0001}',
            '\u{E0041}',
            '\u{E007F}',
            '\u{E0FFF}',
        ] {
            assert_eq!(shown_name(&format!("a{c}b")), "ab", "U+{:04X}", c as u32);
        }
        for c in [
            '\u{00AC}',
            '\u{00AE}',
            '\u{034E}',
            '\u{0350}',
            '\u{0606}',
            '\u{061B}',
            '\u{061D}',
            '\u{06DC}',
            '\u{06DE}',
            '\u{0710}',
            '\u{08E1}',
            '\u{08E3}',
            '\u{115E}',
            '\u{1161}',
            '\u{17B3}',
            '\u{17B6}',
            '\u{180A}',
            '\u{1810}',
            '\u{200A}',
            '\u{2010}',
            '\u{2027}',
            '\u{202F}',
            '\u{205F}',
            '\u{2070}',
            '\u{3163}',
            '\u{3165}',
            '\u{FDFF}',
            '\u{FE10}',
            '\u{FF9F}',
            '\u{FFA1}',
            '\u{FFFC}',
            '\u{110BC}',
            '\u{110BE}',
            '\u{1342F}',
            '\u{13440}',
            '\u{1BC9F}',
            '\u{1D172}',
            '\u{1D17B}',
        ] {
            let name = format!("a{c}b");
            assert_eq!(shown_name(&name), name, "U+{:04X}", c as u32);
        }
        // The soft hyphen alone cleans to nothing, so such a document is
        // refused (P3-5), and inside a name it is dropped.
        assert_eq!(shown_name("\u{00AD}"), "");
        assert_eq!(shown_name("Ac\u{00AD}me"), "Acme");
    }

    /// D67: white space is trimmed from a shown name's ends, before the
    /// cut and after it; inside, it stays.
    #[test]
    fn a_shown_name_is_trimmed_at_its_ends() {
        assert_eq!(shown_name("  Notes App\u{3000}"), "Notes App");
        assert_eq!(shown_name("\u{200B} Notes \u{200B}"), "Notes");
        assert_eq!(shown_name(" "), "");
        assert_eq!(shown_name("\u{3000}"), "");
        // Leading space does not count toward the 64; a cut that ends on a
        // space drops it.
        let name = format!("   {}", "x".repeat(70));
        assert_eq!(shown_name(&name), "x".repeat(64));
        let name = format!("{} tail", "x".repeat(63));
        assert_eq!(shown_name(&name), "x".repeat(63));
    }

    /// Invariant 42 (D69): at most 128 characters, counted before escaping,
    /// the cut marked; everything outside printable ASCII escaped.
    #[test]
    fn a_logged_id_is_cut_at_128_characters_and_escaped() {
        let id = |n: usize| format!("https://c.example/{}", "a".repeat(n - 18));
        assert_eq!(id(128).len(), 128);
        assert_eq!(loggable("https://c.example/app"), "https://c.example/app");
        // Already loggable: borrowed, not copied; a quote alone is not.
        assert!(matches!(loggable(&id(128)), std::borrow::Cow::Borrowed(_)));
        // Borrowed exactly when nothing would change: each character class
        // at the edge of the fast path, alone, so no other character takes
        // the slow path for it.
        for (input, borrowed, logged) in [
            ("a", true, "a"),
            (" ~", true, " ~"),
            ("\u{0}", false, "\\u{0}"),
            ("\u{7}", false, "\\u{7}"),
            ("\u{1f}", false, "\\u{1f}"),
            ("\t", false, "\\t"),
            ("\n", false, "\\n"),
            ("\u{7f}", false, "\\u{7f}"),
            ("'", false, "\\'"),
            ("\"", false, "\\\""),
            ("\\", false, "\\\\"),
            ("\u{e9}", false, "\\u{e9}"),
        ] {
            let got = loggable(input);
            assert_eq!(got, logged, "{input:?}");
            assert_eq!(
                matches!(got, std::borrow::Cow::Borrowed(_)),
                borrowed,
                "{input:?}"
            );
        }
        assert_eq!(
            loggable("https://c.example/it's"),
            "https://c.example/it\\'s"
        );
        assert_eq!(
            loggable("https://c.example/a\"b"),
            "https://c.example/a\\\"b"
        );
        assert_eq!(
            loggable("https://c.example/a\\b"),
            "https://c.example/a\\\\b"
        );
        assert_eq!(
            loggable("https://c.example/caf\u{e9}"),
            "https://c.example/caf\\u{e9}"
        );
        assert_eq!(loggable(&id(128)), id(128), "at the cap: whole, unmarked");
        assert_eq!(loggable(&id(129)), format!("{}...", id(128)));
        assert_eq!(loggable(&id(300)), format!("{}...", id(128)));
        assert_eq!(loggable(&id(2048)).len(), 131);
        assert_eq!(
            loggable("https://c.example/\u{202E}x\n\"\\"),
            "https://c.example/\\u{202e}x\\n\\\"\\\\"
        );
        // Characters, not bytes, and cut before the escapes lengthen them.
        assert_eq!(
            loggable(&"é".repeat(200)),
            format!("{}...", "\\u{e9}".repeat(128))
        );
    }

    /// The product's transport as the public builder makes it
    /// (`Setup::new`, `HttpTransport::new`): the host's size cap and D60's
    /// timeouts read back, and plain `http`, a name on loopback and a
    /// loopback literal each refused with no connection made. The
    /// connector's own timeout and pool are shown in the transport's tests,
    /// through the same `client` function; they are not observable from
    /// here without a network.
    #[tokio::test]
    async fn setup_new_builds_the_bounded_https_only_transport() {
        let setup = Setup::new(ClientMetadataDocuments::new().max_document_bytes(777));
        assert_eq!(
            setup.transport.bounds(),
            Some(Bounds {
                max_bytes: 777,
                connect: Duration::from_secs(3),
                total: Duration::from_secs(5),
            })
        );
        assert_eq!(
            Setup::new(ClientMetadataDocuments::new())
                .transport
                .bounds()
                .map(|b| b.max_bytes),
            Some(DEFAULT_MAX_DOCUMENT_BYTES)
        );
        // A listener on loopback, to show that nothing connects to it.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        tokio::spawn(async move {
            while listener.accept().await.is_ok() {
                count.fetch_add(1, Ordering::SeqCst);
            }
        });
        for url in [
            // Refused before any lookup: not https.
            format!("http://localhost:{port}/app"),
            // Resolved by the system to loopback, refused at the resolver.
            format!("https://localhost:{port}/app"),
            // A literal, refused before the connector.
            format!("https://127.0.0.1:{port}/app"),
            format!("https://[::1]:{port}/app"),
        ] {
            let got = setup.transport.fetch(&Url::parse(&url).unwrap()).await;
            assert_eq!(got, Err(FetchError::Address), "{url}");
        }
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        assert_eq!(accepted.load(Ordering::SeqCst), 0, "nothing connected");
    }
}
