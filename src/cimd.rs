//! Client registration by Client ID Metadata Documents (CIMD, #25
//! increment 4; ADR-0016, D55 to D71): a `client_id` that is an `https`
//! URL names a document the client publishes there, which janiform fetches
//! under bounds and validates before `/authorize` trusts it.
//!
//! "The draft" below is draft-ietf-oauth-client-id-metadata-document-03.
//!
//! - [`id`]: the `client_id` syntax check (D64).
//! - [`address`]: the addresses a fetch may reach (D59).
//! - [`transport`]: the fetch itself, its bounds and its seam (D60, D70).
//! - [`document`]: what a document must hold (D65, D66).
//! - [`cache`]: the resolver over the transport: the cache, the attempt
//!   interval, shared and capped fetches (D60, D61).
//!
//! Stubs only: the invariants (32 to 43, `docs/authorization-server.md`)
//! and their red tests come first (ADR-0003).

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

use std::time::Duration;

/// The most characters of a `client_id` a log line carries (D69).
const LOGGED_ID_CHARS: usize = 128;

/// `id` as a log line carries it (invariant 42, D69): at most
/// [`LOGGED_ID_CHARS`] characters, the rest marked cut, every character
/// outside printable ASCII escaped.
pub(crate) fn loggable(id: &str) -> String {
    let mut out: String = id
        .chars()
        .take(LOGGED_ID_CHARS)
        .flat_map(char::escape_default)
        .collect();
    if id.chars().nth(LOGGED_ID_CHARS).is_some() {
        out.push_str("...");
    }
    out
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
    pub(crate) scopes: Vec<String>,
    pub(crate) resources: Vec<String>,
    pub(crate) max_document_bytes: usize,
}

impl ClientMetadataDocuments {
    /// A policy with an empty ceiling: no scope and no resource, so every
    /// request is refused until the host names some.
    pub fn new() -> Self {
        Self {
            scopes: Vec::new(),
            resources: Vec::new(),
            max_document_bytes: DEFAULT_MAX_DOCUMENT_BYTES,
        }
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
    /// [`DEFAULT_MAX_DOCUMENT_BYTES`]); a document that reaches it before
    /// it ends is refused.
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
