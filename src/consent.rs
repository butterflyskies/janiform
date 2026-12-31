//! The authorization endpoint and the consent step (#25 increment 3,
//! design page, "Authorization code with PKCE, upstream login and
//! consent"): `GET {issuer}/authorize`, `GET {issuer}/consent` and `POST
//! {issuer}/consent`, and the host's optional [`ConsentRenderer`] (D14).
//!
//! `GET {issuer}/authorize` checks, in order, and the first failure
//! answers:
//!
//! 1. `client_id` names a registered client, or, with client registration
//!    by metadata document on (#25 increment 4, D58), names none and is a
//!    URL whose document janiform fetches and accepts (D63 to D65, D71),
//!    and
//! 2. `redirect_uri` is one of its registered URIs, or its document's, as
//!    a string, except the port of a loopback IP literal (D16): both
//!    answered on janiform's error page (400, or 503 when a document's
//!    fetch fails for now or the instance is over its fetch bounds), never
//!    by a redirect (RFC 6749, section 4.1.2.1).
//!
//! From here a refusal redirects to that URI with `error`, the request's
//! `state` verbatim and `iss` (RFC 9207); for a client registered by
//! metadata document it is the error page, 400, instead (invariant 36,
//! #289):
//!
//! - no parameter given twice, but `resource` (RFC 6749, section 3.1;
//!   `invalid_request`);
//! 3. `response_type` is `code` (`unsupported_response_type`);
//! 4. `code_challenge` is 43 base64url characters and
//!    `code_challenge_method` is `S256` (`invalid_request`; ADR-0002: no
//!    `plain`, and no method is not `S256`);
//! 5. exactly one `resource`, configured (`invalid_target`, D7);
//! 6. every requested scope declared (`invalid_scope`, D10), or none, the
//!    declared default (D9);
//! 7. the resource and every requested scope allowed to the client, as at
//!    `/token` (D37; D43): `invalid_target`, `invalid_scope`; with no
//!    `scope`, the default's names the client is allowed.
//!
//! The request is then held as a pending authorization (D3) in the
//! handle's [`crate::PendingStore`] (ADR-0024), bound to the browser by
//! [`AUTHORIZE_COOKIE`], with the issuer of this composition and the
//! request's creation time on the host clock (D18b). It is keyed by that
//! issuer and its id together, so it stays with this composition: another
//! composition sharing the store finds nothing under the same id. At the
//! store's cap the answer is 503 on janiform's
//! error page with an `Authorize` record tagged `too_many_pending`, and a
//! failed write is 503 on the error page with one tagged `pending_store`,
//! each naming the client and no principal; neither sends anyone on (Q1,
//! Q3). With a live session (D18) that is
//! fresh enough (D18a) the browser goes to the consent route, or, when a
//! remembered consent covers the request (D13; never for a public client,
//! D50), gets a page that posts the consent answer for it (D42: a code
//! never comes from a `GET`). Otherwise
//! the upstream login starts, through the handle's one `Oidc`, straight to
//! the provider's authorization endpoint (D39).
//!
//! `POST {issuer}/consent` checks, in order: the `Origin`, when present,
//! is the issuer's (403, `cross_origin`); the form token equals the cookie
//! (`consent_forged`); the store takes the pending authorization, once
//! across every handle sharing it: none held under this composition's
//! key, one another composition created included, is `pending_unknown`,
//! one held past `LOGIN_TTL` on the store's clock is `pending_expired`, and a
//! failed take is 503, `pending_store`, the cookie kept (ADR-0024 Q2, Q3);
//! a live session of the principal it was started
//! under or shown to (`no_session`, `principal_mismatch`). Then `deny`
//! redirects with `access_denied` (D41), and `allow` checks freshness
//! (`auth_stale`), writes the `Authorize` record, and only then creates
//! the code. Refusals are 400 on janiform's error page.
//!
//! These routes read cookies, so they never answer CORS (D20): they are
//! registered as cookie routes in `token.rs`'s route table, which removes
//! every CORS header from their answers (D45).

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{RawQuery, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use openidconnect::url::{form_urlencoded, Url};

use crate::audit::{AuditMode, AuditOutcome, AuditPoint, AuditRecord, OnFail};
use crate::cimd::cache::ResolveError;
use crate::cimd::document::{DocRefusal, Document};
use crate::cimd::Cimd;
use crate::clients::Registered;
use crate::cookie::single_cookie;
use crate::grants::{CodePut, CodeRecord, TokenDigest};
use crate::layer::session_cookie;
use crate::oidc::{cookie, random_token, LOGIN_TTL};
use crate::pending::{
    AuthorizationRequest, ClientDocument, PendingAuthorization, PendingBind, PendingKey,
    PendingKind, PendingMark, PendingPrincipal, PendingPut, PendingRow, PendingTake,
};
use crate::principal::{ClientId, Principal};
use crate::session::SessionDigest;
use crate::token::Endpoint;

/// The cookie that binds a pending authorization to the browser that
/// started it: `__Host-` prefixed, with the attributes of ADR-0005, holding
/// the pending authorization's id, which is also the consent form's token.
pub const AUTHORIZE_COOKIE: &str = "__Host-janiform_authorize";

/// The memory store's default cap on live pending authorizations, counted
/// across every handle that shares the store (ADR-0024 Q1): at the cap
/// `/authorize` answers 503 and no live one is evicted early (design page;
/// as `MAX_PENDING_LOGINS`, ADR-0005).
pub const MAX_PENDING_AUTHORIZATIONS: usize = 10_000;

/// The longest `state` `/authorize` accepts, in bytes as decoded. A longer
/// one gets janiform's error page before anything is stored: it is not
/// kept in the pending store, nor echoed to the client, since a redirect
/// would carry it (design page, `/authorize`).
pub const MAX_STATE_BYTES: usize = 512;

/// An authorization code's lifetime (D6, D51): dead at its issue plus
/// this. Two minutes, so that the 60 s the clocks of instances may differ
/// (`MAX_CLOCK_SKEW`) leaves a code a minute at least on any instance.
const CODE_TTL: Duration = Duration::from_secs(120);

/// The consent page's policy when janiform renders it: nothing loads,
/// nothing frames it.
const DEFAULT_PAGE_CSP: &str = "default-src 'none'; base-uri 'none'; frame-ancestors 'none'";

/// The policy of a page a host's renderer wrote: only that it is never
/// framed, so the host's own styles and images still load.
const HOST_PAGE_CSP: &str = "frame-ancestors 'none'";

/// The one script of the page that answers a remembered consent (D42).
const SUBMIT_SCRIPT: &str = "document.forms[0].submit();";

/// One requested scope as the consent page shows it: its declared name and
/// description, and the scopes it implies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentScope {
    /// The scope's declared name.
    pub name: String,
    /// The declaration's description of it.
    pub description: String,
    /// The names it implies, directly or not.
    pub implies: Vec<String>,
}

/// How the client on a consent page was registered (ADR-0016, D68), and
/// what janiform knows of it beyond its id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientRegistration {
    /// Configured by the host.
    PreRegistered,
    /// Registered by the Client ID Metadata Document at its `client_id`
    /// (#25 increment 4).
    MetadataDocument {
        /// The name the document gives the client (D67), with controls,
        /// every format and default-ignorable character (Unicode 16.0.0)
        /// and the line and paragraph separators removed, white space
        /// trimmed from both ends, cut to 64 characters, and never blank. Untrusted all the same: the client wrote it, and
        /// anyone can publish a document, so a renderer must present it as
        /// the client's own claim, beside `id_host`, and HTML-escape it.
        name: String,
        /// The host of the `client_id` URL, which the page shows beside
        /// the name (D67; the draft, section 10.6).
        id_host: String,
    },
}

impl ClientRegistration {
    /// How the default page names the registration: `pre-registered` or
    /// `client metadata document`.
    pub fn label(&self) -> &'static str {
        match self {
            Self::PreRegistered => "pre-registered",
            Self::MetadataDocument { .. } => "client metadata document",
        }
    }
}

/// What a [`ConsentRenderer`] is given for one pending authorization
/// (D14): the client, the resource, the requested scopes and the form
/// fields janiform requires.
#[derive(Clone, PartialEq, Eq)]
pub struct ConsentView {
    /// The client's id.
    pub client_id: String,
    /// How the client was registered, with a metadata document's name and
    /// host (D68).
    pub registration: ClientRegistration,
    /// The host of the redirect URI the browser will be sent to. For a URI
    /// with no host, such as an app's private-use scheme (RFC 8252, section
    /// 7.1), the scheme and its colon: `com.example.app:`.
    pub redirect_host: String,
    /// Whether every redirect URI of the client is on a loopback host, for
    /// the page's localhost warning.
    pub loopback_only: bool,
    /// The one resource the request names.
    pub resource: String,
    /// The requested scopes, or the default's when the request named none.
    pub scopes: Vec<ConsentScope>,
    /// Where the form posts: `{issuer}/consent`.
    pub form_action: String,
    /// The form's hidden token, `token`: the pending authorization's id.
    pub form_token: String,
}

/// Lists everything but the form token, which binds the form to the
/// browser's cookie.
impl std::fmt::Debug for ConsentView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConsentView")
            .field("client_id", &self.client_id)
            .field("registration", &self.registration)
            .field("redirect_host", &self.redirect_host)
            .field("loopback_only", &self.loopback_only)
            .field("resource", &self.resource)
            .field("scopes", &self.scopes)
            .field("form_action", &self.form_action)
            .field("form_token", &"<redacted>")
            .finish()
    }
}

/// A host's consent page (D14). It returns the page's HTML; escaping every
/// value it places there is the renderer's job. Janiform sets the page's
/// headers (`Content-Security-Policy: frame-ancestors 'none'`,
/// `X-Frame-Options: DENY`, `Cache-Control: no-store`, `Referrer-Policy:
/// same-origin`) whoever renders it.
///
/// The form posts to [`ConsentView::form_action`] with the fields
/// `decision` (`allow` or `deny`) and `token` ([`ConsentView::form_token`]).
pub trait ConsentRenderer: Send + Sync + 'static {
    /// The consent page for `view`.
    fn render(&self, view: &ConsentView) -> String;
}

/// The key of the pending authorization whose id is `id`, held by the
/// composition whose issuer is `issuer` (ADR-0024 Q4, D3): the SHA-256 of
/// the issuer's length in bytes, `:`, the issuer, then the id, so one
/// issuer and id name one key. Another composition's consent page and
/// consent answer, handed the same id, name another key, and find
/// nothing: the row stays with the composition that created it, in a
/// store every composition shares.
fn key_of(issuer: &str, id: &str) -> PendingKey {
    PendingKey::of(
        PendingKind::Authorization,
        &format!("{}:{issuer}{id}", issuer.len()),
    )
}

/// Removes the pending authorization under `key` that `/authorize` will
/// not send anyone on with. A failed removal leaves it to die at
/// `LOGIN_TTL`, holding a slot until then: no browser holds its id
/// (ADR-0024 Q3).
async fn unwind(e: &Endpoint, key: PendingKey) {
    if e.pending.remove(key).await.is_err() {
        tracing::warn!(
            operation = "remove",
            "pending store failed removing a pending authorization; it dies at LOGIN_TTL"
        );
    }
}

/// Whether the redirect URI `given` is the registered `registered`: equal
/// as strings, or, for a registered loopback IP literal (`127.0.0.1` or
/// `[::1]`, over `http`), the same URI on any port (RFC 8252, section 7.3;
/// D16). `localhost` by name is matched exactly, port included.
fn redirect_matches(registered: &str, given: &str) -> bool {
    if registered == given {
        return true;
    }
    for host in ["http://127.0.0.1", "http://[::1]"] {
        let (Some(reg), Some(got)) = (registered.strip_prefix(host), given.strip_prefix(host))
        else {
            continue;
        };
        return strip_port(reg).is_some_and(|r| strip_port(got) == Some(r));
    }
    false
}

/// The rest of a URI after its host, less a `:port` of 1 to 5 digits up to
/// 65535; `None` when what follows the host is neither a port nor a path,
/// query or fragment.
fn strip_port(rest: &str) -> Option<&str> {
    let Some(after) = rest.strip_prefix(':') else {
        return (rest.is_empty() || rest.starts_with(['/', '?', '#'])).then_some(rest);
    };
    let digits = after.bytes().take_while(u8::is_ascii_digit).count();
    let port: u32 = after[..digits].parse().ok()?;
    let tail = &after[digits..];
    (digits <= 5 && port <= 65_535 && (tail.is_empty() || tail.starts_with(['/', '?', '#'])))
        .then_some(tail)
}

/// Whether `host` (as `Url::host_str` gives it) is a loopback host.
fn loopback(host: Option<&str>) -> bool {
    matches!(host, Some("127.0.0.1" | "[::1]" | "localhost"))
}

/// The query or form parameters: each name once, but `resource`, which
/// RFC 8707 lets repeat. A parameter sent with no value is omitted (RFC
/// 6749, section 3.2), and a name given twice is recorded in `twice`.
#[derive(Default)]
struct Params {
    one: HashMap<String, String>,
    resources: Vec<String>,
    twice: HashSet<String>,
}

impl Params {
    fn parse(input: &[u8]) -> Self {
        let mut p = Params::default();
        let mut seen = HashSet::new();
        for (name, value) in form_urlencoded::parse(input) {
            if name != "resource" && !seen.insert(name.to_string()) {
                p.twice.insert(name.to_string());
                p.one.remove(name.as_ref());
                continue;
            }
            if value.is_empty() {
                continue;
            }
            if name == "resource" {
                p.resources.push(value.into_owned());
            } else if !p.twice.contains(name.as_ref()) {
                p.one.insert(name.into_owned(), value.into_owned());
            }
        }
        p
    }

    /// The value of `name`, given once with a value.
    fn get(&self, name: &str) -> Option<&str> {
        self.one.get(name).map(String::as_str)
    }
}

/// A redirect to the client: `redirect` with `params` and `iss` added to
/// its query (RFC 9207), or janiform's error page when the result is not
/// a header value.
fn to_client(e: &Endpoint, redirect: &str, params: &[(&str, &str)]) -> Response {
    let mut q = form_urlencoded::Serializer::new(String::new());
    for (k, v) in params {
        q.append_pair(k, v);
    }
    q.append_pair("iss", e.server.config.issuer());
    let sep = if redirect.contains('?') { '&' } else { '?' };
    see_other(&format!("{redirect}{sep}{}", q.finish()), &[])
}

/// An error redirect: `error`, the request's `state` when it had one, and
/// `iss`.
fn error_redirect(e: &Endpoint, redirect: &str, state: Option<&str>, error: &str) -> Response {
    let mut params = vec![("error", error)];
    if let Some(s) = state {
        params.push(("state", s));
    }
    to_client(e, redirect, &params)
}

/// 303 to `location` with `cookies`; the error page when `location` is not
/// a header value.
fn see_other(location: &str, cookies: &[HeaderValue]) -> Response {
    let Ok(v) = HeaderValue::from_str(location) else {
        tracing::debug!("a redirect location is not a header value");
        return error_page(StatusCode::BAD_REQUEST);
    };
    let mut resp = StatusCode::SEE_OTHER.into_response();
    let h = resp.headers_mut();
    h.insert(header::LOCATION, v);
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    for c in cookies {
        h.append(header::SET_COOKIE, c.clone());
    }
    resp
}

/// A page of these routes with the headers of the consent page, whoever
/// wrote it: never framed or cached, and referred only to its own origin
/// (design invariant 18). `same-origin`, not `no-referrer`: under
/// `no-referrer` a browser posts the consent form with `Origin: null`,
/// which the consent answer refuses.
fn page(status: StatusCode, body: String, csp: &str) -> Response {
    let mut resp = (status, body).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_str(csp).expect("a policy written in this file is a header value"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    resp
}

/// Janiform's own error page: no detail, which goes to `tracing`.
fn error_page(status: StatusCode) -> Response {
    page(
        status,
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Request refused</title></head><body><p>This request could not be completed. Return to the application and try again.</p></body></html>".to_string(),
        DEFAULT_PAGE_CSP,
    )
}

/// HTML-escapes `s` for text and quoted attribute values.
fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c => out.push(c),
        }
    }
    out
}

/// Janiform's plain consent page (D14), every string escaped.
fn default_page(v: &ConsentView) -> String {
    let client = escape(&v.client_id);
    let mut scopes = String::new();
    for s in &v.scopes {
        scopes.push_str(&format!(
            "<li><code>{}</code>: {}",
            escape(&s.name),
            escape(&s.description)
        ));
        if !s.implies.is_empty() {
            let implied: Vec<String> = s.implies.iter().map(|n| escape(n)).collect();
            scopes.push_str(&format!(" (includes {})", implied.join(", ")));
        }
        scopes.push_str("</li>");
    }
    let asks = if v.scopes.is_empty() {
        "<p>It asks for no scope.</p>".to_string()
    } else {
        format!("<p>It asks for:</p><ul>{scopes}</ul>")
    };
    let warning = if v.loopback_only {
        "<p><strong>Warning:</strong> this client receives its answer only on this computer. Allow it only if you started it yourself.</p>"
    } else {
        ""
    };
    // A CIMD client's name is its own claim, shown as one beside the host
    // that published it (D67).
    let claim = match &v.registration {
        ClientRegistration::MetadataDocument { name, id_host } => format!(
            "<p>The client calls itself <strong>{name}</strong>. That name is the client's own claim, not checked by this server. Its description is published by <strong>{origin}</strong>.</p>",
            name = escape(name),
            origin = escape(id_host),
        ),
        ClientRegistration::PreRegistered => String::new(),
    };
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Allow access?</title></head><body>\
         <h1>Allow {client} to access {resource}?</h1>\
         <p>The client <strong>{client}</strong> ({registration}) will be sent your answer at <strong>{host}</strong>.</p>\
         {claim}{warning}{asks}\
         <form method=\"post\" action=\"{action}\">\
         <input type=\"hidden\" name=\"token\" value=\"{token}\">\
         <button type=\"submit\" name=\"decision\" value=\"allow\">Allow</button> \
         <button type=\"submit\" name=\"decision\" value=\"deny\">Deny</button>\
         </form></body></html>",
        resource = escape(&v.resource),
        registration = escape(v.registration.label()),
        host = escape(&v.redirect_host),
        action = escape(&v.form_action),
        token = escape(&v.form_token),
    )
}

/// The page that answers a remembered consent (D13, D42): a form that
/// posts `decision=allow` and the token to the consent route, submitted by
/// its one script, allowed by the policy through the script's hash, with a
/// button for a browser that runs no script. The consent answer's checks
/// run on that `POST` as on any other.
fn remembered_page(form_action: &str, token: &str) -> Response {
    use sha2::Digest as _;
    let hash = base64::engine::general_purpose::STANDARD
        .encode(sha2::Sha256::digest(SUBMIT_SCRIPT.as_bytes()));
    let csp = format!(
        "default-src 'none'; script-src 'sha256-{hash}'; base-uri 'none'; frame-ancestors 'none'"
    );
    let body = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Continuing</title></head><body>\
         <form method=\"post\" action=\"{action}\">\
         <input type=\"hidden\" name=\"decision\" value=\"allow\">\
         <input type=\"hidden\" name=\"token\" value=\"{token}\">\
         <noscript><button type=\"submit\">Continue</button></noscript>\
         </form><script>{SUBMIT_SCRIPT}</script></body></html>",
        action = escape(form_action),
        token = escape(token),
    );
    page(StatusCode::OK, body, &csp)
}

/// Compares two byte strings in time that depends only on their lengths.
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y));
    std::hint::black_box(diff) == 0
}

/// A live session the request's cookie names: its principal, and when the
/// upstream provider authenticated it.
struct LiveSession {
    principal: Principal,
    auth_time: Option<SystemTime>,
}

/// The live session the request's cookie names, if any. A store error is
/// no session, as at the principal layer (ADR-0001), and so is a session
/// from another provider than the configured one: no token could be issued
/// for it (#318). The store is handed
/// the cookie's digest, never the cookie (ADR-0021 D92).
async fn live_session(e: &Endpoint, headers: &HeaderMap, now: SystemTime) -> Option<LiveSession> {
    let id = session_cookie(headers)?;
    match e.sessions.load(SessionDigest::of(&id)).await {
        Ok(Some(rec)) if rec.is_live_at(now) && rec.issuer.as_str() == e.server.upstream => {
            Some(LiveSession {
                principal: rec.principal(&id),
                auth_time: rec.auth_time,
            })
        }
        Ok(_) => None,
        Err(_) => {
            tracing::warn!(
                operation = "load",
                "session store load failed; the person counts as signed out"
            );
            None
        }
    }
}

/// Whether an authentication at `auth_time` meets the host's freshness
/// requirement for a request made at `at` (D18a, D18b): with none, always;
/// otherwise its age at `at` is at most the maximum (D40: exactly the
/// maximum is fresh), and an authentication with no `auth_time` never is.
/// One after `at` (a reauthentication since the request) is fresh.
///
/// The age is measured in whole seconds: `auth_time` is an OIDC NumericDate,
/// whole seconds since the epoch, while `at` carries a fraction of a second,
/// so both are floored to whole seconds before they are compared, and an
/// authentication exactly `max_age` old is fresh whatever the fraction of
/// `at`. A sub-second part of the maximum is ignored (300.9 s allows 300).
fn fresh_enough(max_age: Option<Duration>, auth_time: Option<SystemTime>, at: SystemTime) -> bool {
    let Some(max) = max_age else {
        return true;
    };
    match auth_time {
        None => false,
        // An `auth_time` after `at` (authenticated after the request was
        // made) gives a negative age, which is fresh.
        Some(t) => whole_secs(at) - whole_secs(t) <= i128::from(max.as_secs()),
    }
}

/// `t` in whole seconds since the epoch, floored (so before the epoch,
/// toward minus infinity).
fn whole_secs(t: SystemTime) -> i128 {
    match t.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(d) => i128::from(d.as_secs()),
        Err(e) => {
            let d = e.duration();
            -i128::from(d.as_secs()) - i128::from(d.subsec_nanos() > 0)
        }
    }
}

/// Why [`granted`] refused a request's scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScopeRefusal {
    /// A name is empty or not declared (check 6).
    Undeclared,
    /// A declared name the client's allowed scopes do not satisfy (check
    /// 7, D43).
    NotAllowed,
}

/// The scope names the request is granted: checks 6 and 7.
fn granted(
    e: &Endpoint,
    client: &Registered,
    asked: Option<&str>,
) -> Result<Vec<String>, ScopeRefusal> {
    let scopes = &e.server.scopes;
    let allowed: Vec<&str> = client.scopes.iter().map(String::as_str).collect();
    let Some(asked) = asked else {
        // D9, as at `/token`: the default's names the client is allowed.
        return Ok(scopes
            .default_scopes()
            .iter()
            .filter(|s| scopes.satisfies(&allowed, &[s.as_str()]))
            .cloned()
            .collect());
    };
    // RFC 6749, section 3.3: scope-tokens separated by single spaces.
    let names: Vec<&str> = asked.split(' ').collect();
    if names.iter().any(|n| n.is_empty() || !scopes.is_declared(n)) {
        return Err(ScopeRefusal::Undeclared);
    }
    let mut out: Vec<String> = Vec::new();
    for name in names {
        if !scopes.satisfies(&allowed, &[name]) {
            return Err(ScopeRefusal::NotAllowed);
        }
        if !out.iter().any(|o| o == name) {
            out.push(name.to_string());
        }
    }
    Ok(out)
}

/// Check 1: the client `client_id` names. A pre-registered client wins and
/// nothing is fetched (D71). Otherwise, with CIMD on, an id that passes
/// the syntax check (D64) is resolved to its document, `/authorize` being
/// the only route that fetches one (D63), and the client is the
/// document's redirect URIs under the host's ceiling, with the document
/// kept for the pending authorization (invariant 36). Every failure is
/// janiform's error page, never a redirect (invariant 14): 400, or 503 for
/// a transient failure or an instance over its fetch bounds. No log line
/// carries the id uncapped or anything of a document's body (invariant
/// 42). The error page is boxed, keeping the `Err` variant small
/// (`clippy::result_large_err`).
async fn resolve_client<'e>(
    e: &'e Endpoint,
    client_id: &str,
) -> Result<(Cow<'e, Registered>, Option<Arc<Document>>), Box<Response>> {
    if let Some(client) = e.server.clients.get(client_id) {
        return Ok((Cow::Borrowed(client), None));
    }
    let Some(cimd) = &e.cimd else {
        tracing::debug!("authorize: unknown client");
        return Err(Box::new(error_page(StatusCode::BAD_REQUEST)));
    };
    if let Err(refusal) = crate::cimd::id::check(client_id, &Cimd::context(&e.server)) {
        tracing::debug!(
            reason = refusal.tag(),
            "authorize: unknown client, not a client metadata document URL"
        );
        return Err(Box::new(error_page(StatusCode::BAD_REQUEST)));
    }
    match cimd.resolver.resolve(client_id).await {
        Ok(document) => Ok((Cow::Owned(cimd.client(&document)), Some(document))),
        Err(err) => {
            tracing::debug!(
                reason = err.tag(),
                client_id = %crate::cimd::loggable(client_id),
                "authorize: client metadata document not resolved"
            );
            // D74 (proposed): a document that no longer names the id it
            // was fetched from ends every grant of that id, before the
            // error page is answered (invariant 49).
            if err == ResolveError::Document(DocRefusal::ClientId) {
                revoke_changed_client(e, client_id).await?;
            }
            Err(Box::new(error_page(err.status())))
        }
    }
}

/// Revokes every grant of the CIMD client `client_id`, through
/// `revoke_client`, and holds the entries written at once (D74, proposed;
/// invariants 47 and 49). A store failure is the error page's 500: the
/// grants may still be live, and a later sign-in tries again.
///
/// A `Revoke` record follows the revocation, as
/// [`crate::Janiform::revoke_subject`]'s does (D27): the `janiform::audit`
/// event, and under [`AuditMode::Required`] a record naming the client,
/// its id whole (invariant 42). A failed write undoes nothing; the host's
/// [`crate::OnAuditFailure`] decides the answer, its `Reject` status in
/// place of the error page. A store failure is audited as an error event
/// alone, with no record, unlike `revoke_subject`'s.
async fn revoke_changed_client(e: &Endpoint, client_id: &str) -> Result<(), Box<Response>> {
    let now = e.clock.now();
    let client = crate::cimd::loggable(client_id);
    let entries = match e
        .server
        .grants
        .revoke_client(&ClientId::new(client_id), now)
        .await
    {
        Ok(entries) => entries,
        Err(_) => {
            tracing::warn!(
                operation = "revoke_client",
                client_id = %client,
                "grant store failed revoking the grants of a client whose document changed"
            );
            tracing::error!(
                target: "janiform::audit",
                point = "revoke",
                outcome = "error",
                reason = "grant_store",
                client = &*client,
            );
            return Err(Box::new(error_page(StatusCode::INTERNAL_SERVER_ERROR)));
        }
    };
    tracing::info!(
        client_id = %client,
        grants = entries.len(),
        "a client metadata document names another client_id: every grant of its id is revoked (D74)"
    );
    // This handle's validators refuse what was written from the next
    // request on (invariant 47).
    e.server.revocations.add_all(entries, now);
    // Revoke, then write: the record follows the revocation and a failed
    // write never undoes it (D27).
    tracing::info!(
        target: "janiform::audit",
        point = "revoke",
        outcome = "ok",
        client = &*client,
    );
    let AuditMode::Required { sink, on_fail } = &e.audit else {
        return Ok(());
    };
    let mut rec = AuditRecord::new(AuditPoint::Revoke, AuditOutcome::Ok, now);
    rec.client_id = Some(ClientId::new(client_id));
    match sink.write(rec).await {
        Ok(()) => Ok(()),
        Err(err) => {
            tracing::warn!(
                operation = "write",
                point = ?AuditPoint::Revoke,
                "audit write failed"
            );
            match on_fail.decide(AuditPoint::Revoke, &err) {
                OnFail::Proceed => Ok(()),
                OnFail::Reject(status) => Err(Box::new(status.into_response())),
            }
        }
    }
}

/// `GET {issuer}/authorize`.
pub(crate) async fn authorize(
    State(e): State<Arc<Endpoint>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let q = Params::parse(query.as_deref().unwrap_or("").as_bytes());
    // Checks 1 and 2: until both pass, the redirect URI is not trusted.
    let Some(client_id) = q.get("client_id") else {
        tracing::debug!("authorize: unknown client");
        return error_page(StatusCode::BAD_REQUEST);
    };
    let (client, document) = match resolve_client(&e, client_id).await {
        Ok(found) => found,
        Err(resp) => return *resp,
    };
    let Some(redirect) = q.get("redirect_uri").filter(|r| {
        client
            .redirect_uris
            .iter()
            .any(|reg| redirect_matches(reg, r))
    }) else {
        tracing::debug!("authorize: unregistered redirect URI");
        return error_page(StatusCode::BAD_REQUEST);
    };
    let state = q.get("state");
    if state.is_some_and(|s| s.len() > MAX_STATE_BYTES) {
        // A warning, since the client only sees janiform's error page: the
        // client and the length tell an operator which client to fix. The
        // state itself is the client's, and is not logged.
        tracing::warn!(
            client_id = %crate::cimd::loggable(client_id),
            state_len = state.map_or(0, str::len),
            max = MAX_STATE_BYTES,
            "authorize: state over MAX_STATE_BYTES"
        );
        return error_page(StatusCode::BAD_REQUEST);
    }
    let refuse = |error: &str| {
        tracing::debug!(
            error,
            client_id = %crate::cimd::loggable(client_id),
            "authorize: refused"
        );
        // Nobody vouched for a document client's address: whoever owns the
        // `client_id` URL wrote it. A redirect here would let a link that
        // starts with this host's name land anywhere, with nobody signed in
        // and no page shown (RFC 9700, section 4.11.2; #289). A live
        // session changes nothing: a redirect only for the signed-in would
        // tell the address's owner who is.
        if document.is_some() {
            return error_page(StatusCode::BAD_REQUEST);
        }
        error_redirect(&e, redirect, state, error)
    };
    if !q.twice.is_empty() {
        return refuse("invalid_request");
    }
    // 3.
    if q.get("response_type") != Some("code") {
        return refuse("unsupported_response_type");
    }
    // 4. A missing method is refused: RFC 7636 would read it as `plain`.
    let challenge_ok = q.get("code_challenge").is_some_and(|c| {
        c.len() == 43
            && c.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    if !challenge_ok || q.get("code_challenge_method") != Some("S256") {
        return refuse("invalid_request");
    }
    // 5.
    let [resource] = &q.resources[..] else {
        return refuse("invalid_target");
    };
    if !e.server.config.resources().contains(resource) {
        return refuse("invalid_target");
    }
    // 6, then 7 (D37 at /authorize, D43): the resource, then the scopes.
    let asked = q.get("scope");
    if let Err(ScopeRefusal::Undeclared) = granted(&e, &client, asked) {
        return refuse("invalid_scope");
    }
    if !client.resources.contains(resource) {
        return refuse("invalid_target");
    }
    let Ok(scope) = granted(&e, &client, asked) else {
        return refuse("invalid_scope");
    };

    let now = e.clock.now();
    let session = live_session(&e, &headers, now).await;
    let id = random_token();
    let key = key_of(e.server.config.issuer(), &id);
    let pending = PendingAuthorization {
        request: AuthorizationRequest {
            client_id: ClientId::new(client_id),
            redirect_uri: redirect.to_string(),
            client_state: state.map(str::to_string),
            code_challenge: q.get("code_challenge").unwrap_or_default().to_string(),
            resource: resource.clone(),
            scope: scope.clone(),
        },
        server_issuer: e.server.config.issuer().to_string(),
        // The instant the consent page and answer measure freshness at
        // (D18b), on the host clock.
        created: now,
        principal: session
            .as_ref()
            .map(|s| PendingPrincipal::from(&s.principal)),
        stale: false,
        // The document as validated here, which the consent page shows and
        // the code carries, never a fresh fetch (invariant 36).
        document: document.as_deref().map(|d| ClientDocument {
            client_name: d.client_name.clone(),
            redirect_uris: d.redirect_uris.clone(),
            refresh_token: d.refresh_token,
        }),
    };
    // Nobody is sent on from a row the store did not acknowledge
    // (ADR-0024 Q3), and at the cap nobody is sent on at all (Q1).
    match e
        .pending
        .put(key, PendingRow::Authorization(pending), LOGIN_TTL)
        .await
    {
        Ok(PendingPut::Created) => {}
        Ok(PendingPut::AtCapacity) => {
            tracing::warn!("too many pending authorizations: /authorize answers 503");
            // The client the request names, and nothing more: any site can
            // send a signed-in browser here, so the record never ties the
            // browser's session to a request its person may never have
            // seen, as `/login`'s cap record carries no principal.
            let facts = RecordFacts {
                client: Some(client_id.to_string()),
                ..RecordFacts::default()
            };
            let decision = e
                .authorize_audit(Outcome::Error("too_many_pending"), &facts)
                .await;
            return overrule(decision, error_page(StatusCode::SERVICE_UNAVAILABLE));
        }
        answer @ (Ok(PendingPut::Exists) | Err(_)) => {
            if answer.is_ok() {
                tracing::warn!(
                    "a fresh pending authorization id is already held: /authorize answers 503"
                );
            } else {
                tracing::warn!(
                    operation = "put",
                    "pending store failed holding a pending authorization: /authorize answers 503"
                );
            }
            // Recorded as `/login` records its own failed put, and with
            // what the cap's record carries, for the same reason.
            let facts = RecordFacts {
                client: Some(client_id.to_string()),
                ..RecordFacts::default()
            };
            let decision = e
                .authorize_audit(Outcome::Error("pending_store"), &facts)
                .await;
            return overrule(decision, error_page(StatusCode::SERVICE_UNAVAILABLE));
        }
    }
    let set = cookie(AUTHORIZE_COOKIE, &id, LOGIN_TTL);
    let consent_url = format!("{}/consent", e.server.config.issuer());
    let max_age = e.server.config.max_auth_age();
    match session {
        // D18, and D18a before D13: a live session fresh enough.
        Some(s) if fresh_enough(max_age, s.auth_time, now) => {
            if remembered(&e, &s.principal, client_id, &client, resource, &scope).await {
                let mut resp = remembered_page(&consent_url, &id);
                resp.headers_mut().append(header::SET_COOKIE, set);
                resp
            } else {
                see_other(&consent_url, &[set])
            }
        }
        // No session, or one too old: the upstream login, through the
        // handle's one `Oidc` (D17, D39), asking for `max_age` when the
        // host requires freshness (D18a, D40). The pending login carries
        // the pending authorization's key, so the callback binds it on
        // whichever handle the browser comes back to.
        _ => {
            let oidc = match e.oidc.get().await {
                Ok(oidc) => oidc,
                Err(err) => {
                    tracing::warn!(error = %crate::oidc::error_chain(&err), "provider discovery failed");
                    unwind(&e, key).await;
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                }
            };
            let resp = oidc.start(max_age, Some(key)).await;
            if resp.status() == StatusCode::SEE_OTHER {
                let mut resp = resp;
                resp.headers_mut().append(header::SET_COOKIE, set);
                resp
            } else {
                // The login refused at its cap, its write failed, or the
                // host rejected its audit write: the authorization does not
                // wait, and is removed before the answer (ADR-0024 Q3).
                unwind(&e, key).await;
                resp
            }
        }
    }
}

/// Whether a remembered consent of `who` for this client and resource
/// covers `scope`, every name of it approved before (D13). Never for a
/// public client (D50): a native or command-line client on a loopback
/// redirect URI cannot prove it is the client registered under its id,
/// so any program that names it would be handed a code without the person
/// seeing a page (RFC 8252, section 8.6). Every client of increment 3 is
/// pre-registered; a CIMD client (increment 4) is never asked about. A
/// store error is not a consent: the page is shown.
async fn remembered(
    e: &Endpoint,
    who: &Principal,
    client_id: &str,
    client: &Registered,
    resource: &str,
    scope: &[String],
) -> bool {
    if client.public {
        return false;
    }
    match e
        .server
        .grants
        .consent(
            &who.issuer,
            &who.subject,
            &ClientId::new(client_id),
            resource,
        )
        .await
    {
        Ok(Some(approved)) => scope.iter().all(|s| approved.contains(s)),
        Ok(None) => false,
        Err(_) => {
            tracing::warn!(
                operation = "consent",
                "grant store failed reading a consent"
            );
            false
        }
    }
}

/// `GET {issuer}/consent`: the page for the pending authorization the
/// cookie names, for the principal of the live session. 400 with no live
/// pending authorization, with no live session, with a session of another
/// principal than the one it was started under or shown to (and then it is
/// discarded, D44), or with an authentication the host's freshness
/// requirement refuses. That last is an `Authorize` record, `Rejected`
/// tagged `auth_stale`, the first time for each pending authorization
/// across every handle sharing the store (D53); the others are `debug`
/// lines only.
///
/// The page binds the pending authorization in the store before it shows
/// anything, and the bind is its read (ADR-0024 Q4); for a stale session
/// it then sets the stale mark, and clears it when the record's write
/// fails, so the next page writes it again (D53). A failed store call,
/// or a bind that answers another composition's row (D3), is 503 on the
/// error page, an `Authorize` record tagged `pending_store`, and no
/// `auth_stale` record (Q3).
pub(crate) async fn consent_page(State(e): State<Arc<Endpoint>>, headers: HeaderMap) -> Response {
    let now = e.clock.now();
    let Some(id) = single_cookie(&headers, AUTHORIZE_COOKIE) else {
        return error_page(StatusCode::BAD_REQUEST);
    };
    let Some(session) = live_session(&e, &headers, now).await else {
        tracing::debug!("consent page: no live session");
        return error_page(StatusCode::BAD_REQUEST);
    };
    let key = key_of(e.server.config.issuer(), id);
    let failed = |operation: &'static str, client: Option<String>| {
        tracing::warn!(operation, "consent page: pending store failed");
        RecordFacts {
            who: Some(PendingPrincipal::from(&session.principal)),
            client,
            ..RecordFacts::default()
        }
    };
    let p = match e
        .pending
        .bind(key, PendingPrincipal::from(&session.principal))
        .await
    {
        // Held under this composition's key, so it is this composition's.
        Ok(PendingBind::Bound(p)) if p.server_issuer == e.server.config.issuer() => p,
        Ok(PendingBind::Gone) => {
            tracing::debug!("consent page: no live pending authorization");
            return error_page(StatusCode::BAD_REQUEST);
        }
        Ok(PendingBind::Discarded) => {
            tracing::debug!("consent page: another principal; pending authorization discarded");
            return error_page(StatusCode::BAD_REQUEST);
        }
        // A store that answers another composition's row under this one's
        // key is not believed, and is answered as a failed bind, as the
        // consent answer answers such a take (D3).
        answer @ (Ok(PendingBind::Bound(_)) | Err(_)) => {
            if answer.is_ok() {
                tracing::warn!(
                    "consent page: the pending store answered another composition's row"
                );
            }
            let facts = failed("bind", None);
            let decision = e
                .authorize_audit(Outcome::Error("pending_store"), &facts)
                .await;
            return overrule(decision, error_page(StatusCode::SERVICE_UNAVAILABLE));
        }
    };
    let r = &p.request;
    if !fresh_enough(e.server.config.max_auth_age(), session.auth_time, p.created) {
        tracing::debug!("consent page: authentication not fresh enough");
        // Audited as the consent answer audits it, once per pending
        // authorization (D53): a refresh of the page, on any handle, adds
        // no record once one is written, and tries again after a failed
        // write.
        match e.pending.mark_stale(key).await {
            Ok(PendingMark::First) => {}
            Ok(PendingMark::Already | PendingMark::Gone) => {
                return error_page(StatusCode::BAD_REQUEST);
            }
            Err(_) => {
                let facts = failed("mark_stale", Some(r.client_id.as_str().to_string()));
                let decision = e
                    .authorize_audit(Outcome::Error("pending_store"), &facts)
                    .await;
                return overrule(decision, error_page(StatusCode::SERVICE_UNAVAILABLE));
            }
        }
        let facts = RecordFacts {
            who: Some(PendingPrincipal::from(&session.principal)),
            client: Some(r.client_id.as_str().to_string()),
            scope: Some(r.scope.join(" ")),
            audience: Some(r.resource.clone()),
        };
        let outcome = Outcome::Rejected("auth_stale");
        authorize_trace(outcome, &facts);
        let decision = match e.authorize_write(outcome, &facts).await {
            None => OnFail::Proceed,
            Some(decision) => {
                // A failed clear leaves the mark set: that refusal stays
                // unrecorded, and the page answers 400 as before.
                if e.pending.unmark_stale(key).await.is_err() {
                    tracing::warn!(
                        operation = "unmark_stale",
                        "consent page: pending store failed clearing the stale mark"
                    );
                }
                decision
            }
        };
        return overrule(decision, error_page(StatusCode::BAD_REQUEST));
    }
    // The client as `/authorize` found it: a CIMD client from the document
    // held with the pending authorization, never a fresh cache read
    // (invariant 36).
    let (registration, redirect_uris) = match &p.document {
        Some(doc) => (
            ClientRegistration::MetadataDocument {
                name: crate::cimd::shown_name(&doc.client_name),
                // The id passed the syntax check, an `https` URL with a
                // host, before its document was fetched.
                id_host: Url::parse(r.client_id.as_str())
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_string))
                    .unwrap_or_default(),
            },
            &doc.redirect_uris,
        ),
        None => {
            let Some(client) = e.server.clients.get(r.client_id.as_str()) else {
                return error_page(StatusCode::BAD_REQUEST);
            };
            (ClientRegistration::PreRegistered, &client.redirect_uris)
        }
    };
    let scopes = r
        .scope
        .iter()
        .map(|name| {
            let (description, implies) = e
                .server
                .scopes
                .describe(name)
                .map(|(d, i)| (d.to_string(), i))
                .unwrap_or_default();
            ConsentScope {
                name: name.clone(),
                description,
                implies,
            }
        })
        .collect();
    let view = ConsentView {
        client_id: r.client_id.as_str().to_string(),
        registration,
        redirect_host: Url::parse(&r.redirect_uri)
            .map(|u| match u.host_str() {
                Some(host) if !host.is_empty() => host.to_string(),
                _ => format!("{}:", u.scheme()),
            })
            .unwrap_or_default(),
        loopback_only: redirect_uris
            .iter()
            .all(|r| loopback(Url::parse(r).ok().as_ref().and_then(Url::host_str))),
        resource: r.resource.clone(),
        scopes,
        form_action: format!("{}/consent", e.server.config.issuer()),
        form_token: id.to_string(),
    };
    match &e.renderer {
        Some(r) => page(StatusCode::OK, r.render(&view), HOST_PAGE_CSP),
        None => page(StatusCode::OK, default_page(&view), DEFAULT_PAGE_CSP),
    }
}

/// What a consent answer's record carries.
#[derive(Default)]
struct RecordFacts {
    who: Option<PendingPrincipal>,
    client: Option<String>,
    scope: Option<String>,
    audience: Option<String>,
}

#[derive(Clone, Copy)]
enum Outcome {
    Ok,
    Rejected(&'static str),
    Error(&'static str),
}

impl Endpoint {
    /// The `Authorize` audit point (D27): the `tracing` event, and with
    /// [`AuditMode::Required`] the record, whose failed write the host's
    /// [`crate::OnAuditFailure`] decides.
    async fn authorize_audit(&self, outcome: Outcome, facts: &RecordFacts) -> OnFail {
        authorize_trace(outcome, facts);
        self.authorize_write(outcome, facts)
            .await
            .unwrap_or(OnFail::Proceed)
    }

    /// The record of [`Endpoint::authorize_audit`] alone: `None` when it
    /// was written, or when there is no sink to write it to; after a failed
    /// write, the host's [`crate::OnAuditFailure`] decision.
    async fn authorize_write(&self, outcome: Outcome, facts: &RecordFacts) -> Option<OnFail> {
        let AuditMode::Required { sink, on_fail } = &self.audit else {
            return None;
        };
        let (kind, reason) = match outcome {
            Outcome::Ok => (AuditOutcome::Ok, None),
            Outcome::Rejected(r) => (AuditOutcome::Rejected, Some(r)),
            Outcome::Error(r) => (AuditOutcome::Error, Some(r)),
        };
        let mut rec = AuditRecord::new(AuditPoint::Authorize, kind, self.clock.now());
        rec.reason = reason;
        rec.subject = facts.who.as_ref().map(|w| w.subject.clone());
        rec.issuer = facts.who.as_ref().map(|w| w.issuer.clone());
        rec.client_id = facts.client.clone().map(ClientId::new);
        rec.scope = facts.scope.clone();
        rec.audience = facts.audience.clone();
        match sink.write(rec).await {
            Ok(()) => None,
            Err(err) => {
                tracing::warn!(
                    operation = "write",
                    point = ?AuditPoint::Authorize,
                    "audit write failed"
                );
                Some(on_fail.decide(AuditPoint::Authorize, &err))
            }
        }
    }
}

/// The `janiform::audit` event for one consent answer, the client id cut
/// and escaped (invariant 42); the audit record keeps it whole.
fn authorize_trace(outcome: Outcome, facts: &RecordFacts) {
    let subject = facts.who.as_ref().map(|w| w.subject.as_str());
    let issuer = facts.who.as_ref().map(|w| w.issuer.as_str());
    let client = facts.client.as_deref().map(crate::cimd::loggable);
    let client = client.as_deref();
    match outcome {
        Outcome::Ok => tracing::info!(
            target: "janiform::audit",
            point = "authorize",
            outcome = "ok",
            subject,
            issuer,
            client,
        ),
        Outcome::Rejected(reason) => tracing::warn!(
            target: "janiform::audit",
            point = "authorize",
            outcome = "rejected",
            reason,
            subject,
            issuer,
            client,
        ),
        Outcome::Error(reason) => tracing::error!(
            target: "janiform::audit",
            point = "authorize",
            outcome = "error",
            reason,
            subject,
            issuer,
            client,
        ),
    }
}

/// On a host `Reject`, its status replaces janiform's answer (ADR-0006),
/// keeping only the cookies janiform's answer clears: a rejected request
/// never gains a cookie.
fn overrule(decision: OnFail, resp: Response) -> Response {
    let OnFail::Reject(status) = decision else {
        return resp;
    };
    let mut out = status.into_response();
    for c in resp.headers().get_all(header::SET_COOKIE) {
        if c.to_str().is_ok_and(|v| v.contains("Max-Age=0")) {
            out.headers_mut().append(header::SET_COOKIE, c.clone());
        }
    }
    out
}

/// The spent pending authorization's cookie, cleared.
fn clear() -> HeaderValue {
    cookie(AUTHORIZE_COOKIE, "", Duration::ZERO)
}

/// `resp` with the spent cookie cleared.
fn spent(mut resp: Response) -> Response {
    resp.headers_mut().append(header::SET_COOKIE, clear());
    resp
}

/// `POST {issuer}/consent`.
pub(crate) async fn consent_answer(
    State(e): State<Arc<Endpoint>>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let mut facts = RecordFacts::default();
    // 1. A foreign `Origin` changes nothing (as logout, ADR-0005).
    let origin = e.server.issuer_url.origin().ascii_serialization();
    if headers
        .get_all(header::ORIGIN)
        .iter()
        .any(|o| o.as_bytes() != origin.as_bytes())
    {
        let decision = e
            .authorize_audit(Outcome::Rejected("cross_origin"), &facts)
            .await;
        return overrule(decision, error_page(StatusCode::FORBIDDEN));
    }
    let form = match &body {
        Ok(b) => Params::parse(b),
        Err(rejection) => {
            tracing::debug!(error = %rejection, "consent answer body could not be read");
            Params::default()
        }
    };
    // 2. The form token equals this browser's cookie: a cross-site POST
    // carries no `SameSite=Lax` cookie.
    let token = match (form.get("token"), single_cookie(&headers, AUTHORIZE_COOKIE)) {
        (Some(t), Some(c)) if constant_time_eq(t.as_bytes(), c.as_bytes()) => t,
        _ => {
            let decision = e
                .authorize_audit(Outcome::Rejected("consent_forged"), &facts)
                .await;
            return overrule(decision, error_page(StatusCode::BAD_REQUEST));
        }
    };
    let allow = match form.get("decision") {
        Some("allow") if form.twice.is_empty() => true,
        Some("deny") if form.twice.is_empty() => false,
        _ => {
            let decision = e
                .authorize_audit(Outcome::Rejected("invalid_request"), &facts)
                .await;
            return overrule(decision, error_page(StatusCode::BAD_REQUEST));
        }
    };
    // 3 and 4. Single use: the store takes it once across every handle
    // that shares it, whatever follows, and judges it live on its own
    // clock (ADR-0024 Q2). A row that died and was swept by an earlier
    // call is not there to judge: `pending_unknown`, not `pending_expired`.
    // A pending authorization another composition created is held under
    // another key, so it is `pending_unknown` here, and stays held (D3).
    let issuer = e.server.config.issuer();
    let taken = match e.pending.take(key_of(issuer, token)).await {
        Ok(PendingTake::Taken(PendingRow::Authorization(p))) if p.server_issuer == issuer => Ok(p),
        Ok(PendingTake::Taken(PendingRow::Authorization(_))) => {
            // A store that hands out another composition's row under this
            // one's key: the take committed, so the cookie is spent.
            tracing::warn!("consent answer: the pending store answered another composition's row");
            let decision = e
                .authorize_audit(Outcome::Error("pending_store"), &facts)
                .await;
            return overrule(decision, spent(error_page(StatusCode::SERVICE_UNAVAILABLE)));
        }
        Ok(PendingTake::Unknown) => Err("pending_unknown"),
        Ok(PendingTake::Expired) => Err("pending_expired"),
        Ok(PendingTake::Taken(PendingRow::Login(_))) => {
            // A store that hands out a row of the other kind: the take
            // committed, so the cookie is spent.
            tracing::warn!("consent answer: the pending store answered a login");
            let decision = e
                .authorize_audit(Outcome::Error("pending_store"), &facts)
                .await;
            return overrule(decision, spent(error_page(StatusCode::SERVICE_UNAVAILABLE)));
        }
        Err(_) => {
            // The take may not have committed: the cookie is kept, and a
            // retry finishes only if it did not (ADR-0024 Q3).
            tracing::warn!(operation = "take", "consent answer: pending store failed");
            let decision = e
                .authorize_audit(Outcome::Error("pending_store"), &facts)
                .await;
            return overrule(decision, error_page(StatusCode::SERVICE_UNAVAILABLE));
        }
    };
    let p = match taken {
        Ok(p) => p,
        Err(reason) => {
            let decision = e.authorize_audit(Outcome::Rejected(reason), &facts).await;
            return overrule(decision, spent(error_page(StatusCode::BAD_REQUEST)));
        }
    };
    let r = &p.request;
    facts.client = Some(r.client_id.as_str().to_string());
    let now = e.clock.now();
    // 5. A live session of the principal it was started under or shown to.
    let Some(session) = live_session(&e, &headers, now).await else {
        let decision = e
            .authorize_audit(Outcome::Rejected("no_session"), &facts)
            .await;
        return overrule(decision, spent(error_page(StatusCode::BAD_REQUEST)));
    };
    let who = PendingPrincipal::from(&session.principal);
    if p.principal.as_ref() != Some(&who) {
        let decision = e
            .authorize_audit(Outcome::Rejected("principal_mismatch"), &facts)
            .await;
        return overrule(decision, spent(error_page(StatusCode::BAD_REQUEST)));
    }
    facts.who = Some(who.clone());
    facts.scope = Some(r.scope.join(" "));
    facts.audience = Some(r.resource.clone());
    if !allow {
        let decision = e
            .authorize_audit(Outcome::Rejected("access_denied"), &facts)
            .await;
        return overrule(
            decision,
            spent(error_redirect(
                &e,
                &r.redirect_uri,
                r.client_state.as_deref(),
                "access_denied",
            )),
        );
    }
    // D18a, measured at the request's creation (D18b), which the pending
    // authorization holds.
    if !fresh_enough(e.server.config.max_auth_age(), session.auth_time, p.created) {
        let decision = e
            .authorize_audit(Outcome::Rejected("auth_stale"), &facts)
            .await;
        return overrule(decision, spent(error_page(StatusCode::BAD_REQUEST)));
    }
    // Validate, write, then create the code: on `Reject`, no code exists
    // and no redirect carries one.
    if let Some(OnFail::Reject(status)) = e.authorize_write(Outcome::Ok, &facts).await {
        authorize_trace(Outcome::Rejected("audit_write"), &facts);
        return spent(status.into_response());
    }
    authorize_trace(Outcome::Ok, &facts);
    let code = random_token();
    let record = CodeRecord {
        digest: TokenDigest::of(&code),
        client_id: r.client_id.clone(),
        redirect_uri: r.redirect_uri.clone(),
        code_challenge: r.code_challenge.clone(),
        subject: who.subject.clone(),
        issuer: who.issuer.clone(),
        scope: r.scope.clone(),
        resource: r.resource.clone(),
        expires_at: now + CODE_TTL,
        // The document `/authorize` validated, for a CIMD client (D74);
        // the registration now, for a pre-registered one.
        refresh_token: match &p.document {
            Some(document) => document.refresh_token,
            None => e
                .server
                .clients
                .get(r.client_id.as_str())
                .is_some_and(|c| c.refresh_token),
        },
    };
    match e.server.grants.put_code(record, now).await {
        Ok(CodePut::Stored) => {}
        Ok(CodePut::AtCapacity) => {
            // A second record, as the token endpoint writes when signing
            // fails: the first said the consent was allowed.
            tracing::debug!("the principal or client holds the cap of live codes");
            let decision = e
                .authorize_audit(Outcome::Rejected("code_capacity"), &facts)
                .await;
            let resp = error_redirect(
                &e,
                &r.redirect_uri,
                r.client_state.as_deref(),
                "temporarily_unavailable",
            );
            return overrule(decision, spent(resp));
        }
        Err(_) => {
            tracing::warn!(operation = "put_code", "grant store failed storing a code");
            let decision = e
                .authorize_audit(Outcome::Error("grant_store"), &facts)
                .await;
            let resp = error_redirect(
                &e,
                &r.redirect_uri,
                r.client_state.as_deref(),
                "server_error",
            );
            return overrule(decision, spent(resp));
        }
    }
    remember(&e, &who, &p).await;
    let mut params = vec![("code", code.as_str())];
    if let Some(s) = &r.client_state {
        params.push(("state", s));
    }
    spent(to_client(&e, &r.redirect_uri, &params))
}

/// Remembers an allowed consent (D13), adding its names to those
/// remembered before, so a narrower consent never shrinks a wider one;
/// nothing is written when it adds nothing, nor for a public client,
/// whose consent is never remembered (D50). A failure is logged and
/// changes nothing else: the page is shown next time.
///
/// The store makes the union itself, in one step (#74): what this reads
/// decides only whether to write, never what, so a revocation that
/// commits after the read is not undone by the write.
async fn remember(e: &Endpoint, who: &PendingPrincipal, p: &PendingAuthorization) {
    let r = &p.request;
    // A CIMD client is public (D13, D50; invariant 37); checked by its
    // kind, not only by the registry's answer.
    if p.document.is_some() {
        return;
    }
    if e.server
        .clients
        .get(r.client_id.as_str())
        .is_none_or(|c| c.public)
    {
        return;
    }
    let client = &r.client_id;
    let grants = &e.server.grants;
    match grants
        .consent(&who.issuer, &who.subject, client, &r.resource)
        .await
    {
        Ok(Some(held)) if r.scope.iter().all(|s| held.contains(s)) => return,
        Ok(_) => {}
        Err(_) => {
            tracing::warn!(
                operation = "consent",
                "grant store failed reading a consent"
            );
            return;
        }
    }
    if grants
        .add_consent_scopes(&who.issuer, &who.subject, client, &r.resource, &r.scope)
        .await
        .is_err()
    {
        tracing::warn!(
            operation = "add_consent_scopes",
            "grant store failed remembering a consent"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{
        constant_time_eq, error_page, escape, fresh_enough, page, redirect_matches,
        DEFAULT_PAGE_CSP, HOST_PAGE_CSP,
    };
    use axum::http::{header, StatusCode};
    use std::time::{Duration, SystemTime};

    #[test]
    fn a_loopback_ip_literal_matches_on_any_port_and_nothing_else_moves() {
        let reg = "http://127.0.0.1/callback";
        for ok in [
            reg,
            "http://127.0.0.1:1/callback",
            "http://127.0.0.1:65535/callback",
        ] {
            assert!(redirect_matches(reg, ok), "{ok}");
        }
        for bad in [
            "http://127.0.0.1:65536/callback",
            "http://127.0.0.1:/callback",
            "http://127.0.0.1:80/callback/",
            "http://127.0.0.1:80/other",
            "http://127.0.0.1.evil/callback",
            "http://127.0.0.10/callback",
            "https://127.0.0.1/callback",
        ] {
            assert!(!redirect_matches(reg, bad), "{bad}");
        }
        assert!(redirect_matches("http://[::1]/cb", "http://[::1]:9/cb"));
        assert!(!redirect_matches(
            "http://localhost/cb",
            "http://localhost:9/cb"
        ));
    }

    #[test]
    fn freshness_is_age_at_most_max_age_and_none_is_never_fresh() {
        let at = SystemTime::UNIX_EPOCH + Duration::from_secs(10_000);
        let max = Some(Duration::from_secs(300));
        assert!(fresh_enough(None, None, at));
        assert!(!fresh_enough(max, None, at));
        assert!(fresh_enough(max, Some(at - Duration::from_secs(300)), at));
        assert!(!fresh_enough(max, Some(at - Duration::from_secs(301)), at));
        assert!(fresh_enough(max, Some(at + Duration::from_secs(5)), at));
    }

    #[test]
    fn freshness_counts_whole_seconds_so_a_fraction_in_the_request_time_does_not_make_max_age_stale(
    ) {
        // `auth_time` is a NumericDate (whole seconds); the request time is
        // not. Exactly max_age old in whole seconds is fresh (D40).
        let at = SystemTime::UNIX_EPOCH + Duration::from_millis(10_000_500);
        let whole = |s| Some(SystemTime::UNIX_EPOCH + Duration::from_secs(s));
        let max = Some(Duration::from_secs(300));
        assert!(fresh_enough(max, whole(9_700), at), "exactly max_age");
        assert!(!fresh_enough(max, whole(9_699), at), "max_age + 1");
        assert!(fresh_enough(max, whole(10_000), at), "same second");
        assert!(fresh_enough(max, whole(10_001), at), "after the request");
        // A sub-second part of max_age is ignored.
        let max_frac = Some(Duration::from_millis(300_900));
        assert!(fresh_enough(max_frac, whole(9_700), at));
        assert!(!fresh_enough(max_frac, whole(9_699), at));
        // Before the epoch the floor goes toward minus infinity.
        let early = SystemTime::UNIX_EPOCH - Duration::from_millis(500);
        let pre = SystemTime::UNIX_EPOCH - Duration::from_secs(301);
        assert!(fresh_enough(max, Some(pre), early));
        assert!(!fresh_enough(
            max,
            Some(SystemTime::UNIX_EPOCH - Duration::from_secs(302)),
            early
        ));
    }

    /// Every page of these routes, janiform's own error page included, is
    /// served `Referrer-Policy: same-origin`. Under `no-referrer` a browser
    /// sends `Origin: null` on a same-origin form POST (Fetch, "append a
    /// request `Origin` header"), which the consent answer's check 1
    /// refuses, so neither a click nor D42's auto-post could succeed. The
    /// tests post with a hand-set `Origin`, so this header is what they
    /// can check; no test drives a real browser.
    #[test]
    fn every_page_keeps_its_origin_on_a_same_origin_post_and_refers_nowhere_else() {
        for resp in [
            page(StatusCode::OK, String::new(), DEFAULT_PAGE_CSP),
            page(StatusCode::OK, String::new(), HOST_PAGE_CSP),
            error_page(StatusCode::BAD_REQUEST),
        ] {
            assert_eq!(
                resp.headers().get(header::REFERRER_POLICY).unwrap(),
                "same-origin"
            );
        }
    }

    #[test]
    fn escaping_and_comparison() {
        assert_eq!(
            escape("<a href=\"x\">'&'</a>"),
            "&lt;a href=&quot;x&quot;&gt;&#x27;&amp;&#x27;&lt;/a&gt;"
        );
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }
}
