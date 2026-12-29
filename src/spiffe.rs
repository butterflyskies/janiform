//! JWT-SVID verification for registered workloads (ADR-0025).
//!
//! The host feeds [`SpiffeTrust`] complete snapshots of its trust domains'
//! JWK Sets; janiform fetches nothing. A credential is checked only against
//! the keys of the registered SPIFFE ID's own trust domain, and only while
//! the snapshot is fresh.
//!
//! The accepted profile is narrower than the JWT-SVID standard's: ES256 with
//! a P-256 key, or RS256 with an RSA key of at least 2048 bits. `ring` checks
//! every signature.
//!
//! A JWT-SVID may be presented again until it expires. Nothing here consumes
//! it (ADR-0025, "Replay and issuance").

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwapOption;
use base64::Engine as _;
use ring::signature::{
    RsaPublicKeyComponents, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED, RSA_PKCS1_2048_8192_SHA256,
};
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::bearer::{instant, object};

/// The most trust domains one [`SpiffeTrust`] holds.
const MAX_TRUST_DOMAINS: usize = 256;
/// The most bytes of one trust domain's JWK Set.
const MAX_BUNDLE_BYTES: usize = 256 * 1024;
/// The most usable keys of one trust domain. A credential that names no key
/// is tried against each, so this bounds the work a request can cause.
const MAX_KEYS: usize = 16;
/// The most bytes of a compact JWT-SVID.
const MAX_SVID_BYTES: usize = 8 * 1024;
/// The most bytes of a SPIFFE ID (SPIFFE-ID, section 2.3).
const MAX_ID_BYTES: usize = 2048;
/// The most bytes of a trust domain name (SPIFFE-ID, section 2.3).
const MAX_TRUST_DOMAIN_BYTES: usize = 255;

/// The JWK members that hold private or symmetric key material (RFC 7518,
/// sections 6.2.2, 6.3.2 and 6.4.1).
const PRIVATE_MEMBERS: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

/// SPIFFE trust was misconfigured, or a snapshot was refused. No variant
/// carries any of the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SpiffeError {
    /// No trust domain was configured.
    #[error("no SPIFFE trust domain is configured")]
    NoTrustDomain,
    /// A configured name is not a canonical SPIFFE trust domain (1 to
    /// 255 lowercase letters, digits, `.`, `-` and `_`), or a Workload
    /// API map key is not exactly `spiffe://` followed by such a name.
    #[error("a SPIFFE trust domain name is not canonical")]
    InvalidTrustDomain,
    /// A trust domain is given twice.
    #[error("a SPIFFE trust domain is given twice")]
    DuplicateTrustDomain,
    /// More trust domains are configured than janiform holds.
    #[error("too many SPIFFE trust domains are configured")]
    TooManyTrustDomains,
    /// A snapshot names a trust domain that is not configured.
    #[error("a snapshot names a SPIFFE trust domain that is not configured")]
    UnknownTrustDomain,
    /// A limit is zero, or the freshness deadline cannot be represented.
    #[error("a SPIFFE time limit is zero or too large")]
    InvalidLimit,
    /// A trust domain's JWK Set is not one janiform can use safely: it is
    /// too large or not a JWK Set, gives a member or a key id twice, holds
    /// private key material or a structurally malformed candidate key,
    /// or has too many candidate keys.
    #[error("a SPIFFE trust domain's JWK Set is malformed")]
    Malformed,
}

/// The trust domains whose JWT-SVIDs may authenticate registered workloads,
/// and the keys the host last supplied for them (ADR-0025).
///
/// Clones share one snapshot: a [`replace`](Self::replace) or
/// [`replace_jwt_bundles`](Self::replace_jwt_bundles) through any of them
/// is seen by all. Until the first one, nothing authenticates.
#[derive(Clone)]
pub struct SpiffeTrust {
    shared: Arc<Shared>,
}

struct Shared {
    domains: BTreeSet<String>,
    max_age: Duration,
    max_remaining: Duration,
    snapshot: ArcSwapOption<Snapshot>,
}

/// One complete update from the host, never changed once published.
struct Snapshot {
    /// When the host supplied it, on the host clock.
    since: SystemTime,
    /// It is trusted while the host clock is before this.
    deadline: SystemTime,
    keys: HashMap<String, Vec<Key>>,
}

/// Only a dedicated JWT stream establishes the keys' purpose out of band.
#[derive(Clone, Copy)]
enum BundleSource {
    Full,
    FetchJwtBundles,
}

/// One key a trust domain signs JWT-SVIDs with.
struct Key {
    kid: String,
    public: PublicKey,
}

enum PublicKey {
    /// An uncompressed P-256 point: `0x04`, `x`, `y`.
    Es256(Vec<u8>),
    /// The modulus and the exponent, big-endian with no leading zero.
    Rs256 { n: Vec<u8>, e: Vec<u8> },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Alg {
    Es256,
    Rs256,
}

/// Why a JWT-SVID was refused. Logged at `debug` by its tag, never with the
/// credential or anything read from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// The ID is not canonical, or its trust domain is not configured.
    Identity,
    /// No snapshot, or it is outside its freshness window.
    Stale,
    /// Not a compact JWS of JSON objects, or too large.
    Malformed,
    /// The header has a member outside the profile, or a bad value.
    Header,
    /// The algorithm is outside the profile.
    Algorithm,
    /// The trust domain has no key that fits the header.
    NoKey,
    /// The signature does not verify.
    Signature,
    /// `sub` is not the registered SPIFFE ID.
    Subject,
    /// `aud` is not the issuer alone.
    Audience,
    /// `exp` is missing, invalid or reached.
    Expired,
    /// `nbf` is invalid or not reached.
    NotYetValid,
    /// More validity remains than the host allows.
    Lifetime,
}

impl Refusal {
    fn tag(self) -> &'static str {
        match self {
            Refusal::Identity => "identity",
            Refusal::Stale => "stale_trust",
            Refusal::Malformed => "malformed",
            Refusal::Header => "header",
            Refusal::Algorithm => "algorithm",
            Refusal::NoKey => "no_key",
            Refusal::Signature => "signature",
            Refusal::Subject => "subject",
            Refusal::Audience => "audience",
            Refusal::Expired => "expired",
            Refusal::NotYetValid => "not_yet_valid",
            Refusal::Lifetime => "lifetime",
        }
    }
}

impl SpiffeTrust {
    /// Trust in `domains`, named as in `example.org`, holding no keys yet.
    ///
    /// A snapshot is trusted for `max_age` after the host supplies it. A
    /// JWT-SVID is refused when more than `max_remaining` of its validity is
    /// left, so `max_remaining` must fit the lifetimes the domains issue.
    ///
    /// # Errors
    ///
    /// [`SpiffeError::NoTrustDomain`], [`SpiffeError::InvalidTrustDomain`],
    /// [`SpiffeError::DuplicateTrustDomain`] or
    /// [`SpiffeError::TooManyTrustDomains`] for the domains, and
    /// [`SpiffeError::InvalidLimit`] when either limit is zero.
    pub fn new(
        domains: impl IntoIterator<Item = String>,
        max_age: Duration,
        max_remaining: Duration,
    ) -> Result<Self, SpiffeError> {
        if max_age.is_zero() || max_remaining.is_zero() {
            return Err(SpiffeError::InvalidLimit);
        }
        let mut held = BTreeSet::new();
        for domain in domains {
            if !is_trust_domain(&domain) {
                return Err(SpiffeError::InvalidTrustDomain);
            }
            if held.contains(&domain) {
                return Err(SpiffeError::DuplicateTrustDomain);
            }
            if held.len() == MAX_TRUST_DOMAINS {
                return Err(SpiffeError::TooManyTrustDomains);
            }
            held.insert(domain);
        }
        if held.is_empty() {
            return Err(SpiffeError::NoTrustDomain);
        }
        Ok(Self {
            shared: Arc::new(Shared {
                domains: held,
                max_age,
                max_remaining,
                snapshot: ArcSwapOption::empty(),
            }),
        })
    }

    /// Replaces every trust domain's keys with `bundles`, pairs of a trust
    /// domain name (e.g. `example.org`) and its full SPIFFE bundle as JSON,
    /// supplied at `now` on the host's
    /// clock. The host must have obtained them over an authenticated channel.
    ///
    /// This is the whole of what is trusted from here on: a configured
    /// domain that `bundles` leaves out, or gives no usable key, no longer
    /// authenticates anyone. The change is atomic, and the last call wins,
    /// so one host task should make the calls, in order.
    ///
    /// From each set janiform keeps the keys with `use` `jwt-svid` and a
    /// `kid` that are P-256 keys, or RSA keys of at least 2048 bits, and
    /// whose `alg` and `key_ops`, when present, allow verifying ES256 or
    /// RS256 respectively. It ignores the others, except that any private
    /// key material refuses the snapshot. A missing `use` does not qualify:
    /// for the dedicated Workload API stream see [`Self::replace_jwt_bundles`].
    /// A candidate's `key_ops`, if present, must be an array of distinct
    /// strings (RFC 7517, section 4.3). A malformed list refuses the entire
    /// snapshot. A valid list without `verify` excludes only that key.
    ///
    /// Janiform's local policy caps each set at 256 KiB and 16 candidate
    /// keys, bounding verification even without a `kid` in the credential.
    /// These are not SPIFFE limits. Import checks the structure and encoding
    /// of candidates, not mathematical validity. The signature verifier
    /// checks the curve point or RSA parameters when the key is used.
    /// An empty update or any supplied set yielding no candidate keys logs
    /// a warning with counts only once the snapshot is accepted.
    ///
    /// # Errors
    ///
    /// On any error the snapshot in force stays, and so does its freshness
    /// deadline: a failed update extends no trust.
    /// [`SpiffeError::UnknownTrustDomain`] for a domain not configured,
    /// [`SpiffeError::DuplicateTrustDomain`] for one given twice,
    /// [`SpiffeError::Malformed`] for a JWK Set that cannot be used, and
    /// [`SpiffeError::InvalidLimit`] when the deadline cannot be represented.
    pub fn replace(
        &self,
        bundles: impl IntoIterator<Item = (String, String)>,
        now: SystemTime,
    ) -> Result<(), SpiffeError> {
        self.install(bundles, now, BundleSource::Full)
    }

    /// Replaces trust from one complete, authenticated SPIRE Workload API
    /// `FetchJWTBundles` response. Supply its `bundles` map: keys are exact
    /// trust domain IDs such as `spiffe://example.org` (no path or trailing
    /// slash), and values are the bytes of each JSON Web Key Set.
    ///
    /// Use this only for that JWT-only stream. SPIRE's `StandardJWKS` can
    /// omit `use`: the stream itself establishes the purpose of these keys.
    /// A present `use` still has to be `jwt-svid` for a key to qualify.
    /// Never pass a full SPIFFE bundle here: use [`Self::replace`] instead.
    /// Its bounds, freshness, atomic replacement and removal rules apply.
    ///
    /// On `PermissionDenied` from `FetchJWTBundles`, the host should clear
    /// trust immediately with `trust.replace_jwt_bundles([], now)`, not
    /// treat the denial as a transient disconnect and wait for expiry.
    ///
    /// # Errors
    ///
    /// [`SpiffeError::InvalidTrustDomain`] for a malformed map key.
    /// All other errors and the effect of a failed update are as for
    /// [`Self::replace`].
    pub fn replace_jwt_bundles(
        &self,
        bundles: impl IntoIterator<Item = (String, Vec<u8>)>,
        now: SystemTime,
    ) -> Result<(), SpiffeError> {
        self.install(bundles, now, BundleSource::FetchJwtBundles)
    }

    fn install<B: AsRef<[u8]>>(
        &self,
        bundles: impl IntoIterator<Item = (String, B)>,
        now: SystemTime,
        source: BundleSource,
    ) -> Result<(), SpiffeError> {
        let deadline = now
            .checked_add(self.shared.max_age)
            .ok_or(SpiffeError::InvalidLimit)?;
        let mut keys = HashMap::new();
        for (domain, jwks) in bundles {
            let domain = match source {
                BundleSource::Full => domain,
                BundleSource::FetchJwtBundles => domain
                    .strip_prefix("spiffe://")
                    .filter(|name| is_trust_domain(name))
                    .ok_or(SpiffeError::InvalidTrustDomain)?
                    .to_owned(),
            };
            if !self.shared.domains.contains(&domain) {
                return Err(SpiffeError::UnknownTrustDomain);
            }
            if keys.contains_key(&domain) {
                return Err(SpiffeError::DuplicateTrustDomain);
            }
            let parsed = parse_bundle(jwks.as_ref(), source).ok_or(SpiffeError::Malformed)?;
            keys.insert(domain, parsed);
        }
        let supplied_domains = keys.len();
        let domains_without_keys = keys.values().filter(|set| set.is_empty()).count();
        self.shared.snapshot.store(Some(Arc::new(Snapshot {
            since: now,
            deadline,
            keys,
        })));
        if supplied_domains == 0 || domains_without_keys > 0 {
            tracing::warn!(
                supplied_domains,
                domains_without_keys,
                "SPIFFE snapshot is empty or has domains with no JWT-SVID candidate keys"
            );
        }
        Ok(())
    }

    /// Whether `spiffe_id` may be registered: a canonical workload SPIFFE ID
    /// in a configured trust domain.
    pub(crate) fn accepts(&self, spiffe_id: &str) -> bool {
        self.domain_of(spiffe_id).is_some()
    }

    /// The time of authentication and expiry of the JWT-SVID `compact`
    /// when it authenticates the workload registered as `spiffe_id` to
    /// `issuer`. The issuance limit uses that same clock reading.
    pub(crate) fn verify(
        &self,
        spiffe_id: &str,
        issuer: &str,
        compact: &str,
        clock: impl FnOnce() -> SystemTime,
    ) -> Option<(SystemTime, SystemTime)> {
        self.check(spiffe_id, issuer, compact, clock)
            .inspect_err(|refusal| tracing::debug!(reason = refusal.tag(), "JWT-SVID refused"))
            .ok()
    }

    fn check(
        &self,
        spiffe_id: &str,
        issuer: &str,
        compact: &str,
        clock: impl FnOnce() -> SystemTime,
    ) -> Result<(SystemTime, SystemTime), Refusal> {
        let domain = self.domain_of(spiffe_id).ok_or(Refusal::Identity)?;
        // Pin the snapshot before reading the clock: a concurrent refresh
        // must not make an earlier reading look like a clock rollback.
        let snapshot = self.shared.snapshot.load();
        let now = clock();
        let snapshot = snapshot
            .as_deref()
            .filter(|s| s.since <= now && now < s.deadline)
            .ok_or(Refusal::Stale)?;
        let svid = parse_svid(compact)?;
        let mut candidates = snapshot
            .keys
            .get(domain)
            .into_iter()
            .flatten()
            .filter(|key| {
                key.public.alg() == svid.alg && svid.kid.as_ref().is_none_or(|kid| *kid == key.kid)
            })
            .peekable();
        if candidates.peek().is_none() {
            return Err(Refusal::NoKey);
        }
        if !candidates.any(|key| key.public.verifies(svid.signing_input, &svid.signature)) {
            return Err(Refusal::Signature);
        }

        let claims = members(&svid.payload).ok_or(Refusal::Malformed)?;
        if claims.get("sub").and_then(Value::as_str) != Some(spiffe_id) {
            return Err(Refusal::Subject);
        }
        let audience = match claims.get("aud") {
            Some(Value::String(one)) => Some(one.as_str()),
            Some(Value::Array(all)) => match all.as_slice() {
                [Value::String(one)] => Some(one.as_str()),
                _ => None,
            },
            _ => None,
        };
        if audience != Some(issuer) {
            return Err(Refusal::Audience);
        }
        let date = |value: &Value| value.as_f64().and_then(instant);
        let exp = claims.get("exp").and_then(date).ok_or(Refusal::Expired)?;
        // Live exactly while now < exp, so what remains is never zero.
        let remaining = exp
            .duration_since(now)
            .ok()
            .filter(|left| !left.is_zero())
            .ok_or(Refusal::Expired)?;
        if let Some(nbf) = claims.get("nbf") {
            if date(nbf).is_none_or(|nbf| now < nbf) {
                return Err(Refusal::NotYetValid);
            }
        }
        if remaining > self.shared.max_remaining {
            return Err(Refusal::Lifetime);
        }
        Ok((now, exp))
    }

    /// The configured trust domain of a canonical workload SPIFFE ID.
    fn domain_of<'i>(&self, spiffe_id: &'i str) -> Option<&'i str> {
        workload_domain(spiffe_id).filter(|domain| self.shared.domains.contains(*domain))
    }
}

/// Shows the configuration, never a key or a key id.
impl std::fmt::Debug for SpiffeTrust {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpiffeTrust")
            .field("domains", &self.shared.domains)
            .field("max_age", &self.shared.max_age)
            .field("max_remaining", &self.shared.max_remaining)
            .finish_non_exhaustive()
    }
}

impl PublicKey {
    fn alg(&self) -> Alg {
        match self {
            PublicKey::Es256(_) => Alg::Es256,
            PublicKey::Rs256 { .. } => Alg::Rs256,
        }
    }

    /// Whether `signature` is this key's over `message`. `ring` also refuses
    /// a point off the curve and an RSA modulus or exponent out of range.
    fn verifies(&self, message: &[u8], signature: &[u8]) -> bool {
        match self {
            PublicKey::Es256(point) => UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
                .verify(message, signature)
                .is_ok(),
            PublicKey::Rs256 { n, e } => RsaPublicKeyComponents {
                n: n.as_slice(),
                e: e.as_slice(),
            }
            .verify(&RSA_PKCS1_2048_8192_SHA256, message, signature)
            .is_ok(),
        }
    }
}

/// Whether `name` is a canonical trust domain name (SPIFFE-ID, section 2.1).
fn is_trust_domain(name: &str) -> bool {
    (1..=MAX_TRUST_DOMAIN_BYTES).contains(&name.len())
        && name
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_'))
}

/// The trust domain of `id`, when it is a canonical SPIFFE ID that names a
/// workload (SPIFFE-ID, section 2). One with no path names the trust domain
/// itself. The character sets leave no room for a port, user information, a
/// query, a fragment or percent-encoding.
fn workload_domain(id: &str) -> Option<&str> {
    if id.len() > MAX_ID_BYTES {
        return None;
    }
    let (domain, path) = id.strip_prefix("spiffe://")?.split_once('/')?;
    let canonical = is_trust_domain(domain)
        && path.split('/').all(|segment| {
            !matches!(segment, "" | "." | "..")
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        });
    canonical.then_some(domain)
}

/// A compact JWS whose header fits the profile. Nothing in it is verified.
struct Svid<'t> {
    alg: Alg,
    kid: Option<String>,
    signing_input: &'t [u8],
    payload: Vec<u8>,
    signature: Vec<u8>,
}

/// Splits a compact JWS and checks its header: `alg`, and optionally `kid`
/// and `typ`, and no other member (JWT-SVID, section 2).
fn parse_svid(compact: &str) -> Result<Svid<'_>, Refusal> {
    if compact.len() > MAX_SVID_BYTES {
        return Err(Refusal::Malformed);
    }
    let (signing_input, signature) = compact.rsplit_once('.').ok_or(Refusal::Malformed)?;
    // A further `.` in the payload is not base64url, so it fails to decode.
    let (header, payload) = signing_input.split_once('.').ok_or(Refusal::Malformed)?;
    let header = b64(header)
        .and_then(|json| members(&json))
        .ok_or(Refusal::Malformed)?;
    let payload = b64(payload).ok_or(Refusal::Malformed)?;
    let signature = b64(signature).ok_or(Refusal::Malformed)?;

    if header
        .keys()
        .any(|name| !matches!(name.as_str(), "alg" | "kid" | "typ"))
    {
        return Err(Refusal::Header);
    }
    let alg = match header.get("alg").and_then(Value::as_str) {
        Some("ES256") => Alg::Es256,
        Some("RS256") => Alg::Rs256,
        _ => return Err(Refusal::Algorithm),
    };
    if header
        .get("typ")
        .is_some_and(|typ| !matches!(typ.as_str(), Some("JWT" | "JOSE")))
    {
        return Err(Refusal::Header);
    }
    let kid = match header.get("kid") {
        None => None,
        Some(Value::String(kid)) if !kid.is_empty() => Some(kid.clone()),
        Some(_) => return Err(Refusal::Header),
    };
    Ok(Svid {
        alg,
        kid,
        signing_input: signing_input.as_bytes(),
        payload,
        signature,
    })
}

/// The `sub` of the JWT-SVID `compact`, which nothing has verified. It may
/// only pick the registered client that [`SpiffeTrust::verify`] then checks
/// the credential against.
pub(crate) fn unverified_subject(compact: &str) -> Option<String> {
    let claims = members(&parse_svid(compact).ok()?.payload)?;
    claims.get("sub")?.as_str().map(str::to_owned)
}

/// A JWK Set (RFC 7517, section 5). Its other members, such as the SPIFFE
/// refresh hint, are the host's to act on.
#[derive(Deserialize)]
struct Bundle {
    keys: Vec<Members>,
}

/// The keys of a trust domain's JWK Set that may verify a JWT-SVID, or
/// `None` when the set is refused as a whole.
fn parse_bundle(jwks: &[u8], source: BundleSource) -> Option<Vec<Key>> {
    if jwks.len() > MAX_BUNDLE_BYTES {
        return None;
    }
    let (bundle, _): (Bundle, _) = object(jwks)?;
    let mut kids = HashSet::new();
    let mut keys = Vec::new();
    for Members(jwk) in &bundle.keys {
        if PRIVATE_MEMBERS.iter().any(|name| jwk.contains_key(*name)) {
            return None;
        }
        match (source, text(jwk, "use")?) {
            (_, Some("jwt-svid")) | (BundleSource::FetchJwtBundles, None) => {}
            _ => continue,
        }
        let Some(kid) = text(jwk, "kid")? else {
            continue;
        };
        // Counted for keys outside the profile too: an id that names two of
        // the domain's keys is ambiguous whether or not janiform uses both.
        if kid.is_empty() || !kids.insert(kid) {
            return None;
        }
        if let Some(public) = parse_key(jwk)? {
            if keys.len() == MAX_KEYS {
                return None;
            }
            keys.push(Key {
                kid: kid.to_string(),
                public,
            });
        }
    }
    Some(keys)
}

/// The public key of `jwk`: `Some(None)` when it is outside the profile,
/// and `None` when it is broken.
fn parse_key(jwk: &Map<String, Value>) -> Option<Option<PublicKey>> {
    let alg = text(jwk, "alg")?;
    if let Some(ops) = jwk.get("key_ops") {
        let mut operations = HashSet::new();
        for op in ops.as_array()? {
            if !operations.insert(op.as_str()?) {
                return None;
            }
        }
        if !operations.contains("verify") {
            return Some(None);
        }
    }
    match text(jwk, "kty")?? {
        "EC" => {
            if text(jwk, "crv")?? != "P-256" || alg.is_some_and(|alg| alg != "ES256") {
                return Some(None);
            }
            let (x, y) = (b64(text(jwk, "x")??)?, b64(text(jwk, "y")??)?);
            if x.len() != 32 || y.len() != 32 {
                return None;
            }
            Some(Some(PublicKey::Es256([&[4u8][..], &x, &y].concat())))
        }
        "RSA" => {
            if alg.is_some_and(|alg| alg != "RS256") {
                return Some(None);
            }
            let (n, e) = (b64(text(jwk, "n")??)?, b64(text(jwk, "e")??)?);
            // Both take the fewest bytes they can (RFC 7518, section 6.3.1).
            let (&n_top, &e_top) = (n.first()?, e.first()?);
            if n_top == 0 || e_top == 0 {
                return None;
            }
            // 2048 bits exactly: `ring` rounds a modulus up to whole bytes.
            if n.len() < 256 || (n.len() == 256 && n_top < 0x80) {
                return Some(None);
            }
            Some(Some(PublicKey::Rs256 { n, e }))
        }
        _ => Some(None),
    }
}

/// The string member `name`: `Some(None)` when absent, and `None` when it is
/// not a string.
fn text<'j>(jwk: &'j Map<String, Value>, name: &str) -> Option<Option<&'j str>> {
    match jwk.get(name) {
        None => Some(None),
        Some(value) => value.as_str().map(Some),
    }
}

/// Unpadded base64url, refusing non-zero trailing bits.
fn b64(text: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .ok()
}

/// The members of the JSON object `json`, when none is given twice.
fn members(json: &[u8]) -> Option<Map<String, Value>> {
    serde_json::from_slice(json)
        .ok()
        .map(|Members(members)| members)
}

/// A JSON object that gives no member twice. Unlike [`object`], it can be
/// read inside another value, as each key of a JWK Set is.
struct Members(Map<String, Value>);

impl<'de> Deserialize<'de> for Members {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visit;
        impl<'de> serde::de::Visitor<'de> for Visit {
            type Value = Members;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object with no member given twice")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Members, A::Error> {
                let mut members = Map::new();
                while let Some((name, value)) = map.next_entry::<String, Value>()? {
                    if members.insert(name, value).is_some() {
                        return Err(serde::de::Error::custom("a member given twice"));
                    }
                }
                Ok(Members(members))
            }
        }
        d.deserialize_map(Visit)
    }
}

#[cfg(test)]
mod tests;
