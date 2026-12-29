//! An export's bytes (ADR-0023 D103): one line of JSON, the header, then
//! the body, one JSON object with a section for each store.
//!
//! Every value keeps its shape exactly (invariant 55): an instant as
//! seconds and nanoseconds, a bound the stores hold as never as `null`, an
//! id as a JSON string (one holding a NUL included), a digest or a seed as
//! base64url, a generation as an unsigned 64-bit number. Each section is in
//! canonical order, so two exports of one state at one `now` have the same
//! body, byte for byte, whatever backend wrote them.
//!
//! Decoding checks, in this order, before anything is used: the format
//! name; the version; the header, strictly; the body's length and SHA-256;
//! the body, strictly; the counts against the header; and then what each
//! section must be (a count a shipped store holds, a valid ring, policies
//! Cedar parses). A [`DecodeError`] names the part and the kind of failure,
//! never a value it met: serde's own messages, which can quote one, are
//! dropped (invariant 54).

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use serde::de::value::MapAccessDeserializer;
use serde::de::{self, IntoDeserializer as _, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::Digest as _;

use super::{Contents, Export, ExportSection, GrantCounts, Ring, RingKey, SigningKeyCounts};
use crate::grants::digest::{AssertionDigest, ConsentDigest, SubjectDigest};
use crate::grants::{
    AssertionRecord, CodeRecord, CodeTombstone, ConsentRecord, GrantExport, GrantId, GrantRecord,
    GrantState, RefreshRecord, Revocation, SubjectGeneration, TokenDigest,
};
use crate::keys::{check_shape, KeyRing, KeyState, PrivateKey, SigningAlgorithm, SigningKey};
use crate::policy::Policies;
use crate::principal::{ClientId, IssuerId, SubjectId};
use crate::session::{SessionDigest, SessionRecord};

/// The header's `format`.
pub(crate) const FORMAT: &str = "janiform-export";

/// The format version this release writes, and the newest it reads. It
/// rises when what a section holds changes, not with a store's schema.
/// Version 2 names each signing key's algorithm; in version 1 every key is
/// Ed25519 (ADR-0027 D117). Version 3 can hold an RS256 key, whose private
/// half is not a seed (D126).
pub(crate) const VERSION: u64 = 3;

/// The largest count a shipped SQL store keeps: a subject's generation, a
/// grant's, and a subject entry's cutoff are `bigint`s (D103).
const MAX_COUNT: u64 = i64::MAX as u64;

/// An export refused by [`Export::decode`] (ADR-0023 D103). It names the
/// part and the kind of failure, never a value the bytes held (invariant
/// 54).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    /// The header's format name is not `janiform-export`: these bytes are
    /// not a janiform export.
    #[error("not a janiform export: the header names another format")]
    Format,
    /// The header's version is not one this release reads: newer than it,
    /// or 0. It is never read on a best effort; an export taken by this
    /// release is.
    #[error("export format version {version} is not one this release reads (1 to {VERSION})")]
    Version {
        /// The version the header names.
        version: u64,
    },
    /// The body is not as long as the header says: it was cut short, or
    /// has bytes added.
    #[error("the body's length is not the header's: the export is cut short or damaged")]
    Length,
    /// The body's SHA-256 is not the header's: it was damaged. The digest
    /// catches damage; it is not authentication.
    #[error("the body's SHA-256 is not the header's: the export is damaged")]
    Digest,
    /// A part does not decode strictly: it is not JSON, a field is
    /// unknown, missing or of the wrong type, or a value is not in its
    /// shape (an instant's nanoseconds past a second, a digest not 32
    /// bytes). `part` is `header`, `body`, or a section's name.
    #[error("the {part} does not decode strictly")]
    Malformed {
        /// `header`, `body`, `grants`, `signing_keys`, `sessions` or
        /// `policies`.
        part: &'static str,
    },
    /// A section's count, or whether it is there at all, is not what the
    /// header says.
    #[error("the {section} section does not hold what the header counts")]
    Count {
        /// The section.
        section: ExportSection,
    },
    /// A section holds a count past what a shipped store keeps: a
    /// subject's generation, a grant's, or a subject entry's cutoff past
    /// `i64::MAX` (D103).
    #[error("the {section} section holds a count past what a shipped store keeps")]
    OutOfRange {
        /// The section.
        section: ExportSection,
    },
    /// A section decodes and is not valid: a ring with other than one
    /// Current key, more than one Next, a key id twice, keys at generation
    /// 0, a private key whose key id is not the one given, an RSA one that
    /// is not 3,072 bits, or private keys on some keys and not others, or
    /// not as the header says; policies that
    /// [`Policies::parse`] refuses; or grants or sessions holding two
    /// records under one key, which no store's export holds and no import
    /// could write (refused here, before an import writes anything).
    #[error("the {section} section is not valid")]
    Invalid {
        /// The section.
        section: ExportSection,
    },
}

/// Whether every count of `grants` is one a shipped store holds (D103):
/// the SQL stores keep a subject's generation, a grant's and a subject
/// entry's cutoff in a `bigint`.
pub(crate) fn within_range(grants: &GrantExport) -> bool {
    grants.subjects.iter().all(|s| s.generation <= MAX_COUNT)
        && grants.grants.iter().all(|g| g.generation <= MAX_COUNT)
        && grants.revocations.iter().all(|r| match r {
            Revocation::Subject { below, .. } => *below <= MAX_COUNT,
            Revocation::Token { .. } | Revocation::Grant { .. } => true,
        })
}

impl GrantCounts {
    /// The count of each kind of record in `grants`.
    pub(crate) fn of(grants: &GrantExport) -> Self {
        Self {
            codes: len(grants.codes.len()),
            tombstones: len(grants.tombstones.len()),
            grants: len(grants.grants.len()),
            refresh_tokens: grants.grants.iter().map(|g| len(g.refresh.len())).sum(),
            subjects: len(grants.subjects.len()),
            revocations: len(grants.revocations.len()),
            consents: len(grants.consents.len()),
            assertions: len(grants.assertions.len()),
        }
    }
}

/// A length as the header counts it.
pub(crate) fn len(n: usize) -> u64 {
    u64::try_from(n).expect("a usize fits a u64 on every platform janiform builds for")
}

// ---------------------------------------------------------------------------
// Values.

/// An instant as whole seconds since the epoch, rounded down, and the
/// nanoseconds past them, `0..1_000_000_000`: an instant before the epoch
/// has negative seconds. The shape the SQL stores keep (invariant 55).
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Instant {
    secs: i64,
    nanos: u32,
}

impl From<SystemTime> for Instant {
    fn from(t: SystemTime) -> Self {
        let (secs, nanos): (i128, u32) = match t.duration_since(UNIX_EPOCH) {
            Ok(d) => (i128::from(d.as_secs()), d.subsec_nanos()),
            Err(before) => {
                let d = before.duration();
                let secs = -i128::from(d.as_secs());
                match d.subsec_nanos() {
                    0 => (secs, 0),
                    n => (secs - 1, 1_000_000_000 - n),
                }
            }
        };
        Self {
            secs: i64::try_from(secs)
                .expect("a SystemTime's seconds fit an i64 on every platform janiform builds for"),
            nanos,
        }
    }
}

impl Instant {
    /// The instant this is, or `None` for nanoseconds past a second or an
    /// instant a `SystemTime` cannot hold.
    fn time(self) -> Option<SystemTime> {
        if self.nanos >= 1_000_000_000 {
            return None;
        }
        let whole = if self.secs >= 0 {
            UNIX_EPOCH.checked_add(Duration::from_secs(self.secs.unsigned_abs()))
        } else {
            UNIX_EPOCH.checked_sub(Duration::from_secs(self.secs.unsigned_abs()))
        }?;
        whole.checked_add(Duration::from_nanos(u64::from(self.nanos)))
    }
}

/// An instant that may be never, as `null`.
fn time_opt(t: Option<Instant>) -> Result<Option<SystemTime>, ()> {
    t.map(|t| t.time().ok_or(())).transpose()
}

/// 32 bytes, a digest or a seed, as base64url without padding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct B64([u8; 32]);

impl Serialize for B64 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(self.0))
    }
}

impl<'de> Deserialize<'de> for B64 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(text.as_bytes())
            .map_err(|_| serde::de::Error::custom("not base64url"))?;
        let bytes: [u8; 32] = bytes
            .try_into()
            .map_err(|_| serde::de::Error::custom("not 32 bytes"))?;
        Ok(Self(bytes))
    }
}

/// A PKCS#8 document, as base64url without padding.
struct Pkcs8(Vec<u8>);

impl Serialize for Pkcs8 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for Pkcs8 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(String::deserialize(d)?)
            .map(Self)
            .map_err(|_| serde::de::Error::custom("not base64url"))
    }
}

/// A variant with no fields, as the string an export writes: a map of its
/// name to `null`, which serde also takes for one, is refused.
fn by_name<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<T, D::Error> {
    T::deserialize(String::deserialize(d)?.into_deserializer())
}

// ---------------------------------------------------------------------------
// The header.

/// What a reader looks at before anything else: the format name and the
/// version, read leniently, so that a newer version's header, whatever
/// else it holds, is refused for its version.
#[derive(Deserialize)]
struct Leading {
    format: String,
    version: u64,
}

/// The header, the same in every version.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    format: String,
    version: u64,
    /// The janiform version that wrote the export.
    janiform: String,
    /// D100's `now`.
    exported_at: Instant,
    /// Whether the ring's private keys are in (D101), an RSA key's PKCS#8
    /// document included.
    signing_key_seeds: bool,
    /// The sections present, each with its count.
    sections: Sections,
    body_length: u64,
    body_sha256: B64,
}

/// The sections present in the body, each with its count: sessions are
/// present exactly when they were asked for (D101).
#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Sections {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    grants: Option<GrantCountsWire>,
    /// The keys in the ring.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signing_keys: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sessions: Option<u64>,
    /// The policy sets: 1 when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    policies: Option<u64>,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct GrantCountsWire {
    codes: u64,
    tombstones: u64,
    grants: u64,
    refresh_tokens: u64,
    subjects: u64,
    revocations: u64,
    consents: u64,
    assertions: u64,
}

impl From<GrantCounts> for GrantCountsWire {
    fn from(c: GrantCounts) -> Self {
        Self {
            codes: c.codes,
            tombstones: c.tombstones,
            grants: c.grants,
            refresh_tokens: c.refresh_tokens,
            subjects: c.subjects,
            revocations: c.revocations,
            consents: c.consents,
            assertions: c.assertions,
        }
    }
}

impl From<GrantCountsWire> for GrantCounts {
    fn from(c: GrantCountsWire) -> Self {
        Self {
            codes: c.codes,
            tombstones: c.tombstones,
            grants: c.grants,
            refresh_tokens: c.refresh_tokens,
            subjects: c.subjects,
            revocations: c.revocations,
            consents: c.consents,
            assertions: c.assertions,
        }
    }
}

// ---------------------------------------------------------------------------
// The body.

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    grants: Option<GrantsWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signing_keys: Option<RingWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sessions: Option<Vec<SessionWire>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    policies: Option<PoliciesWire>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantsWire {
    codes: Vec<CodeWire>,
    tombstones: Vec<TombstoneWire>,
    grants: Vec<GrantWire>,
    subjects: Vec<SubjectWire>,
    revocations: Vec<RevocationWire>,
    consents: Vec<ConsentWire>,
    assertions: Vec<AssertionWire>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CodeWire {
    digest: B64,
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    subject: String,
    issuer: String,
    scope: Vec<String>,
    resource: String,
    expires_at: Instant,
    refresh_token: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TombstoneWire {
    digest: B64,
    grant: String,
    expires_at: Instant,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum GrantStateWire {
    Pending,
    Active,
    Revoked,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantWire {
    id: String,
    client_id: String,
    issuer: String,
    subject: String,
    #[serde(deserialize_with = "by_name")]
    state: GrantStateWire,
    scope: Vec<String>,
    resource: String,
    generation: u64,
    live_until: Option<Instant>,
    ends_at: Option<Instant>,
    refresh: Vec<RefreshWire>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RefreshWire {
    digest: B64,
    expires_at: Instant,
    used: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SubjectWire {
    digest: B64,
    generation: u64,
    live_until: Option<Instant>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum RevocationWire {
    Token {
        issuer: String,
        jti: String,
        until: Instant,
    },
    Grant {
        grant: String,
        until: Instant,
    },
    Subject {
        issuer: String,
        subject: String,
        below: u64,
        until: Instant,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConsentWire {
    digest: B64,
    scope: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssertionWire {
    digest: B64,
    exp: Instant,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RingWire {
    generation: u64,
    /// Sorted by key id.
    keys: Vec<KeyWire>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyWire {
    kid: String,
    /// On every key from version 2 on, and on none of version 1.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    alg: Option<AlgorithmWire>,
    created_at: Instant,
    #[serde(deserialize_with = "key_state")]
    state: KeyStateWire,
    /// The private half of an Ed25519 or ML-DSA key, only when the private
    /// keys were asked for (D101).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    seed: Option<B64>,
    /// The private half of an RS256 key, likewise; from version 3 on.
    #[serde(
        default,
        deserialize_with = "present_pkcs8",
        skip_serializing_if = "Option::is_none"
    )]
    rsa_pkcs8: Option<Pkcs8>,
}

/// A document where one is given: `null` is refused, not read as absent.
fn present_pkcs8<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Pkcs8>, D::Error> {
    Pkcs8::deserialize(d).map(Some)
}

/// A key's signature algorithm, by its fully specified name in a JWS (RFC
/// 9864 for `Ed25519`, RFC 7518 for `RS256`, RFC 9964 for the others).
#[derive(Clone, Copy, Serialize, Deserialize)]
enum AlgorithmWire {
    Ed25519,
    #[serde(rename = "ML-DSA-65")]
    MlDsa65,
    #[serde(rename = "ML-DSA-87")]
    MlDsa87,
    /// From version 3 on.
    #[serde(rename = "RS256")]
    Rs256,
}

/// An algorithm where one is given, as [`by_name`] reads it: `null` is
/// refused, not read as absent.
fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<AlgorithmWire>, D::Error> {
    by_name(d).map(Some)
}

impl From<SigningAlgorithm> for AlgorithmWire {
    fn from(algorithm: SigningAlgorithm) -> Self {
        match algorithm {
            SigningAlgorithm::Ed25519 => Self::Ed25519,
            SigningAlgorithm::MlDsa65 => Self::MlDsa65,
            SigningAlgorithm::MlDsa87 => Self::MlDsa87,
            SigningAlgorithm::Rs256 => Self::Rs256,
        }
    }
}

impl From<AlgorithmWire> for SigningAlgorithm {
    fn from(algorithm: AlgorithmWire) -> Self {
        match algorithm {
            AlgorithmWire::Ed25519 => Self::Ed25519,
            AlgorithmWire::MlDsa65 => Self::MlDsa65,
            AlgorithmWire::MlDsa87 => Self::MlDsa87,
            AlgorithmWire::Rs256 => Self::Rs256,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum KeyStateWire {
    Next,
    Current { since: Instant },
    Retired { at: Instant },
}

/// A key's state in the one form an export writes it: `next` as
/// [`by_name`] reads it, the states with fields as a map.
fn key_state<'de, D: Deserializer<'de>>(d: D) -> Result<KeyStateWire, D::Error> {
    struct State;

    impl<'de> Visitor<'de> for State {
        type Value = KeyStateWire;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a key's state")
        }

        fn visit_str<E: de::Error>(self, name: &str) -> Result<KeyStateWire, E> {
            by_name(name.into_deserializer())
        }

        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<KeyStateWire, A::Error> {
            match KeyStateWire::deserialize(MapAccessDeserializer::new(map))? {
                KeyStateWire::Next => Err(de::Error::custom("next as a map")),
                state => Ok(state),
            }
        }
    }

    d.deserialize_any(State)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionWire {
    digest: B64,
    issuer: String,
    subject: String,
    expires_at: Instant,
    auth_time: Option<Instant>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PoliciesWire {
    /// The Cedar policy source, byte for byte.
    policy: String,
    /// The host's Cedar schema source, byte for byte.
    schema: String,
}

// ---------------------------------------------------------------------------
// Encoding.

/// The header line, then the body (D103).
pub(crate) fn encode(export: &Export) -> Vec<u8> {
    let body = Body {
        grants: export.grants.as_ref().map(grants_wire),
        signing_keys: export.signing_keys.as_ref().map(ring_wire),
        sessions: export
            .sessions
            .as_ref()
            .map(|s| s.iter().map(session_wire).collect()),
        policies: export.policies.as_ref().map(|p| PoliciesWire {
            policy: p.policy_source().to_string(),
            schema: p.schema_source().to_string(),
        }),
    };
    let body = serde_json::to_vec(&body).expect("an export's body is JSON with string keys");
    let c = &export.contents;
    let header = Header {
        format: FORMAT.to_string(),
        version: VERSION,
        janiform: c.janiform_version.clone(),
        exported_at: c.exported_at.into(),
        signing_key_seeds: c.signing_keys.is_some_and(|k| k.seeds),
        sections: Sections {
            grants: c.grants.map(Into::into),
            signing_keys: c.signing_keys.map(|k| k.keys),
            sessions: c.sessions,
            policies: c.policies.then_some(1),
        },
        body_length: len(body.len()),
        body_sha256: B64(sha2::Sha256::digest(&body).into()),
    };
    let mut bytes =
        serde_json::to_vec(&header).expect("an export's header is JSON with string keys");
    bytes.push(b'\n');
    bytes.extend_from_slice(&body);
    bytes
}

fn grants_wire(g: &GrantExport) -> GrantsWire {
    GrantsWire {
        codes: g
            .codes
            .iter()
            .map(|c| CodeWire {
                digest: B64(*c.digest.as_bytes()),
                client_id: c.client_id.as_str().to_string(),
                redirect_uri: c.redirect_uri.clone(),
                code_challenge: c.code_challenge.clone(),
                subject: c.subject.as_str().to_string(),
                issuer: c.issuer.as_str().to_string(),
                scope: c.scope.clone(),
                resource: c.resource.clone(),
                expires_at: c.expires_at.into(),
                refresh_token: c.refresh_token,
            })
            .collect(),
        tombstones: g
            .tombstones
            .iter()
            .map(|t| TombstoneWire {
                digest: B64(*t.digest.as_bytes()),
                grant: t.grant.as_str().to_string(),
                expires_at: t.expires_at.into(),
            })
            .collect(),
        grants: g
            .grants
            .iter()
            .map(|r| GrantWire {
                id: r.id.as_str().to_string(),
                client_id: r.client_id.as_str().to_string(),
                issuer: r.issuer.as_str().to_string(),
                subject: r.subject.as_str().to_string(),
                state: match r.state {
                    GrantState::Pending => GrantStateWire::Pending,
                    GrantState::Active => GrantStateWire::Active,
                    GrantState::Revoked => GrantStateWire::Revoked,
                },
                scope: r.scope.clone(),
                resource: r.resource.clone(),
                generation: r.generation,
                live_until: r.live_until.map(Into::into),
                ends_at: r.ends_at.map(Into::into),
                refresh: r
                    .refresh
                    .iter()
                    .map(|t| RefreshWire {
                        digest: B64(*t.digest.as_bytes()),
                        expires_at: t.expires_at.into(),
                        used: t.used,
                    })
                    .collect(),
            })
            .collect(),
        subjects: g
            .subjects
            .iter()
            .map(|s| SubjectWire {
                digest: B64(*s.digest.as_bytes()),
                generation: s.generation,
                live_until: s.live_until.map(Into::into),
            })
            .collect(),
        revocations: g
            .revocations
            .iter()
            .map(|r| match r {
                Revocation::Token { issuer, jti, until } => RevocationWire::Token {
                    issuer: issuer.as_str().to_string(),
                    jti: jti.clone(),
                    until: (*until).into(),
                },
                Revocation::Grant { grant, until } => RevocationWire::Grant {
                    grant: grant.as_str().to_string(),
                    until: (*until).into(),
                },
                Revocation::Subject {
                    issuer,
                    subject,
                    below,
                    until,
                } => RevocationWire::Subject {
                    issuer: issuer.as_str().to_string(),
                    subject: subject.as_str().to_string(),
                    below: *below,
                    until: (*until).into(),
                },
            })
            .collect(),
        consents: g
            .consents
            .iter()
            .map(|c| ConsentWire {
                digest: B64(*c.digest.as_bytes()),
                scope: c.scope.clone(),
            })
            .collect(),
        assertions: g
            .assertions
            .iter()
            .map(|a| AssertionWire {
                digest: B64(*a.digest.as_bytes()),
                exp: a.exp.into(),
            })
            .collect(),
    }
}

fn state_wire(state: KeyState) -> KeyStateWire {
    match state {
        KeyState::Next => KeyStateWire::Next,
        KeyState::Current { since } => KeyStateWire::Current {
            since: since.into(),
        },
        KeyState::Retired { at } => KeyStateWire::Retired { at: at.into() },
    }
}

/// The ring, its keys sorted by key id (canonical order).
fn ring_wire(ring: &Ring) -> RingWire {
    let mut keys: Vec<KeyWire> = match ring {
        Ring::Seeded(ring) => ring
            .keys()
            .iter()
            .map(|k| {
                let (seed, rsa_pkcs8) = match k.private() {
                    PrivateKey::Ed25519(seed)
                    | PrivateKey::MlDsa65(seed)
                    | PrivateKey::MlDsa87(seed) => (Some(B64(*seed)), None),
                    PrivateKey::Rs256(key) => (None, Some(Pkcs8(key.pkcs8().to_vec()))),
                };
                KeyWire {
                    kid: k.kid().to_string(),
                    alg: Some(k.algorithm().into()),
                    created_at: k.created_at().into(),
                    state: state_wire(k.state()),
                    seed,
                    rsa_pkcs8,
                }
            })
            .collect(),
        Ring::Unseeded { keys, .. } => keys
            .iter()
            .map(|k| KeyWire {
                kid: k.kid.clone(),
                alg: Some(k.algorithm.into()),
                created_at: k.created_at.into(),
                state: state_wire(k.state),
                seed: None,
                rsa_pkcs8: None,
            })
            .collect(),
    };
    keys.sort_by(|a, b| a.kid.as_bytes().cmp(b.kid.as_bytes()));
    RingWire {
        generation: ring.generation(),
        keys,
    }
}

fn session_wire(s: &SessionRecord) -> SessionWire {
    SessionWire {
        digest: B64(*s.digest.as_bytes()),
        issuer: s.issuer.as_str().to_string(),
        subject: s.subject.as_str().to_string(),
        expires_at: s.expires_at.into(),
        auth_time: s.auth_time.map(Into::into),
    }
}

// ---------------------------------------------------------------------------
// Decoding.

/// [`Export::decode`].
pub(crate) fn decode(bytes: &[u8]) -> Result<Export, DecodeError> {
    let malformed = |part| DecodeError::Malformed { part };
    let newline = bytes
        .iter()
        .position(|&b| b == b'\n')
        .ok_or(malformed("header"))?;
    let (head, body) = (&bytes[..newline], &bytes[newline + 1..]);
    let leading: Leading = serde_json::from_slice(head).map_err(|_| malformed("header"))?;
    if leading.format != FORMAT {
        return Err(DecodeError::Format);
    }
    if leading.version == 0 || leading.version > VERSION {
        return Err(DecodeError::Version {
            version: leading.version,
        });
    }
    let header: Header = serde_json::from_slice(head).map_err(|_| malformed("header"))?;
    if len(body.len()) != header.body_length {
        return Err(DecodeError::Length);
    }
    let digest: [u8; 32] = sha2::Sha256::digest(body).into();
    if digest != header.body_sha256.0 {
        return Err(DecodeError::Digest);
    }
    let wire: Body = serde_json::from_slice(body).map_err(|_| malformed(locate(body)))?;

    let count = |section| DecodeError::Count { section };
    let invalid = |section| DecodeError::Invalid { section };

    let grants = wire.grants.map(grants_of).transpose()?;
    let grant_counts = grants.as_ref().map(GrantCounts::of);
    if grant_counts.map(GrantCountsWire::from) != header.sections.grants {
        return Err(count(ExportSection::Grants));
    }
    if grants.as_ref().is_some_and(|g| !within_range(g)) {
        return Err(DecodeError::OutOfRange {
            section: ExportSection::Grants,
        });
    }
    if grants.as_ref().is_some_and(GrantExport::holds_a_key_twice) {
        return Err(invalid(ExportSection::Grants));
    }

    let ring_keys = wire.signing_keys.as_ref().map(|r| len(r.keys.len()));
    if ring_keys != header.sections.signing_keys {
        return Err(count(ExportSection::SigningKeys));
    }
    let signing_keys = match wire.signing_keys {
        Some(ring) => Some(ring_of(ring, header.version, header.signing_key_seeds)?),
        None if header.signing_key_seeds => return Err(invalid(ExportSection::SigningKeys)),
        None => None,
    };

    let sessions = wire
        .sessions
        .map(|s| s.into_iter().map(session_of).collect::<Result<Vec<_>, _>>())
        .transpose()?;
    if sessions.as_ref().map(|s| len(s.len())) != header.sections.sessions {
        return Err(count(ExportSection::Sessions));
    }
    if let Some(s) = &sessions {
        let mut seen = std::collections::HashSet::with_capacity(s.len());
        if !s.iter().all(|r| seen.insert(r.digest)) {
            return Err(invalid(ExportSection::Sessions));
        }
    }

    if header.sections.policies != wire.policies.as_ref().map(|_| 1) {
        return Err(count(ExportSection::Policies));
    }
    let policies = wire
        .policies
        .map(|p| Policies::parse(&p.policy, &p.schema).map(Arc::new))
        .transpose()
        .map_err(|_| invalid(ExportSection::Policies))?;

    let exported_at = header.exported_at.time().ok_or(malformed("header"))?;
    let contents = Contents {
        version: header.version,
        janiform_version: header.janiform,
        exported_at,
        grants: grant_counts,
        signing_keys: signing_keys.as_ref().map(|r: &Ring| SigningKeyCounts {
            keys: r.len(),
            seeds: header.signing_key_seeds,
        }),
        sessions: sessions.as_ref().map(|s| len(s.len())),
        policies: policies.is_some(),
    };
    Ok(Export {
        contents,
        grants,
        signing_keys,
        sessions,
        policies,
    })
}

/// The part of a body that does not decode strictly: the first section
/// that does not, or `body` when the body itself is not an object of
/// known sections, or each section decodes alone (a key given twice).
fn locate(body: &[u8]) -> &'static str {
    let Ok(sections) = serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(body)
    else {
        return "body";
    };
    for (name, value) in sections {
        let fails = match name.as_str() {
            "grants" => serde_json::from_value::<GrantsWire>(value).is_err(),
            "signing_keys" => serde_json::from_value::<RingWire>(value).is_err(),
            "sessions" => serde_json::from_value::<Vec<SessionWire>>(value).is_err(),
            "policies" => serde_json::from_value::<PoliciesWire>(value).is_err(),
            _ => return "body",
        };
        if fails {
            return match name.as_str() {
                "grants" => "grants",
                "signing_keys" => "signing_keys",
                "sessions" => "sessions",
                _ => "policies",
            };
        }
    }
    "body"
}

/// An instant of the `grants` section.
fn grant_time(t: Instant) -> Result<SystemTime, DecodeError> {
    t.time().ok_or(DecodeError::Malformed { part: "grants" })
}

fn grant_time_opt(t: Option<Instant>) -> Result<Option<SystemTime>, DecodeError> {
    time_opt(t).map_err(|()| DecodeError::Malformed { part: "grants" })
}

fn grants_of(g: GrantsWire) -> Result<GrantExport, DecodeError> {
    Ok(GrantExport {
        codes: g
            .codes
            .into_iter()
            .map(|c| {
                Ok(CodeRecord {
                    digest: TokenDigest::from_bytes(c.digest.0),
                    client_id: ClientId::new(c.client_id),
                    redirect_uri: c.redirect_uri,
                    code_challenge: c.code_challenge,
                    subject: SubjectId::new(c.subject),
                    issuer: IssuerId::new(c.issuer),
                    scope: c.scope,
                    resource: c.resource,
                    expires_at: grant_time(c.expires_at)?,
                    refresh_token: c.refresh_token,
                })
            })
            .collect::<Result<_, DecodeError>>()?,
        tombstones: g
            .tombstones
            .into_iter()
            .map(|t| {
                Ok(CodeTombstone {
                    digest: TokenDigest::from_bytes(t.digest.0),
                    grant: GrantId::new(t.grant),
                    expires_at: grant_time(t.expires_at)?,
                })
            })
            .collect::<Result<_, DecodeError>>()?,
        grants: g
            .grants
            .into_iter()
            .map(|r| {
                Ok(GrantRecord {
                    id: GrantId::new(r.id),
                    client_id: ClientId::new(r.client_id),
                    issuer: IssuerId::new(r.issuer),
                    subject: SubjectId::new(r.subject),
                    state: match r.state {
                        GrantStateWire::Pending => GrantState::Pending,
                        GrantStateWire::Active => GrantState::Active,
                        GrantStateWire::Revoked => GrantState::Revoked,
                    },
                    scope: r.scope,
                    resource: r.resource,
                    generation: r.generation,
                    live_until: grant_time_opt(r.live_until)?,
                    ends_at: grant_time_opt(r.ends_at)?,
                    refresh: r
                        .refresh
                        .into_iter()
                        .map(|t| {
                            Ok(RefreshRecord {
                                digest: TokenDigest::from_bytes(t.digest.0),
                                expires_at: grant_time(t.expires_at)?,
                                used: t.used,
                            })
                        })
                        .collect::<Result<_, DecodeError>>()?,
                })
            })
            .collect::<Result<_, DecodeError>>()?,
        subjects: g
            .subjects
            .into_iter()
            .map(|s| {
                Ok(SubjectGeneration {
                    digest: SubjectDigest::from_bytes(s.digest.0),
                    generation: s.generation,
                    live_until: grant_time_opt(s.live_until)?,
                })
            })
            .collect::<Result<_, DecodeError>>()?,
        revocations: g
            .revocations
            .into_iter()
            .map(|r| {
                Ok(match r {
                    RevocationWire::Token { issuer, jti, until } => Revocation::Token {
                        issuer: IssuerId::new(issuer),
                        jti,
                        until: grant_time(until)?,
                    },
                    RevocationWire::Grant { grant, until } => Revocation::Grant {
                        grant: GrantId::new(grant),
                        until: grant_time(until)?,
                    },
                    RevocationWire::Subject {
                        issuer,
                        subject,
                        below,
                        until,
                    } => Revocation::Subject {
                        issuer: IssuerId::new(issuer),
                        subject: SubjectId::new(subject),
                        below,
                        until: grant_time(until)?,
                    },
                })
            })
            .collect::<Result<_, DecodeError>>()?,
        consents: g
            .consents
            .into_iter()
            .map(|c| ConsentRecord {
                digest: ConsentDigest::from_bytes(c.digest.0),
                scope: c.scope,
            })
            .collect(),
        assertions: g
            .assertions
            .into_iter()
            .map(|a| {
                Ok(AssertionRecord {
                    digest: AssertionDigest::from_bytes(a.digest.0),
                    exp: grant_time(a.exp)?,
                })
            })
            .collect::<Result<_, DecodeError>>()?,
    })
}

/// The ring of the `signing_keys` section, held to the rules a ring
/// deserialized from a store is (one Current key, at most one Next, no
/// key id twice), with keys only at a generation past 0, and with private
/// keys on every key or on none, as `seeds` says. A key names its algorithm
/// from version 2 on and does not in version 1, where it is Ed25519; the
/// other way round it is malformed. So is an RS256 key before version 3, and
/// a private half in the form another algorithm has, or in both. A key's id
/// must be the one its private half makes.
fn ring_of(ring: RingWire, version: u64, seeds: bool) -> Result<Ring, DecodeError> {
    const SECTION: ExportSection = ExportSection::SigningKeys;
    let malformed = DecodeError::Malformed {
        part: "signing_keys",
    };
    let invalid = DecodeError::Invalid { section: SECTION };
    let mut keys = Vec::with_capacity(ring.keys.len());
    for k in ring.keys {
        let algorithm = match (version, k.alg) {
            (1, None) => SigningAlgorithm::Ed25519,
            (1, Some(_)) | (_, None) => return Err(malformed),
            (_, Some(alg)) => alg.into(),
        };
        let created_at = k.created_at.time().ok_or(malformed.clone())?;
        let state = match k.state {
            KeyStateWire::Next => KeyState::Next,
            KeyStateWire::Current { since } => KeyState::Current {
                since: since.time().ok_or(malformed.clone())?,
            },
            KeyStateWire::Retired { at } => KeyState::Retired {
                at: at.time().ok_or(malformed.clone())?,
            },
        };
        if version < 3 && (algorithm == SigningAlgorithm::Rs256 || k.rsa_pkcs8.is_some()) {
            return Err(malformed);
        }
        let private = match (algorithm, k.seed, k.rsa_pkcs8) {
            (_, None, None) => None,
            (SigningAlgorithm::Rs256, None, Some(Pkcs8(pkcs8))) => {
                Some(PrivateKey::from_pkcs8(&pkcs8).ok_or(invalid.clone())?)
            }
            (_, Some(B64(seed)), None) => {
                Some(PrivateKey::from_seed(algorithm, seed).ok_or(malformed.clone())?)
            }
            _ => return Err(malformed),
        };
        if private.is_some() != seeds {
            return Err(invalid);
        }
        let key = RingKey {
            kid: k.kid,
            algorithm,
            created_at,
            state,
        };
        keys.push((key, private));
    }
    if !keys.is_empty() && ring.generation == 0 {
        return Err(invalid);
    }
    check_shape(keys.iter().map(|(k, _)| (k.kid.as_str(), k.state)))
        .map_err(|_| invalid.clone())?;
    if seeds {
        let mut signing = Vec::with_capacity(keys.len());
        for (k, private) in keys {
            let private = private.expect("checked above: every key carries its private half");
            let key = SigningKey::from_private(private, k.created_at, k.state);
            if key.kid() != k.kid {
                return Err(invalid);
            }
            signing.push(key);
        }
        let ring = KeyRing::checked(ring.generation, signing).map_err(|_| invalid)?;
        Ok(Ring::Seeded(ring))
    } else {
        Ok(Ring::Unseeded {
            generation: ring.generation,
            keys: keys.into_iter().map(|(k, _)| k).collect(),
        })
    }
}

fn session_of(s: SessionWire) -> Result<SessionRecord, DecodeError> {
    let malformed = DecodeError::Malformed { part: "sessions" };
    Ok(SessionRecord {
        digest: SessionDigest::from_bytes(s.digest.0),
        issuer: IssuerId::new(s.issuer),
        subject: SubjectId::new(s.subject),
        expires_at: s.expires_at.time().ok_or(malformed.clone())?,
        auth_time: time_opt(s.auth_time).map_err(|()| malformed)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An instant before the epoch keeps its shape: negative seconds and
    /// nanoseconds below a second, and comes back as itself.
    #[test]
    fn an_instant_keeps_its_shape_on_either_side_of_the_epoch() {
        for t in [
            UNIX_EPOCH,
            UNIX_EPOCH + Duration::new(2_000_000_000, 123_456_789),
            UNIX_EPOCH - Duration::new(5, 250_000_000),
            UNIX_EPOCH - Duration::from_secs(7),
        ] {
            let i = Instant::from(t);
            assert!(i.nanos < 1_000_000_000);
            assert_eq!(i.time(), Some(t));
        }
        let before = Instant::from(UNIX_EPOCH - Duration::new(5, 250_000_000));
        assert_eq!((before.secs, before.nanos), (-6, 750_000_000));
    }

    /// Nanoseconds past a second are refused, not carried into the next.
    #[test]
    fn nanoseconds_past_a_second_are_refused() {
        let i = Instant {
            secs: 1,
            nanos: 1_000_000_000,
        };
        assert_eq!(i.time(), None);
    }

    /// A field a revocation entry's variant does not have is refused, as
    /// one a struct does not have is.
    #[test]
    fn an_unknown_field_in_an_entry_is_refused() {
        let ok = r#"{"grant":{"grant":"g","until":{"secs":1,"nanos":0}}}"#;
        assert!(serde_json::from_str::<RevocationWire>(ok).is_ok());
        let extra = r#"{"grant":{"grant":"g","until":{"secs":1,"nanos":0},"x":1}}"#;
        assert!(serde_json::from_str::<RevocationWire>(extra).is_err());
        let state = r#"{"current":{"since":{"secs":1,"nanos":0},"x":1}}"#;
        assert!(serde_json::from_str::<KeyStateWire>(state).is_err());
    }
}
