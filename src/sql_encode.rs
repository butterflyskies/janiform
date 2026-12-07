//! How the SQL stores keep values (invariant 55): instants as two
//! columns, whole seconds and nanoseconds since the epoch, with `NULL` for
//! never; long keys as SHA-256 digests, so a 2,048-byte client id beside an
//! issuer and a subject stays far under the btree's row limit; ids as
//! their UTF-8 bytes, so one holding a NUL is kept; scopes as
//! JSON text, in the order given; a `u64` compared only for equality as
//! its 64 bits. Nothing here is Postgres's own: the SQLite store keeps
//! the same shapes. A session's columns and a policy store's parsed copy
//! are here too, so the two session stores and the two policy stores read
//! and write alike, and a pending row's ([`pending`]), for the two pending
//! stores.
//!
//! Shared by the SQL stores, so it lives beside them rather than inside
//! one: `lib.rs` compiles it under either SQL store's feature, `postgres`
//! or `sqlite`. It needs no driver; a store turns [`Undecodable`] into its
//! own error.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use sha2::Digest as _;

use crate::policy::Policies;
use crate::principal::{IssuerId, SubjectId};
use crate::session::{SessionDigest, SessionRecord};

pub(crate) mod pending;

/// A stored value could not be read back as what it should be, or a value
/// could not be put in the shape a column holds. It names the value's
/// kind, never the value (invariant 54).
#[derive(Debug)]
pub(crate) struct Undecodable(pub(crate) &'static str);

/// The kinds of key, so two ids of different kinds that are the same
/// string are never one key: a client's share and a principal's (D57)
/// included.
#[derive(Debug, Clone, Copy)]
#[repr(u8)]
pub(crate) enum Kind {
    Assertion = 1,
    ClientShare = 2,
    PrincipalShare = 3,
    Instance = 4,
    Client = 5,
    Principal = 6,
    Grant = 7,
    Consent = 8,
    TokenEntry = 9,
}

/// The SHA-256 of `kind` and each of `parts`, each part preceded by its
/// length, so no two lists of parts give one key but by a collision.
pub(crate) fn key(kind: Kind, parts: &[&str]) -> Vec<u8> {
    let parts: Vec<&[u8]> = parts.iter().map(|part| part.as_bytes()).collect();
    key_of_bytes(kind, &parts)
}

/// [`key`] of parts given as bytes: the byte `kind`, then each part as
/// its length in bytes, eight bytes big-endian, and the part itself, all
/// hashed with SHA-256. Postgres's version 3 computes the same bytes in
/// SQL (`src/postgres/schema.rs`, `V3`).
pub(crate) fn key_of_bytes(kind: Kind, parts: &[&[u8]]) -> Vec<u8> {
    let mut h = sha2::Sha256::new();
    h.update([kind as u8]);
    for part in parts {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part);
    }
    h.finalize().to_vec()
}

/// The person digest a session is kept with, from its issuer's and
/// subject's bytes: the key the grant stores keep a principal's grants,
/// codes and generation under (`principal_h`), so a person has one digest
/// in every table (ADR-0021 D90, card P2). The session lookup by person
/// reads by it, through an index, and never by the ids in the clear.
pub(crate) fn person_key(issuer: &[u8], subject: &[u8]) -> Vec<u8> {
    key_of_bytes(Kind::Principal, &[issuer, subject])
}

/// `t` as whole seconds since the epoch, rounded down, and the
/// nanoseconds past them, `0..1_000_000_000`, so the pair compares as the
/// instant does. An instant before the epoch has negative seconds.
pub(crate) fn split(t: SystemTime) -> Result<(i64, i32), Undecodable> {
    let too_far = || Undecodable("an instant past what a bigint of seconds holds");
    match t.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(d) => Ok((
            i64::try_from(d.as_secs()).map_err(|_| too_far())?,
            d.subsec_nanos() as i32,
        )),
        Err(before) => {
            let d = before.duration();
            let secs = -i128::from(d.as_secs());
            let (secs, nanos) = match d.subsec_nanos() {
                0 => (secs, 0),
                n => (secs - 1, 1_000_000_000 - n),
            };
            Ok((i64::try_from(secs).map_err(|_| too_far())?, nanos as i32))
        }
    }
}

/// The instant [`split`] made `(secs, nanos)` of.
pub(crate) fn join(secs: i64, nanos: i32) -> Result<SystemTime, Undecodable> {
    let bad = || Undecodable("an instant");
    let nanos = u32::try_from(nanos)
        .ok()
        .filter(|n| *n < 1_000_000_000)
        .ok_or_else(bad)?;
    let whole = if secs >= 0 {
        SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(secs.unsigned_abs()))
    } else {
        SystemTime::UNIX_EPOCH.checked_sub(Duration::from_secs(secs.unsigned_abs()))
    };
    whole
        .and_then(|t| t.checked_add(Duration::from_nanos(nanos.into())))
        .ok_or_else(bad)
}

/// An instant that may be never (`None`), as two nullable columns.
pub(crate) fn split_opt(t: Option<SystemTime>) -> Result<(Option<i64>, Option<i32>), Undecodable> {
    match t {
        None => Ok((None, None)),
        Some(t) => split(t).map(|(s, n)| (Some(s), Some(n))),
    }
}

/// The instant [`split_opt`] made of it.
pub(crate) fn join_opt(
    secs: Option<i64>,
    nanos: Option<i32>,
) -> Result<Option<SystemTime>, Undecodable> {
    match (secs, nanos) {
        (None, None) => Ok(None),
        (Some(s), Some(n)) => join(s, n).map(Some),
        _ => Err(Undecodable("an instant half written")),
    }
}

/// A scope list as JSON text, in the order given (D8: unexpanded, and
/// never sorted).
pub(crate) fn scope_text(scope: &[String]) -> String {
    serde_json::to_string(scope).expect("a list of strings serializes")
}

/// The scope list [`scope_text`] wrote.
pub(crate) fn scope_parse(text: &str) -> Result<Vec<String>, Undecodable> {
    serde_json::from_str(text).map_err(|_| Undecodable("a scope list"))
}

/// An id kept as its UTF-8 bytes (`bytea`, SQLite's `BLOB`), not as text,
/// which Postgres refuses with a NUL (SQLSTATE 22021) that a `String`
/// holds and SQLite calls undefined; a store binds
/// `id.as_bytes()` and reads it back with this.
pub(crate) fn id_text(bytes: Vec<u8>) -> Result<String, Undecodable> {
    String::from_utf8(bytes).map_err(|_| Undecodable("an id that is not UTF-8"))
}

/// A `u64` count kept in a `bigint`.
pub(crate) fn count(n: u64) -> Result<i64, Undecodable> {
    i64::try_from(n).map_err(|_| Undecodable("a count past what a bigint holds"))
}

/// The `u64` [`count`] kept.
pub(crate) fn uncount(n: i64) -> Result<u64, Undecodable> {
    u64::try_from(n).map_err(|_| Undecodable("a negative count"))
}

/// A `u64` that SQL only compares for equality, the key ring's
/// generation (D5), kept in a `bigint` as its 64 bits: every `u64` has a
/// `bigint` of its own, `0..=i64::MAX` as itself and the rest as the
/// negatives, so a host's ring at any generation is stored and a compare
/// and set at any generation is answered. Not for a value SQL orders,
/// adds to or compares by size, which [`count`] keeps.
pub(crate) fn bits(n: u64) -> i64 {
    n as i64
}

/// A cap as a SQL `LIMIT`: one past it would do, but the cap itself
/// suffices, since a count that reaches it refuses.
pub(crate) fn limit(cap: usize) -> i64 {
    i64::try_from(cap).unwrap_or(i64::MAX)
}

/// A session's columns, as both SQL stores keep them (ADR-0021 D92): the
/// digest of its id, never the id, as the key; the issuer and subject as
/// their bytes, and the person digest of the two ([`person_key`]); the
/// expiry and the `auth_time` as instants.
pub(crate) struct SessionColumns<'a> {
    pub(crate) digest: &'a [u8],
    pub(crate) issuer: &'a [u8],
    pub(crate) subject: &'a [u8],
    pub(crate) person: Vec<u8>,
    pub(crate) expires: (i64, i32),
    pub(crate) auth: (Option<i64>, Option<i32>),
}

/// The columns `rec` is kept in.
pub(crate) fn session_columns(rec: &SessionRecord) -> Result<SessionColumns<'_>, Undecodable> {
    Ok(SessionColumns {
        digest: rec.digest.as_bytes(),
        issuer: rec.issuer.as_str().as_bytes(),
        subject: rec.subject.as_str().as_bytes(),
        person: person_key(
            rec.issuer.as_str().as_bytes(),
            rec.subject.as_str().as_bytes(),
        ),
        expires: split(rec.expires_at)?,
        auth: split_opt(rec.auth_time)?,
    })
}

/// The session [`session_columns`] kept under `digest`.
pub(crate) fn session_record(
    digest: SessionDigest,
    issuer: Vec<u8>,
    subject: Vec<u8>,
    expires: (i64, i32),
    auth: (Option<i64>, Option<i32>),
) -> Result<SessionRecord, Undecodable> {
    Ok(SessionRecord {
        digest,
        issuer: IssuerId::new(id_text(issuer)?),
        subject: SubjectId::new(id_text(subject)?),
        expires_at: join(expires.0, expires.1)?,
        auth_time: join_opt(auth.0, auth.1)?,
    })
}

/// A session's digest read back from its key column: refused unless it is
/// the 32 bytes a SHA-256 digest is.
pub(crate) fn session_digest(bytes: Vec<u8>) -> Result<SessionDigest, Undecodable> {
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| Undecodable("a session digest"))?;
    Ok(SessionDigest::from_bytes(bytes))
}

/// The generation a policy replacement writes: one past the stored one,
/// added here and bound, never computed by SQL (ADR-0019 D80), and refused
/// past what a `bigint` holds rather than wrapped.
pub(crate) fn next_policy_generation(stored: i64) -> Result<i64, Undecodable> {
    stored
        .checked_add(1)
        .ok_or(Undecodable("a policy generation past what a bigint holds"))
}

/// One handle's parsed copy of the stored policies, by the generation it
/// was read at. A SQL policy store reads the stored generation on every
/// `current`, so a set another instance put in force is read at the next
/// one; the sources are read and parsed again only when the generation
/// has moved (ADR-0022 D95: the bound on deciding on a replaced set is
/// zero).
///
/// It assumes a generation always names the same sources, which holds
/// while the generation only moves forward. A restore to an older backup,
/// followed by replacements up to a generation a handle had parsed, would
/// break it: the runbooks' restart of every instance after a restore
/// empties every handle's copy (ADR-0022 D95).
#[derive(Debug, Default)]
pub(crate) struct PolicyCache(std::sync::Mutex<Option<(i64, Arc<Policies>)>>);

impl PolicyCache {
    fn held(&self) -> std::sync::MutexGuard<'_, Option<(i64, Arc<Policies>)>> {
        // A panic while holding the lock cannot leave it half-updated:
        // every critical section is a single read or store.
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The set parsed at `generation`, if this handle holds it.
    pub(crate) fn at(&self, generation: i64) -> Option<Arc<Policies>> {
        match &*self.held() {
            Some((g, p)) if *g == generation => Some(p.clone()),
            _ => None,
        }
    }

    /// The set stored at `generation`, parsed from its sources, and kept;
    /// `None` when nothing is stored. Sources that no longer parse are
    /// undecodable, never an empty set.
    pub(crate) fn parse(
        &self,
        generation: i64,
        policy: Option<String>,
        schema: Option<String>,
    ) -> Result<Option<Arc<Policies>>, Undecodable> {
        let (policy, schema) = match (policy, schema) {
            (None, None) => return Ok(None),
            (Some(p), Some(s)) => (p, s),
            _ => return Err(Undecodable("the stored policies, half written")),
        };
        let parsed = Arc::new(
            Policies::parse(&policy, &schema).map_err(|_| Undecodable("the stored policies"))?,
        );
        *self.held() = Some((generation, parsed.clone()));
        Ok(Some(parsed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn last_instant() -> SystemTime {
        let mut t = SystemTime::UNIX_EPOCH;
        for shift in (0..64).rev() {
            if let Some(later) = t.checked_add(Duration::from_secs(1 << shift)) {
                t = later;
            }
        }
        for shift in (0..30).rev() {
            if let Some(later) = t.checked_add(Duration::from_nanos(1 << shift)) {
                t = later;
            }
        }
        t
    }

    fn first_instant() -> SystemTime {
        let mut t = SystemTime::UNIX_EPOCH;
        for shift in (0..64).rev() {
            if let Some(earlier) = t.checked_sub(Duration::from_secs(1 << shift)) {
                t = earlier;
            }
        }
        t
    }

    /// Invariant 55: every instant comes back to the nanosecond, the last
    /// and first a `SystemTime` holds included, and the pairs compare as
    /// the instants do, which is what the stores' row comparisons read.
    #[test]
    fn instants_round_trip_and_compare_as_pairs() {
        let e = SystemTime::UNIX_EPOCH;
        let ns = Duration::from_nanos;
        let cases = [
            e,
            e + ns(1),
            e - ns(1),
            e - Duration::from_secs(1),
            e - ns(1_500_000_000),
            e + Duration::from_secs(2_000_000_000) + ns(123_456_789),
            last_instant(),
            first_instant(),
        ];
        for t in cases {
            let (s, n) = split(t).unwrap();
            assert!((0..1_000_000_000).contains(&n), "{t:?}: {n}");
            assert_eq!(join(s, n).unwrap(), t, "{t:?}");
        }
        for a in cases {
            for b in cases {
                assert_eq!(
                    split(a).unwrap().cmp(&split(b).unwrap()),
                    a.cmp(&b),
                    "{a:?} against {b:?}"
                );
            }
        }
        assert_eq!(split(e - ns(1)).unwrap(), (-1, 999_999_999));
    }

    #[test]
    fn never_is_null_and_a_half_written_instant_is_refused() {
        assert_eq!(split_opt(None).unwrap(), (None, None));
        assert_eq!(join_opt(None, None).unwrap(), None);
        assert!(join_opt(Some(1), None).is_err());
        assert!(join(0, 1_000_000_000).is_err());
        assert!(join(0, -1).is_err());
    }

    /// A client's share and a principal's never collide, nor two lists of
    /// parts that join to one string (D57).
    #[test]
    fn keys_of_other_kinds_or_other_splits_differ() {
        assert_ne!(
            key(Kind::ClientShare, &["https://idp.test"]),
            key(Kind::PrincipalShare, &["https://idp.test"])
        );
        assert_ne!(
            key(Kind::Consent, &["ab", "c"]),
            key(Kind::Consent, &["a", "bc"])
        );
        assert_eq!(key(Kind::Client, &["c"]).len(), 32);
    }

    /// The person digest is SHA-256 of the byte 6, then the issuer and
    /// the subject, each after its length as eight big-endian bytes,
    /// computed here with `ring`, not the code under test; it is the grant
    /// stores' key of the same principal; and an issuer and subject that
    /// join to one string are two people. The byte 6 is written into
    /// Postgres's version 3 (`src/postgres/schema.rs`), so `Kind::Principal`
    /// keeps it.
    #[test]
    fn a_person_digest_is_the_grant_stores_principal_key() {
        assert_eq!(Kind::Principal as u8, 6);
        for (issuer, subject) in [
            ("https://idp.test", "alice"),
            ("", ""),
            ("https://idp.test/ノート\0x", "ålice\0☃"),
        ] {
            let mut framed = vec![6u8];
            for part in [issuer, subject] {
                framed.extend((part.len() as u64).to_be_bytes());
                framed.extend(part.as_bytes());
            }
            let want = ring::digest::digest(&ring::digest::SHA256, &framed);
            let got = person_key(issuer.as_bytes(), subject.as_bytes());
            assert_eq!(got.as_slice(), want.as_ref(), "{issuer:?} {subject:?}");
            assert_eq!(got, key(Kind::Principal, &[issuer, subject]));
        }
        assert_ne!(
            person_key(b"https://idp.test", b"alice"),
            person_key(b"https://idp.testa", b"lice")
        );
    }

    /// Every `u64` keeps a `bigint` of its own, the ones past what a
    /// `bigint` holds as a count included, and a value below that is
    /// kept as itself, so a ring written as a count reads the same.
    #[test]
    fn a_generation_has_a_bigint_of_its_own() {
        let held = i64::MAX as u64;
        let cases = [0, 1, 2, held, held + 1, u64::MAX - 1, u64::MAX];
        for a in cases {
            assert_eq!(bits(a) as u64, a, "{a}");
            for b in cases {
                assert_eq!(bits(a) == bits(b), a == b, "{a} against {b}");
            }
        }
        assert_eq!(bits(7), 7);
        assert!(count(u64::MAX).is_err());
    }

    /// An id's bytes come back as the id, a NUL included; bytes that are
    /// not UTF-8 are refused.
    #[test]
    fn an_id_comes_back_from_its_bytes() {
        for id in ["", "alice", "al\0ice", "ålice ☃ 名前", "\0"] {
            assert_eq!(id_text(id.as_bytes().to_vec()).unwrap(), id);
        }
        assert!(id_text(vec![0xff]).is_err());
    }

    #[test]
    fn a_scope_keeps_its_order_and_its_characters() {
        let scope = vec![
            "z".to_string(),
            "ノート:読む".to_string(),
            "a\"b".to_string(),
        ];
        assert_eq!(scope_parse(&scope_text(&scope)).unwrap(), scope);
    }
}
