//! The digests a grant store keys records by: a kind byte, then each part
//! after its length, under SHA-256 ([`key`]). The SQL stores key every
//! table by them, and keep a subject, a consent and a used assertion by
//! the digest alone, never the ids in the clear (`src/postgres/schema.rs`).
//! [`MemoryGrantStore`](super::MemoryGrantStore) keys the same three by the
//! same digests (ADR-0023 D105), so every shipped store holds them in one
//! form. This module is compiled in every build, the ones with neither SQL
//! feature included: the memory store and the three public digests need
//! it there. The SQL workspace store keys its tables by [`key`] too, under
//! kinds of its own.

use sha2::Digest as _;

use crate::principal::{ClientId, IssuerId, SubjectId};

/// The kinds of key, so two ids of different kinds that are the same
/// string are never one key: a client's share and a principal's (D57)
/// included. The discriminants are stored: every key in a SQL store begins
/// with one, and Postgres's version 3 writes `Principal`'s, 6, into SQL
/// (`src/postgres/schema.rs`, `V3`). The kinds only the SQL stores key by
/// are compiled with their features.
#[derive(Debug, Clone, Copy)]
#[repr(u8)]
pub(crate) enum Kind {
    Assertion = 1,
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    ClientShare = 2,
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    PrincipalShare = 3,
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    Instance = 4,
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    Client = 5,
    Principal = 6,
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    Grant = 7,
    Consent = 8,
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    TokenEntry = 9,
    #[cfg(all(any(feature = "postgres", feature = "sqlite"), feature = "workspaces"))]
    Workspace = 10,
    #[cfg(all(any(feature = "postgres", feature = "sqlite"), feature = "workspaces"))]
    WorkspaceInvitation = 11,
    #[cfg(all(any(feature = "postgres", feature = "sqlite"), feature = "workspaces"))]
    WorkspaceOffer = 12,
    #[cfg(all(any(feature = "postgres", feature = "sqlite"), feature = "workspaces"))]
    WorkspaceRule = 13,
    #[cfg(all(any(feature = "postgres", feature = "sqlite"), feature = "workspaces"))]
    Attribute = 14,
    #[cfg(all(feature = "postgres", feature = "workspaces"))]
    EventReceipt = 15,
}

/// The SHA-256 of `kind` and each of `parts`, each part preceded by its
/// length, so no two lists of parts give one key but by a collision.
pub(crate) fn key(kind: Kind, parts: &[&str]) -> [u8; 32] {
    let parts: Vec<&[u8]> = parts.iter().map(|part| part.as_bytes()).collect();
    key_of_bytes(kind, &parts)
}

/// [`key`] of parts given as bytes: the byte `kind`, then each part as
/// its length in bytes, eight bytes big-endian, and the part itself, all
/// hashed with SHA-256. Postgres's version 3 computes the same bytes in
/// SQL (`src/postgres/schema.rs`, `V3`).
pub(crate) fn key_of_bytes(kind: Kind, parts: &[&[u8]]) -> [u8; 32] {
    let mut h = sha2::Sha256::new();
    h.update([kind as u8]);
    for part in parts {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part);
    }
    h.finalize().into()
}

/// The digest of a subject at its issuer: the key a grant store keeps the
/// subject's generation record under (D12, D12a), and the SQL stores a
/// person's grants, codes and sessions (`principal_h`; ADR-0021 D90). It
/// is SHA-256 of the byte 6, then the issuer and the subject, each after
/// its length in bytes as eight big-endian bytes.
///
/// Public, as [`SessionDigest::of`](crate::SessionDigest::of) is
/// (ADR-0021 D92), so that a host's own store keys a subject as the
/// shipped stores do, and an export carries the one form every store keeps
/// (ADR-0023 D100, D105). Unsalted: it confirms a guessed subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SubjectDigest([u8; 32]);

impl SubjectDigest {
    /// The digest of `subject` at `issuer`.
    pub fn of(issuer: &IssuerId, subject: &SubjectId) -> Self {
        Self(key(Kind::Principal, &[issuer.as_str(), subject.as_str()]))
    }

    /// Wraps a digest computed elsewhere, as a store reads it back.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The digest's bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The digest of a remembered consent (D13): the key a grant store keeps
/// it under, of all four of its ids. It is SHA-256 of the byte 8, then the
/// issuer, the subject, the client and the resource, each after its length
/// in bytes as eight big-endian bytes.
///
/// Public for the reasons [`SubjectDigest`] is (ADR-0023 D105).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConsentDigest([u8; 32]);

impl ConsentDigest {
    /// The digest of the consent `subject` at `issuer` gave `client` for
    /// `resource`.
    pub fn of(issuer: &IssuerId, subject: &SubjectId, client: &ClientId, resource: &str) -> Self {
        Self(key(
            Kind::Consent,
            &[issuer.as_str(), subject.as_str(), client.as_str(), resource],
        ))
    }

    /// Wraps a digest computed elsewhere, as a store reads it back.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The digest's bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The digest of a client assertion's use (D21): the key a grant store
/// keeps a used `jti` under, with its `exp`. It is SHA-256 of the byte 1,
/// then the client and the `jti`, each after its length in bytes as eight
/// big-endian bytes.
///
/// Public for the reasons [`SubjectDigest`] is (ADR-0023 D105).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AssertionDigest([u8; 32]);

impl AssertionDigest {
    /// The digest of the assertion `jti` of `client`.
    pub fn of(client: &ClientId, jti: &str) -> Self {
        Self(key(Kind::Assertion, &[client.as_str(), jti]))
    }

    /// Wraps a digest computed elsewhere, as a store reads it back.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The digest's bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SHA-256 of `kind`, then each part after its length as eight
    /// big-endian bytes, computed with `ring`, not the code under test.
    fn framed(kind: u8, parts: &[&str]) -> [u8; 32] {
        let mut input = vec![kind];
        for part in parts {
            input.extend((part.len() as u64).to_be_bytes());
            input.extend(part.as_bytes());
        }
        ring::digest::digest(&ring::digest::SHA256, &input)
            .as_ref()
            .try_into()
            .expect("SHA-256 is 32 bytes")
    }

    /// A client's share and a principal's never collide, nor two lists of
    /// parts that join to one string (D57).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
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
    }

    /// The three public digests are the bytes the SQL stores keep, and so
    /// must stay: the kind bytes 6, 8 and 1, each part after its length,
    /// under SHA-256, computed here independently. A change to any of them
    /// would leave every stored subject, consent and used assertion
    /// unfound, with no migration.
    /// Ids outside ASCII, holding a NUL, or empty are framed by their
    /// UTF-8 bytes.
    #[test]
    fn the_public_digests_are_the_framed_sha256_the_sql_stores_keep() {
        assert_eq!(Kind::Assertion as u8, 1);
        assert_eq!(Kind::Principal as u8, 6);
        assert_eq!(Kind::Consent as u8, 8);
        for (issuer, subject, client, other) in [
            (
                "https://idp.test",
                "grace",
                "https://app.test/client",
                "r-1",
            ),
            ("", "", "", ""),
            ("https://idp.test/ノート\0x", "gråce\0☃", "cli\0ent", "名前"),
        ] {
            let (iss, sub, cli) = (
                IssuerId::new(issuer),
                SubjectId::new(subject),
                ClientId::new(client),
            );
            assert_eq!(
                SubjectDigest::of(&iss, &sub).as_bytes(),
                &framed(6, &[issuer, subject])
            );
            assert_eq!(
                ConsentDigest::of(&iss, &sub, &cli, other).as_bytes(),
                &framed(8, &[issuer, subject, client, other])
            );
            assert_eq!(
                AssertionDigest::of(&cli, other).as_bytes(),
                &framed(1, &[client, other])
            );
        }
        // One known vector, so that the framing above and the code cannot
        // drift together: SHA-256 of the 19 bytes 01, 00 00 00 00 00 00 00
        // 01, "c", 00 00 00 00 00 00 00 01, "j", as `sha256sum` computes it.
        assert_eq!(
            AssertionDigest::of(&ClientId::new("c"), "j").as_bytes(),
            &hex32("ba2efc95456b5b3d298ce77a03cff620ad22ef13d8b6de127b664f82e6f43936")
        );
    }

    fn hex32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }
}
