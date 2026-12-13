//! What a grant store hands an export, and takes back in an import
//! (ADR-0023 D100, D105): [`GrantExport`] and its records, public with
//! public fields so that a host's own store can build one, and
//! [`StoreImport`], the answer of an import into a grant or session store.
//! Also the memory store's two whole-store steps, which read and write its
//! private maps.
//!
//! An export holds what invariant 52 requires a store opened again to
//! answer, as of one `now`, less what the contract lets a store forget by
//! that `now` (D100). The issuance limit's state is never in it, nor any
//! instance's dispute or give-way, nor a revoked grant, nor the admission
//! caps, which are configuration.

use std::collections::{HashMap, HashSet};
use std::time::SystemTime;

use super::digest::{AssertionDigest, ConsentDigest, SubjectDigest};
use super::{
    CodeRecord, CodeSlot, Codes, Grant, GrantId, GrantState, GrantStoreError, MemoryGrantStore,
    RefreshSlot, Revocation, SubjectRecord, TokenDigest, ASSERTION_KEPT_AFTER_EXP,
};
use crate::principal::{ClientId, IssuerId, SubjectId};

/// Everything a [`super::GrantStore`] must keep at one `now`
/// ([`super::GrantStore::export`]; ADR-0023 D100, D105), in the one form
/// every store keeps it: a subject, a consent and a used assertion by
/// their digests alone.
///
/// Each section is in canonical order: sorted by its key's bytes (a
/// code's or a tombstone's digest, a grant's id, each grant's refresh
/// tokens by digest, a subject's, a consent's and an assertion's digest),
/// and the revocation list oldest first, as the store numbered it. So two
/// exports of one state at one `now` are equal, whatever store made them
/// (D103).
///
/// Left out, always: the issuance buckets, the store's issuance clock and
/// every instance's dispute and give-way (D100, decided question 5: the
/// target's buckets start full); revoked grants and their refresh tokens,
/// which D47 lets a store forget at once, and whose live tokens the list's
/// grant entries cover; the admission caps, which are configuration; and
/// whatever the contract lets a store forget by `now`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrantExport {
    /// Codes not yet taken, whole, held until their `expires_at` plus
    /// [`ASSERTION_KEPT_AFTER_EXP`] (the doc of
    /// [`super::GrantStore::take_code`]).
    pub codes: Vec<CodeRecord>,
    /// Taken codes' tombstones, held as long as a live code is.
    pub tombstones: Vec<CodeTombstone>,
    /// Grants `Pending` or `Active` and still kept under D47.
    pub grants: Vec<GrantRecord>,
    /// Every subject's generation record, kept for good: a generation must
    /// never go back (D12).
    pub subjects: Vec<SubjectGeneration>,
    /// The revocation list's entries live at `now`, oldest first. An
    /// import numbers them anew; no cursor is carried (D104, step 6).
    pub revocations: Vec<Revocation>,
    /// Every remembered consent (D13).
    pub consents: Vec<ConsentRecord>,
    /// Used client assertions, held until their `exp` plus
    /// [`ASSERTION_KEPT_AFTER_EXP`] (D21).
    pub assertions: Vec<AssertionRecord>,
}

/// A taken code's tombstone in a [`GrantExport`]: its digest, the grant
/// its first redemption reserved, and the code's expiry. A replay of the
/// code is told which grant to revoke ([`super::CodeTake::Redeemed`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeTombstone {
    /// The SHA-256 digest of the code.
    pub digest: TokenDigest,
    /// The grant the first redemption reserved.
    pub grant: GrantId,
    /// The code's `expires_at`.
    pub expires_at: SystemTime,
}

/// A grant in a [`GrantExport`]: what [`super::GrantStore::take_code`]
/// made of its code, and what activation and rotations added.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantRecord {
    /// The grant's id.
    pub id: GrantId,
    /// The client the grant was made for.
    pub client_id: ClientId,
    /// The principal's issuer, the upstream provider.
    pub issuer: IssuerId,
    /// The principal's subject at that issuer.
    pub subject: SubjectId,
    /// `Pending` or `Active`: no store exports a revoked grant.
    pub state: GrantState,
    /// The code's scope names, unexpanded (D8).
    pub scope: Vec<String>,
    /// The code's one resource (D7).
    pub resource: String,
    /// The subject's generation the take read (D12).
    pub generation: u64,
    /// The instant the grant is dead at, revoked or not (D47): its code's
    /// expiry plus [`ASSERTION_KEPT_AFTER_EXP`] while `Pending`, the
    /// `live_until` activation and rotations stored once `Active`. `None`
    /// when that instant is past what a `SystemTime` holds.
    pub live_until: Option<SystemTime>,
    /// The grant's absolute end, stored at activation with its first
    /// refresh token (D6); `None` for a grant with none.
    pub ends_at: Option<SystemTime>,
    /// Every refresh token of the grant, current and used.
    pub refresh: Vec<RefreshRecord>,
}

/// One refresh token of a [`GrantRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefreshRecord {
    /// The SHA-256 digest of the token.
    pub digest: TokenDigest,
    /// The token is dead at and after this instant: the earlier of its
    /// own expiry and the grant's end.
    pub expires_at: SystemTime,
    /// A later token of the grant is current.
    pub used: bool,
}

/// A subject's generation record in a [`GrantExport`] (D12, D12a).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubjectGeneration {
    /// The digest of the subject at its issuer.
    pub digest: SubjectDigest,
    /// The generation each `revoke_subject` advanced.
    pub generation: u64,
    /// Raised by each service issuance; `None` before the first.
    pub live_until: Option<SystemTime>,
}

/// A remembered consent in a [`GrantExport`] (D13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentRecord {
    /// The digest of its issuer, subject, client and resource.
    pub digest: ConsentDigest,
    /// The scope names approved, in the store's order.
    pub scope: Vec<String>,
}

/// A used client assertion in a [`GrantExport`] (D21).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssertionRecord {
    /// The digest of its client and `jti`.
    pub digest: AssertionDigest,
    /// The assertion's `exp`.
    pub exp: SystemTime,
}

/// What an import into a grant or session store did
/// ([`super::GrantStore::import`], [`crate::SessionStore::import`];
/// ADR-0023 D104, D105).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreImport {
    /// The store held nothing, and now holds every record of the export,
    /// written in one step.
    Imported,
    /// The store held something an export at the import's `now` would
    /// answer: nothing was written.
    NotEmpty,
}

impl GrantExport {
    /// Whether it holds no record: the store it came from was empty at its
    /// `now`, in the sense an import checks (ADR-0023 D105).
    pub fn is_empty(&self) -> bool {
        self.codes.is_empty()
            && self.tombstones.is_empty()
            && self.grants.is_empty()
            && self.subjects.is_empty()
            && self.revocations.is_empty()
            && self.consents.is_empty()
            && self.assertions.is_empty()
    }

    /// Puts every section in canonical order (the doc of [`GrantExport`]):
    /// the revocation list is left in its order.
    pub(crate) fn sort(&mut self) {
        self.codes
            .sort_by(|a, b| a.digest.as_bytes().cmp(b.digest.as_bytes()));
        self.tombstones
            .sort_by(|a, b| a.digest.as_bytes().cmp(b.digest.as_bytes()));
        self.grants.sort_by(|a, b| a.id.as_str().cmp(b.id.as_str()));
        for grant in &mut self.grants {
            grant
                .refresh
                .sort_by(|a, b| a.digest.as_bytes().cmp(b.digest.as_bytes()));
        }
        self.subjects
            .sort_by(|a, b| a.digest.as_bytes().cmp(b.digest.as_bytes()));
        self.consents
            .sort_by(|a, b| a.digest.as_bytes().cmp(b.digest.as_bytes()));
        self.assertions
            .sort_by(|a, b| a.digest.as_bytes().cmp(b.digest.as_bytes()));
    }

    /// Whether any section holds two records under one key, which the
    /// handle's `decode` refuses before an import writes anything (D104:
    /// checked whole before its first write), by the same rule every
    /// store's import applies.
    pub(crate) fn holds_a_key_twice(&self) -> bool {
        build(self.clone()).is_err()
    }
}

/// An import refused for holding two records under one key, which no
/// export of a store holds and no store keeps both of: the section is
/// named, never a value (invariant 54). The memory stores answer it inside
/// [`GrantStoreError::Backend`] or [`crate::StoreError::Backend`], before
/// any write; the SQL stores meet the same export as their key's
/// constraint, part-way through their one transaction, and roll it back.
#[derive(Debug, thiserror::Error)]
#[error("the import holds two {0} under one key; nothing was written")]
pub(crate) struct DuplicateKey(pub(crate) &'static str);

/// Whether an instant held until `expires_at` plus the skew allowance is
/// still held at `now`: one too far ahead to add to is held for good.
fn held_at(expires_at: SystemTime, now: SystemTime) -> bool {
    expires_at
        .checked_add(ASSERTION_KEPT_AFTER_EXP)
        .is_none_or(|end| end > now)
}

/// What `codes` and `assertions` hold at `now`, as an export holds it.
fn exported(
    codes: &Codes,
    assertions: &HashMap<AssertionDigest, SystemTime>,
    now: SystemTime,
) -> GrantExport {
    let mut out = GrantExport::default();
    for (digest, slot) in &codes.codes {
        if !held_at(slot.expires_at(), now) {
            continue;
        }
        match slot {
            CodeSlot::Live(rec) => out.codes.push(rec.clone()),
            CodeSlot::Redeemed { grant, expires_at } => out.tombstones.push(CodeTombstone {
                digest: *digest,
                grant: grant.clone(),
                expires_at: *expires_at,
            }),
        }
    }
    for (id, g) in &codes.grants {
        // `is_kept_at` is false for a revoked grant: D47 lets it go at once.
        if !g.is_kept_at(now) {
            continue;
        }
        out.grants.push(GrantRecord {
            id: id.clone(),
            client_id: ClientId::new(g.client.as_str()),
            issuer: IssuerId::new(g.principal.0.as_str()),
            subject: SubjectId::new(g.principal.1.as_str()),
            state: g.state,
            scope: g.scope.clone(),
            resource: g.resource.clone(),
            generation: g.generation,
            live_until: g.until,
            ends_at: g.ends_at,
            refresh: g
                .refresh
                .iter()
                .map(|(digest, slot)| RefreshRecord {
                    digest: *digest,
                    expires_at: slot.expires_at,
                    used: slot.used,
                })
                .collect(),
        });
    }
    out.subjects = codes
        .subjects
        .iter()
        .map(|(digest, rec)| SubjectGeneration {
            digest: *digest,
            generation: rec.generation,
            live_until: rec.live_until,
        })
        .collect();
    out.revocations = codes
        .revocations
        .iter()
        .filter(|(_, entry)| now < super::entry_until(entry))
        .map(|(_, entry)| entry.clone())
        .collect();
    out.consents = codes
        .consents
        .iter()
        .map(|(digest, scope)| ConsentRecord {
            digest: *digest,
            scope: scope.clone(),
        })
        .collect();
    out.assertions = assertions
        .iter()
        .filter(|(_, exp)| held_at(**exp, now))
        .map(|(digest, exp)| AssertionRecord {
            digest: *digest,
            exp: *exp,
        })
        .collect();
    out.sort();
    out
}

/// The maps an import writes, built whole before any is put in place.
struct Built {
    codes: HashMap<TokenDigest, CodeSlot>,
    grants: HashMap<GrantId, Grant>,
    refresh: HashMap<TokenDigest, GrantId>,
    subjects: HashMap<SubjectDigest, SubjectRecord>,
    revocations: Vec<Revocation>,
    consents: HashMap<ConsentDigest, Vec<String>>,
    assertions: HashMap<AssertionDigest, SystemTime>,
}

/// Inserts `value` under `key`, refusing a key held already.
fn insert_once<K: std::hash::Hash + Eq, V>(
    map: &mut HashMap<K, V>,
    key: K,
    value: V,
    what: &'static str,
) -> Result<(), DuplicateKey> {
    match map.entry(key) {
        std::collections::hash_map::Entry::Occupied(_) => Err(DuplicateKey(what)),
        std::collections::hash_map::Entry::Vacant(slot) => {
            slot.insert(value);
            Ok(())
        }
    }
}

/// The maps `export` makes, or the first key it holds twice. A token's
/// entry and a subject's are one per key on the list, as the stores keep
/// them (D12a); a grant's may repeat, as the SQL stores allow.
fn build(export: GrantExport) -> Result<Built, DuplicateKey> {
    let mut codes = HashMap::new();
    for rec in export.codes {
        insert_once(&mut codes, rec.digest, CodeSlot::Live(rec), "codes")?;
    }
    for t in export.tombstones {
        let slot = CodeSlot::Redeemed {
            grant: t.grant,
            expires_at: t.expires_at,
        };
        insert_once(&mut codes, t.digest, slot, "codes")?;
    }
    let mut grants = HashMap::new();
    let mut refresh = HashMap::new();
    for g in export.grants {
        let mut slots = HashMap::new();
        for r in &g.refresh {
            insert_once(&mut refresh, r.digest, g.id.clone(), "refresh tokens")?;
            slots.insert(
                r.digest,
                RefreshSlot {
                    expires_at: r.expires_at,
                    used: r.used,
                },
            );
        }
        let grant = Grant {
            principal: (
                g.issuer.as_str().to_string(),
                g.subject.as_str().to_string(),
            ),
            client: g.client_id.as_str().to_string(),
            state: g.state,
            until: g.live_until,
            scope: g.scope,
            resource: g.resource,
            generation: g.generation,
            ends_at: g.ends_at,
            refresh: slots,
        };
        insert_once(&mut grants, g.id, grant, "grants")?;
    }
    let mut subjects = HashMap::new();
    for s in export.subjects {
        let rec = SubjectRecord {
            generation: s.generation,
            live_until: s.live_until,
        };
        insert_once(&mut subjects, s.digest, rec, "subjects")?;
    }
    let mut one_per_key = HashSet::new();
    for entry in &export.revocations {
        let k = match entry {
            Revocation::Token { issuer, jti, .. } => (0u8, issuer.as_str(), jti.as_str()),
            Revocation::Subject {
                issuer, subject, ..
            } => (2, issuer.as_str(), subject.as_str()),
            Revocation::Grant { .. } => continue,
        };
        if !one_per_key.insert(k) {
            return Err(DuplicateKey("revocation entries"));
        }
    }
    let mut consents = HashMap::new();
    for c in export.consents {
        insert_once(&mut consents, c.digest, c.scope, "consents")?;
    }
    let mut assertions = HashMap::new();
    for a in export.assertions {
        insert_once(&mut assertions, a.digest, a.exp, "assertions")?;
    }
    Ok(Built {
        codes,
        grants,
        refresh,
        subjects,
        revocations: export.revocations,
        consents,
        assertions,
    })
}

impl MemoryGrantStore {
    /// [`super::GrantStore::export`]: one read under both of the locks
    /// that hold exported records, the codes' and the assertions', taken
    /// in that order, as [`MemoryGrantStore::import_whole`] takes them;
    /// no other call takes two. The buckets' lock is not taken: nothing
    /// under it is exported (D100, D102).
    pub(super) fn export_whole(&self, now: SystemTime) -> GrantExport {
        let codes = self.codes();
        let assertions = self.assertions();
        exported(&codes, &assertions, now)
    }

    /// [`super::GrantStore::import`]: under the same two locks, the
    /// emptiness check (what [`MemoryGrantStore::export_whole`] would
    /// answer at `now`), then every map built whole from `export`, then
    /// put in place by assignments that cannot fail. So an export refused
    /// for a key it holds twice ([`DuplicateKey`]) writes nothing: this
    /// store has no write that can fail part-way, and that refusal is the
    /// failure it can meet (invariant 53). What the store held and may
    /// forget by `now` is dropped; the list's entries are numbered after
    /// the last it wrote; the buckets are left as they are.
    pub(super) fn import_whole(
        &self,
        export: GrantExport,
        now: SystemTime,
    ) -> Result<super::StoreImport, GrantStoreError> {
        let mut codes = self.codes();
        let mut assertions = self.assertions();
        if !exported(&codes, &assertions, now).is_empty() {
            return Ok(super::StoreImport::NotEmpty);
        }
        let built = build(export).map_err(|e| GrantStoreError::Backend(Box::new(e)))?;
        codes.codes = built.codes;
        codes.grants = built.grants;
        codes.refresh = built.refresh;
        codes.subjects = built.subjects;
        codes.consents = built.consents;
        let written = codes.written;
        codes.revocations = built
            .revocations
            .into_iter()
            .zip(written + 1..)
            .map(|(entry, seq)| (seq, entry))
            .collect();
        codes.written = written + codes.revocations.len() as u64;
        *assertions = built.assertions;
        Ok(super::StoreImport::Imported)
    }
}
