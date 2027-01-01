//! Backup export and import (ADR-0023): [`Janiform::export`] reads each
//! store the handle holds through its trait, and [`Janiform::import`]
//! writes an export into empty stores, each in one step. The same two
//! calls move memory, SQLite, Postgres or a host's own stores, in any
//! direction (D99). `format.rs` holds the bytes (D103).
//!
//! An export holds what invariant 52 requires a store opened again to
//! answer, as of one `now` read from the handle's clock, less what the
//! contract lets a store forget by that `now` (D100), and less the ring's
//! seeds and the sessions unless [`ExportScope`] asks for them (D101).
//! Each store is read in one consistent step, in the order grants, keys,
//! sessions, policies; nothing spans the stores (D102).
//!
//! An export carries no workspaces (ADR-0030). After the reads each store
//! is asked whether its database holds any, and a yes refuses the export
//! unless [`ExportScope::without_workspaces`] asked for it.

use std::sync::Arc;
use std::time::SystemTime;

use crate::audit::{
    write_act, Actor, ActorEvidence, AuditError, AuditMode, AuditOutcome, AuditPoint, AuditRecord,
};
use crate::grants::{GrantExport, GrantStoreError, StoreImport};
use crate::keys::{CompareAndSet, KeyRing, KeyState, KeyStoreError, SigningAlgorithm};
use crate::policy::{Policies, PolicyStoreError};
use crate::session::{SessionRecord, StoreError};
use crate::Janiform;

mod format;

pub use format::DecodeError;

/// What an export holds beyond what it always holds (ADR-0023 D101).
/// [`ExportScope::default`] leaves out the signing key ring's private
/// keys and the sessions; each is added by a call a reviewer finds by
/// name at the call site. Workspaces are never in an export, and leaving
/// them out takes such a call too.
///
/// ```
/// use janiform::ExportScope;
///
/// // A backup: no private keys, no sessions.
/// let backup = ExportScope::default();
/// // A move with the traffic stopped (D106): nothing lost.
/// let mv = ExportScope::default().with_signing_key_seeds().with_sessions();
/// # let _ = (backup, mv);
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExportScope {
    signing_key_seeds: bool,
    sessions: bool,
    without_workspaces: bool,
}

impl ExportScope {
    /// Adds the signing key ring's private keys, whatever the name says: the
    /// seed of each Ed25519 or ML-DSA key, and the whole PKCS#8 document of
    /// each RS256 key, which has no seed. They let their holder
    /// sign as the deployment: the encoded export is then a secret. With
    /// them, an import moves the ring whole and every unexpired access
    /// token still verifies; without them the target makes a key at its
    /// first issuance, and every access token the source signed is refused
    /// there once, until the client refreshes.
    pub fn with_signing_key_seeds(mut self) -> Self {
        self.signing_key_seeds = true;
        self
    }

    /// Adds the sessions live at the export's `now`, each under its
    /// digest, never its id. A restore from an export that holds them
    /// brings back every session signed out since; asking for them is for
    /// a move with the traffic stopped (D106).
    pub fn with_sessions(mut self) -> Self {
        self.sessions = true;
        self
    }

    /// Lets the export go ahead without the workspaces (ADR-0030), which
    /// no export carries: their members, rules, invitations and history,
    /// and the names that are spent. Without this call, an export from a
    /// database that holds any is refused with
    /// [`ExportError::WorkspacesLeftOut`]. With it, the stores are not
    /// asked, and nothing says what was left out: asking for it is for an
    /// app that keeps its workspaces some other way, in a backup of the
    /// database say, or can lose them.
    pub fn without_workspaces(mut self) -> Self {
        self.without_workspaces = true;
        self
    }
}

/// A section of an export, and the store of the handle it is read from
/// and written to (ADR-0023 D99).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExportSection {
    /// The authorization server's grant store.
    Grants,
    /// The authorization server's signing key store.
    SigningKeys,
    /// The session store.
    Sessions,
    /// The policy store.
    Policies,
}

impl ExportSection {
    /// The section's name, as the export's header and the
    /// `janiform::audit` event carry it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Grants => "grants",
            Self::SigningKeys => "signing_keys",
            Self::Sessions => "sessions",
            Self::Policies => "policies",
        }
    }

    /// The section's store, as an error's text names it.
    fn store_name(self) -> &'static str {
        match self {
            Self::Grants => "grant store",
            Self::SigningKeys => "signing key store",
            Self::Sessions => "session store",
            Self::Policies => "policy store",
        }
    }
}

impl std::fmt::Display for ExportSection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What an [`Export`] holds, as its header says it: the sections present,
/// whether the seeds are in, and the count of each section, never a value
/// (ADR-0023 D99, D101, D103). A section absent is `None`, or `false` for
/// the policies: a handle with no authorization server exports no grants
/// and no keys, one with no policy store (or one that holds no set yet)
/// no policies, and sessions are present exactly when they were asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contents {
    /// The format version: the one this release writes, for an export it
    /// made, or the one the bytes named, for a decoded one.
    pub version: u64,
    /// The janiform version that wrote the export.
    pub janiform_version: String,
    /// The `now` the export holds the stores as of (D100).
    pub exported_at: SystemTime,
    /// The grant store's section.
    pub grants: Option<GrantCounts>,
    /// The signing key ring.
    pub signing_keys: Option<SigningKeyCounts>,
    /// The sessions live at `exported_at`, when asked for.
    pub sessions: Option<u64>,
    /// Whether the policy set, both its sources, is in.
    pub policies: bool,
}

/// The count of each kind of record in an export's grant section
/// (ADR-0023 D100).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GrantCounts {
    /// Live codes.
    pub codes: u64,
    /// Taken codes' tombstones.
    pub tombstones: u64,
    /// Grants `Pending` or `Active`.
    pub grants: u64,
    /// The grants' refresh tokens, current and used.
    pub refresh_tokens: u64,
    /// Subjects' generation records.
    pub subjects: u64,
    /// The revocation list's live entries.
    pub revocations: u64,
    /// Remembered consents.
    pub consents: u64,
    /// Used client assertions.
    pub assertions: u64,
}

/// An export's signing key ring (ADR-0023 D100, D101).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigningKeyCounts {
    /// The keys in the ring, Next, Current and Retired.
    pub keys: u64,
    /// Whether their private halves are in, seeds and an RS256 key's PKCS#8
    /// document alike: only when
    /// [`ExportScope::with_signing_key_seeds`] asked.
    pub seeds: bool,
}

/// The stores of a handle as of one `now` (ADR-0023 D99, D100), made by
/// [`Janiform::export`] or [`Export::decode`], and nothing else, so every
/// export a handle imports was checked whole when it was made: its counts
/// are ones every store janiform ships holds, its ring is a valid ring,
/// and its policies parse.
///
/// Its `Debug` prints its [`Contents`] only, never a seed or a record.
#[derive(Clone)]
pub struct Export {
    contents: Contents,
    grants: Option<GrantExport>,
    signing_keys: Option<Ring>,
    sessions: Option<Vec<SessionRecord>>,
    policies: Option<Arc<Policies>>,
}

/// An export's ring: whole, with its seeds, or its keys without them.
#[derive(Clone)]
pub(crate) enum Ring {
    Seeded(KeyRing),
    Unseeded { generation: u64, keys: Vec<RingKey> },
}

/// A key of a ring exported without its seed: its id, algorithm, creation
/// time and state.
#[derive(Clone)]
pub(crate) struct RingKey {
    pub(crate) kid: String,
    pub(crate) algorithm: SigningAlgorithm,
    pub(crate) created_at: SystemTime,
    pub(crate) state: KeyState,
}

impl Ring {
    fn generation(&self) -> u64 {
        match self {
            Self::Seeded(ring) => ring.generation(),
            Self::Unseeded { generation, .. } => *generation,
        }
    }

    fn len(&self) -> u64 {
        format::len(match self {
            Self::Seeded(ring) => ring.keys().len(),
            Self::Unseeded { keys, .. } => keys.len(),
        })
    }

    /// `ring` as an export holds it, with its seeds or without.
    fn of(ring: KeyRing, seeds: bool) -> Self {
        if seeds {
            return Self::Seeded(ring);
        }
        Self::Unseeded {
            generation: ring.generation(),
            keys: ring
                .keys()
                .iter()
                .map(|k| RingKey {
                    kid: k.kid().to_string(),
                    algorithm: k.algorithm(),
                    created_at: k.created_at(),
                    state: k.state(),
                })
                .collect(),
        }
    }
}

impl Export {
    /// The bytes of the export (ADR-0023 D103): one line of JSON, the
    /// header, holding `format` (`"janiform-export"`), `version`, the
    /// `janiform` version that wrote it, `exported_at`, whether the
    /// `signing_key_seeds` are in, the `sections` present with the count
    /// of each, and the body's `body_length` and `body_sha256`
    /// (base64url); then the body, one JSON object with a section for each
    /// store, each sorted by its key's bytes and the revocation list in its
    /// own order. Two exports of one state at one `now` have the same body,
    /// byte for byte, whatever backend wrote them.
    ///
    /// The bytes are always of version 3, the one this release writes, an
    /// export decoded from an older version included. A release that reads
    /// no version past 2, 0.1.1 included, refuses them, whether or not they
    /// hold an RS256 key (ADR-0027 D126).
    ///
    /// With the seeds in, the bytes are a secret: they let their holder
    /// sign as the deployment. janiform writes no file and encrypts
    /// nothing; the host keeps them where it keeps the database's backups.
    pub fn encode(&self) -> Vec<u8> {
        format::encode(self)
    }

    /// Reads an export [`Export::encode`] wrote, checking, in this order,
    /// before anything is used: the format name, the version (this release
    /// reads 1 to 3), the header, strictly, the body's length and SHA-256,
    /// the body, strictly, so that a field its version does not have is
    /// refused, the counts against the header, and what each section must
    /// be: every count one every shipped store holds, the ring a valid
    /// ring, the policies ones [`Policies::parse`] accepts. Every signing
    /// key of version 1 is Ed25519, and none of version 2 is RS256.
    ///
    /// The digest catches damage and truncation. It is not authentication:
    /// whoever can edit the bytes can compute it again. A host imports only
    /// an export it made, kept as it keeps the database (D104).
    ///
    /// # Errors
    ///
    /// [`DecodeError`], naming the part and the kind of failure, never a
    /// value the bytes held.
    pub fn decode(bytes: &[u8]) -> Result<Export, DecodeError> {
        format::decode(bytes)
    }

    /// The sections, whether the seeds are in, and the count of each.
    pub fn contents(&self) -> &Contents {
        &self.contents
    }
}

impl std::fmt::Debug for Export {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Export")
            .field("contents", &self.contents)
            .finish_non_exhaustive()
    }
}

/// [`Janiform::export`] failed: no export is returned.
#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    /// The grant store failed its export.
    #[error("the grant store failed its export")]
    GrantStore(#[source] GrantStoreError),
    /// The signing key store failed its load.
    #[error("the signing key store failed its load")]
    KeyStore(#[source] KeyStoreError),
    /// The session store failed its export.
    #[error("the session store failed its export")]
    SessionStore(#[source] StoreError),
    /// The policy store failed to answer its set.
    #[error("the policy store failed to answer its set")]
    PolicyStore(#[source] PolicyStoreError),
    /// The grant store holds a count past what a shipped store keeps: a
    /// subject's generation, a grant's, or a subject entry's cutoff past
    /// `i64::MAX`. No export exists that a shipped store could not take
    /// (D103).
    #[error("the grant store holds a count past what a shipped store keeps")]
    OutOfRange,
    /// The signing key store holds keys at generation 0, which only a
    /// store never written has: a ring the store's own deserialization
    /// lets in, and one [`Export::decode`] refuses. No export is made that
    /// its own decoder would refuse.
    #[error("the signing key store holds keys at generation 0")]
    UnwrittenRing,
    /// A store's database also holds workspaces (ADR-0030), deleted ones
    /// included, and an export carries none of them.
    /// [`ExportScope::without_workspaces`] exports the rest all the same.
    #[error(
        "the export would leave out the workspaces in the stores' database; \
         ask for it with ExportScope::without_workspaces"
    )]
    WorkspacesLeftOut,
    /// Every read succeeded, and a store then failed to say whether its
    /// database also holds workspaces (ADR-0030). So it is not known
    /// whether there are any. What to put right is in the store, as after
    /// a read that failed.
    #[error("couldn't check the {} for workspaces", store.store_name())]
    WorkspaceCheck {
        /// The store that failed to answer.
        store: ExportSection,
        /// That store's own error: a [`GrantStoreError`],
        /// [`KeyStoreError`], [`StoreError`] or [`PolicyStoreError`].
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// The stores were read, and the `Export` record was not acknowledged
    /// under [`AuditMode::Required`]: the export is withheld, as ADR-0020
    /// D85 has it for a lookup that reads what belongs to people.
    #[error("the export's audit record was not acknowledged; no export is returned")]
    AuditUnacknowledged(#[source] AuditError),
}

/// What [`Janiform::import`] wrote (ADR-0023 D104).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Imported {
    /// The stores written, in the order written: the policies, then the
    /// grants, the sessions and the signing key ring. A section the export
    /// does not hold, the ring of an export without seeds, and an empty
    /// ring are not written.
    pub written: Vec<ExportSection>,
}

/// [`Janiform::import`] failed (ADR-0023 D104). Every variant but
/// [`ImportError::Partial`] and [`ImportError::AuditUnacknowledged`]
/// leaves the grant, session and key stores as they were; of those, only
/// [`ImportError::PolicyStore`] may have written the policy store, and a
/// retry replaces it again.
#[derive(Debug, thiserror::Error)]
pub enum ImportError {
    /// The export holds a section for a store this handle does not hold:
    /// grants or signing keys without an authorization server, policies
    /// without a policy store. Nothing was written.
    #[error(
        "the export holds a {0} section and this handle has no store for it; nothing was written"
    )]
    NoStore(ExportSection),
    /// The export holds a count past what a shipped store keeps. Nothing
    /// was written.
    #[error("the export holds a count past what a shipped store keeps; nothing was written")]
    OutOfRange,
    /// The store is not empty: its ring was written, or holds keys at
    /// generation 0, or its export at the import's `now` would answer
    /// something. Every import needs each of the handle's ring, grant and
    /// session stores empty, whatever the export holds. Nothing was
    /// written.
    #[error("the {0} store is not empty; nothing was written")]
    NotEmpty(ExportSection),
    /// A probe of the handle's policy store refused the export's set
    /// (ADR-0022 D97). Nothing was written. It carries neither the probe's
    /// name nor the store's [`ReplaceError`](crate::ReplaceError), whose
    /// text may quote the probe's fact and context values (invariant 54):
    /// replace the set through [`crate::PolicyStore::replace`] to see which
    /// probe refused it, and why.
    #[error("a probe refused the export's policy set; nothing was written")]
    Refused,
    /// The grant store failed its read before any write.
    #[error("the grant store failed before any write; nothing was written")]
    GrantStore(#[source] GrantStoreError),
    /// The signing key store failed its read before any write.
    #[error("the signing key store failed before any write; nothing was written")]
    KeyStore(#[source] KeyStoreError),
    /// The session store failed its read before any write.
    #[error("the session store failed before any write; nothing was written")]
    SessionStore(#[source] StoreError),
    /// The policy store failed its replacement. No other store was
    /// written; the policy store holds its old set or the export's, as
    /// after any replacement that failed, and a retry replaces it again.
    #[error("the policy store failed its replacement; no other store was written")]
    PolicyStore(#[source] PolicyStoreError),
    /// The grant, session or key store failed its own step: the stores in
    /// `written`, which may be none, acknowledged their sections, and the
    /// rest were not reached. The `failed` store may hold its section or not, since
    /// a step can fail with its outcome unknown (a deadline passed after
    /// its commit, say). There is no step across stores (D102): the target
    /// is discarded, not repaired. A second import onto it need not be
    /// refused: when nothing but the policies was written, the target can
    /// still pass the check that it is empty (#235).
    #[error("the import failed at the {failed} store after writing {} stores; discard the target", written.len())]
    Partial {
        /// The stores written, in the order written; the policy store
        /// first when the export held a set.
        written: Vec<ExportSection>,
        /// The store whose step failed.
        failed: ExportSection,
        /// Why it failed.
        #[source]
        cause: PartialCause,
    },
    /// Every store was written, and the `Import` record was not
    /// acknowledged under [`AuditMode::Required`]. The record follows the
    /// writes and never undoes them (ADR-0020 D85, point 3): there is
    /// nothing to retry for.
    #[error("the import was written, and its audit record was not acknowledged")]
    AuditUnacknowledged {
        /// What the import wrote.
        imported: Imported,
        /// The sink's error.
        #[source]
        source: AuditError,
    },
}

/// Why a store's step of an import failed, in [`ImportError::Partial`].
#[derive(Debug, thiserror::Error)]
pub enum PartialCause {
    /// The store was written between the import's read of it and its
    /// step, and refused the step: another writer ran on the target
    /// (D104, step 7). Nothing of the export was merged into it.
    #[error("the store was written since the import read it empty")]
    NotEmpty,
    /// The key ring was written between the import's read of it and its
    /// step, so its compare-and-set from generation 0 did not apply.
    #[error("the key ring was written since the import read it empty")]
    Conflict,
    /// The grant store failed its step, which writes all or nothing.
    #[error("the grant store failed its import")]
    GrantStore(#[source] GrantStoreError),
    /// The session store failed its step, which writes all or nothing.
    #[error("the session store failed its import")]
    SessionStore(#[source] StoreError),
    /// The signing key store failed its write.
    #[error("the signing key store failed its write")]
    KeyStore(#[source] KeyStoreError),
}

/// Emits one `janiform::audit` event at `$level` for an export or an
/// import, with the act's actor and what the export holds, never a value.
macro_rules! act_event {
    ($level:ident, $point:expr, $outcome:expr, $reason:expr, $act:expr, $actor:expr, $contents:expr, $failed:expr, $written:expr) => {{
        let contents: Option<&Contents> = $contents;
        let actor: &Actor = $actor;
        tracing::$level!(
            target: "janiform::audit",
            point = $point,
            outcome = $outcome,
            reason = $reason,
            act = $act,
            actor_subject = actor.subject(),
            actor_issuer = actor.issuer(),
            actor_host = actor.host(),
            actor_evidence = ActorEvidence::Asserted.as_str(),
            grants = contents.and_then(|c| c.grants).map(|g| g.grants),
            signing_keys = contents.and_then(|c| c.signing_keys).map(|k| k.keys),
            signing_key_seeds = contents.is_some_and(|c| c.signing_keys.is_some_and(|k| k.seeds)),
            sessions = contents.and_then(|c| c.sessions),
            policies = contents.is_some_and(|c| c.policies),
            failed = $failed,
            written = $written,
        );
    }};
}

/// The `janiform::audit` event of an act that ended with `outcome`.
#[allow(clippy::too_many_arguments)]
fn trace(
    point: &'static str,
    outcome: AuditOutcome,
    reason: Option<&'static str>,
    act: &'static str,
    actor: &Actor,
    contents: Option<&Contents>,
    failed: Option<&'static str>,
    written: Option<&str>,
) {
    match outcome {
        AuditOutcome::Ok => {
            act_event!(info, point, "ok", reason, act, actor, contents, failed, written)
        }
        AuditOutcome::Rejected => {
            act_event!(warn, point, "rejected", reason, act, actor, contents, failed, written)
        }
        AuditOutcome::Error => {
            act_event!(error, point, "error", reason, act, actor, contents, failed, written)
        }
    }
}

/// `sections` named, comma-separated, for the `janiform::audit` event.
fn names(sections: &[ExportSection]) -> String {
    sections
        .iter()
        .map(|s| s.as_str())
        .collect::<Vec<_>>()
        .join(",")
}

impl ExportError {
    /// `store` failed its workspace check with the error this is given.
    fn workspace_check<E>(store: ExportSection) -> impl FnOnce(E) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        move |source| Self::WorkspaceCheck {
            store,
            source: Box::new(source),
        }
    }

    /// The outcome and reason tag of its record.
    fn tag(&self) -> (AuditOutcome, &'static str) {
        match self {
            Self::GrantStore(_) => (AuditOutcome::Error, "grant_store"),
            Self::KeyStore(_) => (AuditOutcome::Error, "key_store"),
            Self::SessionStore(_) => (AuditOutcome::Error, "session_store"),
            Self::PolicyStore(_) => (AuditOutcome::Error, "policy_store"),
            Self::OutOfRange => (AuditOutcome::Rejected, "out_of_range"),
            Self::UnwrittenRing => (AuditOutcome::Error, "unwritten_ring"),
            Self::WorkspacesLeftOut => (AuditOutcome::Rejected, "workspaces_left_out"),
            Self::WorkspaceCheck { store, .. } => (
                AuditOutcome::Error,
                match store {
                    ExportSection::Grants => "grant_store",
                    ExportSection::SigningKeys => "key_store",
                    ExportSection::Sessions => "session_store",
                    ExportSection::Policies => "policy_store",
                },
            ),
            Self::AuditUnacknowledged(_) => (AuditOutcome::Error, "audit"),
        }
    }
}

impl ImportError {
    /// The outcome and reason tag of its record.
    fn tag(&self) -> (AuditOutcome, &'static str) {
        match self {
            Self::NoStore(_) => (AuditOutcome::Rejected, "no_store"),
            Self::OutOfRange => (AuditOutcome::Rejected, "out_of_range"),
            Self::NotEmpty(_) => (AuditOutcome::Rejected, "not_empty"),
            Self::Refused => (AuditOutcome::Rejected, "refused"),
            Self::GrantStore(_) => (AuditOutcome::Error, "grant_store"),
            Self::KeyStore(_) => (AuditOutcome::Error, "key_store"),
            Self::SessionStore(_) => (AuditOutcome::Error, "session_store"),
            Self::PolicyStore(_) => (AuditOutcome::Error, "policy_store"),
            Self::Partial { .. } => (AuditOutcome::Error, "partial"),
            Self::AuditUnacknowledged { .. } => (AuditOutcome::Error, "audit"),
        }
    }
}

impl Janiform {
    /// Exports this handle's stores (ADR-0023 D99 to D102): what invariant
    /// 52 requires a store opened again to answer, as of one `now` read
    /// from the handle's clock, less what the contract lets a store forget
    /// by then. It reads each store the handle holds through its trait, in
    /// one consistent step each, in the order grants
    /// ([`crate::GrantStore::export`]), signing keys
    /// ([`crate::SigningKeyStore::load`]), sessions
    /// ([`crate::SessionStore::export`], only with
    /// [`ExportScope::with_sessions`]) and policies
    /// ([`crate::PolicyStore::current`]); no snapshot spans the stores, and
    /// writes go on while it reads. The ring's seeds are in only with
    /// [`ExportScope::with_signing_key_seeds`]. A handle with no
    /// authorization server exports no grants and no keys; one with no
    /// policy store, or whose store holds no set yet, no policies.
    ///
    /// **The stores are not read at one instant.** Each section is
    /// consistent, and a write between two reads is in one and not in the
    /// other.
    ///
    /// **Workspaces are never in an export** (ADR-0030). After the reads,
    /// the grant, key, session and policy stores the handle holds are each
    /// asked once whether their database holds any
    /// ([`crate::GrantStore::holds_workspaces`] and the same method of the
    /// other three), the session store also when the sessions are left out.
    /// The first yes refuses the export, unless
    /// [`ExportScope::without_workspaces`] was called: then no store is
    /// asked. An export that succeeds without that call says that each
    /// SQLite file or Postgres schema asked about held no workspace when it
    /// was asked. Two things this can't catch:
    ///
    /// - a workspace made in a file or schema after it was last asked about,
    ///   even while another store is still answering;
    /// - workspaces in a file or schema that none of those four stores uses,
    ///   another schema of the same database included. The pending store is
    ///   not asked, so the same holds for one that only it shares with them.
    ///
    /// On SQLite the reads hold the one connection, so every other call
    /// waits behind them: an export of a live instance is a short outage.
    ///
    /// `actor` names who exported (ADR-0020 D86). It is a lookup that reads
    /// what belongs to people (D85): one `Export` record follows the reads,
    /// whichever way they went, naming the act `export`, the actor as the
    /// host asserted it, and the export's [`Contents`], never a value.
    ///
    /// # Errors
    ///
    /// [`ExportError::GrantStore`], [`ExportError::KeyStore`],
    /// [`ExportError::SessionStore`] or [`ExportError::PolicyStore`] when a
    /// store fails its read; [`ExportError::WorkspaceCheck`], naming the
    /// store, when every read succeeded and a store then fails to say
    /// whether its database holds workspaces;
    /// [`ExportError::OutOfRange`] when the grant
    /// store holds a count no shipped store keeps;
    /// [`ExportError::UnwrittenRing`] when the signing key store holds keys
    /// at generation 0; [`ExportError::WorkspacesLeftOut`] when a store's
    /// database holds workspaces and the scope doesn't leave them out;
    /// [`ExportError::AuditUnacknowledged`] when the stores were read and,
    /// under [`AuditMode::Required`], the record was not acknowledged: the
    /// export is then withheld.
    pub async fn export(&self, actor: &Actor, scope: ExportScope) -> Result<Export, ExportError> {
        const ACT: &str = "export";
        let now = self.clock.now();
        let read = self.read_stores(scope, now).await;
        let contents = read.as_ref().ok().map(|e| &e.contents);
        let (outcome, reason) = match &read {
            Ok(_) => (AuditOutcome::Ok, None),
            Err(err) => {
                let (outcome, reason) = err.tag();
                (outcome, Some(reason))
            }
        };
        trace("export", outcome, reason, ACT, actor, contents, None, None);
        if let AuditMode::Required { sink, .. } = &self.audit {
            let mut rec = AuditRecord::asserted_act(
                AuditPoint::Export,
                outcome,
                self.clock.now(),
                ACT,
                actor,
            );
            rec.reason = reason;
            rec.export = contents.cloned();
            let written = write_act(&**sink, rec).await;
            let export = read?;
            written.map_err(ExportError::AuditUnacknowledged)?;
            return Ok(export);
        }
        read
    }

    /// The reads of [`Janiform::export`], one per store, at `now`.
    async fn read_stores(
        &self,
        scope: ExportScope,
        now: SystemTime,
    ) -> Result<Export, ExportError> {
        let server = self.authorization_server.as_ref();
        let grants = match server {
            Some(server) => {
                let grants = server
                    .grants
                    .export(now)
                    .await
                    .map_err(ExportError::GrantStore)?;
                if !format::within_range(&grants) {
                    return Err(ExportError::OutOfRange);
                }
                Some(grants)
            }
            None => None,
        };
        let signing_keys = match server {
            Some(server) => {
                let ring = server.keys.load().await.map_err(ExportError::KeyStore)?;
                if ring.generation() == 0 && !ring.keys().is_empty() {
                    return Err(ExportError::UnwrittenRing);
                }
                Some(Ring::of(ring, scope.signing_key_seeds))
            }
            None => None,
        };
        let sessions = if scope.sessions {
            Some(
                self.sessions
                    .export(now)
                    .await
                    .map_err(ExportError::SessionStore)?,
            )
        } else {
            None
        };
        let policies = match &self.policies {
            Some(store) => match store.current().await {
                Ok(set) => Some(set),
                // A store nothing has written holds no set to carry.
                Err(PolicyStoreError::Empty) => None,
                Err(err) => return Err(ExportError::PolicyStore(err)),
            },
            None => None,
        };
        // After every read, so a workspace made during them is seen.
        if !scope.without_workspaces && self.holds_workspaces().await? {
            return Err(ExportError::WorkspacesLeftOut);
        }
        let contents = Contents {
            version: format::VERSION,
            janiform_version: env!("CARGO_PKG_VERSION").to_string(),
            exported_at: now,
            grants: grants.as_ref().map(GrantCounts::of),
            signing_keys: signing_keys.as_ref().map(|r| SigningKeyCounts {
                keys: r.len(),
                seeds: matches!(r, Ring::Seeded(_)),
            }),
            sessions: sessions.as_ref().map(|s| format::len(s.len())),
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

    /// Whether the database of any store this handle holds also holds
    /// workspaces: each store is asked until one says yes.
    async fn holds_workspaces(&self) -> Result<bool, ExportError> {
        if let Some(server) = &self.authorization_server {
            let grants = server.grants.holds_workspaces().await;
            if grants.map_err(ExportError::workspace_check(ExportSection::Grants))? {
                return Ok(true);
            }
            let keys = server.keys.holds_workspaces().await;
            if keys.map_err(ExportError::workspace_check(ExportSection::SigningKeys))? {
                return Ok(true);
            }
        }
        let sessions = self.sessions.holds_workspaces().await;
        if sessions.map_err(ExportError::workspace_check(ExportSection::Sessions))? {
            return Ok(true);
        }
        match &self.policies {
            Some(store) => store
                .holds_workspaces()
                .await
                .map_err(ExportError::workspace_check(ExportSection::Policies)),
            None => Ok(false),
        }
    }

    /// Imports `export` into this handle's stores (ADR-0023 D104), in this
    /// order:
    ///
    /// 1. Every section must have a store on this handle: grants and
    ///    signing keys need an authorization server, policies a policy
    ///    store. A store with no section is left as it is. The export was
    ///    checked whole when it was made ([`Export`]).
    /// 2. Each of the ring, grant and session stores this handle holds
    ///    must be empty, whatever the export holds: the ring at generation
    ///    0 with no keys, a store never written, and the grant and session
    ///    stores' `export` at `now` answering nothing. Merging is not
    ///    offered. The policy store is not read: its set is replaced whole.
    /// 3. The policies are written first, through this handle's store, so
    ///    that its probes run against the set (ADR-0022 D97).
    /// 4. Then the grants, the sessions and the ring, each in one atomic
    ///    step. The first two check again that their store is empty
    ///    ([`crate::GrantStore::import`], [`crate::SessionStore::import`]).
    ///    The ring's, [`crate::SigningKeyStore::replace`] from generation
    ///    0, checks the generation alone, so it would replace keys another
    ///    writer put there at generation 0 after step 2. An export without
    ///    seeds, or with an empty ring, writes no ring, and the target
    ///    makes a key at its first issuance.
    ///
    /// Before it returns, this handle's own copies take what was written,
    /// as after [`Janiform::rotate_signing_key`] and
    /// [`Janiform::revoke_subject`]: its validators' ring and the key set
    /// its `GET {issuer}/jwks` serves take the imported ring, and its
    /// revocation list holds the imported entries. The revocation cursor is
    /// not carried: start every other instance on the target after the
    /// import answers, each awaiting [`Janiform::revocations_ready`]. One
    /// instance imports, with no other running on the target (step 7).
    ///
    /// `actor` names who imported (ADR-0020 D86). One `Import` record
    /// follows the writes, whichever way they went, naming the act
    /// `import`, the actor as the host asserted it, and the export's
    /// [`Contents`], never a value.
    ///
    /// # Errors
    ///
    /// Before any write, leaving every store as it was:
    /// [`ImportError::NoStore`], [`ImportError::OutOfRange`],
    /// [`ImportError::NotEmpty`], [`ImportError::Refused`], and
    /// [`ImportError::GrantStore`], [`ImportError::KeyStore`] or
    /// [`ImportError::SessionStore`] when a store fails its read.
    /// [`ImportError::PolicyStore`] when the policy store fails its
    /// replacement: no other store was written. [`ImportError::Partial`]
    /// when a grant, session or key store fails its own step, whether or
    /// not another store was written before it, the target to be
    /// discarded. [`ImportError::AuditUnacknowledged`] when every
    /// store was written and, under [`AuditMode::Required`], the record was
    /// not acknowledged, carrying the [`Imported`]: that is no reason to
    /// import again.
    pub async fn import(&self, actor: &Actor, export: Export) -> Result<Imported, ImportError> {
        const ACT: &str = "import";
        let contents = export.contents.clone();
        let done = self.write_stores(export).await;
        let (outcome, reason) = match &done {
            Ok(_) => (AuditOutcome::Ok, None),
            Err(err) => {
                let (outcome, reason) = err.tag();
                (outcome, Some(reason))
            }
        };
        let (failed, written) = match &done {
            Ok(imported) => (None, Some(names(&imported.written))),
            Err(ImportError::Partial {
                written, failed, ..
            }) => (Some(failed.as_str()), Some(names(written))),
            Err(_) => (None, None),
        };
        trace(
            "import",
            outcome,
            reason,
            ACT,
            actor,
            Some(&contents),
            failed,
            written.as_deref(),
        );
        let audit = match &self.audit {
            AuditMode::Required { sink, .. } => {
                let mut rec = AuditRecord::asserted_act(
                    AuditPoint::Import,
                    outcome,
                    self.clock.now(),
                    ACT,
                    actor,
                );
                rec.reason = reason;
                rec.export = Some(contents);
                write_act(&**sink, rec).await
            }
            AuditMode::DiagnosticOnly => Ok(()),
        };
        match (done, audit) {
            (Err(err), _) => Err(err),
            (Ok(imported), Err(source)) => {
                Err(ImportError::AuditUnacknowledged { imported, source })
            }
            (Ok(imported), Ok(())) => Ok(imported),
        }
    }

    /// The steps of [`Janiform::import`].
    async fn write_stores(&self, export: Export) -> Result<Imported, ImportError> {
        let Export {
            grants,
            signing_keys,
            sessions,
            policies,
            ..
        } = export;
        let server = self.authorization_server.as_ref();
        // Step 1: a store for every section. The rest was checked when the
        // export was made; the range again, as D103 asks of this step.
        if server.is_none() {
            if grants.is_some() {
                return Err(ImportError::NoStore(ExportSection::Grants));
            }
            if signing_keys.is_some() {
                return Err(ImportError::NoStore(ExportSection::SigningKeys));
            }
        }
        let policy_store = match (&policies, &self.policies) {
            (Some(_), None) => return Err(ImportError::NoStore(ExportSection::Policies)),
            (_, store) => store,
        };
        if grants.as_ref().is_some_and(|g| !format::within_range(g)) {
            return Err(ImportError::OutOfRange);
        }

        // Step 2: every store the handle holds is empty.
        let now = self.clock.now();
        let read_at = self.clock.monotonic();
        if let Some(server) = server {
            let ring = server.keys.load().await.map_err(ImportError::KeyStore)?;
            if ring.generation() != 0 || !ring.keys().is_empty() {
                return Err(ImportError::NotEmpty(ExportSection::SigningKeys));
            }
            let held = server
                .grants
                .export(now)
                .await
                .map_err(ImportError::GrantStore)?;
            if !held.is_empty() {
                return Err(ImportError::NotEmpty(ExportSection::Grants));
            }
        }
        let held = self
            .sessions
            .export(now)
            .await
            .map_err(ImportError::SessionStore)?;
        if !held.is_empty() {
            return Err(ImportError::NotEmpty(ExportSection::Sessions));
        }

        // Step 3: the policies first, through this handle's store and so
        // its probes.
        let mut written = Vec::new();
        if let (Some(set), Some(store)) = (policies, policy_store) {
            match store.replace(Policies::clone(&set)).await {
                Ok(()) => written.push(ExportSection::Policies),
                Err(PolicyStoreError::Refused(_)) => return Err(ImportError::Refused),
                Err(err) => return Err(ImportError::PolicyStore(err)),
            }
        }

        // Step 4: grants, sessions, keys, each in one step of its own.
        let partial = |written: &[ExportSection], failed, cause| ImportError::Partial {
            written: written.to_vec(),
            failed,
            cause,
        };
        if let (Some(grants), Some(server)) = (grants, server) {
            let entries = grants.revocations.clone();
            match server.grants.import(grants, now).await {
                Ok(StoreImport::Imported) => {
                    // This handle's validators refuse what was imported
                    // from the next request on (invariant 47).
                    server.revocations.add_all(entries, now);
                    written.push(ExportSection::Grants);
                }
                Ok(StoreImport::NotEmpty) => {
                    return Err(partial(
                        &written,
                        ExportSection::Grants,
                        PartialCause::NotEmpty,
                    ))
                }
                Err(err) => {
                    return Err(partial(
                        &written,
                        ExportSection::Grants,
                        PartialCause::GrantStore(err),
                    ))
                }
            }
        }
        if let Some(sessions) = sessions {
            match self.sessions.import(sessions, now).await {
                Ok(StoreImport::Imported) => written.push(ExportSection::Sessions),
                Ok(StoreImport::NotEmpty) => {
                    return Err(partial(
                        &written,
                        ExportSection::Sessions,
                        PartialCause::NotEmpty,
                    ))
                }
                Err(err) => {
                    return Err(partial(
                        &written,
                        ExportSection::Sessions,
                        PartialCause::SessionStore(err),
                    ))
                }
            }
        }
        if let (Some(Ring::Seeded(ring)), Some(server)) = (signing_keys, server) {
            if !ring.keys().is_empty() {
                match server.keys.replace(0, ring.clone()).await {
                    Ok(CompareAndSet::Replaced) => {
                        // As after `rotate_signing_key`: this handle's
                        // validators and its published key set take the
                        // ring at once.
                        server.own_keys.take(&ring, read_at);
                        server.published.take(&ring, read_at);
                        written.push(ExportSection::SigningKeys);
                    }
                    Ok(CompareAndSet::Conflict) => {
                        return Err(partial(
                            &written,
                            ExportSection::SigningKeys,
                            PartialCause::Conflict,
                        ))
                    }
                    Err(err) => {
                        return Err(partial(
                            &written,
                            ExportSection::SigningKeys,
                            PartialCause::KeyStore(err),
                        ))
                    }
                }
            }
        }
        Ok(Imported { written })
    }
}
