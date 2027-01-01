//! The host-supplied grant store (ADR-0012). Increment 2 of #25 builds the
//! two operations client credentials needs: [`GrantStore::use_assertion`],
//! which makes a client assertion's `jti` single-use until its `exp`,
//! across every instance that shares the store (D21), and
//! [`GrantStore::charge_issuance`], which takes one charge from the
//! deployment's issuance limit and the client's share of it (D12a, D35,
//! janiform#43). Increment 3 adds the operations of the authorization
//! code grant: codes ([`GrantStore::put_code`], [`GrantStore::take_code`]),
//! grants ([`GrantStore::activate_grant`], [`GrantStore::revoke_grant`]),
//! under the admission caps on live codes and live grants (design
//! invariant 30), and remembered consent (D13). Increment 5 adds refresh
//! tokens ([`GrantStore::refresh`], [`GrantStore::rotate_refresh`]),
//! revocation by subject and by client, and the revocation list
//! ([`GrantStore::revoke_token`], [`GrantStore::revocations_since`]), and
//! the contract a host runs against its own store (`grants/contract.rs`).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use crate::principal::{ClientId, IssuerId, SubjectId};
use crate::BoxFut;

use self::digest::{AssertionDigest, ConsentDigest, SubjectDigest};

pub(crate) mod contract;
pub(crate) mod digest;
pub(crate) mod export;

pub use self::export::{
    AssertionRecord, CodeTombstone, ConsentRecord, GrantExport, GrantRecord, RefreshRecord,
    StoreImport, SubjectGeneration,
};

/// How long past its `exp` a store keeps an assertion's use: 60 s, the
/// most the clocks of instances sharing a store may differ (the
/// multi-instance runbook, item 4; D28's allowance on `exp − now`, the same
/// 60 s). A use is asked about at each instance by that instance's clock,
/// so one forgotten when the earliest clock reached `exp` could still be
/// live at an instance up to 60 s behind it, which would then accept the
/// assertion again. Once a clock reaches `exp` plus this, every clock
/// within 60 s of it has reached `exp` and refuses the assertion as
/// expired. It errs the safe way, as the revocation entries' retention
/// does (the authorization server guide's [§ Revocation][guide-revocation]).
///
/// [guide-revocation]: https://github.com/butterflyskies/janiform/blob/v0.2.0/docs/authorization-server.md#revocation-increment-5
pub const ASSERTION_KEPT_AFTER_EXP: Duration = crate::bearer::EXP_ALLOWANCE;

/// The most the clocks of instances sharing a store may differ, 60 s (the
/// multi-instance runbook, item 4; [`ASSERTION_KEPT_AFTER_EXP`] is the
/// same figure). [`GrantStore::charge_issuance`] disputes a caller whose
/// clock is further behind its own clock, and gives way once a dispute has
/// lasted this long on the disputing instance's clock with no trusted
/// call.
pub const MAX_CLOCK_SKEW: Duration = crate::bearer::EXP_ALLOWANCE;

/// How far past the `since` of an instance's clock dispute its disputed
/// `now` may be and the dispute still be the same one: 120 s, twice
/// [`MAX_CLOCK_SKEW`]. A later `now` begins the dispute again, so a clock
/// that jumps forward by more than this while disputed does not end its
/// dispute at once ([`GrantStore::charge_issuance`], step 1).
pub const DISPUTE_WINDOW: Duration = Duration::from_secs(2 * MAX_CLOCK_SKEW.as_secs());

/// The most instances' disputes, and the most instances' last give-ways,
/// [`MemoryGrantStore`] keeps at once: 64 of each, more instances than
/// one deployment runs. To make room it drops the entry it set longest ago,
/// whatever the instants read (janiform#191): a dispute then begins again,
/// and a give-way's cooldown ends. The SQLite and Postgres stores keep the
/// same 64 give-ways, and drop the same one (janiform#106).
pub(crate) const MAX_DISPUTES: usize = 64;

/// The longest client assertion `jti` janiform hands a [`GrantStore`]: 256
/// bytes of UTF-8. RFC 7519, section 4.1.7, sets no limit. A `jti` is a
/// unique identifier the client makes for each assertion, and 256 bytes
/// holds a UUID, or 128 random bits in any common encoding, several times
/// over. Without a cap, any length the request body allows (axum's 2 MiB)
/// reaches the store as a key, and a backend with a key-size limit fails
/// the request with a 500. A longer `jti` is refused as `invalid_client`,
/// like any other bad claim, before the store is asked.
pub const MAX_JTI_BYTES: usize = 256;

/// The outcome of [`GrantStore::use_assertion`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssertionUse {
    /// No live use of this client's `jti` was held: it is recorded now, and
    /// refused as [`AssertionUse::Replayed`] until its `exp`.
    Fresh,
    /// This client's `jti` was used before, and that use's `exp` has not
    /// passed.
    Replayed,
}

/// One token bucket of the issuance limit (D12a): it holds at most
/// `capacity` charges, and regains one every `interval`, continuously.
/// Its rate is one charge per `interval`, and its burst `capacity`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssuanceBucket {
    /// The most charges the bucket holds, `B` for the deployment's.
    pub capacity: u32,
    /// The time the bucket takes to regain one charge: one second over
    /// `I` for the deployment's.
    pub interval: Duration,
}

/// The issuance limit a token request is charged to (D12a, D35): the
/// deployment's bucket, shared by every client, and the bucket each
/// share has, an [`IssuanceShare`]. Janiform builds it from
/// [`crate::AuthorizationServerConfig`]; every share is the same fixed
/// fraction of the deployment's capacity and rate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssuanceLimit {
    /// The bucket every client's charges are taken from.
    pub deployment: IssuanceBucket,
    /// The bucket each share has of its own: a pre-registered client's,
    /// or a principal's (D57). The name is from when every share was a
    /// client's.
    pub client: IssuanceBucket,
}

/// Whose share of the issuance limit a charge takes from, beside the
/// deployment's bucket (D35, D57).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum IssuanceShare {
    /// A pre-registered client's own share: there is one for each client
    /// the host registered, a number the host fixes.
    Client(ClientId),
    /// A principal's share, taken by every client of it registered by a
    /// client metadata document (D57). Such an id costs nothing to mint,
    /// so the share is the principal's: one principal holds one share
    /// however many ids it names.
    Principal {
        /// That principal's issuer.
        issuer: IssuerId,
        /// Its subject at that issuer.
        subject: SubjectId,
    },
}

/// The instance of the host a [`GrantStore::charge_issuance`] call comes
/// from: an opaque string janiform makes once for each composed token
/// endpoint ([`crate::Janiform::compose`]), so once per process that
/// serves `/token`, from 16 random bytes (22 characters of unpadded
/// base64url). Every call from one instance reads one host clock, so the
/// store can measure a clock dispute on the clock of the instance that
/// disputes, and never across two clocks.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct InstanceId(String);

impl InstanceId {
    /// Wraps an identifier string.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The identifier as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// A fresh id, from 16 bytes of the random number generator.
    pub(crate) fn random() -> Self {
        use base64::Engine as _;
        let bytes: [u8; 16] = rand::random();
        Self(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
    }
}

/// The outcome of [`GrantStore::charge_issuance`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssuanceCharge {
    /// Both buckets held a charge, and one was taken from each.
    Charged,
    /// One bucket or both held none, and nothing was taken. `retry_after`
    /// is the least wait after which both would hold one, if nothing else
    /// were charged meanwhile.
    Exhausted {
        /// How long to wait.
        retry_after: Duration,
    },
    /// The caller's clock is more than [`MAX_CLOCK_SKEW`] behind the
    /// store's clock, so nothing was taken and nothing moved: either the
    /// caller's clock is wrong, or the store's clock was set by a caller
    /// whose clock was far ahead. The store gives way once this
    /// instance's dispute has lasted [`MAX_CLOCK_SKEW`] on its clock with
    /// no call the store trusts in between (the contract of
    /// [`GrantStore::charge_issuance`]).
    ClockDisputed {
        /// How far the caller's clock is behind the store's.
        behind: Duration,
        /// How long to wait before asking again: until the store would
        /// give way to this instance, if no trusted call came first, or
        /// 60 s ([`MAX_CLOCK_SKEW`]) when that is longer.
        retry_after: Duration,
    },
}

/// The SHA-256 digest of a code or refresh token: the only form in which
/// either reaches the store (ADR-0012, "Secrets are stored only as
/// digests"; design invariant 13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TokenDigest([u8; 32]);

impl TokenDigest {
    /// The digest of `token`, SHA-256 of its bytes.
    pub fn of(token: &str) -> Self {
        use sha2::Digest as _;
        Self(sha2::Sha256::digest(token.as_bytes()).into())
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

/// The id of a grant: an opaque string janiform makes when a code is
/// redeemed ([`GrantStore::take_code`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GrantId(String);

impl GrantId {
    /// Wraps an identifier string.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The identifier as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An authorization code as the store holds it (design page, "`POST
/// {issuer}/consent`"): its digest, never the code, with what it was
/// issued for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeRecord {
    /// The SHA-256 digest of the code.
    pub digest: TokenDigest,
    /// The client the code was issued to.
    pub client_id: ClientId,
    /// The redirect URI of the authorization request, verbatim.
    pub redirect_uri: String,
    /// The request's `code_challenge` (S256).
    pub code_challenge: String,
    /// The subject of the principal who consented.
    pub subject: SubjectId,
    /// That principal's issuer, the upstream provider.
    pub issuer: IssuerId,
    /// The granted scope names, unexpanded (D8).
    pub scope: Vec<String>,
    /// The one resource the code is for (D7).
    pub resource: String,
    /// The code is dead at and after this instant on the host clock.
    pub expires_at: SystemTime,
    /// Whether its redemption may answer a refresh token: the client was
    /// registered for the refresh token grant when the code was made, or,
    /// for a client registered by metadata document, the document
    /// validated at its `/authorize` listed `refresh_token` in
    /// `grant_types` (D11, D74). The token endpoint fetches no document
    /// (D63), so the code carries what `/authorize` saw.
    pub refresh_token: bool,
}

/// The outcome of [`GrantStore::put_code`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodePut {
    /// The code is stored.
    Stored,
    /// The code's principal already holds the store's cap of live codes
    /// per principal at the code's client (D54), or its cap across all
    /// clients (D57), or its client the cap per client; nothing is stored.
    AtCapacity,
}

/// The outcome of [`GrantStore::take_code`].
// One answer per redemption, moved once: boxing the record would only
// change the public variant again for a few bytes.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodeTake {
    /// The caller is the one redeemer: the code is now the tombstone
    /// `Redeemed { grant }` and the grant is `Pending`.
    Fresh {
        /// The code as it was stored.
        code: CodeRecord,
        /// The generation of the code's subject, read in the take's own
        /// step and recorded with the grant (D12): the first access
        /// token's `jf_gen`. A take ordered after
        /// [`GrantStore::revoke_subject`] of that subject is at the new
        /// generation.
        generation: u64,
    },
    /// The code was redeemed before, reserving `grant`.
    Redeemed {
        /// The grant the first redemption reserved.
        grant: GrantId,
    },
    /// No such code, or its tombstone has expired, or a
    /// [`GrantStore::revoke_subject`] or [`GrantStore::revoke_client`]
    /// forgot it before its take.
    Unknown,
    /// The principal or client already holds the cap of live grants: the
    /// code is spent and no grant appears.
    AtCapacity,
}

/// The outcome of [`GrantStore::activate_grant`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantActivation {
    /// The grant moved from `Pending` to `Active`.
    Activated,
    /// The grant was revoked; it never activates.
    Revoked,
}

/// A refresh token as the store is given it (#25 increment 5): its digest,
/// never the token, with its own expiry and the grant's absolute end.
/// Every refresh token of one grant carries the same `grant_ends_at`; the
/// store keeps a used digest until then, so a reuse is found for as long
/// as the grant could live (design page, "Refresh with rotation").
///
/// The grant's end is the one given to [`GrantStore::activate_grant`]:
/// where a [`GrantStore::rotate_refresh`]'s `next` names another,
/// activation's wins, and a token is dead at that end whatever its own
/// `expires_at` says (the stores table).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefreshIssue {
    /// The SHA-256 digest of the refresh token.
    pub digest: TokenDigest,
    /// The token is dead at and after this instant on the host clock: the
    /// earlier of its own lifetime and `grant_ends_at` (D6).
    pub expires_at: SystemTime,
    /// The grant's absolute end (D6).
    pub grant_ends_at: SystemTime,
}

/// What [`GrantStore::refresh`] reads of a refresh token, for the early
/// checks of a refresh (design page, steps 2 to 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefreshView {
    /// The grant the token belongs to.
    pub grant: GrantId,
    /// The client the grant was made for.
    pub client_id: ClientId,
    /// The subject of the grant's principal.
    pub subject: SubjectId,
    /// That principal's issuer, the upstream provider.
    pub issuer: IssuerId,
    /// The grant's scope names, unexpanded (D8).
    pub scope: Vec<String>,
    /// The grant's one resource (D7).
    pub resource: String,
    /// The subject's generation when the grant was made (D12).
    pub generation: u64,
    /// The token's expiry: the earlier of its own and the grant's end, so
    /// the token is dead at it.
    pub expires_at: SystemTime,
    /// The grant's absolute end (D6), as stored at activation: the next
    /// token of a rotation ends no later.
    pub grant_ends_at: SystemTime,
    /// Whether the token was used: a later token of its grant is current.
    pub used: bool,
    /// Whether the grant is revoked.
    pub revoked: bool,
}

/// The outcome of [`GrantStore::rotate_refresh`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshRotation {
    /// The presented token was current: it is used now, and `next` is
    /// current.
    Rotated(GrantId),
    /// The presented token was used before: the grant is revoked, in the
    /// same step.
    Reused {
        /// The grant the store revoked.
        grant: GrantId,
        /// The grant's entry in the revocation list, live at the call's
        /// `now`: the one this step wrote, or, for a grant an earlier
        /// revocation ended and the store still holds, the one that wrote
        /// while it is live. `None` when the grant's `live_until` is not
        /// ahead of `now`, so it has no live entry. The caller holds it at
        /// once (invariant 47), and needs no second call to read it back.
        entry: Option<Revocation>,
    },
    /// No such token, or it is expired, or its grant is not live. A used
    /// token of a grant already revoked is answered so by a store that has
    /// forgotten the grant, as D47 lets it from the revocation on.
    Unknown,
}

/// One entry of the revocation list (D12), as the store holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Revocation {
    /// One access token, by issuer and `jti`, written by `/revoke`.
    Token {
        /// Janiform's own issuer; no other is written.
        issuer: IssuerId,
        /// The token's `jti`.
        jti: String,
        /// The token's `exp` + 60 s.
        until: SystemTime,
    },
    /// Every token of a grant.
    Grant {
        /// The grant revoked.
        grant: GrantId,
        /// The grant record's `live_until` (D12a).
        until: SystemTime,
    },
    /// Every token of a subject whose generation is below `below`.
    Subject {
        /// The subject's issuer.
        issuer: IssuerId,
        /// The subject.
        subject: SubjectId,
        /// The cutoff: the generation `revoke_subject` advanced to.
        below: u64,
        /// The subject record's `live_until` (D12a).
        until: SystemTime,
    },
}

/// What [`GrantStore::revoke_subject`] did: the generation it advanced
/// to, and the entries it wrote to the revocation list, for the revoking
/// instance to hold at once (invariant 47).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectRevocation {
    /// The subject's new generation: a grant taken from now on is at it.
    pub generation: u64,
    /// The entries written: a grant entry for each revoked grant whose
    /// `live_until` was ahead, and a subject entry when the subject's was.
    pub entries: Vec<Revocation>,
}

/// Where a poll of the revocation list stopped: the next
/// [`GrantStore::revocations_since`] returns what was written after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct RevocationCursor(pub u64);

/// One read of the revocation list: the live entries written after the
/// cursor asked for, and the cursor to ask with next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationPage {
    /// The entries, oldest first.
    pub entries: Vec<Revocation>,
    /// The cursor after the last of them.
    pub cursor: RevocationCursor,
}

/// A grant store backend failed.
///
/// When a call returns this error, janiform logs a static message whose
/// `operation` field names the method. It does not log the error's
/// `Display`, its `Debug` or its sources: the backend's text is the host's
/// and may carry secrets.
#[derive(Debug, thiserror::Error)]
pub enum GrantStoreError {
    /// The backend reported an error.
    #[error("grant store backend error: {0}")]
    Backend(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// A host's revocation through [`crate::Janiform::revoke_subject`] failed
/// (#25 increment 5).
#[derive(Debug, thiserror::Error)]
pub enum RevokeError {
    /// The handle has no authorization server
    /// ([`crate::Janiform::with_authorization_server`]).
    #[error("no authorization server is configured")]
    NotConfigured,
    /// The grant store failed: whether the revocation happened is unknown,
    /// and the host should call again. The call's `Revoke` record, outcome
    /// `Error`, was written under [`crate::AuditMode::Required`], whether
    /// or not the sink acknowledged it.
    #[error("grant store failed")]
    Store(#[source] GrantStoreError),
    /// The revocation happened, and its `Revoke` record was not
    /// acknowledged under [`crate::AuditMode::Required`]. The write follows
    /// the revocation and never undoes it (D27). It is no reason to call
    /// again: a second call advances the subject's generation again, so it
    /// also revokes a grant from a sign-in made in between.
    #[error("the revocation happened, and its audit record was not acknowledged")]
    AuditUnacknowledged(#[source] crate::audit::AuditError),
}

/// Host-supplied storage for the authorization server's grants (ADR-0012).
/// Every instance of the host shares one. A host's store is held to
/// [`crate::grant_store_contract`], which janiform runs against
/// [`MemoryGrantStore`], from a test of the host's own (ADR-0003).
///
/// Methods return boxed futures so the trait is dyn-compatible and can be
/// held as `Arc<dyn GrantStore>`.
///
/// Janiform sets no timeout on a call: the token request waits for the
/// answer. A store that can stall bounds its own calls and returns
/// [`GrantStoreError`] when the bound is reached, which the token endpoint
/// answers 500 (ADR-0012).
pub trait GrantStore: Send + Sync + 'static {
    /// Records one use of the client assertion `jti` of `client`, whose
    /// `exp` is `exp`, at `now` on the host clock, in one linearizable step
    /// (compare-and-set, D21):
    ///
    /// - when the store holds no use of `(client, jti)` whose `exp` is after
    ///   `now`, it records this one, in place of any it holds whose `exp`
    ///   is not, and answers [`AssertionUse::Fresh`];
    /// - otherwise it answers [`AssertionUse::Replayed`] and changes nothing.
    ///
    /// Of any number of concurrent calls for one `(client, jti)`, from any
    /// instance sharing the store, at most one is `Fresh`. The same `jti`
    /// of two clients is two entries.
    ///
    /// `jti` is a non-empty string of at most [`MAX_JTI_BYTES`] (256)
    /// bytes, and `client` is the id of a client the host registered: a key
    /// sized for both fits every call janiform makes.
    ///
    /// A use may be forgotten only once its `exp` plus
    /// [`ASSERTION_KEPT_AFTER_EXP`] (60 s) is at or before the `now` of a
    /// call, not once `exp` alone is. Instances call with their own clocks,
    /// which may differ by up to 60 s, and janiform asks only while the
    /// assertion is unexpired by the calling instance's clock: a use
    /// forgotten at `exp` by one clock could be asked about again by
    /// another clock still before `exp`, and would be `Fresh` twice. Kept
    /// that long, every instance whose clock is within 60 s of the caller's
    /// already refuses the assertion as expired. The 60 s budget covers the
    /// skew plus the time from janiform's clock read to the store's
    /// compare-and-set, since `now` is read before the call; only a
    /// networked backend makes that time worth counting. A store need keep nothing
    /// longer, so its entries are bounded by the assertions accepted within
    /// the maximum assertion lifetime plus 60 s.
    fn use_assertion<'a>(
        &'a self,
        client: &'a ClientId,
        jti: &'a str,
        exp: SystemTime,
        now: SystemTime,
    ) -> BoxFut<'a, Result<AssertionUse, GrantStoreError>>;

    /// Charges one token request to the issuance limit `limit`, against
    /// the deployment's bucket and `share`'s, at `now` on the host clock of `instance`, in one
    /// linearizable step (compare-and-set, D12a, D35). The token endpoint
    /// calls it once per request whose client assertion has verified,
    /// before [`GrantStore::use_assertion`]; and once for a public
    /// client's code redemption, only after [`GrantStore::take_code`] is
    /// [`CodeTake::Fresh`] and checks 3 to 7 have passed, with nothing
    /// charged before (D49).
    ///
    /// The store keeps a clock of its own, `clock`, the `t` of the last
    /// charge it made (none before the first); `since` for each instance
    /// that is disputing, that instance's `now` when its dispute began
    /// (none for an instance that is not); `gave_way` for each instance the
    /// store has given way to, that instance's `now` then; and two token
    /// buckets: the
    /// deployment's, one for every client, and `share`'s own. For each
    /// bucket it keeps `full_at`, the instant the bucket is full again; a
    /// bucket it holds nothing for is full. With `C` and `T` a bucket's
    /// `capacity` and `interval` in `limit`, a call at `now`:
    ///
    /// 1. **is disputed** when `now` is more than [`MAX_CLOCK_SKEW`]
    ///    (60 s) before `clock`. `instance`'s dispute is kept when it has
    ///    a `since` at or before `now` and at most [`DISPUTE_WINDOW`]
    ///    (120 s) before it; otherwise it begins again, `since` = `now`.
    ///    Then, while `now − since` is under 60 s, or `now` is before
    ///    `instance`'s `gave_way` + 60 s (its cooldown), the store answers
    ///    [`IssuanceCharge::ClockDisputed`] with `behind` = `clock − now`
    ///    and `retry_after` the longer of 60 s − (`now − since`) and the
    ///    time to the cooldown's end, the latter counted at most 60 s (so
    ///    `retry_after` is never over 60 s; the cooldown of a clock
    ///    stepped back after a give-way can be longer, and it is then told
    ///    to come back sooner and disputed again), and moves nothing
    ///    else: no bucket, not `clock`, no other instance's `since`.
    ///    Once the dispute has
    ///    lasted 60 s and any cooldown has passed, the store **gives way**:
    ///    it sets `instance`'s `gave_way` to `now`, sets `clock` to `now`,
    ///    lowers every bucket's `full_at` to at most `now + C × T` (empty at
    ///    `now`), and goes on;
    /// 2. not disputed, or given way, unsets every instance's `since`: a
    ///    call the store trusts, charged or refused, ends every dispute.
    ///    It leaves every `gave_way`: nothing ends a cooldown early;
    /// 3. is taken at `t`, the later of `now` and `clock`;
    /// 4. starts each bucket's charge from `start`, the later of its
    ///    `full_at` and `t`, which fits the bucket when `start + T − t ≤ C
    ///    × T` (it holds at least one charge):
    ///    - when it fits both buckets, the store sets each one's `full_at`
    ///      to its `start + T` and `clock` to `t`, and answers
    ///      [`IssuanceCharge::Charged`];
    ///    - otherwise it changes nothing more, and answers
    ///      [`IssuanceCharge::Exhausted`] with `retry_after` the larger of
    ///      the two `start + T − C × T − now`, a bucket that fits counting
    ///      zero: the wait on the caller's own clock, which is `t − now`
    ///      longer than at `t` when the caller's clock is behind.
    ///
    /// So a bucket refills continuously, one charge per `T`, up to `C`, on
    /// the latest of the callers' clocks, and a charge never lowers a
    /// `full_at`: only giving way does. Instances call with their own
    /// clocks, which the runbook keeps within 60 s: a call from a clock
    /// behind by up to 60 s is taken at the store's clock and sees the
    /// buckets as the clock ahead left them (a bucket holding charges
    /// serves it; one the clock ahead emptied makes it wait up to the skew
    /// longer, which `retry_after` counts).
    ///
    /// A clock further off is not trusted, in either direction, to move
    /// the buckets for the others. A caller far behind is disputed and
    /// moves nothing; while any trusted call comes within each 60 s, it
    /// never gets its way, however many instances are behind and by how
    /// much: each dispute is measured on the clock of the instance that
    /// disputes, never from one clock's `since` to another's `now`. A
    /// caller far ahead looks like a store that was idle, so it is served
    /// on its own clock and moves `clock` ahead; the correctly clocked
    /// callers are then disputed, and take the buckets back at least 60 s
    /// after its last call (or after its clock is fixed, when it is
    /// disputed too). No charge lowers a bucket, and giving way empties
    /// them; but each give-way can hand the clocks that then charge a full
    /// burst they would not otherwise have had, so over a window `W` the
    /// deployment issues at most `I × (W + 60 s) + B` plus `B` for each
    /// give-way in it. The cooldown allows each instance at most one
    /// give-way per 60 s on its own clock, which is one per minute of real
    /// time for a clock that does not jump forward while disputed: `N`
    /// instances far off can make up to `N` a minute, and a restarted
    /// process is a new instance. A clock that does jump forward can make
    /// more: one behind by `A` that steps forward 60 s to 120 s on each
    /// call while disputed can earn up to about `A / 60 s` give-ways
    /// beyond one a minute, each worth up to `B` (a day behind: about
    /// 1,440). Its give-ways fall at least 60 s apart on its own clock, and
    /// each more than 60 s behind the store's, which the correct clocks
    /// keep at real time, so over a window `W` they span at most `W + A`
    /// of its clock: at most about `1 + (W + A) / 60 s`, with `A` how far
    /// behind it was at the first. Stepping back again earns no more, as
    /// each give-way needs its clock 60 s past the last. Of any number of
    /// concurrent calls, from any instance sharing the store, no more are
    /// `Charged` than the buckets hold.
    ///
    /// The window bounds what one clock can do: a clock that jumps forward
    /// more than 120 s while disputed begins its dispute again rather than
    /// ending it at once. Its cost is that an instance must call between
    /// 60 s and 120 s into its dispute to win it: one that calls less
    /// often than once a minute can miss that window each time, and so may
    /// never win (it stays refused, 503, until its clock and the store's
    /// agree again). A clock that jumps forward by 60 s to 120 s while
    /// disputed still ends its own dispute early: within the window the
    /// store cannot tell that jump from time passing. The cooldown then
    /// keeps such a clock, flapping between two offsets behind, to one
    /// give-way a minute; one that only steps forward gets the `A / 60 s`
    /// more above.
    ///
    /// `share` is [`IssuanceShare::Client`] for a client the host
    /// registered, or [`IssuanceShare::Principal`] for a principal whose
    /// client registered by a client metadata document (D57): its id is
    /// free to mint, so a store must not key a bucket by it. Two shares
    /// are one bucket exactly when they are equal; a client's and a
    /// principal's never are. A principal's issuer and subject are those
    /// of a code this store held. Janiform passes a `capacity` of at least 1 and
    /// a non-zero `interval`. A store may forget a share's bucket once its
    /// `full_at` is at or before `clock`: it is then full, as one the
    /// store holds nothing for. A store may forget an instance's `since` at any time, which
    /// only makes that dispute begin again; `MemoryGrantStore` keeps at
    /// most 64, dropping the dispute that began longest ago to make room. Only disputed
    /// calls add one, and step 2 empties them all, so they number at most
    /// the instances that have been disputed since the last trusted call:
    /// one per composed endpoint, so a restarted process is a new one. A
    /// store may forget a `gave_way` once a call's `now` from that
    /// instance is 60 s past it; it may keep fewer only at the price of
    /// ending a cooldown early, which loosens the bound above. One that
    /// keeps fewer keeps at least 64, and drops the instance it gave way
    /// to longest ago, in the order it gave way and never by the
    /// `gave_way` values: those are read on different clocks, and the
    /// lowest is the clock furthest behind, so dropping by them would end
    /// the cooldown of the very instance it is for. Every restart is a new
    /// instance, so a persistent store fills with ones that are gone, and
    /// two live clocks far behind could then end each other's cooldown on
    /// every give-way (janiform#191). `MemoryGrantStore`,
    /// `SqliteGrantStore` and `PostgresGrantStore` keep 64, so a cooldown
    /// can end early only when the store has given way to 64 other
    /// instances since. The contract tests this order, and passes a store
    /// that keeps every give-way.
    fn charge_issuance<'a>(
        &'a self,
        share: &'a IssuanceShare,
        limit: &'a IssuanceLimit,
        instance: &'a InstanceId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<IssuanceCharge, GrantStoreError>>;

    /// Stores `code`, a single write, refused as [`CodePut::AtCapacity`]
    /// when, at `now`, its principal (issuer and subject) already holds
    /// the store's cap of live codes per principal at the code's client,
    /// or its cap of live codes across all clients, or its client its cap
    /// per client (design page, "Admission limits"; invariants 30 and 43).
    /// The cap per principal at one client is far below the client's, so
    /// that one person cannot hold all of a client's codes, and it counts
    /// a principal's codes at each client apart (D54): codes at one client
    /// never refuse a code at another until the principal's cap across
    /// all clients is reached. That second, larger cap counts every live
    /// code of the principal, at any client, pre-registered or not (D57):
    /// a client metadata document's id costs nothing to mint, so without
    /// it one principal could hold the cap at each of unboundedly many
    /// clients. Each cap holds across every instance sharing the store. A
    /// code is live from its `put_code` until it is taken or its
    /// `expires_at`, dead at that instant.
    ///
    /// The design names `put_code(CodeRecord)`; `now` is added so the store
    /// can tell which codes are live.
    fn put_code(
        &self,
        code: CodeRecord,
        now: SystemTime,
    ) -> BoxFut<'_, Result<CodePut, GrantStoreError>>;

    /// Redeems the code whose digest is `digest`, in one linearizable step
    /// (ADR-0012): at most one caller gets [`CodeTake::Fresh`], and for it
    /// the code becomes the tombstone `Redeemed { grant }`, which lives until
    /// the code's expiry, and a grant record with id `grant` appears as
    /// `Pending`. [`CodeTake::AtCapacity`] when the code's principal or
    /// client already holds the cap of live grants at `now`: the code is
    /// spent, and no grant appears.
    ///
    /// A grant is live from the take (D38: a `Pending` grant counts toward
    /// the cap) until it is revoked, and no longer than this (D47):
    ///
    /// - `Pending`, until its code's `expires_at` plus
    ///   [`ASSERTION_KEPT_AFTER_EXP`] (60 s): janiform activates a grant
    ///   only for a code it found unexpired, so one still `Pending` then
    ///   belongs to a request that ended without activating it;
    /// - `Active`, until the `live_until` [`GrantStore::activate_grant`]
    ///   stored with it, when the last token it issued is dead.
    ///
    /// A grant is dead at that instant on the caller's clock, and no
    /// longer counts toward the caps. Live here means counted, not
    /// refreshable: an unrevoked `Active` grant can still be refreshed
    /// after its last access token is dead, until its absolute end, the
    /// `grant_ends_at` stored at activation (D6), and
    /// [`GrantStore::refresh`] and [`GrantStore::rotate_refresh`] read it,
    /// and its used digests, until then (D11). So a store may forget a
    /// grant once it is not live and, if it is `Active` and unrevoked, past
    /// its absolute end too; a store that forgot it at its `live_until`
    /// would refuse every refresh after the first access token's expiry,
    /// and find no reuse. For a grant it has forgotten,
    /// [`GrantStore::activate_grant`] answers [`GrantActivation::Revoked`],
    /// and [`GrantStore::revoke_grant`] has nothing to do.
    ///
    /// The store need not refuse a code past its `expires_at`: janiform
    /// checks the expiry after the take (design page, check 5), and a
    /// code taken late is spent all the same. It may forget a code, and a
    /// tombstone, once `expires_at` plus [`ASSERTION_KEPT_AFTER_EXP`] has
    /// passed, for the reason a used assertion is kept that long: instances
    /// ask with clocks up to 60 s apart.
    fn take_code<'a>(
        &'a self,
        digest: &'a TokenDigest,
        grant: &'a GrantId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<CodeTake, GrantStoreError>>;

    /// Compare-and-set `Pending → Active` on `grant`, storing the first
    /// refresh token, if any (its digest, its expiry and the grant's
    /// absolute end, which is the grant's from then on), and `live_until`
    /// (D12a) in the same step; [`GrantActivation::Revoked`] when the grant was revoked. The
    /// step fails, as `Revoked`, for any grant that is not `Pending`: one
    /// already active, or one the store does not hold, a grant it has
    /// forgotten included. From `live_until` on the grant no longer counts
    /// toward the cap of live grants (D47; [`GrantStore::take_code`]).
    fn activate_grant<'a>(
        &'a self,
        grant: &'a GrantId,
        refresh: Option<RefreshIssue>,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<GrantActivation, GrantStoreError>>;

    /// Revokes `grant`. Sticky: after `Ok`, a `Pending` grant never
    /// activates, and no rotation of it succeeds. When its `live_until`
    /// is ahead of `now`, a grant entry is written to the revocation list
    /// in the same step (D12a), and answered, so the revoking instance can
    /// hold it at once (invariant 47); `None` when this call wrote none.
    ///
    /// A grant revoked before writes nothing again, and the rule is the
    /// one [`GrantStore::rotate_refresh`] follows for a reuse of such a
    /// grant: a store may answer the live entry the earlier revocation
    /// wrote, or `None` once it has forgotten the grant, as D47 allows
    /// from the revocation on. [`MemoryGrantStore`] answers the entry from
    /// its list while the entry is live, whether or not it still holds
    /// the grant. Janiform holds whatever this
    /// answers, at `/revoke`, at a code used twice, at a redemption
    /// refused after its take, and at refresh step 3, which calls it on a
    /// used token whose grant the read found unrevoked. `None` for a
    /// grant already revoked means another call revoked it first, and the
    /// instance that made that call already holds its entry (invariant
    /// 47); every other reads it from the list.
    fn revoke_grant<'a>(
        &'a self,
        grant: &'a GrantId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<Option<Revocation>, GrantStoreError>>;

    /// Reads the refresh token whose digest is `digest`, for the early
    /// checks of a refresh (#25 increment 5): `None` for a digest the store
    /// does not hold. A used digest of an unrevoked grant is held until its
    /// grant's absolute end; one of a revoked grant may be forgotten with
    /// the grant (D47).
    fn refresh<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFut<'a, Result<Option<RefreshView>, GrantStoreError>>;

    /// Rotates a refresh token in one linearizable step (#25 increment 5;
    /// invariant 20): if `presented` is current, unused, unexpired at
    /// `now` and its grant live, it is marked used, `next` becomes current
    /// and the grant's `live_until` is raised to the later of its old value
    /// and `live_until` (D12a), answered [`RefreshRotation::Rotated`]. If
    /// `presented` is a used token of a live grant, the grant is revoked in
    /// the same step, whether or not the used token has expired, answered
    /// [`RefreshRotation::Reused`] with the grant's live entry, if it has
    /// one, written in this step, so the instance that revoked holds it at
    /// once (invariant 47). Of any number of concurrent calls with
    /// one `presented`, from any instance sharing the store, at most one is
    /// `Rotated`.
    ///
    /// A used token of a grant already revoked is answered either way,
    /// and the store chooses: [`RefreshRotation::Reused`] with the entry the
    /// earlier revocation wrote, while it is live, by a store that still
    /// holds the grant, or [`RefreshRotation::Unknown`] by one that has
    /// forgotten it, as D47 lets a store forget a revoked grant at once.
    /// [`MemoryGrantStore`] answers `Reused` until a later
    /// [`GrantStore::take_code`] forgets its dead grants, then `Unknown`. Nothing rotates, and janiform answers
    /// the request `invalid_grant` on both. The instance that met the
    /// later reuse holds no entry from `Unknown`; the one that revoked
    /// already holds it (invariant 47), and every other reads it from the
    /// list.
    ///
    /// The grant's absolute end stays the `grant_ends_at` given to
    /// [`GrantStore::activate_grant`]: a `next` naming another changes
    /// nothing, and `next` is dead at that end even when its own
    /// `expires_at` is later.
    ///
    /// Sizing: a used digest of an unrevoked grant is kept until its
    /// grant's absolute end, so a reuse is found for as long as the grant
    /// could live (D11); once a reuse or a revocation has ended the grant,
    /// the digest may go with it (D47). The store holds one per rotation
    /// per live grant; every rotation is
    /// charged to the issuance limit, so across the deployment that is at
    /// most `I` × the grant lifetime + `B` digests (design page, "Refresh
    /// with rotation"). It is a bound to size for, not a cap to enforce.
    fn rotate_refresh<'a>(
        &'a self,
        presented: &'a TokenDigest,
        next: RefreshIssue,
        now: SystemTime,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<RefreshRotation, GrantStoreError>>;

    /// Records an access token issued to a service account (#25 increment
    /// 5; design page, "Two boundaries"; D12, D12a), in one linearizable
    /// step on the generation record of the subject `issuer` and
    /// `subject` (the client's id, at janiform's own issuer): it raises
    /// the record's `live_until` to the later of its old value and
    /// `live_until`, and answers the subject's generation, which the token
    /// carries as `jf_gen`. A subject the store holds no record for is at
    /// generation 0.
    ///
    /// A service token has no grant, so this step orders its issuance
    /// against [`GrantStore::revoke_subject`] as [`GrantStore::take_code`]
    /// orders a grant's creation. An issuance ordered after the
    /// revocation answers the new generation. One ordered before it has
    /// raised `live_until` in time for the revocation to read it, so the
    /// subject's entry is written and every instance refuses the token.
    /// Of concurrent calls from any instance sharing the store, each is
    /// ordered wholly before or wholly after a revocation.
    fn issue_service<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<u64, GrantStoreError>>;

    /// Revokes every grant of the principal `issuer` and `subject`, as
    /// [`GrantStore::revoke_grant`] does each, and advances the subject's
    /// generation, in one step (D12; invariant 45). A grant reserved by
    /// [`GrantStore::take_code`] records the generation current in the
    /// take's own step, so a take ordered after this call is at the new
    /// generation. In the same step every code of the principal not yet
    /// taken is forgotten, so a later [`GrantStore::take_code`] of it
    /// answers [`CodeTake::Unknown`]: a code issued before the revocation
    /// is never redeemed after it, at the new generation. A taken code's
    /// tombstone may stay. A subject entry is written to the revocation list,
    /// replacing any older one, when the subject's `live_until` is ahead of
    /// `now` (D12a). Answers the new generation and every entry written.
    fn revoke_subject<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<SubjectRevocation, GrantStoreError>>;

    /// Revokes every grant of `client`, as [`GrantStore::revoke_grant`]
    /// does each at `now` (D74, proposed; invariant 49): for a client
    /// registered by a metadata document whose document no longer names
    /// it. In one step with those revocations, every code of `client` not yet taken is
    /// forgotten, so a later [`GrantStore::take_code`] of it answers
    /// [`CodeTake::Unknown`]: a code issued before the revocation is never
    /// redeemed after it. A taken code's tombstone may stay. Answers every
    /// entry written.
    fn revoke_client<'a>(
        &'a self,
        client: &'a ClientId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<Vec<Revocation>, GrantStoreError>>;

    /// Writes a `(issuer, jti)` entry to the revocation list, kept until
    /// `until`, the token's `exp` + 60 s (D12; invariant 46). `now` is the
    /// caller's host clock, as the other writers take it: a store may
    /// forget, in the same step, every entry no longer live at `now`.
    fn revoke_token<'a>(
        &'a self,
        issuer: &'a IssuerId,
        jti: &'a str,
        until: SystemTime,
        now: SystemTime,
    ) -> BoxFut<'a, Result<(), GrantStoreError>>;

    /// The revocation list's entries written after `cursor` (every live
    /// one, with `None`) that are still live at `now`, for an instance's
    /// poll (D12, D24).
    fn revocations_since<'a>(
        &'a self,
        cursor: Option<RevocationCursor>,
        now: SystemTime,
    ) -> BoxFut<'a, Result<RevocationPage, GrantStoreError>>;

    /// The scopes a principal approved for a client and resource, if a
    /// consent is remembered (D13).
    fn consent<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
    ) -> BoxFut<'a, Result<Option<Vec<String>>, GrantStoreError>>;

    /// Remembers that a principal approved `scope` for a client and
    /// resource (D13), replacing what was remembered, a narrower set
    /// included. Janiform remembers an allowed consent with
    /// [`GrantStore::add_consent_scopes`] instead (#74), and no route of
    /// janiform's calls this: it is for a host that sets a consent
    /// outright.
    fn put_consent<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
        scope: &'a [String],
    ) -> BoxFut<'a, Result<(), GrantStoreError>>;

    /// Adds `scope` to what a principal approved for a client and
    /// resource (D13; #74), in one step: the consent then holds every
    /// name it held and every name of `scope`, each once, and one the
    /// store held none for holds `scope`. The order of the names is the
    /// store's; [`MemoryGrantStore`] keeps those it held first.
    ///
    /// Janiform calls it to remember an allowed consent, only for a
    /// pre-registered client that is not public, so a narrower consent
    /// never shrinks a wider one. It reads the consent with
    /// [`GrantStore::consent`] first, only to skip the call when the
    /// consent already holds every name of `scope`; what it reads never
    /// decides what is written. A public client's consent is never
    /// written (D50): each fresh authorization by one shows the page, so
    /// a store is never asked to remember it.
    ///
    /// The read of what is held and the write of the union are one step,
    /// against every other write of the same consent from any instance
    /// sharing the store:
    ///
    /// - a [`GrantStore::revoke_consent`] is ordered wholly before it, and
    ///   the consent then holds `scope` alone, or wholly after it, and the
    ///   consent is forgotten;
    /// - another `add_consent_scopes`, as two sign-ins remembering at
    ///   once make, is ordered wholly before or after it, and the consent
    ///   holds the names of both;
    /// - a [`GrantStore::put_consent`] is ordered wholly before it, and
    ///   the consent holds the put's names and `scope`, or wholly after
    ///   it, and the consent holds the put's names alone.
    ///
    /// A store that reads the consent and writes the union in two steps
    /// puts back the names a revocation between them forgot, and loses
    /// the names of an add or a put between them. On a SQL backend the
    /// safe shapes are one statement, an upsert whose update makes the
    /// union of the stored names and the new ones (`INSERT ... ON
    /// CONFLICT (issuer, subject, client, resource) DO UPDATE SET scopes
    /// = <union of the old and the new>`), or a transaction that reads
    /// the row with `SELECT ... FOR UPDATE` and then writes it. A read and
    /// a write in two statements outside such a transaction is not one
    /// step. [`crate::grant_store_contract`] races an add against a
    /// revocation (`consent_add_racing_revoke`), which catches a store
    /// that reads, awaits and writes; a pass cannot prove that a store's
    /// add is one step.
    fn add_consent_scopes<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
        scope: &'a [String],
    ) -> BoxFut<'a, Result<(), GrantStoreError>>;

    /// Forgets a remembered consent (D13): the host's revocation.
    fn revoke_consent<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
    ) -> BoxFut<'a, Result<(), GrantStoreError>>;

    /// Every record the store must keep at `now`, read in one consistent
    /// step (ADR-0023 D100, D102, D105): what invariant 52 requires a store
    /// opened again to answer, less what the contract lets a store forget
    /// by `now`, in canonical order ([`GrantExport`]). On a SQL backend
    /// that is one transaction of one snapshot; in memory, one hold of
    /// the locks that keep exported records. A write the read did not see
    /// is not in it, as with any backup. The issuance limit's state is
    /// never in it.
    ///
    /// Nothing is written, and nothing that `now` lets the store forget is
    /// asked about later: the answer is the same whether the store has
    /// pruned it yet or not. A store that holds nothing an export at `now`
    /// would answer is *empty* at `now`, the one rule both the handle's
    /// check before an import and [`GrantStore::import`]'s own check use.
    ///
    /// A read of a whole store can outlast a short per-call bound: the SQL
    /// stores bound it with one of their own
    /// (`SqliteConfig::with_export_deadline`,
    /// `PostgresConfig::with_export_timeout`).
    fn export(&self, now: SystemTime) -> BoxFut<'_, Result<GrantExport, GrantStoreError>>;

    /// Writes every record of `export` into the store in one atomic step,
    /// if the store is empty at `now` (ADR-0023 D104, step 4; D105): in
    /// the same step it checks that [`GrantStore::export`] at `now` would
    /// answer nothing, and answers [`StoreImport::NotEmpty`], writing
    /// nothing, if it would. What the store held and the contract lets it
    /// forget by `now` does not count, and neither does the issuance
    /// limit's state, which an import leaves as it is.
    ///
    /// The step writes all of `export` or none of it (invariant 53): a
    /// failure part-way, a backend error or a record the store refuses,
    /// is an error, and leaves the store empty as it was. An export holding
    /// two records under one key (two codes or tombstones under one
    /// digest, two grants under one id, one refresh digest in two grants,
    /// two subjects, consents or assertions under one digest, or two token
    /// or subject entries of one key on the list) is refused so, never
    /// merged. A subject's generation, each grant's id and every digest
    /// are written as they are; the list's entries in their order,
    /// numbered after the last the store wrote, so a cursor answered
    /// before stays behind them. An error that may have come after the
    /// write reached the backend (a SQL store's bound) leaves the outcome
    /// unknown: a second import then answers `NotEmpty` if the first was
    /// written.
    fn import(
        &self,
        export: GrantExport,
        now: SystemTime,
    ) -> BoxFut<'_, Result<StoreImport, GrantStoreError>>;

    /// Whether the database this store keeps its rows in also holds
    /// workspaces (ADR-0030), deleted ones included: a deleted workspace
    /// leaves its history and its spent name. An export carries none of
    /// it, so [`crate::Janiform::export`] asks this and refuses on a yes
    /// (ADR-0023).
    ///
    /// The default answer is no. A store that wraps another one must
    /// forward this call to it: otherwise the workspaces are left out of
    /// an export with no word.
    fn holds_workspaces(&self) -> BoxFut<'_, Result<bool, GrantStoreError>> {
        Box::pin(async { Ok(false) })
    }
}

/// The time a bucket takes from empty to full, `C × T`; a window longer
/// than a `Duration` holds is never filled.
pub(crate) fn window(bucket: &IssuanceBucket) -> Duration {
    bucket
        .interval
        .checked_mul(bucket.capacity)
        .unwrap_or(Duration::MAX)
}

/// A bucket's `full_at` lowered to at most `t + C × T`, empty at `t`
/// (giving way, step 1 of the contract of
/// [`GrantStore::charge_issuance`]).
pub(crate) fn at_most_empty(
    full_at: Option<SystemTime>,
    bucket: &IssuanceBucket,
    t: SystemTime,
) -> Option<SystemTime> {
    let most = t.checked_add(window(bucket));
    full_at.map(|full_at| match most {
        Some(most) => full_at.min(most),
        None => full_at,
    })
}

/// Where a charge taken at `now`, the store's clock `t` in the contract of
/// [`GrantStore::charge_issuance`], leaves a bucket whose `full_at` is
/// `full_at` (`None`: full): `Ok` with its next `full_at` when it fits,
/// `Err` with the wait until it would.
fn fit(
    full_at: Option<SystemTime>,
    bucket: &IssuanceBucket,
    now: SystemTime,
) -> Result<SystemTime, Duration> {
    let start = full_at.map_or(now, |full_at| full_at.max(now));
    // An instant past what a `SystemTime` holds is never reached: refused.
    let next = start.checked_add(bucket.interval).ok_or(bucket.interval)?;
    let ahead = next
        .duration_since(now)
        .expect("start is not before now, so start + interval is not either");
    let window = window(bucket);
    if ahead <= window {
        Ok(next)
    } else {
        Err(ahead - window)
    }
}

/// What one [`GrantStore::charge_issuance`] reads of a store's issuance
/// state, for the calling instance and the share charged, and, once
/// [`charge_step`] has run, what it leaves there. The step is the one every
/// backend janiform ships runs, so the memory store and the SQL stores
/// decide alike (D35; #25 increment 6).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Charge {
    /// The store's clock: the `t` of its last charge, or `now` at its last
    /// give-way.
    pub(crate) clock: Option<SystemTime>,
    /// The calling instance's `since`, while it is disputing.
    pub(crate) since: Option<SystemTime>,
    /// The calling instance's last give-way.
    pub(crate) gave_way: Option<SystemTime>,
    /// The deployment bucket's `full_at` (`None`: full).
    pub(crate) deployment: Option<SystemTime>,
    /// The share's `full_at` (`None`: full, or not held).
    pub(crate) share: Option<SystemTime>,
}

/// What [`charge_step`] did beyond the new [`Charge`]: what the store
/// writes besides the calling instance's and the share's rows.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ChargeStep {
    /// The answer.
    pub(crate) answer: IssuanceCharge,
    /// The calling instance's dispute began again: its `since` is `now`.
    pub(crate) began: bool,
    /// The store gave way at `now`: the calling instance's `gave_way` is
    /// `now`, and every other share's bucket is lowered to at most empty
    /// at `now` too ([`at_most_empty`] with `limit.client`).
    pub(crate) gave_way: bool,
    /// The call was trusted, or given way to: every instance's `since` is
    /// unset (step 2).
    pub(crate) trusted: bool,
    /// When trusted, the store's clock at step 2: a share's bucket whose
    /// `full_at` is at or before it is full, and may be forgotten.
    pub(crate) forget_full_at: Option<SystemTime>,
    /// Both buckets were charged: [`Charge::share`] is the share's new
    /// `full_at`, to be stored.
    pub(crate) charged: bool,
}

/// One call of [`GrantStore::charge_issuance`] at `now`, decided on what
/// `held` read, as the contract's steps 1 to 4 say; `held` is left as the
/// store is to hold it after the call. Pure: a store reads `held` and
/// writes back what it and the [`ChargeStep`] say, in one step of its own.
pub(crate) fn charge_step(held: &mut Charge, limit: &IssuanceLimit, now: SystemTime) -> ChargeStep {
    let mut step = ChargeStep {
        answer: IssuanceCharge::Charged,
        began: false,
        gave_way: false,
        trusted: false,
        forget_full_at: None,
        charged: false,
    };
    // Step 1: a caller more than the skew behind the store's clock is
    // disputed, and moves nothing until the dispute has lasted the skew
    // with no trusted call.
    let behind = held
        .clock
        .and_then(|clock| clock.duration_since(now).ok())
        .filter(|behind| *behind > MAX_CLOCK_SKEW);
    if let Some(behind) = behind {
        // This instance's own dispute, measured on its own clock, is kept
        // while `now` is within the window after its `since`; otherwise it
        // begins again at `now`.
        let lasted = held
            .since
            .and_then(|since| now.duration_since(since).ok())
            .filter(|lasted| *lasted <= DISPUTE_WINDOW);
        let lasted = match lasted {
            Some(lasted) => lasted,
            None => {
                held.since = Some(now);
                step.began = true;
                Duration::ZERO
            }
        };
        // And no second give-way to this instance until its clock has
        // passed its last give-way by the skew: a cooldown that no trusted
        // call ends.
        let cooling = held
            .gave_way
            .and_then(|at| at.checked_add(MAX_CLOCK_SKEW))
            .and_then(|end| end.duration_since(now).ok())
            .unwrap_or_default();
        // The wait it is told counts at most the skew of the cooldown: a
        // clock stepped far back after a give-way is told to come back in
        // 60 s, not in however long its clock takes to pass its last
        // give-way (a day, for a clock a day back). Only a zero cooldown
        // lets the store give way.
        let wait = MAX_CLOCK_SKEW
            .saturating_sub(lasted)
            .max(cooling.min(MAX_CLOCK_SKEW));
        if !wait.is_zero() {
            step.answer = IssuanceCharge::ClockDisputed {
                behind,
                retry_after: wait,
            };
            return step;
        }
        // The store gives way: its clock goes to `now`, and every bucket
        // is at most empty there.
        held.gave_way = Some(now);
        step.gave_way = true;
        held.clock = Some(now);
        held.deployment = at_most_empty(held.deployment, &limit.deployment, now);
        held.share = at_most_empty(held.share, &limit.client, now);
    }
    // Step 2: a trusted call, or one the store gave way to, ends every
    // dispute, charged or refused. Give-ways' cooldowns stay.
    held.since = None;
    step.trusted = true;
    // A share's bucket full at the store's clock reads as one never
    // charged, so it may be forgotten (D57).
    if let Some(clock) = held.clock {
        held.share = held.share.filter(|full_at| *full_at > clock);
    }
    step.forget_full_at = held.clock;
    // Step 3.
    let t = held.clock.map_or(now, |clock| clock.max(now));
    let deployment = fit(held.deployment, &limit.deployment, t);
    let own = fit(held.share, &limit.client, t);
    step.answer = match (deployment, own) {
        (Ok(deployment), Ok(own)) => {
            held.clock = Some(t);
            held.deployment = Some(deployment);
            held.share = Some(own);
            step.charged = true;
            IssuanceCharge::Charged
        }
        // Neither bucket is charged: a refused charge takes nothing, from
        // the deployment or the client. The wait is counted from `t`; the
        // caller's clock is `t − now` behind it, and waits that much
        // longer.
        (deployment, own) => IssuanceCharge::Exhausted {
            retry_after: deployment
                .err()
                .unwrap_or_default()
                .max(own.err().unwrap_or_default())
                .saturating_add(t.duration_since(now).unwrap_or_default()),
        },
    };
    step
}

/// The issuance limit's state in [`MemoryGrantStore`]: the store's clock,
/// the `since` of each disputing instance and the `now` of each
/// instance's last give-way, by instance id, the deployment's `full_at`,
/// and each share's, by share.
#[derive(Debug, Default)]
struct Buckets {
    clock: Option<SystemTime>,
    disputes: Latest,
    gave_way: Latest,
    deployment: Option<SystemTime>,
    shares: HashMap<IssuanceShare, SystemTime>,
}

/// At most [`MAX_DISPUTES`] instances' instants, one each, in the order
/// the store last set them, the longest ago first.
///
/// The order is the store's own, never the instants': those are read on
/// different clocks, so ordering by them would always drop the instance
/// whose clock is furthest behind, however recent its instant
/// (janiform#191).
#[derive(Debug, Default)]
struct Latest(Vec<(String, SystemTime)>);

impl Latest {
    /// `instance`'s instant, if it is held.
    fn get(&self, instance: &str) -> Option<SystemTime> {
        self.0
            .iter()
            .find(|(id, _)| id == instance)
            .map(|(_, at)| *at)
    }

    /// Sets `instance`'s instant to `at`, as the latest set. When that
    /// would hold more than [`MAX_DISPUTES`], the one set longest ago is
    /// dropped.
    fn set(&mut self, instance: &str, at: SystemTime) {
        self.0.retain(|(id, _)| id != instance);
        if self.0.len() >= MAX_DISPUTES {
            self.0.remove(0);
        }
        self.0.push((instance.to_string(), at));
    }

    fn clear(&mut self) {
        self.0.clear();
    }
}

/// An in-process grant store for tests and examples. What it holds does
/// not survive a restart and is not shared between processes.
#[derive(Debug, Default)]
pub struct MemoryGrantStore {
    /// Each used assertion, by the digest of its client and `jti`, with
    /// its `exp`.
    assertions: Mutex<HashMap<AssertionDigest, SystemTime>>,
    /// The issuance limit's buckets. A share's is forgotten at the first
    /// charge that finds it full at the store's clock, so the map holds
    /// only shares charged within one share window, `C × T` of the share,
    /// before the clock. Each such charge took from the deployment too, so
    /// with clocks in step there are at most the deployment's capacity
    /// plus its refills in that window: 1,000 + 100 × 10 s = 2,000 at the
    /// defaults, however many principals or clients have ever been
    /// charged (each give-way can add one more capacity's worth).
    buckets: Mutex<Buckets>,
    /// The admission caps, codes per client and grants, when the host set
    /// them; the defaults otherwise.
    caps: Option<(usize, usize)>,
    /// The cap of live grants per client, when the host set it apart from
    /// the one per principal; the grant cap of `caps` otherwise.
    client_grants: Option<usize>,
    /// The cap of live codes per principal, when the host set it;
    /// [`DEFAULT_PRINCIPAL_CODE_CAP`] otherwise.
    principal_codes: Option<usize>,
    /// The cap of live codes per principal across all clients, when the
    /// host set it; [`DEFAULT_PRINCIPAL_TOTAL_CODE_CAP`] otherwise.
    principal_total_codes: Option<usize>,
    /// Codes, grants and remembered consents.
    codes: Mutex<Codes>,
}

/// The memory store's default cap of live codes per client: a code lives
/// 120 s (D6, D51), so this is a thousand consents in two minutes for one
/// client.
pub const DEFAULT_CODE_CAP: usize = 1_000;

/// The memory store's default cap of live codes per principal at one
/// client (D54): twenty consents in two minutes for one person at one
/// client, far below [`DEFAULT_CODE_CAP`], so that one person cannot hold
/// all of a client's live codes. Her codes at other clients do not count
/// toward it, only toward [`DEFAULT_PRINCIPAL_TOTAL_CODE_CAP`].
pub const DEFAULT_PRINCIPAL_CODE_CAP: usize = 20;

/// The memory store's default cap of live codes per principal across all
/// clients (D57; invariant 43): a hundred consents in two minutes by one
/// person, five clients' worth of [`DEFAULT_PRINCIPAL_CODE_CAP`], which no
/// one signing in by hand reaches. A client metadata document's id is free
/// to mint, so this, not the cap per client, bounds the live codes one
/// person can hold, to a tenth of one client's [`DEFAULT_CODE_CAP`].
pub const DEFAULT_PRINCIPAL_TOTAL_CODE_CAP: usize = 100;

/// The memory store's default cap of live grants per principal and per
/// client. A grant outlives its code, so the cap is wider; a public client
/// many people use holds one grant for each of them.
pub const DEFAULT_GRANT_CAP: usize = 100_000;

/// A principal, as the caps count it: issuer and subject.
type PrincipalKey = (String, String);

/// What the memory store holds for the authorization code grant, refresh
/// and revocation, under one lock, so a revocation and the entry it
/// writes are one step.
#[derive(Debug, Default)]
struct Codes {
    /// Each code by digest: live, or the tombstone of a taken one.
    codes: HashMap<TokenDigest, CodeSlot>,
    /// Each grant by id.
    grants: HashMap<GrantId, Grant>,
    /// The grant of each refresh token the store holds, current or used.
    refresh: HashMap<TokenDigest, GrantId>,
    /// Each subject's generation record (D12, D12a), by the digest of its
    /// issuer and subject: a subject with none is at generation 0. Kept
    /// for good, since a generation must never go back.
    subjects: HashMap<SubjectDigest, SubjectRecord>,
    /// The revocation list (D12): each entry with the sequence number it
    /// was written at, oldest first.
    revocations: Vec<(u64, Revocation)>,
    /// The sequence number of the last entry written.
    written: u64,
    /// Remembered consents, by the digest of their issuer, subject, client
    /// and resource.
    consents: HashMap<ConsentDigest, Vec<String>>,
}

/// A subject's generation record.
#[derive(Debug, Default, Clone, Copy)]
struct SubjectRecord {
    /// Advanced by each `revoke_subject`.
    generation: u64,
    /// Raised by each service issuance (D12a); `None` before the first.
    live_until: Option<SystemTime>,
}

/// One refresh token of a grant.
#[derive(Debug, Clone, Copy)]
struct RefreshSlot {
    /// The earlier of its own expiry and the grant's end.
    expires_at: SystemTime,
    /// A later token of the grant is current.
    used: bool,
}

/// When a revocation entry stops matching anything.
fn entry_until(entry: &Revocation) -> SystemTime {
    match entry {
        Revocation::Token { until, .. }
        | Revocation::Grant { until, .. }
        | Revocation::Subject { until, .. } => *until,
    }
}

#[derive(Debug)]
enum CodeSlot {
    Live(CodeRecord),
    /// Taken, reserving `grant`; kept until the code's expiry (and the
    /// skew allowance), so a replay is told which grant to revoke.
    Redeemed {
        grant: GrantId,
        expires_at: SystemTime,
    },
}

impl CodeSlot {
    fn expires_at(&self) -> SystemTime {
        match self {
            CodeSlot::Live(rec) => rec.expires_at,
            CodeSlot::Redeemed { expires_at, .. } => *expires_at,
        }
    }
}

#[derive(Debug)]
struct Grant {
    principal: PrincipalKey,
    client: String,
    state: GrantState,
    /// The grant is dead at this instant, revoked or not (D47): its
    /// code's expiry plus the skew allowance while `Pending`, its
    /// `live_until` once `Active`. `None` when that instant is past what a
    /// `SystemTime` holds: never dead by time.
    until: Option<SystemTime>,
    /// The code's scope names, unexpanded (D8).
    scope: Vec<String>,
    /// The code's one resource (D7).
    resource: String,
    /// The subject's generation the take read (D12).
    generation: u64,
    /// The absolute end activation stored with the first refresh token
    /// (D6); `None` for a grant with no refresh token.
    ends_at: Option<SystemTime>,
    /// Every refresh token of the grant, current and used, kept until
    /// `ends_at` so a reuse is found for as long as the grant could live.
    refresh: HashMap<TokenDigest, RefreshSlot>,
}

impl Grant {
    /// Whether the grant counts toward the cap at `now` (D38, D47).
    fn is_live_at(&self, now: SystemTime) -> bool {
        self.state != GrantState::Revoked && self.until.is_none_or(|until| now < until)
    }

    /// Whether the store keeps the grant at `now`: while it counts toward
    /// the cap, and, once its access tokens are dead, while an unrevoked
    /// grant can still be refreshed, until its absolute end.
    fn is_kept_at(&self, now: SystemTime) -> bool {
        match grant_forget(self.state, self.until, self.ends_at) {
            Forget::Now => false,
            Forget::At(at) => now < at,
            Forget::Never => true,
        }
    }

    /// The grant entry revoking it at `now` writes: one while its
    /// `live_until` is ahead (D12a). A `Pending` grant has issued nothing.
    fn entry_at(&self, id: &GrantId, now: SystemTime) -> Option<Revocation> {
        grant_entry(self.state, self.until, id, now)
    }
}

/// When a store may forget a grant (D47): an unrevoked one once it no
/// longer counts toward the caps and, if it is `Active`, once its absolute
/// end has passed too, since a refresh reads it until then; a revoked one
/// at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Forget {
    /// It may be forgotten now.
    Now,
    /// It may be forgotten at and after this instant.
    At(SystemTime),
    /// Never by time: its bound is past what a `SystemTime` holds.
    Never,
}

/// When a grant in `state`, dead at `until` (`None`: never) and ending at
/// `ends_at` (its absolute end, once activated with a refresh token), may
/// be forgotten: the rule [`MemoryGrantStore`] and the SQL stores share.
pub(crate) fn grant_forget(
    state: GrantState,
    until: Option<SystemTime>,
    ends_at: Option<SystemTime>,
) -> Forget {
    match (state, until) {
        (GrantState::Revoked, _) => Forget::Now,
        (_, None) => Forget::Never,
        (GrantState::Pending, Some(until)) => Forget::At(until),
        (GrantState::Active, Some(until)) => Forget::At(ends_at.map_or(until, |e| e.max(until))),
    }
}

/// The grant entry a revocation at `now` of the grant `id`, in `state` and
/// dead at `until`, writes: one while an `Active` grant's `live_until` is
/// ahead (D12a). A `Pending` grant has issued nothing.
pub(crate) fn grant_entry(
    state: GrantState,
    until: Option<SystemTime>,
    id: &GrantId,
    now: SystemTime,
) -> Option<Revocation> {
    match (state, until) {
        (GrantState::Active, Some(until)) if now < until => Some(Revocation::Grant {
            grant: id.clone(),
            until,
        }),
        _ => None,
    }
}

/// Where a grant stands (D38, D47). Public so that a host's own store
/// names a grant's state as the shipped stores do (ADR-0023 D105).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantState {
    /// Made by [`GrantStore::take_code`] from a redeemed code, and not yet
    /// activated. It has issued nothing, so revoking it writes no
    /// revocation entry.
    Pending,
    /// Moved from `Pending` by [`GrantStore::activate_grant`], which set
    /// its `live_until` and stored its first refresh token, if any.
    Active,
    /// Revoked, for good, by [`GrantStore::revoke_grant`],
    /// [`GrantStore::revoke_subject`], [`GrantStore::revoke_client`] or
    /// the reuse of a refresh token ([`RefreshRotation::Reused`]): it
    /// never activates, and none of its refresh tokens rotates.
    Revoked,
}

impl Codes {
    /// Forgets codes and tombstones past their expiry plus the skew
    /// allowance on this caller's clock (as `use_assertion` keeps a use).
    fn forget_dead(&mut self, now: SystemTime) {
        self.codes.retain(|_, slot| {
            slot.expires_at()
                .checked_add(ASSERTION_KEPT_AFTER_EXP)
                .is_none_or(|end| end > now)
        });
    }

    /// The live codes at `now` of `principal` at `client` (D54: a
    /// person's codes are counted per client), of `principal` at every
    /// client (D57), and of `client` for everyone.
    fn live_codes(
        &self,
        principal: &PrincipalKey,
        client: &str,
        now: SystemTime,
    ) -> (usize, usize, usize) {
        let live = self.codes.values().filter_map(|slot| match slot {
            CodeSlot::Live(rec) if now < rec.expires_at => Some(rec),
            _ => None,
        });
        let (mut by_principal, mut across_clients, mut by_client) = (0, 0, 0);
        for rec in live {
            let here = rec.client_id.as_str() == client;
            let theirs = rec.issuer.as_str() == principal.0 && rec.subject.as_str() == principal.1;
            if here {
                by_client += 1;
            }
            if theirs {
                across_clients += 1;
            }
            if here && theirs {
                by_principal += 1;
            }
        }
        (by_principal, across_clients, by_client)
    }

    /// Forgets grants that are no longer live at `now`, revoked or past
    /// their `until` (D47), with their refresh tokens, unless an
    /// unrevoked grant can still be refreshed: the map holds the grants
    /// the caps count, and those.
    fn forget_dead_grants(&mut self, now: SystemTime) {
        let mut gone = Vec::new();
        self.grants.retain(|_, g| {
            let keep = g.is_kept_at(now);
            if !keep {
                gone.extend(g.refresh.keys().copied());
            }
            keep
        });
        for digest in gone {
            self.refresh.remove(&digest);
        }
    }

    /// Writes `entry` to the revocation list. A subject's entry replaces
    /// any older one of that subject, and a token's any older one of that
    /// token, so each holds one (D12a).
    fn write(&mut self, entry: Revocation) {
        self.revocations.retain(|(_, held)| match (held, &entry) {
            (
                Revocation::Subject {
                    issuer: a,
                    subject: b,
                    ..
                },
                Revocation::Subject {
                    issuer: c,
                    subject: d,
                    ..
                },
            ) => !(a == c && b == d),
            (
                Revocation::Token {
                    issuer: a, jti: b, ..
                },
                Revocation::Token {
                    issuer: c, jti: d, ..
                },
            ) => !(a == c && b == d),
            _ => true,
        });
        self.written += 1;
        self.revocations.push((self.written, entry));
    }

    /// Forgets the entries no longer live at `now`.
    fn forget_dead_entries(&mut self, now: SystemTime) {
        self.revocations
            .retain(|(_, entry)| now < entry_until(entry));
    }

    /// The live grant entry for `grant` the list holds at `now`, if any.
    fn entry_of(&self, grant: &GrantId, now: SystemTime) -> Option<Revocation> {
        self.revocations
            .iter()
            .rev()
            .find_map(|(_, entry)| match entry {
                Revocation::Grant { grant: g, until } if g == grant && now < *until => {
                    Some(entry.clone())
                }
                _ => None,
            })
    }

    /// Revokes `grant` at `now`, writing its grant entry while its
    /// `live_until` is ahead. A grant revoked before writes nothing again,
    /// and answers the entry it wrote then, while it is live.
    fn revoke(&mut self, grant: &GrantId, now: SystemTime) -> Option<Revocation> {
        let fresh = match self.grants.get_mut(grant) {
            Some(g) if g.state != GrantState::Revoked => {
                let entry = g.entry_at(grant, now);
                g.state = GrantState::Revoked;
                Some(entry)
            }
            _ => None,
        };
        match fresh {
            Some(Some(entry)) => {
                self.write(entry.clone());
                Some(entry)
            }
            Some(None) => None,
            None => self.entry_of(grant, now),
        }
    }

    /// The live grants at `now`, `Pending` or `Active` and not past their
    /// `until`, of `principal` and of `client` (D38, D47).
    fn live_grants(
        &self,
        principal: &PrincipalKey,
        client: &str,
        now: SystemTime,
    ) -> (usize, usize) {
        let live = self.grants.values().filter(|g| g.is_live_at(now));
        let (mut by_principal, mut by_client) = (0, 0);
        for g in live {
            if g.principal == *principal {
                by_principal += 1;
            }
            if g.client == client {
                by_client += 1;
            }
        }
        (by_principal, by_client)
    }
}

impl MemoryGrantStore {
    /// A store whose cap of live codes per client is `codes`, and of live
    /// grants per principal and per client is `grants` (design page,
    /// "Admission limits"; invariant 30), in place of [`DEFAULT_CODE_CAP`]
    /// and [`DEFAULT_GRANT_CAP`]. The cap of live codes per principal is
    /// set apart, by [`MemoryGrantStore::with_principal_code_cap`] and
    /// [`MemoryGrantStore::with_principal_total_code_cap`], and the cap of
    /// live grants per client, by [`MemoryGrantStore::with_client_grant_cap`],
    /// in either order: this does not undo a cap set there.
    pub fn with_caps(mut self, codes: usize, grants: usize) -> Self {
        self.caps = Some((codes, grants));
        self
    }

    /// A store whose cap of live grants per client is `grants`, apart from
    /// the cap per principal, which stays as [`MemoryGrantStore::with_caps`]
    /// set it, or at [`DEFAULT_GRANT_CAP`] (invariant 30). Order does not
    /// matter: a later `with_caps` leaves this cap as it is.
    pub fn with_client_grant_cap(mut self, grants: usize) -> Self {
        self.client_grants = Some(grants);
        self
    }

    /// A store whose cap of live codes per principal at one client is
    /// `codes`, in place of [`DEFAULT_PRINCIPAL_CODE_CAP`] (invariant 30,
    /// D54).
    pub fn with_principal_code_cap(mut self, codes: usize) -> Self {
        self.principal_codes = Some(codes);
        self
    }

    /// A store whose cap of live codes per principal across all clients is
    /// `codes`, in place of [`DEFAULT_PRINCIPAL_TOTAL_CODE_CAP`]
    /// (invariant 43, D57). A cap below the one per principal at one
    /// client is allowed, and then binds first.
    pub fn with_principal_total_code_cap(mut self, codes: usize) -> Self {
        self.principal_total_codes = Some(codes);
        self
    }

    fn caps(&self) -> (usize, usize) {
        self.caps.unwrap_or((DEFAULT_CODE_CAP, DEFAULT_GRANT_CAP))
    }

    fn client_grant_cap(&self) -> usize {
        self.client_grants.unwrap_or(self.caps().1)
    }

    fn principal_code_cap(&self) -> usize {
        self.principal_codes.unwrap_or(DEFAULT_PRINCIPAL_CODE_CAP)
    }

    fn principal_total_code_cap(&self) -> usize {
        self.principal_total_codes
            .unwrap_or(DEFAULT_PRINCIPAL_TOTAL_CODE_CAP)
    }

    fn codes(&self) -> std::sync::MutexGuard<'_, Codes> {
        // A panic while holding the lock cannot leave the maps
        // half-written: every critical section is one operation, whose
        // writes come after every computation that could panic, and each
        // write is one insert, remove or retain, two inserts that
        // `take_code` makes together after its checks, the field writes
        // and inserts of an activation or a rotation, made after its
        // checks, or a revocation's state writes and list pushes, none of
        // which can panic, or an import's assignments of maps it built
        // first. An `expect` in a rotation reads a grant the same section
        // has just read.
        self.codes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn buckets(&self) -> std::sync::MutexGuard<'_, Buckets> {
        // A panic while holding the lock cannot leave the buckets
        // half-written: every critical section is one call of
        // `charge_issuance`, whose first writes each begin or end a
        // dispute or lower one `full_at`, states the contract allows on
        // their own, and which then charges both buckets or neither, after
        // every computation that could panic.
        self.buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The shares whose buckets the store holds, for the crate's tests.
    #[cfg(test)]
    pub(crate) fn shares_held(&self) -> Vec<IssuanceShare> {
        self.buckets().shares.keys().cloned().collect()
    }

    fn assertions(&self) -> std::sync::MutexGuard<'_, HashMap<AssertionDigest, SystemTime>> {
        // A panic while holding the lock cannot leave the map half-written:
        // every critical section is one call of `use_assertion`, whose
        // writes are a `retain` and one `insert`.
        self.assertions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl GrantStore for MemoryGrantStore {
    fn use_assertion<'a>(
        &'a self,
        client: &'a ClientId,
        jti: &'a str,
        exp: SystemTime,
        now: SystemTime,
    ) -> BoxFut<'a, Result<AssertionUse, GrantStoreError>> {
        let key = AssertionDigest::of(client, jti);
        let outcome = {
            let mut held = self.assertions();
            // Forget a use only once `exp` plus the allowance has passed on
            // this caller's clock: another instance's clock may be up to
            // that far behind, and the assertion still unexpired there. An
            // `exp` too far ahead to add to is kept.
            held.retain(|_, until| {
                until
                    .checked_add(ASSERTION_KEPT_AFTER_EXP)
                    .is_none_or(|end| end > now)
            });
            match held.entry(key) {
                // A use whose `exp` is after `now` is live: a replay.
                std::collections::hash_map::Entry::Occupied(slot) if *slot.get() > now => {
                    AssertionUse::Replayed
                }
                // A use kept past its `exp` is not live at `now`: this one
                // replaces it.
                std::collections::hash_map::Entry::Occupied(mut slot) => {
                    slot.insert(exp);
                    AssertionUse::Fresh
                }
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert(exp);
                    AssertionUse::Fresh
                }
            }
        };
        Box::pin(async move { Ok(outcome) })
    }

    fn charge_issuance<'a>(
        &'a self,
        share: &'a IssuanceShare,
        limit: &'a IssuanceLimit,
        instance: &'a InstanceId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<IssuanceCharge, GrantStoreError>> {
        let outcome = {
            let mut held = self.buckets();
            // The shared step decides (D35); this applies what it decided
            // to the maps, under the one lock.
            let mut charge = Charge {
                clock: held.clock,
                since: held.disputes.get(instance.as_str()),
                gave_way: held.gave_way.get(instance.as_str()),
                deployment: held.deployment,
                share: held.shares.get(share).copied(),
            };
            let step = charge_step(&mut charge, limit, now);
            if step.began {
                held.disputes.set(instance.as_str(), now);
            }
            if step.gave_way {
                held.gave_way.set(instance.as_str(), now);
                for full_at in held.shares.values_mut() {
                    *full_at =
                        at_most_empty(Some(*full_at), &limit.client, now).unwrap_or(*full_at);
                }
            }
            if step.trusted {
                held.disputes.clear();
                // A share's bucket full at the store's clock is forgotten
                // (D57): the map holds only shares charged within one
                // share window of the clock.
                if let Some(clock) = step.forget_full_at {
                    held.shares.retain(|_, full_at| *full_at > clock);
                }
            }
            held.clock = charge.clock;
            held.deployment = charge.deployment;
            if step.charged {
                let own = charge.share.expect("a charged share has a full_at");
                held.shares.insert(share.clone(), own);
            }
            step.answer
        };
        Box::pin(async move { Ok(outcome) })
    }

    fn put_code(
        &self,
        code: CodeRecord,
        now: SystemTime,
    ) -> BoxFut<'_, Result<CodePut, GrantStoreError>> {
        let (cap, _) = self.caps();
        let principal_cap = self.principal_code_cap();
        let total_cap = self.principal_total_code_cap();
        let outcome = {
            let mut held = self.codes();
            held.forget_dead(now);
            let principal = (
                code.issuer.as_str().to_string(),
                code.subject.as_str().to_string(),
            );
            let (by_principal, across_clients, by_client) =
                held.live_codes(&principal, code.client_id.as_str(), now);
            // At the cap is full: each cap is the most a principal or a
            // client may hold, so a code that would be one more is refused.
            if by_principal >= principal_cap
                || across_clients >= total_cap
                || by_client >= cap
                || held.codes.contains_key(&code.digest)
            {
                CodePut::AtCapacity
            } else {
                held.codes.insert(code.digest, CodeSlot::Live(code));
                CodePut::Stored
            }
        };
        Box::pin(async move { Ok(outcome) })
    }

    fn take_code<'a>(
        &'a self,
        digest: &'a TokenDigest,
        grant: &'a GrantId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<CodeTake, GrantStoreError>> {
        let (_, principal_cap) = self.caps();
        let client_cap = self.client_grant_cap();
        let outcome = {
            let mut held = self.codes();
            held.forget_dead(now);
            held.forget_dead_grants(now);
            match held.codes.get(digest) {
                None => CodeTake::Unknown,
                Some(CodeSlot::Redeemed { grant: first, .. }) => CodeTake::Redeemed {
                    grant: first.clone(),
                },
                Some(CodeSlot::Live(rec)) => {
                    let rec = rec.clone();
                    let principal = (
                        rec.issuer.as_str().to_string(),
                        rec.subject.as_str().to_string(),
                    );
                    let (by_principal, by_client) =
                        held.live_grants(&principal, rec.client_id.as_str(), now);
                    if by_principal >= principal_cap
                        || by_client >= client_cap
                        || held.grants.contains_key(grant)
                    {
                        // Spent, and no grant appears: a second take finds
                        // nothing.
                        held.codes.remove(digest);
                        CodeTake::AtCapacity
                    } else {
                        held.codes.insert(
                            *digest,
                            CodeSlot::Redeemed {
                                grant: grant.clone(),
                                expires_at: rec.expires_at,
                            },
                        );
                        // The generation is read in the take's own step,
                        // so the take and a `revoke_subject` are ordered
                        // by this lock (D12).
                        let generation = held
                            .subjects
                            .get(&SubjectDigest::of(&rec.issuer, &rec.subject))
                            .map_or(0, |s| s.generation);
                        held.grants.insert(
                            grant.clone(),
                            Grant {
                                principal,
                                client: rec.client_id.as_str().to_string(),
                                state: GrantState::Pending,
                                until: rec.expires_at.checked_add(ASSERTION_KEPT_AFTER_EXP),
                                scope: rec.scope.clone(),
                                resource: rec.resource.clone(),
                                generation,
                                ends_at: None,
                                refresh: HashMap::new(),
                            },
                        );
                        CodeTake::Fresh {
                            code: rec,
                            generation,
                        }
                    }
                }
            }
        };
        Box::pin(async move { Ok(outcome) })
    }

    fn activate_grant<'a>(
        &'a self,
        grant: &'a GrantId,
        refresh: Option<RefreshIssue>,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<GrantActivation, GrantStoreError>> {
        let outcome = {
            let mut held = self.codes();
            // A refresh digest the store already holds for a grant is
            // refused, so no token is ever two grants' (it is 256 random
            // bits, so this never happens by chance).
            let clash = refresh.is_some_and(|r| held.refresh.contains_key(&r.digest));
            match held.grants.get_mut(grant) {
                Some(g) if g.state == GrantState::Pending && !clash => {
                    g.state = GrantState::Active;
                    // `live_until` ends the grant's place in the cap (D47)
                    // and bounds its revocation entry (D12a).
                    g.until = Some(live_until);
                    if let Some(r) = refresh {
                        g.ends_at = Some(r.grant_ends_at);
                        g.refresh.insert(
                            r.digest,
                            RefreshSlot {
                                expires_at: r.expires_at.min(r.grant_ends_at),
                                used: false,
                            },
                        );
                        held.refresh.insert(r.digest, grant.clone());
                    }
                    GrantActivation::Activated
                }
                _ => GrantActivation::Revoked,
            }
        };
        Box::pin(async move { Ok(outcome) })
    }

    fn revoke_grant<'a>(
        &'a self,
        grant: &'a GrantId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<Option<Revocation>, GrantStoreError>> {
        let written = {
            let mut held = self.codes();
            held.forget_dead_entries(now);
            held.revoke(grant, now)
        };
        Box::pin(async move { Ok(written) })
    }

    fn refresh<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFut<'a, Result<Option<RefreshView>, GrantStoreError>> {
        let view = {
            let held = self.codes();
            held.refresh.get(digest).and_then(|id| {
                let g = held.grants.get(id)?;
                let slot = g.refresh.get(digest)?;
                let ends = g.ends_at?;
                Some(RefreshView {
                    grant: id.clone(),
                    client_id: ClientId::new(g.client.as_str()),
                    subject: SubjectId::new(g.principal.1.as_str()),
                    issuer: IssuerId::new(g.principal.0.as_str()),
                    scope: g.scope.clone(),
                    resource: g.resource.clone(),
                    generation: g.generation,
                    expires_at: slot.expires_at.min(ends),
                    grant_ends_at: ends,
                    used: slot.used,
                    revoked: g.state == GrantState::Revoked,
                })
            })
        };
        Box::pin(async move { Ok(view) })
    }

    fn rotate_refresh<'a>(
        &'a self,
        presented: &'a TokenDigest,
        next: RefreshIssue,
        now: SystemTime,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<RefreshRotation, GrantStoreError>> {
        let outcome = {
            let mut held = self.codes();
            let clash = held.refresh.contains_key(&next.digest);
            let found = held.refresh.get(presented).cloned().and_then(|id| {
                let g = held.grants.get(&id)?;
                let slot = *g.refresh.get(presented)?;
                Some((id, g.state, g.ends_at, slot))
            });
            match found {
                None => RefreshRotation::Unknown,
                // A used token: its grant is revoked in this step, whether
                // or not the token has expired (invariant 20). Of a grant
                // already revoked, it is still answered as a reuse. Past
                // the grant's end the grant is not live, and nothing is
                // left to revoke: `Unknown`, below.
                Some((id, _, ends, slot)) if slot.used && ends.is_some_and(|e| now < e) => {
                    held.forget_dead_entries(now);
                    let entry = held.revoke(&id, now);
                    RefreshRotation::Reused { grant: id, entry }
                }
                Some((id, GrantState::Active, Some(ends), slot))
                    if now < slot.expires_at.min(ends) && !clash =>
                {
                    let g = held
                        .grants
                        .get_mut(&id)
                        .expect("the grant was read under this lock");
                    if let Some(s) = g.refresh.get_mut(presented) {
                        s.used = true;
                    }
                    // Activation's end wins over the one `next` names, so
                    // a rotation never moves it (D6).
                    g.refresh.insert(
                        next.digest,
                        RefreshSlot {
                            expires_at: next.expires_at.min(ends),
                            used: false,
                        },
                    );
                    g.until = Some(g.until.map_or(live_until, |u| u.max(live_until)));
                    held.refresh.insert(next.digest, id.clone());
                    RefreshRotation::Rotated(id)
                }
                // Expired, past the grant's end, or of a revoked grant.
                Some(_) => RefreshRotation::Unknown,
            }
        };
        Box::pin(async move { Ok(outcome) })
    }

    fn issue_service<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<u64, GrantStoreError>> {
        let key = SubjectDigest::of(issuer, subject);
        let generation = {
            let mut held = self.codes();
            let rec = held.subjects.entry(key).or_default();
            rec.live_until = Some(rec.live_until.map_or(live_until, |u| u.max(live_until)));
            rec.generation
        };
        Box::pin(async move { Ok(generation) })
    }

    fn revoke_subject<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<SubjectRevocation, GrantStoreError>> {
        let digest = SubjectDigest::of(issuer, subject);
        let outcome = {
            let mut held = self.codes();
            held.forget_dead_entries(now);
            let key = (issuer.as_str().to_string(), subject.as_str().to_string());
            let theirs: Vec<GrantId> = held
                .grants
                .iter()
                .filter(|(_, g)| g.principal == key && g.state != GrantState::Revoked)
                .map(|(id, _)| id.clone())
                .collect();
            let mut entries: Vec<Revocation> = theirs
                .iter()
                .filter_map(|id| held.revoke(id, now))
                .collect();
            // A code issued before this step is never redeemed after it:
            // its take would read the new generation (invariant 45).
            // Tombstones stay, so a replay still names its grant.
            held.codes.retain(|_, slot| match slot {
                CodeSlot::Live(rec) => {
                    rec.issuer.as_str() != key.0 || rec.subject.as_str() != key.1
                }
                CodeSlot::Redeemed { .. } => true,
            });
            let rec = held.subjects.entry(digest).or_default();
            rec.generation += 1;
            let rec = *rec;
            if let Some(until) = rec.live_until.filter(|until| now < *until) {
                let entry = Revocation::Subject {
                    issuer: issuer.clone(),
                    subject: subject.clone(),
                    below: rec.generation,
                    until,
                };
                held.write(entry.clone());
                entries.push(entry);
            }
            SubjectRevocation {
                generation: rec.generation,
                entries,
            }
        };
        Box::pin(async move { Ok(outcome) })
    }

    fn revoke_client<'a>(
        &'a self,
        client: &'a ClientId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<Vec<Revocation>, GrantStoreError>> {
        let entries = {
            let mut held = self.codes();
            held.forget_dead_entries(now);
            let theirs: Vec<GrantId> = held
                .grants
                .iter()
                .filter(|(_, g)| g.client == client.as_str() && g.state != GrantState::Revoked)
                .map(|(id, _)| id.clone())
                .collect();
            // A code issued before this step is never redeemed after it
            // (invariant 49); tombstones stay, as in `revoke_subject`.
            held.codes.retain(|_, slot| match slot {
                CodeSlot::Live(rec) => rec.client_id.as_str() != client.as_str(),
                CodeSlot::Redeemed { .. } => true,
            });
            theirs
                .iter()
                .filter_map(|id| held.revoke(id, now))
                .collect()
        };
        Box::pin(async move { Ok(entries) })
    }

    fn revoke_token<'a>(
        &'a self,
        issuer: &'a IssuerId,
        jti: &'a str,
        until: SystemTime,
        now: SystemTime,
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        {
            let mut held = self.codes();
            held.forget_dead_entries(now);
            held.write(Revocation::Token {
                issuer: issuer.clone(),
                jti: jti.to_string(),
                until,
            });
        }
        Box::pin(async move { Ok(()) })
    }

    fn revocations_since<'a>(
        &'a self,
        cursor: Option<RevocationCursor>,
        now: SystemTime,
    ) -> BoxFut<'a, Result<RevocationPage, GrantStoreError>> {
        let page = {
            let mut held = self.codes();
            held.forget_dead_entries(now);
            let after = cursor.map_or(0, |c| c.0);
            RevocationPage {
                entries: held
                    .revocations
                    .iter()
                    .filter(|(at, _)| *at > after)
                    .map(|(_, entry)| entry.clone())
                    .collect(),
                cursor: RevocationCursor(held.written.max(after)),
            }
        };
        Box::pin(async move { Ok(page) })
    }

    fn consent<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
    ) -> BoxFut<'a, Result<Option<Vec<String>>, GrantStoreError>> {
        let key = ConsentDigest::of(issuer, subject, client, resource);
        let got = self.codes().consents.get(&key).cloned();
        Box::pin(async move { Ok(got) })
    }

    fn put_consent<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
        scope: &'a [String],
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        let key = ConsentDigest::of(issuer, subject, client, resource);
        self.codes().consents.insert(key, scope.to_vec());
        Box::pin(async move { Ok(()) })
    }

    fn add_consent_scopes<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
        scope: &'a [String],
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        let key = ConsentDigest::of(issuer, subject, client, resource);
        {
            // Read and written under one lock: a revocation is ordered
            // wholly before or after it (#74).
            let mut held = self.codes();
            let names = held.consents.entry(key).or_default();
            for s in scope {
                if !names.contains(s) {
                    names.push(s.clone());
                }
            }
        }
        Box::pin(async move { Ok(()) })
    }

    fn revoke_consent<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        let key = ConsentDigest::of(issuer, subject, client, resource);
        self.codes().consents.remove(&key);
        Box::pin(async move { Ok(()) })
    }

    fn export(&self, now: SystemTime) -> BoxFut<'_, Result<GrantExport, GrantStoreError>> {
        let export = self.export_whole(now);
        Box::pin(async move { Ok(export) })
    }

    fn import(
        &self,
        export: GrantExport,
        now: SystemTime,
    ) -> BoxFut<'_, Result<StoreImport, GrantStoreError>> {
        let outcome = self.import_whole(export, now);
        Box::pin(async move { outcome })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn holds(store: &MemoryGrantStore, client: &str, jti: &str) -> bool {
        store
            .assertions()
            .contains_key(&AssertionDigest::of(&ClientId::new(client), jti))
    }

    /// `revoke_token` forgets the entries dead at its `now`, as the other
    /// writers do, so a run of access token revocations alone does not
    /// keep dead entries until some other writer or a poll comes. An entry
    /// is dead at its `until`, and kept until then. The contract only
    /// allows forgetting, so no answer can show it; this reads the list.
    #[tokio::test]
    async fn revoke_token_forgets_the_entries_dead_at_its_now() {
        let store = MemoryGrantStore::default();
        let own = IssuerId::new("https://app.test/oauth");
        let held = |store: &MemoryGrantStore| -> Vec<String> {
            store
                .codes()
                .revocations
                .iter()
                .filter_map(|(_, e)| match e {
                    Revocation::Token { jti, .. } => Some(jti.clone()),
                    _ => None,
                })
                .collect()
        };
        store
            .revoke_token(&own, "first", at(1_000), at(900))
            .await
            .unwrap();
        // One nanosecond before `first`'s until: kept.
        let before = at(1_000) - Duration::from_nanos(1);
        store
            .revoke_token(&own, "second", at(2_000), before)
            .await
            .unwrap();
        assert_eq!(held(&store), ["first", "second"]);
        // At its until: forgotten.
        store
            .revoke_token(&own, "third", at(2_000), at(1_000))
            .await
            .unwrap();
        assert_eq!(held(&store), ["second", "third"]);
    }

    /// The store's entries stay bounded: a use is forgotten once a call's
    /// clock reaches its `exp` plus 60 s, and not one nanosecond before.
    /// The contract only allows forgetting, so no answer of
    /// `use_assertion` can show it; this reads the map.
    #[tokio::test]
    async fn a_use_is_forgotten_at_exp_plus_60_s_and_kept_until_then() {
        let store = MemoryGrantStore::default();
        let a = ClientId::new("a");
        let exp = at(2_000_000_060);
        let kept_until = exp + Duration::from_secs(60);
        let fresh = store
            .use_assertion(&a, "kept", exp, at(2_000_000_000))
            .await
            .unwrap();
        assert_eq!(fresh, AssertionUse::Fresh);
        // A call for another `jti`, from a clock just short of `exp` + 60 s.
        let short = kept_until - Duration::from_nanos(1);
        store
            .use_assertion(&a, "other", short + Duration::from_secs(60), short)
            .await
            .unwrap();
        assert!(holds(&store, "a", "kept"), "kept until exp + 60 s");
        // And one from a clock at `exp` + 60 s.
        store
            .use_assertion(
                &a,
                "another",
                kept_until + Duration::from_secs(60),
                kept_until,
            )
            .await
            .unwrap();
        assert!(!holds(&store, "a", "kept"), "forgotten at exp + 60 s");
        assert!(holds(&store, "a", "other"), "a live use is kept");
    }

    /// The disputes the store keeps stay bounded: 100 instances an hour
    /// behind, each disputed once, leave the 64 latest `since`s, and a
    /// trusted call leaves none. The contract allows forgetting a dispute
    /// at any time, so no answer can show the cap; this reads the map.
    #[tokio::test]
    async fn at_most_64_disputes_are_kept_and_a_trusted_call_ends_them_all() {
        let store = MemoryGrantStore::default();
        let b = IssuanceBucket {
            capacity: 4,
            interval: Duration::from_secs(1),
        };
        let limit = IssuanceLimit {
            deployment: b,
            client: b,
        };
        let c = IssuanceShare::Client(ClientId::new("c"));
        let good = InstanceId::new("good");
        let t = 2_000_000_000;
        store
            .charge_issuance(&c, &limit, &good, at(t))
            .await
            .unwrap();
        for i in 0..100u64 {
            let got = store
                .charge_issuance(
                    &c,
                    &limit,
                    &InstanceId::new(format!("b{i}")),
                    at(t - 3600 + i),
                )
                .await
                .unwrap();
            assert!(
                matches!(got, IssuanceCharge::ClockDisputed { .. }),
                "b{i}: {got:?}"
            );
        }
        {
            let held = store.buckets();
            assert_eq!(held.disputes.0.len(), 64);
            assert!((36..100).all(|i| held.disputes.get(&format!("b{i}")).is_some()));
        }
        store
            .charge_issuance(&c, &limit, &good, at(t + 1))
            .await
            .unwrap();
        assert!(
            store.buckets().disputes.0.is_empty(),
            "a trusted call ends every dispute"
        );
    }

    /// The give-ways the store remembers stay bounded too: 100 instances,
    /// each further behind than the last, each given way to once, leave 64,
    /// and a trusted call leaves them all, as the cooldowns they are.
    #[tokio::test]
    async fn at_most_64_give_ways_are_kept_and_a_trusted_call_keeps_them() {
        let store = MemoryGrantStore::default();
        let b = IssuanceBucket {
            capacity: 4,
            interval: Duration::from_secs(1),
        };
        let limit = IssuanceLimit {
            deployment: b,
            client: b,
        };
        let c = IssuanceShare::Client(ClientId::new("c"));
        let good = InstanceId::new("good");
        let t = 2_000_000_000;
        store
            .charge_issuance(&c, &limit, &good, at(t))
            .await
            .unwrap();
        for i in 0..100u64 {
            // 10,000 s further back each time: behind the clock the last
            // give-way left, by more than 60 s.
            let id = InstanceId::new(format!("b{i}"));
            let start = t - 10_000 * (i + 1);
            let first = store
                .charge_issuance(&c, &limit, &id, at(start))
                .await
                .unwrap();
            assert!(
                matches!(first, IssuanceCharge::ClockDisputed { .. }),
                "b{i}: {first:?}"
            );
            let then = store
                .charge_issuance(&c, &limit, &id, at(start + 60))
                .await
                .unwrap();
            assert!(
                !matches!(then, IssuanceCharge::ClockDisputed { .. }),
                "b{i} given way: {then:?}"
            );
        }
        // The 64 given way to last, though each clock was further behind
        // than the one before (janiform#191).
        {
            let held = store.buckets();
            assert_eq!(held.gave_way.0.len(), 64);
            assert!((36..100).all(|i| held.gave_way.get(&format!("b{i}")).is_some()));
        }
        store
            .charge_issuance(&c, &limit, &good, at(t + 1))
            .await
            .unwrap();
        assert_eq!(
            store.buckets().gave_way.0.len(),
            64,
            "a trusted call ends no cooldown"
        );
    }

    /// A share's bucket is forgotten at the first charge that finds it full
    /// at the store's clock, and not one nanosecond before (D57). A share
    /// of 2 regaining one a second, charged once at `t`, is full at `t` +
    /// 1 s; other shares' charges move the clock. The contract allows the
    /// forgetting but no answer shows it, so this reads the map. Then a
    /// hundred principals charged 2 s apart leave two buckets, not a
    /// hundred: the last, and the one before it, which was not yet full
    /// at the clock the last charge found. The map does not grow with
    /// the shares ever charged.
    #[tokio::test]
    async fn a_full_share_is_forgotten_at_the_store_clock_and_not_before() {
        let store = MemoryGrantStore::default();
        let limit = IssuanceLimit {
            deployment: IssuanceBucket {
                capacity: 100,
                interval: Duration::from_millis(1),
            },
            client: IssuanceBucket {
                capacity: 2,
                interval: Duration::from_secs(1),
            },
        };
        let i = InstanceId::new("i");
        let p = |n: u64| IssuanceShare::Principal {
            issuer: IssuerId::new("https://idp.test"),
            subject: SubjectId::new(format!("p{n}")),
        };
        let c = |n: u64| IssuanceShare::Client(ClientId::new(format!("c{n}")));
        let t = at(2_000_000_000);
        let full = t + Duration::from_secs(1);
        let just_before = full - Duration::from_nanos(1);
        let charge = |share: IssuanceShare, now: SystemTime| {
            let store = &store;
            let limit = &limit;
            let i = &i;
            async move {
                let got = store.charge_issuance(&share, limit, i, now).await.unwrap();
                assert_eq!(got, IssuanceCharge::Charged, "{share:?}");
            }
        };
        charge(p(0), t).await;
        charge(c(1), just_before).await;
        charge(c(2), just_before).await;
        assert!(
            store.buckets().shares.contains_key(&p(0)),
            "kept while the clock is 1 ns short of full"
        );
        charge(c(3), full).await;
        charge(c(4), full).await;
        assert!(
            !store.buckets().shares.contains_key(&p(0)),
            "forgotten once the clock is at full"
        );
        for n in 1..=100 {
            charge(p(n), full + Duration::from_secs(2 * n)).await;
        }
        let held = store.buckets();
        assert_eq!(held.shares.len(), 2, "{:?}", held.shares.keys());
        assert!(held.shares.contains_key(&p(99)) && held.shares.contains_key(&p(100)));
    }

    /// A host that sets no caps gets the documented ones: 1,000 live codes
    /// per client, 20 per principal at one client, 100 per principal across
    /// all clients and 100,000 live grants (invariants 30 and 43). Every cap test elsewhere sets its own caps, so only this reads
    /// the defaults; the numbers are written out, not taken from the
    /// constants, so a wrong constant fails here too. Setting one cap
    /// leaves the others at their defaults.
    #[test]
    fn a_store_with_no_caps_set_uses_the_documented_defaults() {
        let store = MemoryGrantStore::default();
        assert_eq!(store.caps(), (1_000, 100_000), "codes per client, grants");
        assert_eq!(store.principal_code_cap(), 20, "codes per principal");
        assert_eq!(store.principal_total_code_cap(), 100, "across clients");
        let caps = MemoryGrantStore::default().with_caps(3, 4);
        assert_eq!(caps.caps(), (3, 4));
        assert_eq!(caps.principal_code_cap(), 20);
        assert_eq!(caps.principal_total_code_cap(), 100);
        let principal = MemoryGrantStore::default().with_principal_code_cap(2);
        assert_eq!(principal.caps(), (1_000, 100_000));
        assert_eq!(principal.principal_code_cap(), 2);
        assert_eq!(principal.principal_total_code_cap(), 100);
        let total = MemoryGrantStore::default().with_principal_total_code_cap(5);
        assert_eq!(total.caps(), (1_000, 100_000));
        assert_eq!(total.principal_code_cap(), 20);
        assert_eq!(total.principal_total_code_cap(), 5);
        assert_eq!(store.client_grant_cap(), 100_000, "grants per client");
        assert_eq!(caps.client_grant_cap(), 4, "with_caps sets both grant caps");
        let client = MemoryGrantStore::default()
            .with_caps(3, 4)
            .with_client_grant_cap(7);
        assert_eq!(client.caps(), (3, 4));
        assert_eq!(client.client_grant_cap(), 7);
        let again = client.with_caps(3, 4);
        assert_eq!(
            again.client_grant_cap(),
            7,
            "a later with_caps keeps the client cap"
        );
    }

    /// Keyed by digests (ADR-0023 D105), the memory store still tells
    /// apart every pair of ids it told apart when it keyed by the ids: a
    /// subject at two issuers, an issuer and subject that join to one
    /// string, a consent differing in any one of its four ids, and an
    /// assertion's `jti` at two clients or split differently between
    /// client and `jti`. Each control is the same ids again, which find
    /// what was written.
    #[tokio::test]
    async fn digest_keys_keep_every_identity_the_ids_kept_apart() {
        let store = MemoryGrantStore::default();
        let t = at(2_000_000_000);
        let live = at(2_000_000_600);
        let (a, b) = (
            IssuerId::new("https://a.test"),
            IssuerId::new("https://b.test"),
        );
        let grace = SubjectId::new("grace");

        // A subject's generation, at two issuers and across a joined split.
        let revoked = store.revoke_subject(&a, &grace, t).await.unwrap();
        assert_eq!(revoked.generation, 1);
        assert_eq!(store.issue_service(&a, &grace, live).await.unwrap(), 1);
        assert_eq!(store.issue_service(&b, &grace, live).await.unwrap(), 0);
        let joined = (IssuerId::new("https://a.testg"), SubjectId::new("race"));
        assert_eq!(
            store
                .issue_service(&joined.0, &joined.1, live)
                .await
                .unwrap(),
            0
        );

        // A consent, under each of its four ids.
        let app = ClientId::new("https://app.test/client");
        let read = vec!["read".to_string()];
        store
            .put_consent(&a, &grace, &app, "https://api.test/", &read)
            .await
            .unwrap();
        let other_client = ClientId::new("https://other.test/client");
        for (issuer, subject, client, resource) in [
            (&b, &grace, &app, "https://api.test/"),
            (&a, &SubjectId::new("ada"), &app, "https://api.test/"),
            (&a, &grace, &other_client, "https://api.test/"),
            (&a, &grace, &app, "https://api.test/other"),
            (&joined.0, &joined.1, &app, "https://api.test/"),
        ] {
            assert_eq!(
                store
                    .consent(issuer, subject, client, resource)
                    .await
                    .unwrap(),
                None,
                "{issuer:?} {subject:?} {client:?} {resource:?}"
            );
        }
        store
            .revoke_consent(&a, &grace, &app, "https://api.test/other")
            .await
            .unwrap();
        assert_eq!(
            store
                .consent(&a, &grace, &app, "https://api.test/")
                .await
                .unwrap(),
            Some(read),
            "another resource's revocation leaves this consent"
        );

        // A used assertion, at two clients and across a joined split.
        let exp = at(2_000_000_060);
        for (client, jti) in [("ab", "c"), ("a", "bc"), ("other", "c")] {
            assert_eq!(
                store
                    .use_assertion(&ClientId::new(client), jti, exp, t)
                    .await
                    .unwrap(),
                AssertionUse::Fresh,
                "{client:?} {jti:?}"
            );
        }
        assert_eq!(
            store
                .use_assertion(&ClientId::new("ab"), "c", exp, t)
                .await
                .unwrap(),
            AssertionUse::Replayed
        );
    }
}
