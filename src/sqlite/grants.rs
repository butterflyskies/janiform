//! [`SqliteGrantStore`]: every [`GrantStore`] operation as one `BEGIN
//! IMMEDIATE` transaction on the file's one connection (ADR-0012; #72,
//! ADR-0019 D79, D80).
//!
//! Each step mirrors the Postgres store's (`src/postgres/grants.rs`), and
//! so [`crate::MemoryGrantStore`]'s, and forgets what they forget at the
//! same calls (D47), so the stores answer alike (invariant 55). What the
//! Postgres store needs locks for, this one has by construction: calls
//! run one at a time, each in one transaction, so no lock is taken and
//! none is named. Every compare-and-set is a conditional write whose
//! changed rows are the answer, or a read and a write in the one
//! transaction. Where the Postgres store lets SQL add one to a count (a
//! subject's generation, the list's counter), this one reads, adds in Rust
//! with a check, and binds the result: SQLite turns an integer that
//! overflows into a `REAL`.

use std::time::SystemTime;

use sqlx::sqlite::SqliteRow;
use sqlx::SqliteConnection;

use crate::grants::digest::{key, AssertionDigest, ConsentDigest, Kind, SubjectDigest};
use crate::grants::{
    charge_step, grant_entry, grant_forget, window, AssertionRecord, AssertionUse, Charge, CodePut,
    CodeRecord, CodeTake, CodeTombstone, ConsentRecord, Forget, GrantActivation, GrantExport,
    GrantId, GrantRecord, GrantState, GrantStore, GrantStoreError, InstanceId, IssuanceCharge,
    IssuanceLimit, IssuanceShare, RefreshIssue, RefreshRecord, RefreshRotation, RefreshView,
    Revocation, RevocationCursor, RevocationPage, StoreImport, SubjectGeneration,
    SubjectRevocation, TokenDigest, ASSERTION_KEPT_AFTER_EXP, DEFAULT_CODE_CAP, DEFAULT_GRANT_CAP,
    DEFAULT_PRINCIPAL_CODE_CAP, DEFAULT_PRINCIPAL_TOTAL_CODE_CAP, MAX_DISPUTES,
};
use crate::principal::{ClientId, IssuerId, SubjectId};
use crate::sql_encode::{self as encode, split, split_opt};
use crate::BoxFut;

use super::{col, Db, Fail, SqliteError};

/// A [`GrantStore`] in the SQLite file (#72), made by
/// [`super::SqliteStore::grant_store`], on the file's one connection. For
/// one instance of the host: the file's lock keeps a second janiform off
/// it (ADR-0019 D81).
///
/// Its admission caps are set as [`crate::MemoryGrantStore`]'s are, with
/// the same defaults.
///
/// [`GrantStore::export`] and [`GrantStore::import`] each run in one
/// `BEGIN IMMEDIATE` transaction, as every call does, so the export is
/// one consistent read and the import one atomic write (ADR-0023 D102,
/// D104). They hold the connection as long as the store is large, so
/// they are bounded, from the wait for the connection to the commit, by
/// [`super::SqliteConfig::with_export_deadline`]
/// ([`super::DEFAULT_SQLITE_EXPORT_DEADLINE`], ten minutes), in place of
/// the connection deadline; every other call waits behind them, and one
/// that waits past its own deadline answers [`SqliteError::Deadline`].
#[derive(Debug)]
pub struct SqliteGrantStore {
    // `pub(super)` for the structural guard in `super::tests`: a store
    // holds the one connection's `Db` and no pool.
    pub(super) db: Db,
    pub(super) caps: Caps,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Caps {
    codes_per_client: usize,
    grants: usize,
    client_grants: Option<usize>,
    principal_codes: usize,
    principal_total_codes: usize,
}

impl Caps {
    fn client_grants(&self) -> usize {
        self.client_grants.unwrap_or(self.grants)
    }
}

impl SqliteGrantStore {
    pub(super) fn new(db: Db) -> Self {
        Self {
            db,
            caps: Caps {
                codes_per_client: DEFAULT_CODE_CAP,
                grants: DEFAULT_GRANT_CAP,
                client_grants: None,
                principal_codes: DEFAULT_PRINCIPAL_CODE_CAP,
                principal_total_codes: DEFAULT_PRINCIPAL_TOTAL_CODE_CAP,
            },
        }
    }

    /// The cap of live codes per client is `codes`, and of live grants
    /// per principal and per client `grants`, as
    /// [`crate::MemoryGrantStore::with_caps`] sets them; a cap set by the
    /// three below stays.
    pub fn with_caps(mut self, codes: usize, grants: usize) -> Self {
        self.caps.codes_per_client = codes;
        self.caps.grants = grants;
        self
    }

    /// The cap of live grants per client, apart from the one per
    /// principal, as [`crate::MemoryGrantStore::with_client_grant_cap`].
    pub fn with_client_grant_cap(mut self, grants: usize) -> Self {
        self.caps.client_grants = Some(grants);
        self
    }

    /// The cap of live codes per principal at one client (D54), as
    /// [`crate::MemoryGrantStore::with_principal_code_cap`].
    pub fn with_principal_code_cap(mut self, codes: usize) -> Self {
        self.caps.principal_codes = codes;
        self
    }

    /// The cap of live codes per principal across all clients (D57), as
    /// [`crate::MemoryGrantStore::with_principal_total_code_cap`].
    pub fn with_principal_total_code_cap(mut self, codes: usize) -> Self {
        self.caps.principal_total_codes = codes;
        self
    }
}

fn grant_error(e: SqliteError) -> GrantStoreError {
    GrantStoreError::Backend(Box::new(e))
}

/// Runs `$body`, a future made from `$c`, the call's connection, in one
/// transaction of the store's [`Db`], `$db`, for the operation `$op`:
/// through `$how`, [`Db::transact`] unless named ([`Db::transact_whole`]
/// for an export or import).
macro_rules! call {
    ($db:ident, $how:ident, $op:literal, |$c:ident| $body:expr) => {{
        let $db: &Db = $db;
        $db.$how($op, move |mut tx| async move {
            let answered = {
                let $c: &mut SqliteConnection = &mut tx;
                $body.await
            };
            (tx, answered)
        })
        .await
        .map_err(grant_error)
    }};
    ($db:ident, $op:literal, |$c:ident| $body:expr) => {
        call!($db, transact, $op, |$c| $body)
    };
}

/// The least integer: the `forget` of a revoked grant, at or before every
/// instant.
const AT_ONCE: (i64, i32) = (i64::MIN, 0);

fn forget_columns(forget: Forget) -> Result<(Option<i64>, Option<i32>), Fail> {
    match forget {
        Forget::Now => Ok((Some(AT_ONCE.0), Some(AT_ONCE.1))),
        Forget::At(at) => Ok(split(at).map(|(s, n)| (Some(s), Some(n)))?),
        Forget::Never => Ok((None, None)),
    }
}

fn state_of(n: i16) -> Result<GrantState, Fail> {
    match n {
        0 => Ok(GrantState::Pending),
        1 => Ok(GrantState::Active),
        2 => Ok(GrantState::Revoked),
        _ => Err(Fail::Decode("a grant's state")),
    }
}

/// The number `state` is kept as: the one place, besides [`state_of`],
/// that names them.
fn state_code(state: GrantState) -> i16 {
    match state {
        GrantState::Pending => 0,
        GrantState::Active => 1,
        GrantState::Revoked => 2,
    }
}

/// The id column `i` of `row`, kept as its UTF-8 bytes.
fn id_col(row: &SqliteRow, i: usize) -> Result<String, Fail> {
    Ok(encode::id_text(col::<Vec<u8>>(row, i)?)?)
}

fn client_key(client: &str) -> [u8; 32] {
    key(Kind::Client, &[client])
}

/// `pub(super)` so `super::tests` can check that a session's person digest
/// is this key.
pub(super) fn principal_key(issuer: &str, subject: &str) -> [u8; 32] {
    key(Kind::Principal, &[issuer, subject])
}

fn grant_key(grant: &str) -> [u8; 32] {
    key(Kind::Grant, &[grant])
}

/// Forgets codes and tombstones past their expiry plus the skew allowance
/// at `now`, as the memory store's `forget_dead` does.
async fn forget_dead_codes(c: &mut SqliteConnection, now: (i64, i32)) -> Result<(), Fail> {
    sqlx::query("DELETE FROM codes WHERE (keep_s, keep_ns) <= ($1, $2)")
        .bind(now.0)
        .bind(now.1)
        .execute(&mut *c)
        .await?;
    Ok(())
}

/// Forgets every grant a store may forget at `now` (D47), with its
/// refresh tokens (`ON DELETE CASCADE`), as the memory store's
/// `forget_dead_grants` does at each take.
async fn forget_dead_grants(c: &mut SqliteConnection, now: (i64, i32)) -> Result<(), Fail> {
    sqlx::query("DELETE FROM grants WHERE (forget_s, forget_ns) <= ($1, $2)")
        .bind(now.0)
        .bind(now.1)
        .execute(&mut *c)
        .await?;
    Ok(())
}

/// Forgets the list's entries no longer live at `now`.
async fn forget_dead_entries(c: &mut SqliteConnection, now: (i64, i32)) -> Result<(), Fail> {
    sqlx::query("DELETE FROM revocations WHERE (until_s, until_ns) <= ($1, $2)")
        .bind(now.0)
        .bind(now.1)
        .execute(&mut *c)
        .await?;
    Ok(())
}

/// A list entry's columns, as [`write`] and [`insert_entries`] keep it.
struct EntryColumns<'a> {
    kind: i16,
    key: [u8; 32],
    issuer: Option<&'a str>,
    subject: Option<&'a str>,
    jti: Option<&'a str>,
    grant: Option<&'a str>,
    below: Option<i64>,
    until: (i64, i32),
}

fn entry_columns(entry: &Revocation) -> Result<EntryColumns<'_>, Fail> {
    Ok(match entry {
        Revocation::Token { issuer, jti, until } => EntryColumns {
            kind: 0,
            key: key(Kind::TokenEntry, &[issuer.as_str(), jti]),
            issuer: Some(issuer.as_str()),
            subject: None,
            jti: Some(jti.as_str()),
            grant: None,
            below: None,
            until: split(*until)?,
        },
        Revocation::Grant { grant, until } => EntryColumns {
            kind: 1,
            key: grant_key(grant.as_str()),
            issuer: None,
            subject: None,
            jti: None,
            grant: Some(grant.as_str()),
            below: None,
            until: split(*until)?,
        },
        Revocation::Subject {
            issuer,
            subject,
            below,
            until,
        } => EntryColumns {
            kind: 2,
            key: principal_key(issuer.as_str(), subject.as_str()),
            issuer: Some(issuer.as_str()),
            subject: Some(subject.as_str()),
            jti: None,
            grant: None,
            below: Some(encode::count(*below)?),
            until: split(*until)?,
        },
    })
}

/// Writes `entries` to the list, in order, numbered from the counter row
/// in the same transaction, so numbers commit in order (invariant 51). A
/// subject's entry replaces any older one of that subject, a token's any
/// older one of that token (D12a).
async fn write(c: &mut SqliteConnection, entries: &[Revocation]) -> Result<(), Fail> {
    let last = reserve(c, entries.len()).await?;
    for (i, entry) in entries.iter().enumerate() {
        let seq = last + 1 + i as i64;
        let row = entry_columns(entry)?;
        if row.kind != 1 {
            sqlx::query("DELETE FROM revocations WHERE kind = $1 AND key = $2")
                .bind(row.kind)
                .bind(row.key)
                .execute(&mut *c)
                .await?;
        }
        insert_entry(c, seq, &row).await?;
    }
    Ok(())
}

/// Moves the list's counter `n` past where it was, in the call's
/// transaction, and answers where it was: the `n` entries written next
/// are numbered after it. Nothing moves for none.
async fn reserve(c: &mut SqliteConnection, n: usize) -> Result<i64, Fail> {
    if n == 0 {
        return Ok(0);
    }
    let n = encode::count(n as u64)?;
    let last: i64 = sqlx::query_scalar("SELECT last FROM revocation_counter WHERE id = 1")
        .fetch_optional(&mut *c)
        .await?
        .ok_or(Fail::Decode(
            "the revocation counter's row, which the open makes",
        ))?;
    let next = last.checked_add(n).ok_or(Fail::Decode(
        "a revocation counter past what an integer holds",
    ))?;
    sqlx::query("UPDATE revocation_counter SET last = $1 WHERE id = 1")
        .bind(next)
        .execute(&mut *c)
        .await?;
    Ok(last)
}

async fn insert_entry(
    c: &mut SqliteConnection,
    seq: i64,
    row: &EntryColumns<'_>,
) -> Result<(), Fail> {
    sqlx::query(
        "INSERT INTO revocations \
         (seq, kind, key, issuer, subject, jti, grant_id, below, until_s, until_ns) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(seq)
    .bind(row.kind)
    .bind(row.key)
    .bind(row.issuer.map(str::as_bytes))
    .bind(row.subject.map(str::as_bytes))
    .bind(row.jti.map(str::as_bytes))
    .bind(row.grant.map(str::as_bytes))
    .bind(row.below)
    .bind(row.until.0)
    .bind(row.until.1)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// A list entry as [`write`] stored it.
fn entry_of_row(row: &SqliteRow) -> Result<Revocation, Fail> {
    let kind: i16 = col(row, 0)?;
    let until = encode::join(col(row, 6)?, col(row, 7)?)?;
    let text = |i: usize, what: &'static str| -> Result<String, Fail> {
        let bytes = col::<Option<Vec<u8>>>(row, i)?.ok_or(Fail::Decode(what))?;
        Ok(encode::id_text(bytes)?)
    };
    match kind {
        0 => Ok(Revocation::Token {
            issuer: IssuerId::new(text(1, "a token entry's issuer")?),
            jti: text(3, "a token entry's jti")?,
            until,
        }),
        1 => Ok(Revocation::Grant {
            grant: GrantId::new(text(4, "a grant entry's grant")?),
            until,
        }),
        2 => Ok(Revocation::Subject {
            issuer: IssuerId::new(text(1, "a subject entry's issuer")?),
            subject: SubjectId::new(text(2, "a subject entry's subject")?),
            below: encode::uncount(
                col::<Option<i64>>(row, 5)?.ok_or(Fail::Decode("a subject entry's cutoff"))?,
            )?,
            until,
        }),
        _ => Err(Fail::Decode("a list entry's kind")),
    }
}

/// The live grant entry for `grant` the list holds at `now`, the latest.
async fn entry_of(
    c: &mut SqliteConnection,
    grant: &GrantId,
    now: (i64, i32),
) -> Result<Option<Revocation>, Fail> {
    let row = sqlx::query(
        "SELECT kind, issuer, subject, jti, grant_id, below, until_s, until_ns \
         FROM revocations WHERE kind = 1 AND key = $1 AND grant_id = $2 \
         AND (until_s, until_ns) > ($3, $4) ORDER BY seq DESC LIMIT 1",
    )
    .bind(grant_key(grant.as_str()))
    .bind(grant.as_str().as_bytes())
    .bind(now.0)
    .bind(now.1)
    .fetch_optional(&mut *c)
    .await?;
    row.as_ref().map(entry_of_row).transpose()
}

/// Revokes `grant` at `now`, writing its entry while its `live_until` is
/// ahead; a grant revoked before, or forgotten, answers the live entry
/// the list holds for it, as the memory store's `revoke` does.
async fn revoke(
    c: &mut SqliteConnection,
    grant: &GrantId,
    now: SystemTime,
) -> Result<Option<Revocation>, Fail> {
    let at = split(now)?;
    let id_h = grant_key(grant.as_str());
    let row = sqlx::query("SELECT state, until_s, until_ns FROM grants WHERE id_h = $1")
        .bind(id_h)
        .fetch_optional(&mut *c)
        .await?;
    let held = match row {
        Some(row) => Some((
            state_of(col(&row, 0)?)?,
            encode::join_opt(col(&row, 1)?, col(&row, 2)?)?,
        )),
        None => None,
    };
    match held {
        Some((state, until)) if state != GrantState::Revoked => {
            let entry = grant_entry(state, until, grant, now);
            sqlx::query(
                "UPDATE grants SET state = 2, forget_s = $2, forget_ns = $3 WHERE id_h = $1",
            )
            .bind(id_h)
            .bind(AT_ONCE.0)
            .bind(AT_ONCE.1)
            .execute(&mut *c)
            .await?;
            if let Some(entry) = &entry {
                write(c, std::slice::from_ref(entry)).await?;
            }
            Ok(entry)
        }
        _ => entry_of(c, grant, at).await,
    }
}

/// Which column names a grant's or a code's owner.
#[derive(Clone, Copy)]
enum Owner {
    Principal,
    Client,
}

/// Revokes every unrevoked grant whose owner, of `by`, is `key`, and
/// forgets that principal's or client's codes not yet taken. Answers the
/// entries to write.
async fn revoke_all(
    c: &mut SqliteConnection,
    by: Owner,
    key: &[u8],
    now: SystemTime,
) -> Result<Vec<Revocation>, Fail> {
    let (select, update, delete) = match by {
        Owner::Principal => (
            "SELECT id, state, until_s, until_ns FROM grants \
             WHERE principal_h = $1 AND state <> 2 ORDER BY id_h",
            "UPDATE grants SET state = 2, forget_s = $2, forget_ns = $3 \
             WHERE principal_h = $1 AND state <> 2",
            "DELETE FROM codes WHERE principal_h = $1 AND NOT redeemed",
        ),
        Owner::Client => (
            "SELECT id, state, until_s, until_ns FROM grants \
             WHERE client_h = $1 AND state <> 2 ORDER BY id_h",
            "UPDATE grants SET state = 2, forget_s = $2, forget_ns = $3 \
             WHERE client_h = $1 AND state <> 2",
            "DELETE FROM codes WHERE client_h = $1 AND NOT redeemed",
        ),
    };
    let rows = sqlx::query(select).bind(key).fetch_all(&mut *c).await?;
    let mut entries = Vec::new();
    for row in &rows {
        let id = GrantId::new(id_col(row, 0)?);
        let state = state_of(col(row, 1)?)?;
        let until = encode::join_opt(col(row, 2)?, col(row, 3)?)?;
        entries.extend(grant_entry(state, until, &id, now));
    }
    sqlx::query(update)
        .bind(key)
        .bind(AT_ONCE.0)
        .bind(AT_ONCE.1)
        .execute(&mut *c)
        .await?;
    // A code issued before this step is never redeemed after it
    // (invariants 45, 49); tombstones stay, so a replay still names its
    // grant.
    sqlx::query(delete).bind(key).execute(&mut *c).await?;
    Ok(entries)
}

async fn use_assertion(
    c: &mut SqliteConnection,
    client: &ClientId,
    jti: &str,
    exp: SystemTime,
    now: SystemTime,
) -> Result<AssertionUse, Fail> {
    let at = split(now)?;
    let (exp_s, exp_ns) = split(exp)?;
    let (keep_s, keep_ns) = split_opt(exp.checked_add(ASSERTION_KEPT_AFTER_EXP))?;
    // A use is forgotten once its `exp` plus the allowance has passed on
    // this caller's clock; an `exp` too far ahead to add to is kept.
    sqlx::query("DELETE FROM assertions WHERE (keep_s, keep_ns) <= ($1, $2)")
        .bind(at.0)
        .bind(at.1)
        .execute(&mut *c)
        .await?;
    // One statement: a use whose `exp` is not after `now` is replaced, and
    // a live one is a replay.
    let fresh = sqlx::query(
        "INSERT INTO assertions AS a (key, exp_s, exp_ns, keep_s, keep_ns) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (key) DO UPDATE SET exp_s = excluded.exp_s, exp_ns = excluded.exp_ns, \
         keep_s = excluded.keep_s, keep_ns = excluded.keep_ns \
         WHERE (a.exp_s, a.exp_ns) <= ($6, $7) RETURNING 1",
    )
    .bind(key(Kind::Assertion, &[client.as_str(), jti]))
    .bind(exp_s)
    .bind(exp_ns)
    .bind(keep_s)
    .bind(keep_ns)
    .bind(at.0)
    .bind(at.1)
    .fetch_optional(&mut *c)
    .await?;
    Ok(if fresh.is_some() {
        AssertionUse::Fresh
    } else {
        AssertionUse::Replayed
    })
}

async fn charge_issuance(
    c: &mut SqliteConnection,
    share: &IssuanceShare,
    limit: &IssuanceLimit,
    instance: &InstanceId,
    now: SystemTime,
) -> Result<IssuanceCharge, Fail> {
    let share_key = match share {
        IssuanceShare::Client(id) => key(Kind::ClientShare, &[id.as_str()]),
        IssuanceShare::Principal { issuer, subject } => {
            key(Kind::PrincipalShare, &[issuer.as_str(), subject.as_str()])
        }
    };
    let instance_key = key(Kind::Instance, &[instance.as_str()]);
    let row = sqlx::query(
        "SELECT clock_s, clock_ns, deployment_s, deployment_ns FROM issuance WHERE id = 1",
    )
    .fetch_optional(&mut *c)
    .await?
    .ok_or(Fail::Decode("the issuance row, which the open makes"))?;
    let clock = encode::join_opt(col(&row, 0)?, col(&row, 1)?)?;
    let deployment = encode::join_opt(col(&row, 2)?, col(&row, 3)?)?;
    let held_share = sqlx::query("SELECT full_s, full_ns FROM issuance_shares WHERE key = $1")
        .bind(share_key)
        .fetch_optional(&mut *c)
        .await?;
    let held_share = match held_share {
        Some(row) => Some(encode::join(col(&row, 0)?, col(&row, 1)?)?),
        None => None,
    };
    let held_instance = sqlx::query(
        "SELECT since_s, since_ns, gave_way_s, gave_way_ns FROM issuance_instances \
         WHERE key = $1",
    )
    .bind(instance_key)
    .fetch_optional(&mut *c)
    .await?;
    let (since, gave_way) = match held_instance {
        Some(row) => (
            encode::join_opt(col(&row, 0)?, col(&row, 1)?)?,
            encode::join_opt(col(&row, 2)?, col(&row, 3)?)?,
        ),
        None => (None, None),
    };
    let mut held = Charge {
        clock,
        since,
        gave_way,
        deployment,
        share: held_share,
    };
    // The step every store runs (D35), on what this transaction read.
    let step = charge_step(&mut held, limit, now);
    if step.began || step.gave_way {
        let (ss, sns) = split_opt(held.since)?;
        let (gs, gns) = split_opt(held.gave_way)?;
        sqlx::query(
            "INSERT INTO issuance_instances (key, since_s, since_ns, gave_way_s, gave_way_ns) \
             VALUES ($1, $2, $3, $4, $5) ON CONFLICT (key) DO UPDATE SET \
             since_s = excluded.since_s, since_ns = excluded.since_ns, \
             gave_way_s = excluded.gave_way_s, gave_way_ns = excluded.gave_way_ns",
        )
        .bind(instance_key)
        .bind(ss)
        .bind(sns)
        .bind(gs)
        .bind(gns)
        .execute(&mut *c)
        .await?;
    }
    if step.gave_way {
        // Numbered one past every give-way held: the order the store gave
        // way in, which no instance's clock decides (janiform#191). Charges
        // run one at a time, so no two take the same number.
        sqlx::query(
            "UPDATE issuance_instances SET gave_way_n = \
             (SELECT coalesce(max(gave_way_n), 0) + 1 FROM issuance_instances) WHERE key = $1",
        )
        .bind(instance_key)
        .execute(&mut *c)
        .await?;
        // At most [`MAX_DISPUTES`] give-ways are kept, as the memory store
        // keeps them: past that, the one given way to longest ago loses its
        // give-way, and with it its cooldown; the trusted step below
        // forgets its row once it holds nothing (janiform#106). One with no
        // number was given way to by a janiform below schema version 7,
        // most often before the migration, and goes first.
        sqlx::query(
            "UPDATE issuance_instances \
             SET gave_way_s = NULL, gave_way_ns = NULL, gave_way_n = NULL \
             WHERE key = (SELECT key FROM issuance_instances \
             WHERE gave_way_s IS NOT NULL AND key <> $1 \
             ORDER BY gave_way_n NULLS FIRST, gave_way_s, gave_way_ns, key LIMIT 1) \
             AND (SELECT count(*) FROM issuance_instances WHERE gave_way_s IS NOT NULL) > $2",
        )
        .bind(instance_key)
        .bind(i64::try_from(MAX_DISPUTES).unwrap_or(i64::MAX))
        .execute(&mut *c)
        .await?;
        // Every share's bucket at most empty at `now`; a bound past what a
        // `SystemTime` holds lowers nothing.
        if let Some(most) = now.checked_add(window(&limit.client)) {
            let (ms, mns) = split(most)?;
            sqlx::query(
                "UPDATE issuance_shares SET full_s = $1, full_ns = $2 \
                 WHERE (full_s, full_ns) > ($1, $2)",
            )
            .bind(ms)
            .bind(mns)
            .execute(&mut *c)
            .await?;
        }
    }
    if step.trusted {
        sqlx::query(
            "UPDATE issuance_instances SET since_s = NULL, since_ns = NULL \
             WHERE since_s IS NOT NULL",
        )
        .execute(&mut *c)
        .await?;
        sqlx::query("DELETE FROM issuance_instances WHERE since_s IS NULL AND gave_way_s IS NULL")
            .execute(&mut *c)
            .await?;
        if let Some(clock) = step.forget_full_at {
            let (cs, cns) = split(clock)?;
            sqlx::query("DELETE FROM issuance_shares WHERE (full_s, full_ns) <= ($1, $2)")
                .bind(cs)
                .bind(cns)
                .execute(&mut *c)
                .await?;
        }
        let (cs, cns) = split_opt(held.clock)?;
        let (ds, dns) = split_opt(held.deployment)?;
        sqlx::query(
            "UPDATE issuance SET clock_s = $1, clock_ns = $2, \
             deployment_s = $3, deployment_ns = $4 WHERE id = 1",
        )
        .bind(cs)
        .bind(cns)
        .bind(ds)
        .bind(dns)
        .execute(&mut *c)
        .await?;
    }
    if step.charged {
        let (fs, fns) = split(
            held.share
                .ok_or(Fail::Decode("a charged share's full_at"))?,
        )?;
        sqlx::query(
            "INSERT INTO issuance_shares (key, full_s, full_ns) VALUES ($1, $2, $3) \
             ON CONFLICT (key) DO UPDATE SET full_s = excluded.full_s, full_ns = excluded.full_ns",
        )
        .bind(share_key)
        .bind(fs)
        .bind(fns)
        .execute(&mut *c)
        .await?;
    }
    Ok(step.answer)
}

/// The live codes at `now` counted as each cap counts them, each count
/// stopped at its cap: of the principal at the client, of the principal
/// across clients, and of the client.
const LIVE_CODES: &str = "SELECT \
     (SELECT count(*) FROM (SELECT 1 FROM codes WHERE principal_h = $1 AND client_h = $2 \
      AND NOT redeemed AND (expires_s, expires_ns) > ($3, $4) LIMIT $5)), \
     (SELECT count(*) FROM (SELECT 1 FROM codes WHERE principal_h = $1 \
      AND NOT redeemed AND (expires_s, expires_ns) > ($3, $4) LIMIT $6)), \
     (SELECT count(*) FROM (SELECT 1 FROM codes WHERE client_h = $2 \
      AND NOT redeemed AND (expires_s, expires_ns) > ($3, $4) LIMIT $7))";

/// The live grants at `now` (D38, D47), of the principal and of the
/// client, each count stopped at its cap.
const LIVE_GRANTS: &str = "SELECT \
     (SELECT count(*) FROM (SELECT 1 FROM grants WHERE principal_h = $1 AND state <> 2 \
      AND (until_s IS NULL OR (until_s, until_ns) > ($3, $4)) LIMIT $5)), \
     (SELECT count(*) FROM (SELECT 1 FROM grants WHERE client_h = $2 AND state <> 2 \
      AND (until_s IS NULL OR (until_s, until_ns) > ($3, $4)) LIMIT $6))";

async fn put_code(
    c: &mut SqliteConnection,
    caps: Caps,
    code: &CodeRecord,
    now: SystemTime,
) -> Result<CodePut, Fail> {
    let at = split(now)?;
    let client_h = client_key(code.client_id.as_str());
    let principal_h = principal_key(code.issuer.as_str(), code.subject.as_str());
    forget_dead_codes(c, at).await?;
    let row = sqlx::query(LIVE_CODES)
        .bind(principal_h)
        .bind(client_h)
        .bind(at.0)
        .bind(at.1)
        .bind(encode::limit(caps.principal_codes))
        .bind(encode::limit(caps.principal_total_codes))
        .bind(encode::limit(caps.codes_per_client))
        .fetch_one(&mut *c)
        .await?;
    let (by_principal, across_clients, by_client): (i64, i64, i64) =
        (col(&row, 0)?, col(&row, 1)?, col(&row, 2)?);
    if by_principal >= encode::limit(caps.principal_codes)
        || across_clients >= encode::limit(caps.principal_total_codes)
        || by_client >= encode::limit(caps.codes_per_client)
    {
        return Ok(CodePut::AtCapacity);
    }
    let (es, ens) = split(code.expires_at)?;
    let (ks, kns) = split_opt(code.expires_at.checked_add(ASSERTION_KEPT_AFTER_EXP))?;
    let stored = sqlx::query(
        "INSERT INTO codes (digest, redeemed, grant_id, client_id, client_h, issuer, \
         subject, principal_h, redirect_uri, code_challenge, scope, resource, expires_s, \
         expires_ns, keep_s, keep_ns, refresh_token) \
         VALUES ($1, 0, NULL, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) \
         ON CONFLICT (digest) DO NOTHING",
    )
    .bind(code.digest.as_bytes().as_slice())
    .bind(code.client_id.as_str().as_bytes())
    .bind(client_h)
    .bind(code.issuer.as_str().as_bytes())
    .bind(code.subject.as_str().as_bytes())
    .bind(principal_h)
    .bind(code.redirect_uri.as_str())
    .bind(code.code_challenge.as_str())
    .bind(encode::scope_text(&code.scope))
    .bind(code.resource.as_bytes())
    .bind(es)
    .bind(ens)
    .bind(ks)
    .bind(kns)
    .bind(code.refresh_token)
    .execute(&mut *c)
    .await?
    .rows_affected();
    Ok(if stored == 1 {
        CodePut::Stored
    } else {
        CodePut::AtCapacity
    })
}

async fn take_code(
    c: &mut SqliteConnection,
    caps: Caps,
    digest: &TokenDigest,
    grant: &GrantId,
    now: SystemTime,
) -> Result<CodeTake, Fail> {
    let at = split(now)?;
    forget_dead_codes(c, at).await?;
    forget_dead_grants(c, at).await?;
    let d = digest.as_bytes().as_slice();
    let row = sqlx::query(
        "SELECT redeemed, grant_id, client_id, issuer, subject, redirect_uri, code_challenge, \
         scope, resource, expires_s, expires_ns, refresh_token, client_h, principal_h \
         FROM codes WHERE digest = $1 AND (keep_s IS NULL OR (keep_s, keep_ns) > ($2, $3))",
    )
    .bind(d)
    .bind(at.0)
    .bind(at.1)
    .fetch_optional(&mut *c)
    .await?;
    let Some(row) = row else {
        return Ok(CodeTake::Unknown);
    };
    if col::<bool>(&row, 0)? {
        let first = col::<Option<Vec<u8>>>(&row, 1)?.ok_or(Fail::Decode("a tombstone's grant"))?;
        return Ok(CodeTake::Redeemed {
            grant: GrantId::new(encode::id_text(first)?),
        });
    }
    let rec = CodeRecord {
        digest: *digest,
        client_id: ClientId::new(id_col(&row, 2)?),
        issuer: IssuerId::new(id_col(&row, 3)?),
        subject: SubjectId::new(id_col(&row, 4)?),
        redirect_uri: col(&row, 5)?,
        code_challenge: col(&row, 6)?,
        scope: encode::scope_parse(&col::<String>(&row, 7)?)?,
        resource: id_col(&row, 8)?,
        expires_at: encode::join(col(&row, 9)?, col(&row, 10)?)?,
        refresh_token: col(&row, 11)?,
    };
    let client_h: Vec<u8> = col(&row, 12)?;
    let principal_h: Vec<u8> = col(&row, 13)?;
    let counts = sqlx::query(LIVE_GRANTS)
        .bind(&principal_h)
        .bind(&client_h)
        .bind(at.0)
        .bind(at.1)
        .bind(encode::limit(caps.grants))
        .bind(encode::limit(caps.client_grants()))
        .fetch_one(&mut *c)
        .await?;
    let (by_principal, by_client): (i64, i64) = (col(&counts, 0)?, col(&counts, 1)?);
    if by_principal >= encode::limit(caps.grants)
        || by_client >= encode::limit(caps.client_grants())
    {
        spend(c, d).await?;
        return Ok(CodeTake::AtCapacity);
    }
    // The generation is read in the take's own step, so the take and a
    // `revoke_subject` are ordered (D12).
    let generation: Option<i64> =
        sqlx::query_scalar("SELECT generation FROM subjects WHERE principal_h = $1")
            .bind(&principal_h)
            .fetch_optional(&mut *c)
            .await?;
    let generation = encode::uncount(generation.unwrap_or(0))?;
    let until = rec.expires_at.checked_add(ASSERTION_KEPT_AFTER_EXP);
    let (us, uns) = split_opt(until)?;
    let (fs, fns) = forget_columns(grant_forget(GrantState::Pending, until, None))?;
    let made = sqlx::query(
        "INSERT INTO grants (id_h, id, client_id, client_h, issuer, subject, principal_h, \
         state, until_s, until_ns, ends_s, ends_ns, forget_s, forget_ns, scope, resource, \
         generation) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, 0, $8, $9, NULL, NULL, $10, $11, $12, $13, $14) \
         ON CONFLICT (id_h) DO NOTHING",
    )
    .bind(grant_key(grant.as_str()))
    .bind(grant.as_str().as_bytes())
    .bind(rec.client_id.as_str().as_bytes())
    .bind(&client_h)
    .bind(rec.issuer.as_str().as_bytes())
    .bind(rec.subject.as_str().as_bytes())
    .bind(&principal_h)
    .bind(us)
    .bind(uns)
    .bind(fs)
    .bind(fns)
    .bind(encode::scope_text(&rec.scope))
    .bind(rec.resource.as_bytes())
    .bind(encode::count(generation)?)
    .execute(&mut *c)
    .await?
    .rows_affected();
    if made != 1 {
        // A grant of this id is held: as the memory store, spent.
        spend(c, d).await?;
        return Ok(CodeTake::AtCapacity);
    }
    sqlx::query("UPDATE codes SET redeemed = 1, grant_id = $2 WHERE digest = $1")
        .bind(d)
        .bind(grant.as_str().as_bytes())
        .execute(&mut *c)
        .await?;
    Ok(CodeTake::Fresh {
        code: rec,
        generation,
    })
}

async fn activate_grant(
    c: &mut SqliteConnection,
    grant: &GrantId,
    refresh: Option<RefreshIssue>,
    live_until: SystemTime,
) -> Result<GrantActivation, Fail> {
    let id_h = grant_key(grant.as_str());
    let state: Option<i16> = sqlx::query_scalar("SELECT state FROM grants WHERE id_h = $1")
        .bind(id_h)
        .fetch_optional(&mut *c)
        .await?;
    if state.map(state_of).transpose()? != Some(GrantState::Pending) {
        return Ok(GrantActivation::Revoked);
    }
    if let Some(r) = refresh {
        // A refresh digest the store already holds, for any grant, is
        // refused, so no token is ever two grants'.
        let (es, ens) = split(r.expires_at.min(r.grant_ends_at))?;
        let stored = sqlx::query(
            "INSERT INTO refresh (digest, grant_h, expires_s, expires_ns, used) \
             VALUES ($1, $2, $3, $4, 0) ON CONFLICT (digest) DO NOTHING",
        )
        .bind(r.digest.as_bytes().as_slice())
        .bind(id_h)
        .bind(es)
        .bind(ens)
        .execute(&mut *c)
        .await?
        .rows_affected();
        if stored != 1 {
            return Ok(GrantActivation::Revoked);
        }
    }
    let ends = refresh.map(|r| r.grant_ends_at);
    let (us, uns) = split(live_until)?;
    let (es, ens) = split_opt(ends)?;
    let (fs, fns) = forget_columns(grant_forget(GrantState::Active, Some(live_until), ends))?;
    sqlx::query(
        "UPDATE grants SET state = 1, until_s = $2, until_ns = $3, ends_s = $4, \
         ends_ns = $5, forget_s = $6, forget_ns = $7 WHERE id_h = $1",
    )
    .bind(id_h)
    .bind(us)
    .bind(uns)
    .bind(es)
    .bind(ens)
    .bind(fs)
    .bind(fns)
    .execute(&mut *c)
    .await?;
    Ok(GrantActivation::Activated)
}

async fn revoke_grant(
    c: &mut SqliteConnection,
    grant: &GrantId,
    now: SystemTime,
) -> Result<Option<Revocation>, Fail> {
    forget_dead_entries(c, split(now)?).await?;
    revoke(c, grant, now).await
}

async fn refresh(
    c: &mut SqliteConnection,
    digest: &TokenDigest,
) -> Result<Option<RefreshView>, Fail> {
    let row = sqlx::query(
        "SELECT g.id, g.client_id, g.subject, g.issuer, g.scope, g.resource, g.generation, \
         r.expires_s, r.expires_ns, g.ends_s, g.ends_ns, r.used, g.state \
         FROM refresh r JOIN grants g ON g.id_h = r.grant_h WHERE r.digest = $1",
    )
    .bind(digest.as_bytes().as_slice())
    .fetch_optional(&mut *c)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let Some(ends) = encode::join_opt(col(&row, 9)?, col(&row, 10)?)? else {
        return Ok(None);
    };
    let expires = encode::join(col(&row, 7)?, col(&row, 8)?)?;
    Ok(Some(RefreshView {
        grant: GrantId::new(id_col(&row, 0)?),
        client_id: ClientId::new(id_col(&row, 1)?),
        subject: SubjectId::new(id_col(&row, 2)?),
        issuer: IssuerId::new(id_col(&row, 3)?),
        scope: encode::scope_parse(&col::<String>(&row, 4)?)?,
        resource: id_col(&row, 5)?,
        generation: encode::uncount(col(&row, 6)?)?,
        expires_at: expires.min(ends),
        grant_ends_at: ends,
        used: col(&row, 11)?,
        revoked: state_of(col(&row, 12)?)? == GrantState::Revoked,
    }))
}

async fn rotate_refresh(
    c: &mut SqliteConnection,
    presented: &TokenDigest,
    next: RefreshIssue,
    now: SystemTime,
    live_until: SystemTime,
) -> Result<RefreshRotation, Fail> {
    let row = sqlx::query(
        "SELECT r.expires_s, r.expires_ns, r.used, g.id, g.state, g.until_s, g.until_ns, \
         g.ends_s, g.ends_ns, g.id_h \
         FROM refresh r JOIN grants g ON g.id_h = r.grant_h WHERE r.digest = $1",
    )
    .bind(presented.as_bytes().as_slice())
    .fetch_optional(&mut *c)
    .await?;
    let Some(row) = row else {
        return Ok(RefreshRotation::Unknown);
    };
    let expires = encode::join(col(&row, 0)?, col(&row, 1)?)?;
    let used: bool = col(&row, 2)?;
    let id = GrantId::new(id_col(&row, 3)?);
    let state = state_of(col(&row, 4)?)?;
    let until = encode::join_opt(col(&row, 5)?, col(&row, 6)?)?;
    let ends = encode::join_opt(col(&row, 7)?, col(&row, 8)?)?;
    let id_h: Vec<u8> = col(&row, 9)?;
    // A used token: its grant is revoked in this step, whether or not the
    // token has expired (invariant 20); past the grant's end nothing is
    // left to revoke, and it is `Unknown`, below.
    if used && ends.is_some_and(|e| now < e) {
        forget_dead_entries(c, split(now)?).await?;
        let entry = revoke(c, &id, now).await?;
        return Ok(RefreshRotation::Reused { grant: id, entry });
    }
    let (GrantState::Active, Some(ends)) = (state, ends) else {
        return Ok(RefreshRotation::Unknown);
    };
    if now >= expires.min(ends) {
        return Ok(RefreshRotation::Unknown);
    }
    // Activation's end wins over the one `next` names (D6). A digest the
    // store holds already is refused, so no token is two grants'.
    let (es, ens) = split(next.expires_at.min(ends))?;
    let stored = sqlx::query(
        "INSERT INTO refresh (digest, grant_h, expires_s, expires_ns, used) \
         VALUES ($1, $2, $3, $4, 0) ON CONFLICT (digest) DO NOTHING",
    )
    .bind(next.digest.as_bytes().as_slice())
    .bind(&id_h)
    .bind(es)
    .bind(ens)
    .execute(&mut *c)
    .await?
    .rows_affected();
    if stored != 1 {
        return Ok(RefreshRotation::Unknown);
    }
    sqlx::query("UPDATE refresh SET used = 1 WHERE digest = $1")
        .bind(presented.as_bytes().as_slice())
        .execute(&mut *c)
        .await?;
    let until = until.map_or(live_until, |u| u.max(live_until));
    let (us, uns) = split(until)?;
    let (fs, fns) = forget_columns(grant_forget(GrantState::Active, Some(until), Some(ends)))?;
    sqlx::query(
        "UPDATE grants SET until_s = $2, until_ns = $3, forget_s = $4, forget_ns = $5 \
         WHERE id_h = $1",
    )
    .bind(&id_h)
    .bind(us)
    .bind(uns)
    .bind(fs)
    .bind(fns)
    .execute(&mut *c)
    .await?;
    Ok(RefreshRotation::Rotated(id))
}

/// A subject's generation record: its generation and its `live_until`.
/// A stored generation below zero is an error (`uncount`), never a
/// generation.
async fn subject_record(
    c: &mut SqliteConnection,
    principal_h: &[u8],
) -> Result<Option<(u64, Option<SystemTime>)>, Fail> {
    let row = sqlx::query(
        "SELECT generation, live_until_s, live_until_ns FROM subjects WHERE principal_h = $1",
    )
    .bind(principal_h)
    .fetch_optional(&mut *c)
    .await?;
    match row {
        Some(row) => Ok(Some((
            encode::uncount(col(&row, 0)?)?,
            encode::join_opt(col(&row, 1)?, col(&row, 2)?)?,
        ))),
        None => Ok(None),
    }
}

/// Writes a subject's generation record.
async fn put_subject(
    c: &mut SqliteConnection,
    principal_h: &[u8],
    generation: u64,
    live_until: Option<SystemTime>,
) -> Result<(), Fail> {
    let generation = encode::count(generation)?;
    let (ls, lns) = split_opt(live_until)?;
    sqlx::query(
        "INSERT INTO subjects (principal_h, generation, live_until_s, live_until_ns) \
         VALUES ($1, $2, $3, $4) ON CONFLICT (principal_h) DO UPDATE \
         SET generation = excluded.generation, live_until_s = excluded.live_until_s, \
         live_until_ns = excluded.live_until_ns",
    )
    .bind(principal_h)
    .bind(generation)
    .bind(ls)
    .bind(lns)
    .execute(&mut *c)
    .await?;
    Ok(())
}

async fn issue_service(
    c: &mut SqliteConnection,
    issuer: &IssuerId,
    subject: &SubjectId,
    live_until: SystemTime,
) -> Result<u64, Fail> {
    let principal_h = principal_key(issuer.as_str(), subject.as_str());
    let (generation, held) = subject_record(c, &principal_h).await?.unwrap_or((0, None));
    let raised = held.map_or(live_until, |u| u.max(live_until));
    put_subject(c, &principal_h, generation, Some(raised)).await?;
    Ok(generation)
}

async fn revoke_subject(
    c: &mut SqliteConnection,
    issuer: &IssuerId,
    subject: &SubjectId,
    now: SystemTime,
) -> Result<SubjectRevocation, Fail> {
    let principal_h = principal_key(issuer.as_str(), subject.as_str());
    forget_dead_entries(c, split(now)?).await?;
    let mut entries = revoke_all(c, Owner::Principal, &principal_h, now).await?;
    let (held, live_until) = subject_record(c, &principal_h).await?.unwrap_or((0, None));
    // `held` is at most `i64::MAX`, so the add cannot overflow; one past
    // `i64::MAX` is refused by `count` in `put_subject`.
    let generation = held.saturating_add(1);
    put_subject(c, &principal_h, generation, live_until).await?;
    if let Some(until) = live_until.filter(|until| now < *until) {
        entries.push(Revocation::Subject {
            issuer: issuer.clone(),
            subject: subject.clone(),
            below: generation,
            until,
        });
    }
    write(c, &entries).await?;
    Ok(SubjectRevocation {
        generation,
        entries,
    })
}

async fn revoke_client(
    c: &mut SqliteConnection,
    client: &ClientId,
    now: SystemTime,
) -> Result<Vec<Revocation>, Fail> {
    let client_h = client_key(client.as_str());
    forget_dead_entries(c, split(now)?).await?;
    let entries = revoke_all(c, Owner::Client, &client_h, now).await?;
    write(c, &entries).await?;
    Ok(entries)
}

async fn revoke_token(
    c: &mut SqliteConnection,
    issuer: &IssuerId,
    jti: &str,
    until: SystemTime,
    now: SystemTime,
) -> Result<(), Fail> {
    forget_dead_entries(c, split(now)?).await?;
    write(
        c,
        &[Revocation::Token {
            issuer: issuer.clone(),
            jti: jti.to_string(),
            until,
        }],
    )
    .await
}

async fn revocations_since(
    c: &mut SqliteConnection,
    cursor: Option<RevocationCursor>,
    now: SystemTime,
) -> Result<RevocationPage, Fail> {
    let at = split(now)?;
    let after = cursor.map_or(0, |c| c.0);
    // One transaction: the counter and the entries as of one instant.
    let last: i64 = sqlx::query_scalar("SELECT last FROM revocation_counter WHERE id = 1")
        .fetch_optional(&mut *c)
        .await?
        .ok_or(Fail::Decode(
            "the revocation counter's row, which the open makes",
        ))?;
    let rows = sqlx::query(
        "SELECT kind, issuer, subject, jti, grant_id, below, until_s, until_ns \
         FROM revocations WHERE seq > $1 AND (until_s, until_ns) > ($2, $3) ORDER BY seq",
    )
    .bind(i64::try_from(after).unwrap_or(i64::MAX))
    .bind(at.0)
    .bind(at.1)
    .fetch_all(&mut *c)
    .await?;
    let entries = rows.iter().map(entry_of_row).collect::<Result<_, _>>()?;
    Ok(RevocationPage {
        entries,
        cursor: RevocationCursor(encode::uncount(last)?.max(after)),
    })
}

fn consent_key(
    issuer: &IssuerId,
    subject: &SubjectId,
    client: &ClientId,
    resource: &str,
) -> [u8; 32] {
    key(
        Kind::Consent,
        &[issuer.as_str(), subject.as_str(), client.as_str(), resource],
    )
}

async fn consent(c: &mut SqliteConnection, k: &[u8]) -> Result<Option<Vec<String>>, Fail> {
    let scope: Option<String> = sqlx::query_scalar("SELECT scope FROM consents WHERE key = $1")
        .bind(k)
        .fetch_optional(&mut *c)
        .await?;
    Ok(scope.as_deref().map(encode::scope_parse).transpose()?)
}

async fn put_consent(c: &mut SqliteConnection, k: &[u8], scope: &[String]) -> Result<(), Fail> {
    sqlx::query(
        "INSERT INTO consents (key, scope) VALUES ($1, $2) \
         ON CONFLICT (key) DO UPDATE SET scope = excluded.scope",
    )
    .bind(k)
    .bind(encode::scope_text(scope))
    .execute(&mut *c)
    .await?;
    Ok(())
}

async fn add_consent_scopes(
    c: &mut SqliteConnection,
    k: &[u8],
    scope: &[String],
) -> Result<(), Fail> {
    // The read and the write of the union in one transaction: a revocation
    // or another write of this consent is ordered wholly before or after
    // (#74).
    let mut names = consent(c, k).await?.unwrap_or_default();
    for s in scope {
        if !names.contains(s) {
            names.push(s.clone());
        }
    }
    put_consent(c, k, &names).await
}

async fn revoke_consent(c: &mut SqliteConnection, k: &[u8]) -> Result<(), Fail> {
    sqlx::query("DELETE FROM consents WHERE key = $1")
        .bind(k)
        .execute(&mut *c)
        .await?;
    Ok(())
}

/// Spends a code: it is forgotten, and no grant appears, so a second take
/// finds nothing.
async fn spend(c: &mut SqliteConnection, digest: &[u8]) -> Result<(), Fail> {
    sqlx::query("DELETE FROM codes WHERE digest = $1")
        .bind(digest)
        .execute(&mut *c)
        .await?;
    Ok(())
}

/// What the store holds at `now` that an export holds (ADR-0023 D100), in
/// canonical order, read on the call's transaction: every section by one
/// statement, all in the one `BEGIN IMMEDIATE`, so no write falls between
/// them (D102). A code, tombstone or used assertion is held until its
/// `keep`; a grant until its `forget`, never once revoked; a list entry
/// until its `until`; a subject and a consent for good.
async fn export(c: &mut SqliteConnection, now: SystemTime) -> Result<GrantExport, Fail> {
    let at = split(now)?;
    let mut out = GrantExport::default();
    let rows = sqlx::query(
        "SELECT digest, redeemed, grant_id, client_id, issuer, subject, redirect_uri, \
         code_challenge, scope, resource, expires_s, expires_ns, refresh_token \
         FROM codes WHERE keep_s IS NULL OR (keep_s, keep_ns) > ($1, $2)",
    )
    .bind(at.0)
    .bind(at.1)
    .fetch_all(&mut *c)
    .await?;
    for row in &rows {
        let digest = TokenDigest::from_bytes(encode::digest(col(row, 0)?, "a code's digest")?);
        let expires_at = encode::join(col(row, 10)?, col(row, 11)?)?;
        if col::<bool>(row, 1)? {
            let grant =
                col::<Option<Vec<u8>>>(row, 2)?.ok_or(Fail::Decode("a tombstone's grant"))?;
            out.tombstones.push(CodeTombstone {
                digest,
                grant: GrantId::new(encode::id_text(grant)?),
                expires_at,
            });
        } else {
            out.codes.push(CodeRecord {
                digest,
                client_id: ClientId::new(id_col(row, 3)?),
                issuer: IssuerId::new(id_col(row, 4)?),
                subject: SubjectId::new(id_col(row, 5)?),
                redirect_uri: col(row, 6)?,
                code_challenge: col(row, 7)?,
                scope: encode::scope_parse(&col::<String>(row, 8)?)?,
                resource: id_col(row, 9)?,
                expires_at,
                refresh_token: col(row, 12)?,
            });
        }
    }
    let rows = sqlx::query(
        "SELECT id_h, id, client_id, issuer, subject, state, until_s, until_ns, ends_s, \
         ends_ns, scope, resource, generation FROM grants \
         WHERE state <> 2 AND (forget_s IS NULL OR (forget_s, forget_ns) > ($1, $2))",
    )
    .bind(at.0)
    .bind(at.1)
    .fetch_all(&mut *c)
    .await?;
    let mut by_key = std::collections::HashMap::new();
    for row in &rows {
        by_key.insert(col::<Vec<u8>>(row, 0)?, out.grants.len());
        out.grants.push(GrantRecord {
            id: GrantId::new(id_col(row, 1)?),
            client_id: ClientId::new(id_col(row, 2)?),
            issuer: IssuerId::new(id_col(row, 3)?),
            subject: SubjectId::new(id_col(row, 4)?),
            state: state_of(col(row, 5)?)?,
            live_until: encode::join_opt(col(row, 6)?, col(row, 7)?)?,
            ends_at: encode::join_opt(col(row, 8)?, col(row, 9)?)?,
            scope: encode::scope_parse(&col::<String>(row, 10)?)?,
            resource: id_col(row, 11)?,
            generation: encode::uncount(col(row, 12)?)?,
            refresh: Vec::new(),
        });
    }
    let rows = sqlx::query(
        "SELECT r.grant_h, r.digest, r.expires_s, r.expires_ns, r.used \
         FROM refresh r JOIN grants g ON g.id_h = r.grant_h \
         WHERE g.state <> 2 AND (g.forget_s IS NULL OR (g.forget_s, g.forget_ns) > ($1, $2))",
    )
    .bind(at.0)
    .bind(at.1)
    .fetch_all(&mut *c)
    .await?;
    for row in &rows {
        let i = *by_key
            .get(&col::<Vec<u8>>(row, 0)?)
            .ok_or(Fail::Decode("a refresh token's grant"))?;
        out.grants[i].refresh.push(RefreshRecord {
            digest: TokenDigest::from_bytes(encode::digest(
                col(row, 1)?,
                "a refresh token's digest",
            )?),
            expires_at: encode::join(col(row, 2)?, col(row, 3)?)?,
            used: col(row, 4)?,
        });
    }
    let rows =
        sqlx::query("SELECT principal_h, generation, live_until_s, live_until_ns FROM subjects")
            .fetch_all(&mut *c)
            .await?;
    for row in &rows {
        out.subjects.push(SubjectGeneration {
            digest: SubjectDigest::from_bytes(encode::digest(col(row, 0)?, "a subject's digest")?),
            generation: encode::uncount(col(row, 1)?)?,
            live_until: encode::join_opt(col(row, 2)?, col(row, 3)?)?,
        });
    }
    let rows = sqlx::query(
        "SELECT kind, issuer, subject, jti, grant_id, below, until_s, until_ns \
         FROM revocations WHERE (until_s, until_ns) > ($1, $2) ORDER BY seq",
    )
    .bind(at.0)
    .bind(at.1)
    .fetch_all(&mut *c)
    .await?;
    out.revocations = rows.iter().map(entry_of_row).collect::<Result<_, _>>()?;
    let rows = sqlx::query("SELECT key, scope FROM consents")
        .fetch_all(&mut *c)
        .await?;
    for row in &rows {
        out.consents.push(ConsentRecord {
            digest: ConsentDigest::from_bytes(encode::digest(col(row, 0)?, "a consent's digest")?),
            scope: encode::scope_parse(&col::<String>(row, 1)?)?,
        });
    }
    let rows = sqlx::query(
        "SELECT key, exp_s, exp_ns FROM assertions \
         WHERE keep_s IS NULL OR (keep_s, keep_ns) > ($1, $2)",
    )
    .bind(at.0)
    .bind(at.1)
    .fetch_all(&mut *c)
    .await?;
    for row in &rows {
        out.assertions.push(AssertionRecord {
            digest: AssertionDigest::from_bytes(encode::digest(
                col(row, 0)?,
                "an assertion's digest",
            )?),
            exp: encode::join(col(row, 1)?, col(row, 2)?)?,
        });
    }
    out.sort();
    Ok(out)
}

/// Writes `export` into an empty store, on the call's transaction (ADR-0023
/// D104, step 4): the emptiness check, [`export`] at `now`, first, and
/// then every row by plain inserts, so a key held twice in `export` meets
/// its table's constraint, fails the call, and the transaction is rolled
/// back whole (invariant 53). What the store held and may forget by `now`
/// is deleted first; the issuance rows and the list's counter are left,
/// and the entries numbered after it.
async fn import(
    c: &mut SqliteConnection,
    export_: &GrantExport,
    now: SystemTime,
) -> Result<StoreImport, Fail> {
    if !export(c, now).await?.is_empty() {
        return Ok(StoreImport::NotEmpty);
    }
    for delete in [
        "DELETE FROM refresh",
        "DELETE FROM grants",
        "DELETE FROM codes",
        "DELETE FROM subjects",
        "DELETE FROM revocations",
        "DELETE FROM consents",
        "DELETE FROM assertions",
    ] {
        sqlx::query(delete).execute(&mut *c).await?;
    }
    for s in &export_.subjects {
        let (ls, lns) = split_opt(s.live_until)?;
        sqlx::query(
            "INSERT INTO subjects (principal_h, generation, live_until_s, live_until_ns) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(s.digest.as_bytes().as_slice())
        .bind(encode::count(s.generation)?)
        .bind(ls)
        .bind(lns)
        .execute(&mut *c)
        .await?;
    }
    const CODE: &str = "INSERT INTO codes (digest, redeemed, grant_id, client_id, client_h, \
         issuer, subject, principal_h, redirect_uri, code_challenge, scope, resource, \
         expires_s, expires_ns, keep_s, keep_ns, refresh_token) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)";
    for code in &export_.codes {
        let (es, ens) = split(code.expires_at)?;
        let (ks, kns) = split_opt(code.expires_at.checked_add(ASSERTION_KEPT_AFTER_EXP))?;
        sqlx::query(CODE)
            .bind(code.digest.as_bytes().as_slice())
            .bind(false)
            .bind(None::<&[u8]>)
            .bind(code.client_id.as_str().as_bytes())
            .bind(client_key(code.client_id.as_str()))
            .bind(code.issuer.as_str().as_bytes())
            .bind(code.subject.as_str().as_bytes())
            .bind(principal_key(code.issuer.as_str(), code.subject.as_str()))
            .bind(code.redirect_uri.as_str())
            .bind(code.code_challenge.as_str())
            .bind(encode::scope_text(&code.scope))
            .bind(code.resource.as_bytes())
            .bind(es)
            .bind(ens)
            .bind(ks)
            .bind(kns)
            .bind(code.refresh_token)
            .execute(&mut *c)
            .await?;
    }
    // A tombstone keeps its digest, its grant and its expiry; the code's
    // other columns, which no call reads of a taken code, are empty.
    for t in &export_.tombstones {
        let (es, ens) = split(t.expires_at)?;
        let (ks, kns) = split_opt(t.expires_at.checked_add(ASSERTION_KEPT_AFTER_EXP))?;
        sqlx::query(CODE)
            .bind(t.digest.as_bytes().as_slice())
            .bind(true)
            .bind(Some(t.grant.as_str().as_bytes()))
            .bind(&b""[..])
            .bind(&b""[..])
            .bind(&b""[..])
            .bind(&b""[..])
            .bind(&b""[..])
            .bind("")
            .bind("")
            .bind(encode::scope_text(&[]))
            .bind(&b""[..])
            .bind(es)
            .bind(ens)
            .bind(ks)
            .bind(kns)
            .bind(false)
            .execute(&mut *c)
            .await?;
    }
    for g in &export_.grants {
        let id_h = grant_key(g.id.as_str());
        let (us, uns) = split_opt(g.live_until)?;
        let (es, ens) = split_opt(g.ends_at)?;
        let (fs, fns) = forget_columns(grant_forget(g.state, g.live_until, g.ends_at))?;
        sqlx::query(
            "INSERT INTO grants (id_h, id, client_id, client_h, issuer, subject, principal_h, \
             state, until_s, until_ns, ends_s, ends_ns, forget_s, forget_ns, scope, resource, \
             generation) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)",
        )
        .bind(id_h)
        .bind(g.id.as_str().as_bytes())
        .bind(g.client_id.as_str().as_bytes())
        .bind(client_key(g.client_id.as_str()))
        .bind(g.issuer.as_str().as_bytes())
        .bind(g.subject.as_str().as_bytes())
        .bind(principal_key(g.issuer.as_str(), g.subject.as_str()))
        .bind(state_code(g.state))
        .bind(us)
        .bind(uns)
        .bind(es)
        .bind(ens)
        .bind(fs)
        .bind(fns)
        .bind(encode::scope_text(&g.scope))
        .bind(g.resource.as_bytes())
        .bind(encode::count(g.generation)?)
        .execute(&mut *c)
        .await?;
        for r in &g.refresh {
            let (rs, rns) = split(r.expires_at)?;
            sqlx::query(
                "INSERT INTO refresh (digest, grant_h, expires_s, expires_ns, used) \
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(r.digest.as_bytes().as_slice())
            .bind(id_h)
            .bind(rs)
            .bind(rns)
            .bind(r.used)
            .execute(&mut *c)
            .await?;
        }
    }
    insert_entries(c, &export_.revocations).await?;
    for consent in &export_.consents {
        sqlx::query("INSERT INTO consents (key, scope) VALUES ($1, $2)")
            .bind(consent.digest.as_bytes().as_slice())
            .bind(encode::scope_text(&consent.scope))
            .execute(&mut *c)
            .await?;
    }
    for a in &export_.assertions {
        let (xs, xns) = split(a.exp)?;
        let (ks, kns) = split_opt(a.exp.checked_add(ASSERTION_KEPT_AFTER_EXP))?;
        sqlx::query(
            "INSERT INTO assertions (key, exp_s, exp_ns, keep_s, keep_ns) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(a.digest.as_bytes().as_slice())
        .bind(xs)
        .bind(xns)
        .bind(ks)
        .bind(kns)
        .execute(&mut *c)
        .await?;
    }
    Ok(StoreImport::Imported)
}

/// Writes `entries` to the list, in order, numbered from the counter as
/// [`write`] numbers them, but replacing nothing: an import's list goes
/// into an empty one, and a token's or subject's entry given twice meets
/// the one-per-key index and fails the call.
async fn insert_entries(c: &mut SqliteConnection, entries: &[Revocation]) -> Result<(), Fail> {
    let last = reserve(c, entries.len()).await?;
    for (i, entry) in entries.iter().enumerate() {
        insert_entry(c, last + 1 + i as i64, &entry_columns(entry)?).await?;
    }
    Ok(())
}

impl GrantStore for SqliteGrantStore {
    fn use_assertion<'a>(
        &'a self,
        client: &'a ClientId,
        jti: &'a str,
        exp: SystemTime,
        now: SystemTime,
    ) -> BoxFut<'a, Result<AssertionUse, GrantStoreError>> {
        let db = &self.db;
        Box::pin(async move {
            call!(db, "use_assertion", |c| use_assertion(
                c, client, jti, exp, now
            ))
        })
    }

    fn charge_issuance<'a>(
        &'a self,
        share: &'a IssuanceShare,
        limit: &'a IssuanceLimit,
        instance: &'a InstanceId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<IssuanceCharge, GrantStoreError>> {
        let db = &self.db;
        Box::pin(async move {
            call!(db, "charge_issuance", |c| charge_issuance(
                c, share, limit, instance, now
            ))
        })
    }

    fn put_code(
        &self,
        code: CodeRecord,
        now: SystemTime,
    ) -> BoxFut<'_, Result<CodePut, GrantStoreError>> {
        let db = &self.db;
        Box::pin(async move {
            let code = &code;
            let caps = self.caps;
            call!(db, "put_code", |c| put_code(c, caps, code, now))
        })
    }

    fn take_code<'a>(
        &'a self,
        digest: &'a TokenDigest,
        grant: &'a GrantId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<CodeTake, GrantStoreError>> {
        let db = &self.db;
        Box::pin(async move {
            let caps = self.caps;
            call!(db, "take_code", |c| take_code(c, caps, digest, grant, now))
        })
    }

    fn activate_grant<'a>(
        &'a self,
        grant: &'a GrantId,
        refresh: Option<RefreshIssue>,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<GrantActivation, GrantStoreError>> {
        let db = &self.db;
        Box::pin(async move {
            call!(db, "activate_grant", |c| activate_grant(
                c, grant, refresh, live_until
            ))
        })
    }

    fn revoke_grant<'a>(
        &'a self,
        grant: &'a GrantId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<Option<Revocation>, GrantStoreError>> {
        let db = &self.db;
        Box::pin(async move { call!(db, "revoke_grant", |c| revoke_grant(c, grant, now)) })
    }

    fn refresh<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFut<'a, Result<Option<RefreshView>, GrantStoreError>> {
        let db = &self.db;
        Box::pin(async move { call!(db, "refresh", |c| refresh(c, digest)) })
    }

    fn rotate_refresh<'a>(
        &'a self,
        presented: &'a TokenDigest,
        next: RefreshIssue,
        now: SystemTime,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<RefreshRotation, GrantStoreError>> {
        let db = &self.db;
        Box::pin(async move {
            call!(db, "rotate_refresh", |c| rotate_refresh(
                c, presented, next, now, live_until
            ))
        })
    }

    fn issue_service<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<u64, GrantStoreError>> {
        let db = &self.db;
        Box::pin(async move {
            call!(db, "issue_service", |c| issue_service(
                c, issuer, subject, live_until
            ))
        })
    }

    fn revoke_subject<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<SubjectRevocation, GrantStoreError>> {
        let db = &self.db;
        Box::pin(async move {
            call!(db, "revoke_subject", |c| revoke_subject(
                c, issuer, subject, now
            ))
        })
    }

    fn revoke_client<'a>(
        &'a self,
        client: &'a ClientId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<Vec<Revocation>, GrantStoreError>> {
        let db = &self.db;
        Box::pin(async move { call!(db, "revoke_client", |c| revoke_client(c, client, now)) })
    }

    fn revoke_token<'a>(
        &'a self,
        issuer: &'a IssuerId,
        jti: &'a str,
        until: SystemTime,
        now: SystemTime,
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        let db = &self.db;
        Box::pin(async move {
            call!(db, "revoke_token", |c| revoke_token(
                c, issuer, jti, until, now
            ))
        })
    }

    fn revocations_since<'a>(
        &'a self,
        cursor: Option<RevocationCursor>,
        now: SystemTime,
    ) -> BoxFut<'a, Result<RevocationPage, GrantStoreError>> {
        let db = &self.db;
        Box::pin(async move {
            call!(db, "revocations_since", |c| revocations_since(
                c, cursor, now
            ))
        })
    }

    fn consent<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
    ) -> BoxFut<'a, Result<Option<Vec<String>>, GrantStoreError>> {
        let db = &self.db;
        Box::pin(async move {
            let k = &consent_key(issuer, subject, client, resource);
            call!(db, "consent", |c| consent(c, k))
        })
    }

    fn put_consent<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
        scope: &'a [String],
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        let db = &self.db;
        Box::pin(async move {
            let k = &consent_key(issuer, subject, client, resource);
            call!(db, "put_consent", |c| put_consent(c, k, scope))
        })
    }

    fn add_consent_scopes<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
        scope: &'a [String],
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        let db = &self.db;
        Box::pin(async move {
            let k = &consent_key(issuer, subject, client, resource);
            call!(db, "add_consent_scopes", |c| add_consent_scopes(
                c, k, scope
            ))
        })
    }

    fn revoke_consent<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        let db = &self.db;
        Box::pin(async move {
            let k = &consent_key(issuer, subject, client, resource);
            call!(db, "revoke_consent", |c| revoke_consent(c, k))
        })
    }

    fn export(&self, now: SystemTime) -> BoxFut<'_, Result<GrantExport, GrantStoreError>> {
        let db = &self.db;
        Box::pin(async move { call!(db, transact_whole, "export", |c| export(c, now)) })
    }

    fn import(
        &self,
        export: GrantExport,
        now: SystemTime,
    ) -> BoxFut<'_, Result<StoreImport, GrantStoreError>> {
        let db = &self.db;
        Box::pin(async move {
            let export = &export;
            call!(db, transact_whole, "import", |c| import(c, export, now))
        })
    }

    fn holds_workspaces(&self) -> BoxFut<'_, Result<bool, GrantStoreError>> {
        Box::pin(async move { self.db.holds_workspaces().await.map_err(grant_error) })
    }
}
