//! [`PostgresGrantStore`]: every [`GrantStore`] operation as one
//! transaction (ADR-0012; #25 increment 6).
//!
//! Each step mirrors [`crate::MemoryGrantStore`]'s, and forgets what the
//! memory store forgets at the same calls (D47), so the two answer alike
//! (invariant 55). What makes each step one step is named at it: an
//! advisory lock on the client and then the principal for the caps and
//! the revocations, a row lock for a grant, a refresh token, a consent or
//! the issuance row, and the revocation counter's row, taken last, for
//! every write to the list.

use std::time::SystemTime;

use sqlx::postgres::PgRow;
use sqlx::PgConnection;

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

use super::{col, Db, Fail, Mode, PostgresError};

/// A [`GrantStore`] on Postgres (#25 increment 6), made by
/// [`super::PostgresConfig::grant_store`]. Every instance of the host
/// connects one onto the same schema; each holds a pool of its own.
///
/// Its admission caps are set as [`crate::MemoryGrantStore`]'s are, with
/// the same defaults, and every instance sharing the schema sets the same
/// ones: a cap is counted in the database, across every instance, but
/// enforced by the instance that writes.
///
/// [`GrantStore::export`] is one `REPEATABLE READ` read-only transaction,
/// one snapshot of every table it reads (ADR-0023 D102), and blocks no
/// writer. [`GrantStore::import`] is one transaction that first locks the
/// tables it writes against other writers (`EXCLUSIVE`), so its emptiness
/// check and its inserts are one step (D104, step 4). Both are bounded by
/// [`super::PostgresConfig::with_export_timeout`]
/// ([`super::DEFAULT_POSTGRES_EXPORT_TIMEOUT`], ten minutes) in place of
/// the statement and call timeouts; the lock timeout still bounds the
/// import's wait for its locks.
#[derive(Debug)]
pub struct PostgresGrantStore {
    db: Db,
    caps: Caps,
}

#[derive(Debug, Clone, Copy)]
struct Caps {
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

impl PostgresGrantStore {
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

fn grant_error(e: PostgresError) -> GrantStoreError {
    GrantStoreError::Backend(Box::new(e))
}

/// Runs `$body`, a future made from `$c`, the call's connection, in one
/// transaction of the store's [`Db`], `$db`, for the operation `$op`:
/// through `$how`, [`Db::transact`] unless named ([`Db::transact_whole`]
/// for an export or import).
macro_rules! call {
    ($db:ident, $how:ident, $op:literal, $mode:expr, |$c:ident| $body:expr) => {{
        let $db: &Db = $db;
        $db.$how($op, $mode, move |mut tx| async move {
            let answered = {
                let $c: &mut PgConnection = &mut tx;
                $body.await
            };
            (tx, answered)
        })
        .await
        .map_err(grant_error)
    }};
    ($db:ident, $op:literal, $mode:expr, |$c:ident| $body:expr) => {
        call!($db, transact, $op, $mode, |$c| $body)
    };
}

/// Postgres's least `bigint`: the `forget` of a revoked grant, at or
/// before every instant.
const AT_ONCE: (i64, i32) = (i64::MIN, 0);

fn forget_columns(forget: Forget) -> Result<(Option<i64>, Option<i32>), Fail> {
    match forget {
        Forget::Now => Ok((Some(AT_ONCE.0), Some(AT_ONCE.1))),
        Forget::At(at) => Ok(split(at).map(|(s, n)| (Some(s), Some(n)))?),
        Forget::Never => Ok((None, None)),
    }
}

/// A grant's `state` column (`schema.rs`): the one place its numbers are
/// written. Every query binds a state from here; [`state_of`] reads one
/// back by the same match.
fn state_code(state: GrantState) -> i16 {
    match state {
        GrantState::Pending => 0,
        GrantState::Active => 1,
        GrantState::Revoked => 2,
    }
}

fn state_of(n: i16) -> Result<GrantState, Fail> {
    [GrantState::Pending, GrantState::Active, GrantState::Revoked]
        .into_iter()
        .find(|state| state_code(*state) == n)
        .ok_or(Fail::Decode("a grant's state"))
}

/// Takes the advisory lock on `key` of `kind` until the transaction ends.
async fn lock(c: &mut PgConnection, db: &Db, kind: Kind, key: &[u8]) -> Result<(), Fail> {
    let mut what = vec![kind as u8];
    what.extend_from_slice(key);
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(db.schema.lock(&what))
        .execute(&mut *c)
        .await?;
    Ok(())
}

/// The id column `i` of `row`, kept as its UTF-8 bytes.
fn id_col(row: &PgRow, i: usize) -> Result<String, Fail> {
    Ok(encode::id_text(col::<Vec<u8>>(row, i)?)?)
}

/// The instant in columns `i` (seconds) and `i + 1` (nanoseconds) of
/// `row`, as [`split`] wrote it: one index per instant, so its two halves
/// are never paired by hand.
fn instant_col(row: &PgRow, i: usize) -> Result<SystemTime, Fail> {
    Ok(encode::join(col(row, i)?, col(row, i + 1)?)?)
}

/// The instant [`split_opt`] wrote in columns `i` and `i + 1`, or never.
fn instant_opt_col(row: &PgRow, i: usize) -> Result<Option<SystemTime>, Fail> {
    Ok(encode::join_opt(col(row, i)?, col(row, i + 1)?)?)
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
/// at `now`, as the memory store's `forget_dead` does. A row another call
/// holds is left for a later call: an answer never depends on it, since a
/// code past that bound reads as absent.
async fn forget_dead_codes(c: &mut PgConnection, db: &Db, now: (i64, i32)) -> Result<(), Fail> {
    sqlx::query(db.sql(
        "DELETE FROM $S.codes WHERE digest IN (SELECT digest FROM $S.codes \
         WHERE (keep_s, keep_ns) <= ($1, $2) FOR UPDATE SKIP LOCKED)",
    ))
    .bind(now.0)
    .bind(now.1)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Forgets every grant a store may forget at `now` (D47), with its
/// refresh tokens, as the memory store's `forget_dead_grants` does at each
/// take. A row another call holds is left for a later call, as in
/// [`forget_dead_codes`]: waiting on it here, before the take's own locks,
/// would order this call against a `revoke_subject` that holds the
/// principal's lock and waits on ours (janiform#106). A take's new grant
/// has a fresh id, so a dead row left behind never meets its insert.
async fn forget_dead_grants(c: &mut PgConnection, db: &Db, now: (i64, i32)) -> Result<(), Fail> {
    sqlx::query(db.sql(
        "DELETE FROM $S.grants WHERE id_h IN (SELECT id_h FROM $S.grants \
         WHERE (forget_s, forget_ns) <= ($1, $2) FOR UPDATE SKIP LOCKED)",
    ))
    .bind(now.0)
    .bind(now.1)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Forgets the list's entries no longer live at `now`. A row another call
/// holds is left for a later call: every read of the list skips an entry
/// past its `until`.
async fn forget_dead_entries(c: &mut PgConnection, db: &Db, now: (i64, i32)) -> Result<(), Fail> {
    sqlx::query(db.sql(
        "DELETE FROM $S.revocations WHERE seq IN (SELECT seq FROM $S.revocations \
         WHERE (until_s, until_ns) <= ($1, $2) FOR UPDATE SKIP LOCKED)",
    ))
    .bind(now.0)
    .bind(now.1)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// A list entry's columns, as [`write`] and [`import`] keep it.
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

/// Writes `entries` to the list, in order, under the counter's lock: their
/// numbers come from the counter row, whose lock is held until this
/// transaction commits, so a later number never commits before an earlier
/// one (invariant 51). A subject's entry replaces any older one of that
/// subject, a token's any older one of that token (D12a).
async fn write(c: &mut PgConnection, db: &Db, entries: &[Revocation]) -> Result<(), Fail> {
    let last = reserve(c, db, entries.len()).await?;
    for (i, entry) in entries.iter().enumerate() {
        let row = entry_columns(entry)?;
        if row.kind != 1 {
            sqlx::query(db.sql("DELETE FROM $S.revocations WHERE kind = $1 AND key = $2"))
                .bind(row.kind)
                .bind(row.key)
                .execute(&mut *c)
                .await?;
        }
        insert_entry(c, db, last + 1 + i as i64, &row).await?;
    }
    Ok(())
}

/// Moves the list's counter `n` past where it was, under its row lock,
/// held until the transaction ends, and answers where it was: the `n`
/// entries written next are numbered after it. Nothing moves for none.
async fn reserve(c: &mut PgConnection, db: &Db, n: usize) -> Result<i64, Fail> {
    if n == 0 {
        return Ok(0);
    }
    let n = encode::count(n as u64)?;
    let last: i64 = sqlx::query_scalar(
        db.sql("UPDATE $S.revocation_counter SET last = last + $1 WHERE id = 1 RETURNING last"),
    )
    .bind(n)
    .fetch_optional(&mut *c)
    .await?
    .ok_or(Fail::Decode(
        "the revocation counter's row, which schema version 1 makes",
    ))?;
    Ok(last - n)
}

async fn insert_entry(
    c: &mut PgConnection,
    db: &Db,
    seq: i64,
    row: &EntryColumns<'_>,
) -> Result<(), Fail> {
    sqlx::query(db.sql(
        "INSERT INTO $S.revocations \
         (seq, kind, key, issuer, subject, jti, grant_id, below, until_s, until_ns) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    ))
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
fn entry_of_row(row: &PgRow) -> Result<Revocation, Fail> {
    let kind: i16 = col(row, 0)?;
    let until = instant_col(row, 6)?;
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
    c: &mut PgConnection,
    db: &Db,
    grant: &GrantId,
    now: (i64, i32),
) -> Result<Option<Revocation>, Fail> {
    let row = sqlx::query(db.sql(
        "SELECT kind, issuer, subject, jti, grant_id, below, until_s, until_ns \
         FROM $S.revocations WHERE kind = 1 AND key = $1 AND grant_id = $2 \
         AND (until_s, until_ns) > ($3, $4) ORDER BY seq DESC LIMIT 1",
    ))
    .bind(grant_key(grant.as_str()))
    .bind(grant.as_str().as_bytes())
    .bind(now.0)
    .bind(now.1)
    .fetch_optional(&mut *c)
    .await?;
    row.as_ref().map(entry_of_row).transpose()
}

/// Revokes `grant` at `now` under its row lock, writing its entry while
/// its `live_until` is ahead; a grant revoked before, or forgotten,
/// answers the live entry the list holds for it, as the memory store's
/// `revoke` does.
async fn revoke(
    c: &mut PgConnection,
    db: &Db,
    grant: &GrantId,
    now: SystemTime,
) -> Result<Option<Revocation>, Fail> {
    let at = split(now)?;
    let id_h = grant_key(grant.as_str());
    let row = sqlx::query(
        db.sql("SELECT state, until_s, until_ns FROM $S.grants WHERE id_h = $1 FOR UPDATE"),
    )
    .bind(id_h)
    .fetch_optional(&mut *c)
    .await?;
    let held = match row {
        Some(row) => Some((state_of(col(&row, 0)?)?, instant_opt_col(&row, 1)?)),
        None => None,
    };
    match held {
        Some((state, until)) if state != GrantState::Revoked => {
            let entry = grant_entry(state, until, grant, now);
            sqlx::query(db.sql(
                "UPDATE $S.grants SET state = $4, forget_s = $2, forget_ns = $3 WHERE id_h = $1",
            ))
            .bind(id_h)
            .bind(AT_ONCE.0)
            .bind(AT_ONCE.1)
            .bind(state_code(GrantState::Revoked))
            .execute(&mut *c)
            .await?;
            if let Some(entry) = &entry {
                write(c, db, std::slice::from_ref(entry)).await?;
            }
            Ok(entry)
        }
        _ => entry_of(c, db, grant, at).await,
    }
}

/// Which column names a grant's or a code's owner.
#[derive(Clone, Copy)]
enum Owner {
    Principal,
    Client,
}

impl Owner {
    fn column(self) -> &'static str {
        match self {
            Owner::Principal => "principal_h",
            Owner::Client => "client_h",
        }
    }
}

/// Revokes every unrevoked grant whose owner, of `by`, is `key`, under
/// their row locks, taken in one order, and forgets that principal's or
/// client's codes not yet taken. Answers the entries to write.
async fn revoke_all(
    c: &mut PgConnection,
    db: &Db,
    by: Owner,
    key: &[u8],
    now: SystemTime,
) -> Result<Vec<Revocation>, Fail> {
    let column = by.column();
    let rows = sqlx::query(db.sql(&format!(
        "SELECT id, state, until_s, until_ns FROM $S.grants \
         WHERE {column} = $1 AND state <> $2 ORDER BY id_h FOR UPDATE"
    )))
    .bind(key)
    .bind(state_code(GrantState::Revoked))
    .fetch_all(&mut *c)
    .await?;
    let mut entries = Vec::new();
    for row in &rows {
        let id = GrantId::new(id_col(row, 0)?);
        let state = state_of(col(row, 1)?)?;
        let until = instant_opt_col(row, 2)?;
        entries.extend(grant_entry(state, until, &id, now));
    }
    sqlx::query(db.sql(&format!(
        "UPDATE $S.grants SET state = $4, forget_s = $2, forget_ns = $3 \
         WHERE {column} = $1 AND state <> $4"
    )))
    .bind(key)
    .bind(AT_ONCE.0)
    .bind(AT_ONCE.1)
    .bind(state_code(GrantState::Revoked))
    .execute(&mut *c)
    .await?;
    // A code issued before this step is never redeemed after it
    // (invariants 45, 49); tombstones stay, so a replay still names its
    // grant.
    sqlx::query(db.sql(&format!(
        "DELETE FROM $S.codes WHERE {column} = $1 AND NOT redeemed"
    )))
    .bind(key)
    .execute(&mut *c)
    .await?;
    Ok(entries)
}

async fn use_assertion(
    c: &mut PgConnection,
    db: &Db,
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
    sqlx::query(db.sql("DELETE FROM $S.assertions WHERE (keep_s, keep_ns) <= ($1, $2)"))
        .bind(at.0)
        .bind(at.1)
        .execute(&mut *c)
        .await?;
    // One statement: a use whose `exp` is not after `now` is replaced, and
    // a live one is a replay. Read Committed checks the `WHERE` again on
    // the row a concurrent insert committed.
    let fresh = sqlx::query(db.sql(
        "INSERT INTO $S.assertions AS a (key, exp_s, exp_ns, keep_s, keep_ns) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (key) DO UPDATE SET exp_s = EXCLUDED.exp_s, exp_ns = EXCLUDED.exp_ns, \
         keep_s = EXCLUDED.keep_s, keep_ns = EXCLUDED.keep_ns \
         WHERE (a.exp_s, a.exp_ns) <= ($6, $7) RETURNING 1",
    ))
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
    c: &mut PgConnection,
    db: &Db,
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
    // The one row every charge locks: charges are serialized here.
    let row = sqlx::query(db.sql(
        "SELECT clock_s, clock_ns, deployment_s, deployment_ns FROM $S.issuance \
         WHERE id = 1 FOR UPDATE",
    ))
    .fetch_optional(&mut *c)
    .await?
    .ok_or(Fail::Decode(
        "the issuance row, which schema version 1 makes",
    ))?;
    let clock = instant_opt_col(&row, 0)?;
    let deployment = instant_opt_col(&row, 2)?;
    let held_share =
        sqlx::query(db.sql("SELECT full_s, full_ns FROM $S.issuance_shares WHERE key = $1"))
            .bind(share_key)
            .fetch_optional(&mut *c)
            .await?;
    let held_share = match held_share {
        Some(row) => Some(instant_col(&row, 0)?),
        None => None,
    };
    let held_instance = sqlx::query(db.sql(
        "SELECT since_s, since_ns, gave_way_s, gave_way_ns FROM $S.issuance_instances \
         WHERE key = $1",
    ))
    .bind(instance_key)
    .fetch_optional(&mut *c)
    .await?;
    let (since, gave_way) = match held_instance {
        Some(row) => (instant_opt_col(&row, 0)?, instant_opt_col(&row, 2)?),
        None => (None, None),
    };
    let mut held = Charge {
        clock,
        since,
        gave_way,
        deployment,
        share: held_share,
    };
    // The step the memory store runs (D35), on what this transaction read.
    let step = charge_step(&mut held, limit, now);
    if step.began || step.gave_way {
        let (ss, sns) = split_opt(held.since)?;
        let (gs, gns) = split_opt(held.gave_way)?;
        sqlx::query(db.sql(
            "INSERT INTO $S.issuance_instances (key, since_s, since_ns, gave_way_s, gave_way_ns) \
             VALUES ($1, $2, $3, $4, $5) ON CONFLICT (key) DO UPDATE SET \
             since_s = EXCLUDED.since_s, since_ns = EXCLUDED.since_ns, \
             gave_way_s = EXCLUDED.gave_way_s, gave_way_ns = EXCLUDED.gave_way_ns",
        ))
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
        sqlx::query(db.sql(
            "UPDATE $S.issuance_instances SET gave_way_n = \
             (SELECT coalesce(pg_catalog.max(gave_way_n), 0) + 1 FROM $S.issuance_instances) WHERE key = $1",
        ))
        .bind(instance_key)
        .execute(&mut *c)
        .await?;
        // At most [`MAX_DISPUTES`] give-ways are kept, as the memory store
        // keeps them: past that, the one given way to longest ago loses its
        // give-way, and with it its cooldown; the trusted step below
        // forgets its row once it holds nothing (janiform#106). One with no
        // number was given way to by a janiform below schema version 7,
        // most often before the migration, and goes first.
        sqlx::query(db.sql(
            "UPDATE $S.issuance_instances \
             SET gave_way_s = NULL, gave_way_ns = NULL, gave_way_n = NULL \
             WHERE key = (SELECT key FROM $S.issuance_instances \
             WHERE gave_way_s IS NOT NULL AND key <> $1 \
             ORDER BY gave_way_n NULLS FIRST, gave_way_s, gave_way_ns, key LIMIT 1) \
             AND (SELECT pg_catalog.count(*) FROM $S.issuance_instances WHERE gave_way_s IS NOT NULL) > $2",
        ))
        .bind(instance_key)
        .bind(i64::try_from(MAX_DISPUTES).unwrap_or(i64::MAX))
        .execute(&mut *c)
        .await?;
        // Every share's bucket at most empty at `now`; a bound past what a
        // `SystemTime` holds lowers nothing.
        if let Some(most) = now.checked_add(window(&limit.client)) {
            let (ms, mns) = split(most)?;
            sqlx::query(db.sql(
                "UPDATE $S.issuance_shares SET full_s = $1, full_ns = $2 \
                 WHERE (full_s, full_ns) > ($1, $2)",
            ))
            .bind(ms)
            .bind(mns)
            .execute(&mut *c)
            .await?;
        }
    }
    if step.trusted {
        sqlx::query(db.sql(
            "UPDATE $S.issuance_instances SET since_s = NULL, since_ns = NULL \
             WHERE since_s IS NOT NULL",
        ))
        .execute(&mut *c)
        .await?;
        sqlx::query(
            db.sql(
                "DELETE FROM $S.issuance_instances WHERE since_s IS NULL AND gave_way_s IS NULL",
            ),
        )
        .execute(&mut *c)
        .await?;
        if let Some(clock) = step.forget_full_at {
            let (cs, cns) = split(clock)?;
            sqlx::query(
                db.sql("DELETE FROM $S.issuance_shares WHERE (full_s, full_ns) <= ($1, $2)"),
            )
            .bind(cs)
            .bind(cns)
            .execute(&mut *c)
            .await?;
        }
        let (cs, cns) = split_opt(held.clock)?;
        let (ds, dns) = split_opt(held.deployment)?;
        sqlx::query(db.sql(
            "UPDATE $S.issuance SET clock_s = $1, clock_ns = $2, \
             deployment_s = $3, deployment_ns = $4 WHERE id = 1",
        ))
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
        sqlx::query(db.sql(
            "INSERT INTO $S.issuance_shares (key, full_s, full_ns) VALUES ($1, $2, $3) \
             ON CONFLICT (key) DO UPDATE SET full_s = EXCLUDED.full_s, full_ns = EXCLUDED.full_ns",
        ))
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
     (SELECT pg_catalog.count(*) FROM (SELECT 1 FROM $S.codes WHERE principal_h = $1 AND client_h = $2 \
      AND NOT redeemed AND (expires_s, expires_ns) > ($3, $4) LIMIT $5) a), \
     (SELECT pg_catalog.count(*) FROM (SELECT 1 FROM $S.codes WHERE principal_h = $1 \
      AND NOT redeemed AND (expires_s, expires_ns) > ($3, $4) LIMIT $6) b), \
     (SELECT pg_catalog.count(*) FROM (SELECT 1 FROM $S.codes WHERE client_h = $2 \
      AND NOT redeemed AND (expires_s, expires_ns) > ($3, $4) LIMIT $7) c)";

/// The live grants at `now` (D38, D47), of the principal and of the
/// client, each count stopped at its cap.
const LIVE_GRANTS: &str = "SELECT \
     (SELECT pg_catalog.count(*) FROM (SELECT 1 FROM $S.grants WHERE principal_h = $1 AND state <> $7 \
      AND (until_s IS NULL OR (until_s, until_ns) > ($3, $4)) LIMIT $5) a), \
     (SELECT pg_catalog.count(*) FROM (SELECT 1 FROM $S.grants WHERE client_h = $2 AND state <> $7 \
      AND (until_s IS NULL OR (until_s, until_ns) > ($3, $4)) LIMIT $6) b)";

async fn put_code(
    c: &mut PgConnection,
    db: &Db,
    caps: Caps,
    code: &CodeRecord,
    now: SystemTime,
) -> Result<CodePut, Fail> {
    let at = split(now)?;
    let client_h = client_key(code.client_id.as_str());
    let principal_h = principal_key(code.issuer.as_str(), code.subject.as_str());
    // The client's lock, then the principal's: no two puts of either count
    // at once, from any instance (invariants 30, 43).
    lock(c, db, Kind::Client, &client_h).await?;
    lock(c, db, Kind::Principal, &principal_h).await?;
    forget_dead_codes(c, db, at).await?;
    // A dead code of this digest is forgotten whoever holds it, so the
    // digest is free again, as in the memory store.
    sqlx::query(db.sql("DELETE FROM $S.codes WHERE digest = $1 AND (keep_s, keep_ns) <= ($2, $3)"))
        .bind(code.digest.as_bytes().as_slice())
        .bind(at.0)
        .bind(at.1)
        .execute(&mut *c)
        .await?;
    let row = sqlx::query(db.sql(LIVE_CODES))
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
    let stored = sqlx::query(db.sql(
        "INSERT INTO $S.codes (digest, redeemed, grant_id, client_id, client_h, issuer, \
         subject, principal_h, redirect_uri, code_challenge, scope, resource, expires_s, \
         expires_ns, keep_s, keep_ns, refresh_token) \
         VALUES ($1, false, NULL, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) \
         ON CONFLICT (digest) DO NOTHING",
    ))
    .bind(code.digest.as_bytes().as_slice())
    .bind(code.client_id.as_str().as_bytes())
    .bind(client_h)
    .bind(code.issuer.as_str().as_bytes())
    .bind(code.subject.as_str().as_bytes())
    .bind(principal_h)
    .bind(&code.redirect_uri)
    .bind(&code.code_challenge)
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
    c: &mut PgConnection,
    db: &Db,
    caps: Caps,
    digest: &TokenDigest,
    grant: &GrantId,
    now: SystemTime,
) -> Result<CodeTake, Fail> {
    let at = split(now)?;
    forget_dead_codes(c, db, at).await?;
    forget_dead_grants(c, db, at).await?;
    let d = digest.as_bytes().as_slice();
    let live = "(keep_s IS NULL OR (keep_s, keep_ns) > ($2, $3))";
    let owner = sqlx::query(db.sql(&format!(
        "SELECT client_h, principal_h FROM $S.codes WHERE digest = $1 AND {live}"
    )))
    .bind(d)
    .bind(at.0)
    .bind(at.1)
    .fetch_optional(&mut *c)
    .await?;
    let Some(owner) = owner else {
        return Ok(CodeTake::Unknown);
    };
    // The client's lock, then the principal's: the take is ordered against
    // every put, take and revocation of either (invariants 30, 45, 49).
    lock(c, db, Kind::Client, &col::<Vec<u8>>(&owner, 0)?).await?;
    lock(c, db, Kind::Principal, &col::<Vec<u8>>(&owner, 1)?).await?;
    let row = sqlx::query(db.sql(&format!(
        "SELECT redeemed, grant_id, client_id, issuer, subject, redirect_uri, code_challenge, \
         scope, resource, expires_s, expires_ns, refresh_token, client_h, principal_h \
         FROM $S.codes WHERE digest = $1 AND {live} FOR UPDATE"
    )))
    .bind(d)
    .bind(at.0)
    .bind(at.1)
    .fetch_optional(&mut *c)
    .await?;
    // Forgotten by a revocation that held the locks first.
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
        expires_at: instant_col(&row, 9)?,
        refresh_token: col(&row, 11)?,
    };
    let client_h: Vec<u8> = col(&row, 12)?;
    let principal_h: Vec<u8> = col(&row, 13)?;
    let counts = sqlx::query(db.sql(LIVE_GRANTS))
        .bind(&principal_h)
        .bind(&client_h)
        .bind(at.0)
        .bind(at.1)
        .bind(encode::limit(caps.grants))
        .bind(encode::limit(caps.client_grants()))
        .bind(state_code(GrantState::Revoked))
        .fetch_one(&mut *c)
        .await?;
    let (by_principal, by_client): (i64, i64) = (col(&counts, 0)?, col(&counts, 1)?);
    if by_principal >= encode::limit(caps.grants)
        || by_client >= encode::limit(caps.client_grants())
    {
        spend(c, db, d).await?;
        return Ok(CodeTake::AtCapacity);
    }
    // The generation is read in the take's own step, under the principal's
    // lock, so the take and a `revoke_subject` are ordered (D12).
    let generation: Option<i64> =
        sqlx::query_scalar(db.sql("SELECT generation FROM $S.subjects WHERE principal_h = $1"))
            .bind(&principal_h)
            .fetch_optional(&mut *c)
            .await?;
    let generation = encode::uncount(generation.unwrap_or(0))?;
    let until = rec.expires_at.checked_add(ASSERTION_KEPT_AFTER_EXP);
    let (us, uns) = split_opt(until)?;
    let (fs, fns) = forget_columns(grant_forget(GrantState::Pending, until, None))?;
    let made = sqlx::query(db.sql(
        "INSERT INTO $S.grants (id_h, id, client_id, client_h, issuer, subject, principal_h, \
         state, until_s, until_ns, ends_s, ends_ns, forget_s, forget_ns, scope, resource, \
         generation) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $15, $8, $9, NULL, NULL, $10, $11, $12, $13, $14) \
         ON CONFLICT (id_h) DO NOTHING",
    ))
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
    .bind(state_code(GrantState::Pending))
    .execute(&mut *c)
    .await?
    .rows_affected();
    if made != 1 {
        // A grant of this id is held: as the memory store, spent.
        spend(c, db, d).await?;
        return Ok(CodeTake::AtCapacity);
    }
    sqlx::query(db.sql("UPDATE $S.codes SET redeemed = true, grant_id = $2 WHERE digest = $1"))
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
    c: &mut PgConnection,
    db: &Db,
    grant: &GrantId,
    refresh: Option<RefreshIssue>,
    live_until: SystemTime,
) -> Result<GrantActivation, Fail> {
    let id_h = grant_key(grant.as_str());
    let state: Option<i16> =
        sqlx::query_scalar(db.sql("SELECT state FROM $S.grants WHERE id_h = $1 FOR UPDATE"))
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
        let stored = sqlx::query(db.sql(
            "INSERT INTO $S.refresh (digest, grant_h, expires_s, expires_ns, used) \
             VALUES ($1, $2, $3, $4, false) ON CONFLICT (digest) DO NOTHING",
        ))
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
    sqlx::query(db.sql(
        "UPDATE $S.grants SET state = $8, until_s = $2, until_ns = $3, ends_s = $4, \
         ends_ns = $5, forget_s = $6, forget_ns = $7 WHERE id_h = $1",
    ))
    .bind(id_h)
    .bind(us)
    .bind(uns)
    .bind(es)
    .bind(ens)
    .bind(fs)
    .bind(fns)
    .bind(state_code(GrantState::Active))
    .execute(&mut *c)
    .await?;
    Ok(GrantActivation::Activated)
}

async fn revoke_grant(
    c: &mut PgConnection,
    db: &Db,
    grant: &GrantId,
    now: SystemTime,
) -> Result<Option<Revocation>, Fail> {
    forget_dead_entries(c, db, split(now)?).await?;
    revoke(c, db, grant, now).await
}

async fn refresh(
    c: &mut PgConnection,
    db: &Db,
    digest: &TokenDigest,
) -> Result<Option<RefreshView>, Fail> {
    let row = sqlx::query(db.sql(
        "SELECT g.id, g.client_id, g.subject, g.issuer, g.scope, g.resource, g.generation, \
         r.expires_s, r.expires_ns, g.ends_s, g.ends_ns, r.used, g.state \
         FROM $S.refresh r JOIN $S.grants g ON g.id_h = r.grant_h WHERE r.digest = $1",
    ))
    .bind(digest.as_bytes().as_slice())
    .fetch_optional(&mut *c)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let Some(ends) = instant_opt_col(&row, 9)? else {
        return Ok(None);
    };
    let expires = instant_col(&row, 7)?;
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
    c: &mut PgConnection,
    db: &Db,
    presented: &TokenDigest,
    next: RefreshIssue,
    now: SystemTime,
    live_until: SystemTime,
) -> Result<RefreshRotation, Fail> {
    // The grant's row lock serializes every rotation of the family.
    let row = sqlx::query(db.sql(
        "SELECT r.expires_s, r.expires_ns, r.used, g.id, g.state, g.until_s, g.until_ns, \
         g.ends_s, g.ends_ns, g.id_h \
         FROM $S.refresh r JOIN $S.grants g ON g.id_h = r.grant_h WHERE r.digest = $1 \
         FOR UPDATE OF g, r",
    ))
    .bind(presented.as_bytes().as_slice())
    .fetch_optional(&mut *c)
    .await?;
    let Some(row) = row else {
        return Ok(RefreshRotation::Unknown);
    };
    let expires = instant_col(&row, 0)?;
    let used: bool = col(&row, 2)?;
    let id = GrantId::new(id_col(&row, 3)?);
    let state = state_of(col(&row, 4)?)?;
    let until = instant_opt_col(&row, 5)?;
    let ends = instant_opt_col(&row, 7)?;
    let id_h: Vec<u8> = col(&row, 9)?;
    // A used token: its grant is revoked in this step, whether or not the
    // token has expired (invariant 20); past the grant's end nothing is
    // left to revoke, and it is `Unknown`, below.
    if used && ends.is_some_and(|e| now < e) {
        forget_dead_entries(c, db, split(now)?).await?;
        let entry = revoke(c, db, &id, now).await?;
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
    let stored = sqlx::query(db.sql(
        "INSERT INTO $S.refresh (digest, grant_h, expires_s, expires_ns, used) \
         VALUES ($1, $2, $3, $4, false) ON CONFLICT (digest) DO NOTHING",
    ))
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
    sqlx::query(db.sql("UPDATE $S.refresh SET used = true WHERE digest = $1"))
        .bind(presented.as_bytes().as_slice())
        .execute(&mut *c)
        .await?;
    let until = until.map_or(live_until, |u| u.max(live_until));
    let (us, uns) = split(until)?;
    let (fs, fns) = forget_columns(grant_forget(GrantState::Active, Some(until), Some(ends)))?;
    sqlx::query(db.sql(
        "UPDATE $S.grants SET until_s = $2, until_ns = $3, forget_s = $4, forget_ns = $5 \
         WHERE id_h = $1",
    ))
    .bind(&id_h)
    .bind(us)
    .bind(uns)
    .bind(fs)
    .bind(fns)
    .execute(&mut *c)
    .await?;
    Ok(RefreshRotation::Rotated(id))
}

async fn issue_service(
    c: &mut PgConnection,
    db: &Db,
    issuer: &IssuerId,
    subject: &SubjectId,
    live_until: SystemTime,
) -> Result<u64, Fail> {
    let principal_h = principal_key(issuer.as_str(), subject.as_str());
    lock(c, db, Kind::Principal, &principal_h).await?;
    let row = sqlx::query(db.sql(
        "SELECT generation, live_until_s, live_until_ns FROM $S.subjects \
         WHERE principal_h = $1 FOR UPDATE",
    ))
    .bind(principal_h)
    .fetch_optional(&mut *c)
    .await?;
    let (generation, held) = match row {
        Some(row) => (col::<i64>(&row, 0)?, instant_opt_col(&row, 1)?),
        None => (0, None),
    };
    let raised = held.map_or(live_until, |u| u.max(live_until));
    let (ls, lns) = split(raised)?;
    sqlx::query(db.sql(
        "INSERT INTO $S.subjects (principal_h, generation, live_until_s, live_until_ns) \
         VALUES ($1, $2, $3, $4) ON CONFLICT (principal_h) DO UPDATE \
         SET live_until_s = EXCLUDED.live_until_s, live_until_ns = EXCLUDED.live_until_ns",
    ))
    .bind(principal_h)
    .bind(generation)
    .bind(ls)
    .bind(lns)
    .execute(&mut *c)
    .await?;
    Ok(encode::uncount(generation)?)
}

async fn revoke_subject(
    c: &mut PgConnection,
    db: &Db,
    issuer: &IssuerId,
    subject: &SubjectId,
    now: SystemTime,
) -> Result<SubjectRevocation, Fail> {
    let principal_h = principal_key(issuer.as_str(), subject.as_str());
    lock(c, db, Kind::Principal, &principal_h).await?;
    forget_dead_entries(c, db, split(now)?).await?;
    let mut entries = revoke_all(c, db, Owner::Principal, &principal_h, now).await?;
    let row = sqlx::query(db.sql(
        "INSERT INTO $S.subjects AS s (principal_h, generation) \
         VALUES ($1, 1) ON CONFLICT (principal_h) DO UPDATE \
         SET generation = s.generation + 1 \
         RETURNING generation, live_until_s, live_until_ns",
    ))
    .bind(principal_h)
    .fetch_one(&mut *c)
    .await?;
    let generation = encode::uncount(col(&row, 0)?)?;
    let live_until = instant_opt_col(&row, 1)?;
    if let Some(until) = live_until.filter(|until| now < *until) {
        entries.push(Revocation::Subject {
            issuer: issuer.clone(),
            subject: subject.clone(),
            below: generation,
            until,
        });
    }
    write(c, db, &entries).await?;
    Ok(SubjectRevocation {
        generation,
        entries,
    })
}

async fn revoke_client(
    c: &mut PgConnection,
    db: &Db,
    client: &ClientId,
    now: SystemTime,
) -> Result<Vec<Revocation>, Fail> {
    let client_h = client_key(client.as_str());
    lock(c, db, Kind::Client, &client_h).await?;
    forget_dead_entries(c, db, split(now)?).await?;
    let entries = revoke_all(c, db, Owner::Client, &client_h, now).await?;
    write(c, db, &entries).await?;
    Ok(entries)
}

async fn revoke_token(
    c: &mut PgConnection,
    db: &Db,
    issuer: &IssuerId,
    jti: &str,
    until: SystemTime,
    now: SystemTime,
) -> Result<(), Fail> {
    forget_dead_entries(c, db, split(now)?).await?;
    write(
        c,
        db,
        &[Revocation::Token {
            issuer: issuer.clone(),
            jti: jti.to_string(),
            until,
        }],
    )
    .await
}

async fn revocations_since(
    c: &mut PgConnection,
    db: &Db,
    cursor: Option<RevocationCursor>,
    now: SystemTime,
) -> Result<RevocationPage, Fail> {
    let at = split(now)?;
    let after = cursor.map_or(0, |c| c.0);
    // One snapshot (Repeatable Read): the counter and the entries as of
    // one instant, and every number up to the counter's committed with it.
    let last: i64 =
        sqlx::query_scalar(db.sql("SELECT last FROM $S.revocation_counter WHERE id = 1"))
            .fetch_optional(&mut *c)
            .await?
            .ok_or(Fail::Decode(
                "the revocation counter's row, which schema version 1 makes",
            ))?;
    let rows = sqlx::query(db.sql(
        "SELECT kind, issuer, subject, jti, grant_id, below, until_s, until_ns \
         FROM $S.revocations WHERE seq > $1 AND (until_s, until_ns) > ($2, $3) ORDER BY seq",
    ))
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

async fn consent(c: &mut PgConnection, db: &Db, k: &[u8]) -> Result<Option<Vec<String>>, Fail> {
    let scope: Option<String> =
        sqlx::query_scalar(db.sql("SELECT scope FROM $S.consents WHERE key = $1"))
            .bind(k)
            .fetch_optional(&mut *c)
            .await?;
    Ok(scope.as_deref().map(encode::scope_parse).transpose()?)
}

async fn put_consent(
    c: &mut PgConnection,
    db: &Db,
    issuer: &IssuerId,
    subject: &SubjectId,
    client: &ClientId,
    resource: &str,
    scope: &[String],
) -> Result<(), Fail> {
    sqlx::query(db.sql(
        "INSERT INTO $S.consents (key, scope) VALUES ($1, $2) \
         ON CONFLICT (key) DO UPDATE SET scope = EXCLUDED.scope",
    ))
    .bind(consent_key(issuer, subject, client, resource))
    .bind(encode::scope_text(scope))
    .execute(&mut *c)
    .await?;
    Ok(())
}

async fn add_consent_scopes(
    c: &mut PgConnection,
    db: &Db,
    issuer: &IssuerId,
    subject: &SubjectId,
    client: &ClientId,
    resource: &str,
    scope: &[String],
) -> Result<(), Fail> {
    // One statement makes the row if absent and locks it either way
    // (Read Committed: `ON CONFLICT DO UPDATE` inserts or updates, never
    // neither), and answers what it holds; the union is written in the
    // same transaction. A revocation or another write of this consent is
    // ordered wholly before or after (#74).
    let k = consent_key(issuer, subject, client, resource);
    let held: String = sqlx::query_scalar(db.sql(
        "INSERT INTO $S.consents AS h (key, scope) VALUES ($1, '[]') \
         ON CONFLICT (key) DO UPDATE SET scope = h.scope RETURNING scope",
    ))
    .bind(k)
    .fetch_one(&mut *c)
    .await?;
    let mut names = encode::scope_parse(&held)?;
    for s in scope {
        if !names.contains(s) {
            names.push(s.clone());
        }
    }
    sqlx::query(db.sql("UPDATE $S.consents SET scope = $2 WHERE key = $1"))
        .bind(k)
        .bind(encode::scope_text(&names))
        .execute(&mut *c)
        .await?;
    Ok(())
}

async fn revoke_consent(c: &mut PgConnection, db: &Db, k: &[u8]) -> Result<(), Fail> {
    sqlx::query(db.sql("DELETE FROM $S.consents WHERE key = $1"))
        .bind(k)
        .execute(&mut *c)
        .await?;
    Ok(())
}

/// Spends a code: it is forgotten, and no grant appears, so a second take
/// finds nothing.
async fn spend(c: &mut PgConnection, db: &Db, digest: &[u8]) -> Result<(), Fail> {
    sqlx::query(db.sql("DELETE FROM $S.codes WHERE digest = $1"))
        .bind(digest)
        .execute(&mut *c)
        .await?;
    Ok(())
}

/// What the store holds at `now` that an export holds (ADR-0023 D100), in
/// canonical order, read on the call's transaction, which is one
/// `REPEATABLE READ` snapshot (D102): no write committed after its first
/// statement is seen by any. A code, tombstone or used assertion is held
/// until its `keep`; a grant until its `forget`, never once revoked; a
/// list entry until its `until`; a subject and a consent for good.
async fn export(c: &mut PgConnection, db: &Db, now: SystemTime) -> Result<GrantExport, Fail> {
    let at = split(now)?;
    let mut out = GrantExport::default();
    let rows = sqlx::query(db.sql(
        "SELECT digest, redeemed, grant_id, client_id, issuer, subject, redirect_uri, \
         code_challenge, scope, resource, expires_s, expires_ns, refresh_token \
         FROM $S.codes WHERE keep_s IS NULL OR (keep_s, keep_ns) > ($1, $2)",
    ))
    .bind(at.0)
    .bind(at.1)
    .fetch_all(&mut *c)
    .await?;
    for row in &rows {
        let digest = TokenDigest::from_bytes(encode::digest(col(row, 0)?, "a code's digest")?);
        let expires_at = instant_col(row, 10)?;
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
    let rows = sqlx::query(db.sql(
        "SELECT id_h, id, client_id, issuer, subject, state, until_s, until_ns, ends_s, \
         ends_ns, scope, resource, generation FROM $S.grants \
         WHERE state <> $3 AND (forget_s IS NULL OR (forget_s, forget_ns) > ($1, $2))",
    ))
    .bind(at.0)
    .bind(at.1)
    .bind(state_code(GrantState::Revoked))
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
            live_until: instant_opt_col(row, 6)?,
            ends_at: instant_opt_col(row, 8)?,
            scope: encode::scope_parse(&col::<String>(row, 10)?)?,
            resource: id_col(row, 11)?,
            generation: encode::uncount(col(row, 12)?)?,
            refresh: Vec::new(),
        });
    }
    let rows = sqlx::query(db.sql(
        "SELECT r.grant_h, r.digest, r.expires_s, r.expires_ns, r.used \
         FROM $S.refresh r JOIN $S.grants g ON g.id_h = r.grant_h \
         WHERE g.state <> $3 AND (g.forget_s IS NULL OR (g.forget_s, g.forget_ns) > ($1, $2))",
    ))
    .bind(at.0)
    .bind(at.1)
    .bind(state_code(GrantState::Revoked))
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
            expires_at: instant_col(row, 2)?,
            used: col(row, 4)?,
        });
    }
    let rows = sqlx::query(
        db.sql("SELECT principal_h, generation, live_until_s, live_until_ns FROM $S.subjects"),
    )
    .fetch_all(&mut *c)
    .await?;
    for row in &rows {
        out.subjects.push(SubjectGeneration {
            digest: SubjectDigest::from_bytes(encode::digest(col(row, 0)?, "a subject's digest")?),
            generation: encode::uncount(col(row, 1)?)?,
            live_until: instant_opt_col(row, 2)?,
        });
    }
    let rows = sqlx::query(db.sql(
        "SELECT kind, issuer, subject, jti, grant_id, below, until_s, until_ns \
         FROM $S.revocations WHERE (until_s, until_ns) > ($1, $2) ORDER BY seq",
    ))
    .bind(at.0)
    .bind(at.1)
    .fetch_all(&mut *c)
    .await?;
    out.revocations = rows.iter().map(entry_of_row).collect::<Result<_, _>>()?;
    let rows = sqlx::query(db.sql("SELECT key, scope FROM $S.consents"))
        .fetch_all(&mut *c)
        .await?;
    for row in &rows {
        out.consents.push(ConsentRecord {
            digest: ConsentDigest::from_bytes(encode::digest(col(row, 0)?, "a consent's digest")?),
            scope: encode::scope_parse(&col::<String>(row, 1)?)?,
        });
    }
    let rows = sqlx::query(db.sql(
        "SELECT key, exp_s, exp_ns FROM $S.assertions \
         WHERE keep_s IS NULL OR (keep_s, keep_ns) > ($1, $2)",
    ))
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
            exp: instant_col(row, 1)?,
        });
    }
    out.sort();
    Ok(out)
}

/// Writes `export` into an empty store, on the call's transaction (ADR-0023
/// D104, step 4). It first locks every table it reads or writes in
/// `EXCLUSIVE` mode, which lets other transactions read but not write
/// until it ends, so no write can fall between its emptiness check,
/// [`export`] at `now`, and its own writes; then every row by plain
/// inserts, so a key held twice in `export` meets its table's constraint,
/// fails the call, and the transaction is rolled back whole (invariant
/// 53). What the store held and may forget by `now` is deleted first; the
/// issuance rows are left, and the list's entries numbered after the
/// counter.
async fn import(
    c: &mut PgConnection,
    db: &Db,
    export_: &GrantExport,
    now: SystemTime,
) -> Result<StoreImport, Fail> {
    sqlx::query(db.sql(
        "LOCK TABLE $S.assertions, $S.codes, $S.grants, $S.refresh, $S.subjects, \
         $S.revocation_counter, $S.revocations, $S.consents IN EXCLUSIVE MODE",
    ))
    .execute(&mut *c)
    .await?;
    if !export(c, db, now).await?.is_empty() {
        return Ok(StoreImport::NotEmpty);
    }
    for delete in [
        "DELETE FROM $S.refresh",
        "DELETE FROM $S.grants",
        "DELETE FROM $S.codes",
        "DELETE FROM $S.subjects",
        "DELETE FROM $S.revocations",
        "DELETE FROM $S.consents",
        "DELETE FROM $S.assertions",
    ] {
        sqlx::query(db.sql(delete)).execute(&mut *c).await?;
    }
    for s in &export_.subjects {
        let (ls, lns) = split_opt(s.live_until)?;
        sqlx::query(db.sql(
            "INSERT INTO $S.subjects (principal_h, generation, live_until_s, live_until_ns) \
             VALUES ($1, $2, $3, $4)",
        ))
        .bind(s.digest.as_bytes().as_slice())
        .bind(encode::count(s.generation)?)
        .bind(ls)
        .bind(lns)
        .execute(&mut *c)
        .await?;
    }
    const CODE: &str = "INSERT INTO $S.codes (digest, redeemed, grant_id, client_id, client_h, \
         issuer, subject, principal_h, redirect_uri, code_challenge, scope, resource, \
         expires_s, expires_ns, keep_s, keep_ns, refresh_token) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)";
    for code in &export_.codes {
        let (es, ens) = split(code.expires_at)?;
        let (ks, kns) = split_opt(code.expires_at.checked_add(ASSERTION_KEPT_AFTER_EXP))?;
        sqlx::query(db.sql(CODE))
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
        sqlx::query(db.sql(CODE))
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
        sqlx::query(db.sql(
            "INSERT INTO $S.grants (id_h, id, client_id, client_h, issuer, subject, \
             principal_h, state, until_s, until_ns, ends_s, ends_ns, forget_s, forget_ns, \
             scope, resource, generation) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)",
        ))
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
            sqlx::query(db.sql(
                "INSERT INTO $S.refresh (digest, grant_h, expires_s, expires_ns, used) \
                 VALUES ($1, $2, $3, $4, $5)",
            ))
            .bind(r.digest.as_bytes().as_slice())
            .bind(id_h)
            .bind(rs)
            .bind(rns)
            .bind(r.used)
            .execute(&mut *c)
            .await?;
        }
    }
    // Numbered as `write` numbers them, replacing nothing: a token's or a
    // subject's entry given twice meets the one-per-key index.
    let last = reserve(c, db, export_.revocations.len()).await?;
    for (i, entry) in export_.revocations.iter().enumerate() {
        insert_entry(c, db, last + 1 + i as i64, &entry_columns(entry)?).await?;
    }
    for consent in &export_.consents {
        sqlx::query(db.sql("INSERT INTO $S.consents (key, scope) VALUES ($1, $2)"))
            .bind(consent.digest.as_bytes().as_slice())
            .bind(encode::scope_text(&consent.scope))
            .execute(&mut *c)
            .await?;
    }
    for a in &export_.assertions {
        let (xs, xns) = split(a.exp)?;
        let (ks, kns) = split_opt(a.exp.checked_add(ASSERTION_KEPT_AFTER_EXP))?;
        sqlx::query(db.sql(
            "INSERT INTO $S.assertions (key, exp_s, exp_ns, keep_s, keep_ns) \
             VALUES ($1, $2, $3, $4, $5)",
        ))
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

impl GrantStore for PostgresGrantStore {
    fn use_assertion<'a>(
        &'a self,
        client: &'a ClientId,
        jti: &'a str,
        exp: SystemTime,
        now: SystemTime,
    ) -> BoxFut<'a, Result<AssertionUse, GrantStoreError>> {
        let db = &self.db;
        Box::pin(async move {
            call!(db, "use_assertion", Mode::Write, |c| use_assertion(
                c, db, client, jti, exp, now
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
            call!(db, "charge_issuance", Mode::Write, |c| charge_issuance(
                c, db, share, limit, instance, now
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
            call!(db, "put_code", Mode::Write, |c| put_code(
                c, db, caps, code, now
            ))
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
            call!(db, "take_code", Mode::Write, |c| take_code(
                c, db, caps, digest, grant, now
            ))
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
            call!(db, "activate_grant", Mode::Write, |c| activate_grant(
                c, db, grant, refresh, live_until
            ))
        })
    }

    fn revoke_grant<'a>(
        &'a self,
        grant: &'a GrantId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<Option<Revocation>, GrantStoreError>> {
        let db = &self.db;
        Box::pin(async move {
            call!(db, "revoke_grant", Mode::Write, |c| revoke_grant(
                c, db, grant, now
            ))
        })
    }

    fn refresh<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFut<'a, Result<Option<RefreshView>, GrantStoreError>> {
        let db = &self.db;
        Box::pin(async move { call!(db, "refresh", Mode::Write, |c| refresh(c, db, digest)) })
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
            call!(db, "rotate_refresh", Mode::Write, |c| rotate_refresh(
                c, db, presented, next, now, live_until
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
            call!(db, "issue_service", Mode::Write, |c| issue_service(
                c, db, issuer, subject, live_until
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
            call!(db, "revoke_subject", Mode::Write, |c| revoke_subject(
                c, db, issuer, subject, now
            ))
        })
    }

    fn revoke_client<'a>(
        &'a self,
        client: &'a ClientId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<Vec<Revocation>, GrantStoreError>> {
        let db = &self.db;
        Box::pin(async move {
            call!(db, "revoke_client", Mode::Write, |c| revoke_client(
                c, db, client, now
            ))
        })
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
            call!(db, "revoke_token", Mode::Write, |c| revoke_token(
                c, db, issuer, jti, until, now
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
            call!(db, "revocations_since", Mode::Snapshot, |c| {
                revocations_since(c, db, cursor, now)
            })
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
            call!(db, "consent", Mode::Write, |c| consent(c, db, k))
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
            call!(db, "put_consent", Mode::Write, |c| put_consent(
                c, db, issuer, subject, client, resource, scope
            ))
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
            call!(db, "add_consent_scopes", Mode::Write, |c| {
                add_consent_scopes(c, db, issuer, subject, client, resource, scope)
            })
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
            call!(db, "revoke_consent", Mode::Write, |c| revoke_consent(
                c, db, k
            ))
        })
    }

    fn export(&self, now: SystemTime) -> BoxFut<'_, Result<GrantExport, GrantStoreError>> {
        let db = &self.db;
        Box::pin(async move {
            call!(db, transact_whole, "export", Mode::Snapshot, |c| export(
                c, db, now
            ))
        })
    }

    fn import(
        &self,
        export: GrantExport,
        now: SystemTime,
    ) -> BoxFut<'_, Result<StoreImport, GrantStoreError>> {
        let db = &self.db;
        Box::pin(async move {
            let export = &export;
            call!(db, transact_whole, "import", Mode::Write, |c| import(
                c, db, export, now
            ))
        })
    }

    fn holds_workspaces(&self) -> BoxFut<'_, Result<bool, GrantStoreError>> {
        Box::pin(async move { self.db.holds_workspaces().await.map_err(grant_error) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The numbers the schema documents (`schema.rs`: 0 `Pending`, 1
    /// `Active`, 2 `Revoked`), each read back as the state it was written
    /// from, and any other refused.
    #[test]
    fn a_grant_state_is_written_and_read_by_the_schemas_numbers() {
        for (state, n) in [
            (GrantState::Pending, 0),
            (GrantState::Active, 1),
            (GrantState::Revoked, 2),
        ] {
            assert_eq!(state_code(state), n, "{state:?}");
            assert_eq!(state_of(n).ok(), Some(state), "{n}");
        }
        assert!(state_of(3).is_err());
        assert!(state_of(-1).is_err());
    }
}
