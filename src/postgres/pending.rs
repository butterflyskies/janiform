//! [`PostgresPendingStore`]: pending logins and pending authorizations on
//! Postgres (ADR-0024), every [`PendingStore`] call one Read Committed
//! transaction ([`Mode::Write`]), in schema version 5's `pending` table.
//!
//! Each call reads the store's clock, `now()`, the instant its transaction
//! began (Q2); deletes every row of either kind whose `expires_at` is at or
//! before it; and makes its own read, check and write, in that one
//! transaction (Q4). A take judges its own row before the delete, so a row
//! still held when it died answers `Expired`. A call that fails is rolled
//! back whole. A `put` of a row under a key of the other kind is refused,
//! not failed: its delete of the dead is committed, and it answers the
//! error after.
//!
//! What makes each call one step across connections (Q1, Q4):
//! - **`put`** locks its kind's row of `pending_kinds` (`FOR UPDATE`)
//!   before it deletes the dead, looks for its key and counts, and holds
//!   the lock until commit. Two `put`s of one kind run their check and insert one after
//!   the other; under Read Committed each statement after the lock reads
//!   what the other committed, so the second counts the first's row, and
//!   two `put`s at the cap minus one leave one row added and one
//!   `AtCapacity`. A `take`, `remove` or delete of the dead that runs
//!   beside it only lowers the count, so a `put` that counted a row being
//!   removed answers as if it ran first.
//! - **`take`** locks its kind's row `FOR SHARE`, so it runs wholly
//!   before or wholly after a `put` of its kind, and takes never wait on
//!   each other there; then it is one `DELETE … RETURNING` of its row: of
//!   two takes of one row, the second waits on the first's row lock, finds
//!   the row gone once the first commits, and answers `Unknown`. Without
//!   the kind's lock, a take's `DELETE` waiting on a dead row a `put` was
//!   deleting missed the put's new row under that key (janiform#176).
//! - **`bind`**, **`mark_stale`**, **`unmark_stale`** and **`remove`**
//!   take the same shared kind lock first, for the same reason: each
//!   statement after it reads the row a `put` of the kind left, not a dead
//!   row that put was replacing (janiform#178). `bind` and `mark_stale`
//!   then lock their row (`FOR UPDATE`) before they read it, so each reads
//!   the row as the last writer left it.
//!
//! `now()` is the instant the call's transaction began, not the instant it
//! got a lock: a `put` that waited on its kind's lock judges the dead, and
//! stamps its row's death, at the instant it began, as ADR-0024 Q2 says.
//!
//! A row is kept under its kind and the digest its [`PendingKey`] carries,
//! never the bearer value (Q4), in the encoding the SQLite store uses
//! (`sql_encode::pending`).

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use sqlx::PgConnection;

use crate::clock::Clock;
use crate::consent::MAX_PENDING_AUTHORIZATIONS;
use crate::oidc::MAX_PENDING_LOGINS;
use crate::pending::{
    PendingBind, PendingKey, PendingKind, PendingMark, PendingPrincipal, PendingPut, PendingRow,
    PendingStore, PendingStoreError, PendingTake,
};
use crate::sql_encode::pending::{authorization, kind_column, person, row_of, Held, Put};
use crate::sql_encode::{self as encode, join, split};
use crate::BoxFut;

use super::{col, Db, Fail, Mode, PostgresError};

/// Runs `$body`, a future made from `$c`, the call's connection, in one
/// transaction of the store's [`Db`], `$db`, for the operation `$op`. The
/// body is made inside the transaction, and run again whole if Postgres
/// ends it with a serialization failure or a deadlock.
macro_rules! call {
    ($db:ident, $op:literal, |$c:ident| $body:expr) => {{
        let $db: &Db = $db;
        $db.transact($op, Mode::Write, move |mut tx| async move {
            let answered = {
                let $c: &mut PgConnection = &mut tx;
                $body.await
            };
            (tx, answered)
        })
        .await
        .map_err(pending_error)
    }};
}

/// A [`PendingStore`] on Postgres, made by
/// [`super::PostgresConfig::pending_store`], on a pool of its own
/// (ADR-0024).
///
/// Its clock is the database's, `now()` in each call's transaction, so
/// every instance of the host reads one clock and no instance's clock
/// enters a row's lifetime (Q2). A host cannot set another; janiform's own
/// tests can. Its caps default to [`MAX_PENDING_LOGINS`] and
/// [`MAX_PENDING_AUTHORIZATIONS`] (Q1).
pub struct PostgresPendingStore {
    // Every field is private to this module, so only `new` and the
    // `#[cfg(test)]` `with_clock` can build one, and only `with_clock`
    // sets the clock (ADR-0024 Q2).
    db: Db,
    /// The caps, pending logins and pending authorizations, when the host
    /// set them; the defaults otherwise.
    caps: Option<(usize, usize)>,
    /// `None`, the database's `now()`, but in janiform's own tests.
    clock: Option<Arc<dyn Clock>>,
}

impl PostgresPendingStore {
    /// The store on `db`, on the database's clock, with the default caps.
    pub(super) fn new(db: Db) -> Self {
        Self {
            db,
            caps: None,
            clock: None,
        }
    }

    /// The store on `db`, reading `clock` in place of the database's, so a
    /// test puts a call at an exact instant without sleeping (ADR-0024
    /// Q2: "a SQL store can be given a `Clock` in place of the
    /// database's"; ADR-0004). Compiled into janiform's own tests only:
    /// a deployment cannot set it.
    #[cfg(test)]
    pub(super) fn with_clock(db: Db, clock: Arc<dyn Clock>) -> Self {
        Self {
            db,
            caps: None,
            clock: Some(clock),
        }
    }

    /// A store whose cap of live pending logins is `logins`, and of live
    /// pending authorizations is `authorizations`, in place of
    /// [`MAX_PENDING_LOGINS`] and [`MAX_PENDING_AUTHORIZATIONS`]
    /// (ADR-0024 Q1), as [`crate::MemoryPendingStore::with_caps`] sets
    /// them. The cap is counted across every instance sharing the schema.
    pub fn with_caps(mut self, logins: usize, authorizations: usize) -> Self {
        self.caps = Some((logins, authorizations));
        self
    }

    fn caps(&self) -> (usize, usize) {
        self.caps
            .unwrap_or((MAX_PENDING_LOGINS, MAX_PENDING_AUTHORIZATIONS))
    }

    fn cap(&self, kind: PendingKind) -> usize {
        let (logins, authorizations) = self.caps();
        match kind {
            PendingKind::Login => logins,
            PendingKind::Authorization => authorizations,
        }
    }

    fn clock(&self) -> Option<&dyn Clock> {
        self.clock.as_deref()
    }
}

/// Lists the caps, never the clock, the pool or a row.
impl std::fmt::Debug for PostgresPendingStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostgresPendingStore")
            .field("caps", &self.caps())
            .finish_non_exhaustive()
    }
}

impl PendingStore for PostgresPendingStore {
    fn put(
        &self,
        key: PendingKey,
        row: PendingRow,
        lifetime: Duration,
    ) -> BoxFut<'_, Result<PendingPut, PendingStoreError>> {
        let db = &self.db;
        let clock = self.clock();
        let cap = self.cap(key.kind());
        Box::pin(async move {
            let put_ =
                Put::of(&row).map_err(|e| pending_error(super::backend("put", Fail::from(e))))?;
            let put_ = &put_;
            call!(db, "put", |c| put(c, db, clock, key, put_, lifetime, cap))?
                .map_err(|refused| PendingStoreError::Backend(refused.into()))
        })
    }

    fn take(&self, key: PendingKey) -> BoxFut<'_, Result<PendingTake, PendingStoreError>> {
        let db = &self.db;
        let clock = self.clock();
        Box::pin(async move { call!(db, "take", |c| take(c, db, clock, key)) })
    }

    fn bind(
        &self,
        key: PendingKey,
        who: PendingPrincipal,
    ) -> BoxFut<'_, Result<PendingBind, PendingStoreError>> {
        let db = &self.db;
        let clock = self.clock();
        Box::pin(async move {
            let who = &who;
            call!(db, "bind", |c| bind(c, db, clock, key, who))
        })
    }

    fn mark_stale(&self, key: PendingKey) -> BoxFut<'_, Result<PendingMark, PendingStoreError>> {
        let db = &self.db;
        let clock = self.clock();
        Box::pin(async move { call!(db, "mark_stale", |c| mark_stale(c, db, clock, key)) })
    }

    fn unmark_stale(&self, key: PendingKey) -> BoxFut<'_, Result<(), PendingStoreError>> {
        let db = &self.db;
        let clock = self.clock();
        Box::pin(async move { call!(db, "unmark_stale", |c| unmark_stale(c, db, clock, key)) })
    }

    fn remove(&self, key: PendingKey) -> BoxFut<'_, Result<(), PendingStoreError>> {
        let db = &self.db;
        let clock = self.clock();
        Box::pin(async move { call!(db, "remove", |c| remove(c, db, clock, key)) })
    }
}

fn pending_error(e: PostgresError) -> PendingStoreError {
    PendingStoreError::Backend(Box::new(e))
}

/// The call's `now`, as two columns: `clock`'s reading when a test gave
/// one, else the database's `now()`, the instant the call's transaction
/// began (ADR-0024 Q2). The epoch is read as `numeric`, which holds
/// `now()`'s microseconds exactly.
async fn now(c: &mut PgConnection, clock: Option<&dyn Clock>) -> Result<(i64, i32), Fail> {
    if let Some(clock) = clock {
        return Ok(split(clock.now())?);
    }
    let (s, ns): (i64, i32) = sqlx::query_as(
        "SELECT pg_catalog.floor(e)::bigint, \
         ((e - pg_catalog.floor(e)) * 1000000000)::integer \
         FROM (SELECT EXTRACT(epoch FROM pg_catalog.now()) AS e) AS t",
    )
    .fetch_one(&mut *c)
    .await?;
    Ok((s, ns))
}

/// The database's `now()` as [`now`] reads it, for the test that checks
/// the reading.
#[cfg(test)]
pub(super) async fn now_for_tests(c: &mut PgConnection) -> Result<(i64, i32), Fail> {
    now(c, None).await
}

/// Deletes every row of either kind dead at `at`: its `expires_at` at or
/// before it (ADR-0024 Q2), through the index on `expires_at`.
async fn sweep(c: &mut PgConnection, db: &Db, at: (i64, i32)) -> Result<(), Fail> {
    sqlx::query(db.sql("DELETE FROM $S.pending WHERE (expires_s, expires_ns) <= ($1, $2)"))
        .bind(at.0)
        .bind(at.1)
        .execute(&mut *c)
        .await?;
    Ok(())
}

/// A `kind` column's value ([`kind_column`]), as a `smallint`.
fn kind_smallint(kind: PendingKind) -> i16 {
    i16::try_from(kind_column(kind)).expect("a kind's column is 0 or 1")
}

/// The row a `SELECT` or `RETURNING` of `fields, issuer, subject, stale,
/// created_s, created_ns, expires_s, expires_ns` read.
fn held_of(row: &sqlx::postgres::PgRow) -> Result<Held, Fail> {
    Ok(Held {
        fields: col(row, 0)?,
        principal: person(col(row, 1)?, col(row, 2)?)?,
        stale: col(row, 3)?,
        created: (col(row, 4)?, col(row, 5)?),
        expires_at: (col(row, 6)?, col(row, 7)?),
    })
}

/// The live-or-dead row under `key`, locked until the call commits.
async fn held_locked(c: &mut PgConnection, db: &Db, key: PendingKey) -> Result<Option<Held>, Fail> {
    let row = sqlx::query(db.sql(
        "SELECT fields, issuer, subject, stale, created_s, created_ns, expires_s, expires_ns \
         FROM $S.pending WHERE kind = $1 AND key = $2 FOR UPDATE",
    ))
    .bind(kind_smallint(key.kind()))
    .bind(key.digest().as_slice())
    .fetch_optional(&mut *c)
    .await?;
    row.as_ref().map(held_of).transpose()
}

/// Deletes the row under `key`, if one is held.
async fn delete(c: &mut PgConnection, db: &Db, key: PendingKey) -> Result<(), Fail> {
    sqlx::query(db.sql("DELETE FROM $S.pending WHERE kind = $1 AND key = $2"))
        .bind(kind_smallint(key.kind()))
        .bind(key.digest().as_slice())
        .execute(&mut *c)
        .await?;
    Ok(())
}

/// The lock on the kind's row of `pending_kinds` first; then the dead
/// deleted, so a refused put still deletes them and a dead row holds no
/// slot; then the refusal of a row under a key of the other kind; then
/// `Exists` for a live row under `key`, then the count of the kind's live
/// rows, stopped at its cap; then the insert (ADR-0024 Q1, Q2, Q4). A row
/// with no lifetime is dead at its put, so it is created and never held,
/// as the same call's delete would remove it.
///
/// The refusal is the inner `Err`: the call's work, its delete of the
/// dead, is committed, and the store answers it as an error; a `Fail`
/// rolls the whole call back.
async fn put(
    c: &mut PgConnection,
    db: &Db,
    clock: Option<&dyn Clock>,
    key: PendingKey,
    row: &Put,
    lifetime: Duration,
    cap: usize,
) -> Result<Result<PendingPut, &'static str>, Fail> {
    let at = now(c, clock).await?;
    let kind = kind_smallint(key.kind());
    let digest = key.digest().as_slice();
    // The kind's lock, before the delete of the dead, the key's lookup and
    // the count: every statement after it reads what an earlier holder
    // committed, and a `take` of the kind, which locks the same row
    // `FOR SHARE`, runs wholly before this put or wholly after it
    // (janiform#176).
    sqlx::query(db.sql("SELECT 1 FROM $S.pending_kinds WHERE kind = $1 FOR UPDATE"))
        .bind(kind)
        .fetch_one(&mut *c)
        .await?;
    sweep(c, db, at).await?;
    if row.kind != key.kind() {
        return Ok(Err("a row put under a key of the other kind"));
    }
    let expires_at: SystemTime = join(at.0, at.1)?
        .checked_add(lifetime)
        .ok_or(Fail::OutOfRange("a lifetime"))?;
    let expires = split(expires_at)?;
    let found: Option<i32> =
        sqlx::query_scalar(db.sql("SELECT 1 FROM $S.pending WHERE kind = $1 AND key = $2"))
            .bind(kind)
            .bind(digest)
            .fetch_optional(&mut *c)
            .await?;
    if found.is_some() {
        return Ok(Ok(PendingPut::Exists));
    }
    let live: i64 = sqlx::query_scalar(
        db.sql("SELECT count(*) FROM (SELECT 1 FROM $S.pending WHERE kind = $1 LIMIT $2) AS live"),
    )
    .bind(kind)
    .bind(encode::limit(cap))
    .fetch_one(&mut *c)
    .await?;
    if live >= encode::limit(cap) {
        return Ok(Ok(PendingPut::AtCapacity));
    }
    if expires > at {
        sqlx::query(db.sql(
            "INSERT INTO $S.pending \
             (kind, key, issuer, subject, stale, created_s, created_ns, fields, \
             expires_s, expires_ns) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        ))
        .bind(kind)
        .bind(digest)
        .bind(row.issuer.as_deref())
        .bind(row.subject.as_deref())
        .bind(row.stale)
        .bind(row.created.0)
        .bind(row.created.1)
        .bind(row.fields.as_str())
        .bind(expires.0)
        .bind(expires.1)
        .execute(&mut *c)
        .await?;
    }
    Ok(Ok(PendingPut::Created))
}

/// The take deletes its own row and judges it before the call's delete of
/// the dead, so a row still held when it died answers `Expired`; a row
/// taken or expired is deleted either way (ADR-0024 Q2). The delete and
/// the read are one statement, so one take of two gets the row. The kind's
/// lock, shared, comes first (janiform#176).
async fn take(
    c: &mut PgConnection,
    db: &Db,
    clock: Option<&dyn Clock>,
    key: PendingKey,
) -> Result<PendingTake, Fail> {
    let at = now(c, clock).await?;
    kind_shared(c, db, key).await?;
    let row = sqlx::query(db.sql(
        "DELETE FROM $S.pending WHERE kind = $1 AND key = $2 \
         RETURNING fields, issuer, subject, stale, created_s, created_ns, expires_s, expires_ns",
    ))
    .bind(kind_smallint(key.kind()))
    .bind(key.digest().as_slice())
    .fetch_optional(&mut *c)
    .await?;
    let answer = match row.as_ref().map(held_of).transpose()? {
        None => PendingTake::Unknown,
        Some(h) if at < h.expires_at => PendingTake::Taken(row_of(key.kind(), h)?),
        Some(_) => PendingTake::Expired,
    };
    sweep(c, db, at).await?;
    Ok(answer)
}

/// Takes the kind's lock, shared, for a call that reads or writes one row
/// by its key. A `put` of the kind holds it `FOR UPDATE` over its delete of
/// the dead and its insert, so each statement the caller begins after this
/// reads the row that put left. Without it a statement could wait on a dead
/// row the put was deleting, find it gone, and miss the put's new row under
/// the same key (janiform#176, #178). Shared, so these calls never wait on
/// each other here.
async fn kind_shared(c: &mut PgConnection, db: &Db, key: PendingKey) -> Result<(), Fail> {
    sqlx::query(db.sql("SELECT 1 FROM $S.pending_kinds WHERE kind = $1 FOR SHARE"))
        .bind(kind_smallint(key.kind()))
        .fetch_one(&mut *c)
        .await?;
    Ok(())
}

/// Binds a pending authorization bound to no one, keeps one bound to
/// `who`, and deletes one bound to another (D18a, D44); a login's key, or
/// none held after the delete of the dead, is `Gone`.
async fn bind(
    c: &mut PgConnection,
    db: &Db,
    clock: Option<&dyn Clock>,
    key: PendingKey,
    who: &PendingPrincipal,
) -> Result<PendingBind, Fail> {
    let at = now(c, clock).await?;
    kind_shared(c, db, key).await?;
    sweep(c, db, at).await?;
    if key.kind() != PendingKind::Authorization {
        return Ok(PendingBind::Gone);
    }
    let Some(mut h) = held_locked(c, db, key).await? else {
        return Ok(PendingBind::Gone);
    };
    match &h.principal {
        Some(bound) if bound != who => {
            delete(c, db, key).await?;
            return Ok(PendingBind::Discarded);
        }
        Some(_) => {}
        None => {
            sqlx::query(db.sql(
                "UPDATE $S.pending SET issuer = $1, subject = $2 WHERE kind = $3 AND key = $4",
            ))
            .bind(who.issuer.as_str().as_bytes())
            .bind(who.subject.as_str().as_bytes())
            .bind(kind_smallint(key.kind()))
            .bind(key.digest().as_slice())
            .execute(&mut *c)
            .await?;
            h.principal = Some(who.clone());
        }
    }
    Ok(PendingBind::Bound(authorization(
        &h.fields,
        h.principal,
        h.stale,
        h.created,
    )?))
}

/// Sets the stale mark of a live pending authorization (D53): `First` if
/// it was clear, `Already` if set; a login's key, or none held after the
/// delete of the dead, is `Gone`.
async fn mark_stale(
    c: &mut PgConnection,
    db: &Db,
    clock: Option<&dyn Clock>,
    key: PendingKey,
) -> Result<PendingMark, Fail> {
    let at = now(c, clock).await?;
    kind_shared(c, db, key).await?;
    sweep(c, db, at).await?;
    if key.kind() != PendingKind::Authorization {
        return Ok(PendingMark::Gone);
    }
    let stale: Option<bool> = sqlx::query_scalar(
        db.sql("SELECT stale FROM $S.pending WHERE kind = $1 AND key = $2 FOR UPDATE"),
    )
    .bind(kind_smallint(key.kind()))
    .bind(key.digest().as_slice())
    .fetch_optional(&mut *c)
    .await?;
    let Some(stale) = stale else {
        return Ok(PendingMark::Gone);
    };
    if stale {
        return Ok(PendingMark::Already);
    }
    sqlx::query(db.sql("UPDATE $S.pending SET stale = true WHERE kind = $1 AND key = $2"))
        .bind(kind_smallint(key.kind()))
        .bind(key.digest().as_slice())
        .execute(&mut *c)
        .await?;
    Ok(PendingMark::First)
}

/// Clears the stale mark of the pending authorization under `key`, if one
/// is held after the delete of the dead (D53).
async fn unmark_stale(
    c: &mut PgConnection,
    db: &Db,
    clock: Option<&dyn Clock>,
    key: PendingKey,
) -> Result<(), Fail> {
    let at = now(c, clock).await?;
    kind_shared(c, db, key).await?;
    sweep(c, db, at).await?;
    if key.kind() == PendingKind::Authorization {
        sqlx::query(db.sql("UPDATE $S.pending SET stale = false WHERE kind = $1 AND key = $2"))
            .bind(kind_smallint(key.kind()))
            .bind(key.digest().as_slice())
            .execute(&mut *c)
            .await?;
    }
    Ok(())
}

/// Deletes the dead, then the row under `key`, of either kind.
async fn remove(
    c: &mut PgConnection,
    db: &Db,
    clock: Option<&dyn Clock>,
    key: PendingKey,
) -> Result<(), Fail> {
    let at = now(c, clock).await?;
    kind_shared(c, db, key).await?;
    sweep(c, db, at).await?;
    delete(c, db, key).await
}
