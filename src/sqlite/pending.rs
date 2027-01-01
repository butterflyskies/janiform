//! [`SqlitePendingStore`]: pending logins and pending authorizations in the
//! SQLite file (ADR-0024), every [`PendingStore`] call one `BEGIN
//! IMMEDIATE` transaction on the file's one connection (ADR-0019 D79,
//! D80), in schema version 5's `pending` table.
//!
//! Each call reads the store's clock inside its transaction, deletes every
//! row of either kind whose `expires_at` is at or before it, and makes its
//! own read, check and write, in that one transaction (Q2, Q4); a take
//! judges its own row before the delete, so a row still held when it died
//! answers `Expired`. Calls run one at a time on the connection, so the
//! count and the insert of a `put`, and the read and the delete of a
//! `take`, are one step by construction (Q1). A call that fails is rolled
//! back whole: it changes nothing, its delete of the dead included. A
//! `put` of a row under a key of the other kind is refused, not failed:
//! its delete of the dead is committed, and it answers the error after.
//!
//! A row is kept under its kind and the digest its [`PendingKey`] carries,
//! never the bearer value (Q4). The store reads the person a pending
//! authorization is bound to and its stale mark, kept as columns; every
//! other field is one JSON text, written and read back strictly, as it
//! was put, by `sql_encode::pending`, which the Postgres store shares.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use sqlx::SqliteConnection;

use crate::clock::{Clock, SystemClock};
use crate::consent::MAX_PENDING_AUTHORIZATIONS;
use crate::oidc::MAX_PENDING_LOGINS;
use crate::pending::{
    PendingBind, PendingKey, PendingKind, PendingMark, PendingPrincipal, PendingPut, PendingRow,
    PendingStore, PendingStoreError, PendingTake,
};
use crate::sql_encode::pending::{authorization, kind_column, person, row_of, Held, Put};
use crate::sql_encode::{self as encode, split};
use crate::BoxFut;

use super::{col, Db, Fail, SqliteError};

/// Runs `$body`, a future made from `$c`, the call's connection, in one
/// transaction of the store's [`Db`], `$db`, for the operation `$op`. The
/// body is made inside the transaction, so a clock read in its arguments
/// is read after `BEGIN IMMEDIATE` has taken the file's write lock.
macro_rules! call {
    ($db:ident, $op:literal, |$c:ident| $body:expr) => {{
        let $db: &Db = $db;
        $db.transact($op, move |mut tx| async move {
            let answered = {
                let $c: &mut SqliteConnection = &mut tx;
                $body.await
            };
            (tx, answered)
        })
        .await
        .map_err(pending_error)
    }};
}

/// A [`PendingStore`] in the SQLite file, made by
/// [`super::SqliteStore::pending_store`], on the file's one connection
/// (ADR-0024; ADR-0019 D79).
///
/// Its clock is the machine's ([`SystemClock`]): the file is held by one
/// process at a time (ADR-0019 D81), on the machine that holds it, so
/// every call reads one clock and no instance's clock enters a row's
/// lifetime (Q2). A host cannot set another; janiform's own tests can.
/// Its caps default to [`MAX_PENDING_LOGINS`] and
/// [`MAX_PENDING_AUTHORIZATIONS`] (Q1).
pub struct SqlitePendingStore {
    // Every field is private to this module, so only `new` and the
    // `#[cfg(test)]` `with_clock` can build one, and only `with_clock`
    // sets the clock (ADR-0024 Q2).
    db: Db,
    /// The caps, pending logins and pending authorizations, when the host
    /// set them; the defaults otherwise.
    caps: Option<(usize, usize)>,
    /// The machine's clock, but in janiform's own tests.
    clock: Arc<dyn Clock>,
}

impl SqlitePendingStore {
    /// The store on `db`, on the machine's clock, with the default caps.
    pub(super) fn new(db: Db) -> Self {
        Self {
            db,
            caps: None,
            clock: Arc::new(SystemClock),
        }
    }

    /// The store on `db`, reading `clock` in place of the machine's, so a
    /// test puts a call at an exact instant without sleeping (ADR-0024
    /// Q2: "a SQL store can be given a `Clock` in place of the
    /// database's"; ADR-0004). Compiled into janiform's own tests only:
    /// a deployment cannot set it.
    #[cfg(test)]
    pub(super) fn with_clock(db: Db, clock: Arc<dyn Clock>) -> Self {
        Self {
            db,
            caps: None,
            clock,
        }
    }

    /// The store's connection, read through a pattern that names every
    /// field, for the structural guard in `super::tests`: a field added
    /// here fails to compile until that guard is read again (ADR-0019
    /// D79).
    #[cfg(test)]
    pub(super) fn db_naming_every_field(&self) -> &Db {
        let Self {
            db,
            caps: _,
            clock: _,
        } = self;
        db
    }

    /// A store whose cap of live pending logins is `logins`, and of live
    /// pending authorizations is `authorizations`, in place of
    /// [`MAX_PENDING_LOGINS`] and [`MAX_PENDING_AUTHORIZATIONS`]
    /// (ADR-0024 Q1), as [`crate::MemoryPendingStore::with_caps`] sets
    /// them.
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
}

/// Lists the caps, never the clock or a row.
impl std::fmt::Debug for SqlitePendingStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqlitePendingStore")
            .field("caps", &self.caps())
            .finish_non_exhaustive()
    }
}

impl PendingStore for SqlitePendingStore {
    fn put(
        &self,
        key: PendingKey,
        row: PendingRow,
        lifetime: Duration,
    ) -> BoxFut<'_, Result<PendingPut, PendingStoreError>> {
        let db = &self.db;
        let clock = &*self.clock;
        let cap = self.cap(key.kind());
        Box::pin(async move {
            let put_ =
                Put::of(&row).map_err(|e| pending_error(super::backend("put", Fail::from(e))))?;
            let put_ = &put_;
            call!(db, "put", |c| put(c, key, put_, lifetime, cap, clock.now()))?
                .map_err(|refused| PendingStoreError::Backend(refused.into()))
        })
    }

    fn take(&self, key: PendingKey) -> BoxFut<'_, Result<PendingTake, PendingStoreError>> {
        let db = &self.db;
        let clock = &*self.clock;
        Box::pin(async move { call!(db, "take", |c| take(c, key, clock.now())) })
    }

    fn bind(
        &self,
        key: PendingKey,
        who: PendingPrincipal,
    ) -> BoxFut<'_, Result<PendingBind, PendingStoreError>> {
        let db = &self.db;
        let clock = &*self.clock;
        Box::pin(async move {
            let who = &who;
            call!(db, "bind", |c| bind(c, key, who, clock.now()))
        })
    }

    fn mark_stale(&self, key: PendingKey) -> BoxFut<'_, Result<PendingMark, PendingStoreError>> {
        let db = &self.db;
        let clock = &*self.clock;
        Box::pin(async move { call!(db, "mark_stale", |c| mark_stale(c, key, clock.now())) })
    }

    fn unmark_stale(&self, key: PendingKey) -> BoxFut<'_, Result<(), PendingStoreError>> {
        let db = &self.db;
        let clock = &*self.clock;
        Box::pin(async move { call!(db, "unmark_stale", |c| unmark_stale(c, key, clock.now())) })
    }

    fn remove(&self, key: PendingKey) -> BoxFut<'_, Result<(), PendingStoreError>> {
        let db = &self.db;
        let clock = &*self.clock;
        Box::pin(async move { call!(db, "remove", |c| remove(c, key, clock.now())) })
    }
}

fn pending_error(e: SqliteError) -> PendingStoreError {
    PendingStoreError::Backend(Box::new(e))
}

/// A stale mark as stored, strictly: 0 or 1.
fn stale_of(n: i64) -> Result<bool, Fail> {
    match n {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Fail::Decode("a pending authorization's stale mark")),
    }
}

/// Deletes every row of either kind dead at `at`: its `expires_at` at or
/// before it (ADR-0024 Q2), through the index on `expires_at`.
async fn sweep(c: &mut SqliteConnection, at: (i64, i32)) -> Result<(), Fail> {
    sqlx::query("DELETE FROM pending WHERE (expires_s, expires_ns) <= ($1, $2)")
        .bind(at.0)
        .bind(at.1)
        .execute(&mut *c)
        .await?;
    Ok(())
}

/// The row held under `key`, dead or alive.
async fn held(c: &mut SqliteConnection, key: PendingKey) -> Result<Option<Held>, Fail> {
    let Some(row) = sqlx::query(
        "SELECT fields, issuer, subject, stale, created_s, created_ns, expires_s, expires_ns \
         FROM pending WHERE kind = $1 AND key = $2",
    )
    .bind(kind_column(key.kind()))
    .bind(key.digest().as_slice())
    .fetch_optional(&mut *c)
    .await?
    else {
        return Ok(None);
    };
    Ok(Some(Held {
        fields: col(&row, 0)?,
        principal: person(col(&row, 1)?, col(&row, 2)?)?,
        stale: stale_of(col(&row, 3)?)?,
        created: (col(&row, 4)?, col(&row, 5)?),
        expires_at: (col(&row, 6)?, col(&row, 7)?),
    }))
}

/// Deletes the row under `key`, if one is held.
async fn delete(c: &mut SqliteConnection, key: PendingKey) -> Result<(), Fail> {
    sqlx::query("DELETE FROM pending WHERE kind = $1 AND key = $2")
        .bind(kind_column(key.kind()))
        .bind(key.digest().as_slice())
        .execute(&mut *c)
        .await?;
    Ok(())
}

/// The dead deleted first, so a refused put still deletes them and a dead
/// row holds no slot; then the refusal of a row under a key of the other
/// kind; then `Exists` for a live row under `key`, then the count of the
/// kind's live rows, stopped at its cap; then the insert (ADR-0024 Q1,
/// Q2, Q4). A row with no lifetime is dead at its put, so it is created
/// and never held, as the same call's delete would remove it.
///
/// The refusal is the inner `Err`: the call's work, its delete of the
/// dead, is committed, and the store answers it as an error; a `Fail`
/// rolls the whole call back.
async fn put(
    c: &mut SqliteConnection,
    key: PendingKey,
    row: &Put,
    lifetime: Duration,
    cap: usize,
    now: SystemTime,
) -> Result<Result<PendingPut, &'static str>, Fail> {
    let at = split(now)?;
    sweep(c, at).await?;
    if row.kind != key.kind() {
        return Ok(Err("a row put under a key of the other kind"));
    }
    let expires_at = now
        .checked_add(lifetime)
        .ok_or(Fail::OutOfRange("a lifetime"))?;
    let expires = split(expires_at)?;
    let kind = kind_column(key.kind());
    let digest = key.digest().as_slice();
    let found: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM pending WHERE kind = $1 AND key = $2")
            .bind(kind)
            .bind(digest)
            .fetch_optional(&mut *c)
            .await?;
    if found.is_some() {
        return Ok(Ok(PendingPut::Exists));
    }
    let live: i64 =
        sqlx::query_scalar("SELECT count(*) FROM (SELECT 1 FROM pending WHERE kind = $1 LIMIT $2)")
            .bind(kind)
            .bind(encode::limit(cap))
            .fetch_one(&mut *c)
            .await?;
    if live >= encode::limit(cap) {
        return Ok(Ok(PendingPut::AtCapacity));
    }
    if expires > at {
        sqlx::query(
            "INSERT INTO pending \
             (kind, key, issuer, subject, stale, created_s, created_ns, fields, \
             expires_s, expires_ns) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(kind)
        .bind(digest)
        .bind(row.issuer.as_deref())
        .bind(row.subject.as_deref())
        .bind(i64::from(row.stale))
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

/// The take judges its own row before the call's delete of the dead, so a
/// row still held when it died answers `Expired`; a row taken or expired
/// is deleted either way (ADR-0024 Q2).
async fn take(
    c: &mut SqliteConnection,
    key: PendingKey,
    now: SystemTime,
) -> Result<PendingTake, Fail> {
    let at = split(now)?;
    let answer = match held(c, key).await? {
        None => PendingTake::Unknown,
        Some(h) => {
            delete(c, key).await?;
            if at < h.expires_at {
                PendingTake::Taken(row_of(key.kind(), h)?)
            } else {
                PendingTake::Expired
            }
        }
    };
    sweep(c, at).await?;
    Ok(answer)
}

/// Binds a pending authorization bound to no one, keeps one bound to
/// `who`, and deletes one bound to another (D18a, D44); a login's key, or
/// none held after the delete of the dead, is `Gone`.
async fn bind(
    c: &mut SqliteConnection,
    key: PendingKey,
    who: &PendingPrincipal,
    now: SystemTime,
) -> Result<PendingBind, Fail> {
    sweep(c, split(now)?).await?;
    if key.kind() != PendingKind::Authorization {
        return Ok(PendingBind::Gone);
    }
    let Some(mut h) = held(c, key).await? else {
        return Ok(PendingBind::Gone);
    };
    match &h.principal {
        Some(bound) if bound != who => {
            delete(c, key).await?;
            return Ok(PendingBind::Discarded);
        }
        Some(_) => {}
        None => {
            sqlx::query(
                "UPDATE pending SET issuer = $1, subject = $2 WHERE kind = $3 AND key = $4",
            )
            .bind(who.issuer.as_str().as_bytes())
            .bind(who.subject.as_str().as_bytes())
            .bind(kind_column(key.kind()))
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
    c: &mut SqliteConnection,
    key: PendingKey,
    now: SystemTime,
) -> Result<PendingMark, Fail> {
    sweep(c, split(now)?).await?;
    if key.kind() != PendingKind::Authorization {
        return Ok(PendingMark::Gone);
    }
    let stale: Option<i64> =
        sqlx::query_scalar("SELECT stale FROM pending WHERE kind = $1 AND key = $2")
            .bind(kind_column(key.kind()))
            .bind(key.digest().as_slice())
            .fetch_optional(&mut *c)
            .await?;
    let Some(stale) = stale else {
        return Ok(PendingMark::Gone);
    };
    if stale_of(stale)? {
        return Ok(PendingMark::Already);
    }
    sqlx::query("UPDATE pending SET stale = 1 WHERE kind = $1 AND key = $2")
        .bind(kind_column(key.kind()))
        .bind(key.digest().as_slice())
        .execute(&mut *c)
        .await?;
    Ok(PendingMark::First)
}

/// Clears the stale mark of the pending authorization under `key`, if one
/// is held after the delete of the dead (D53).
async fn unmark_stale(
    c: &mut SqliteConnection,
    key: PendingKey,
    now: SystemTime,
) -> Result<(), Fail> {
    sweep(c, split(now)?).await?;
    if key.kind() == PendingKind::Authorization {
        sqlx::query("UPDATE pending SET stale = 0 WHERE kind = $1 AND key = $2")
            .bind(kind_column(key.kind()))
            .bind(key.digest().as_slice())
            .execute(&mut *c)
            .await?;
    }
    Ok(())
}

/// Deletes the dead, then the row under `key`, of either kind.
async fn remove(c: &mut SqliteConnection, key: PendingKey, now: SystemTime) -> Result<(), Fail> {
    sweep(c, split(now)?).await?;
    delete(c, key).await
}
