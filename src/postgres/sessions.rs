//! [`PostgresSessionStore`]: sessions on Postgres, by the digest of their
//! id (ADR-0021 D90, D92; #25 increment 6's pool and transactions).

use std::time::SystemTime;

use sqlx::PgConnection;

use crate::principal::{IssuerId, SubjectId};
use crate::session::{
    forgettable_by, sort_sessions, SessionDigest, SessionRecord, SessionStore, StoreError,
    FORGOTTEN_PER_SAVE,
};
use crate::sql_encode as encode;
use crate::{BoxFut, StoreImport};

use super::{col, Db, Fail, Mode, PostgresError};

/// A [`SessionStore`] on Postgres, made by
/// [`super::PostgresConfig::session_store`], on a pool of its own. A
/// session is one row under the digest of its id: the database, and every
/// backup of it, holds no working cookie (ADR-0021 D92). Each call is one
/// transaction, as the grant store's are, and waits for no row but the
/// session's own.
///
/// A session is kept until it is revoked, replaced or forgotten: each save
/// deletes, in its transaction, up to 100 sessions
/// [`crate::SESSION_KEPT_AFTER_EXPIRY`] past their expiry, the oldest
/// first, through an index on the expiry (schema version 6). A row another
/// call holds is left for a later save. Until a save deletes it, an
/// expired session's load is answered, and the caller checks its expiry.
///
/// Each row also carries the person digest of its issuer and subject,
/// the grant store's key of that principal, which
/// [`SessionStore::sessions_of`] reads through an index (schema version
/// 3). Every row has one: the floor is 3, so no older janiform runs on
/// the schema and writes a row without it, and a save under a stored
/// digest replaces it with the new record's. janiform's callback never
/// saves two records under one digest: each sign-in is a new session id.
///
/// [`SessionStore::export`] is one `REPEATABLE READ` read-only
/// transaction, and [`SessionStore::import`] one transaction that locks
/// the table against writers (`EXCLUSIVE`) before its emptiness check, so
/// no write falls between the check and its inserts (ADR-0023 D102,
/// D104). Both are bounded by
/// [`super::PostgresConfig::with_export_timeout`] in place of the
/// statement and call timeouts, as the grant store's are.
#[derive(Debug)]
pub struct PostgresSessionStore {
    db: Db,
}

impl PostgresSessionStore {
    pub(super) fn new(db: Db) -> Self {
        Self { db }
    }
}

fn session_error(e: PostgresError) -> StoreError {
    StoreError::Backend(Box::new(e))
}

impl SessionStore for PostgresSessionStore {
    fn load(&self, digest: SessionDigest) -> BoxFut<'_, Result<Option<SessionRecord>, StoreError>> {
        let db = &self.db;
        Box::pin(async move {
            db.transact("load", Mode::Write, move |mut tx| async move {
                let got: Result<Option<SessionRecord>, Fail> = async {
                    let Some(row) = sqlx::query(db.sql(
                        "SELECT issuer, subject, expires_s, expires_ns, auth_s, auth_ns \
                         FROM $S.sessions WHERE digest = $1",
                    ))
                    .bind(digest.as_bytes().as_slice())
                    .fetch_optional(&mut *tx)
                    .await?
                    else {
                        return Ok(None);
                    };
                    Ok(Some(encode::session_record(
                        digest,
                        col(&row, 0)?,
                        col(&row, 1)?,
                        (col(&row, 2)?, col(&row, 3)?),
                        (col(&row, 4)?, col(&row, 5)?),
                    )?))
                }
                .await;
                (tx, got)
            })
            .await
            .map_err(session_error)
        })
    }

    fn save(&self, rec: SessionRecord, now: SystemTime) -> BoxFut<'_, Result<(), StoreError>> {
        let db = &self.db;
        Box::pin(async move {
            let out_of_range = |e| session_error(super::backend("save", Fail::from(e)));
            let row = encode::session_columns(&rec).map_err(out_of_range)?;
            let by = forgettable_by(now)
                .map(encode::split)
                .transpose()
                .map_err(out_of_range)?;
            let row = &row;
            db.transact("save", Mode::Write, move |mut tx| async move {
                let got: Result<(), Fail> = async {
                    // Before the write, so the record saved stays. Two
                    // saves at once each skip the rows the other holds, as
                    // the grant store's sweeps do.
                    if let Some(by) = by {
                        sqlx::query(db.sql(
                            "DELETE FROM $S.sessions WHERE digest IN (SELECT digest \
                             FROM $S.sessions WHERE (expires_s, expires_ns) <= ($1, $2) \
                             ORDER BY expires_s, expires_ns LIMIT $3 FOR UPDATE SKIP LOCKED)",
                        ))
                        .bind(by.0)
                        .bind(by.1)
                        .bind(FORGOTTEN_PER_SAVE as i64)
                        .execute(&mut *tx)
                        .await?;
                    }
                    sqlx::query(db.sql(
                        "INSERT INTO $S.sessions \
                         (digest, issuer, subject, person_h, expires_s, expires_ns, auth_s, \
                         auth_ns) \
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
                         ON CONFLICT (digest) DO UPDATE SET \
                         issuer = EXCLUDED.issuer, subject = EXCLUDED.subject, \
                         person_h = EXCLUDED.person_h, \
                         expires_s = EXCLUDED.expires_s, expires_ns = EXCLUDED.expires_ns, \
                         auth_s = EXCLUDED.auth_s, auth_ns = EXCLUDED.auth_ns",
                    ))
                    .bind(row.digest)
                    .bind(row.issuer)
                    .bind(row.subject)
                    .bind(row.person.as_slice())
                    .bind(row.expires.0)
                    .bind(row.expires.1)
                    .bind(row.auth.0)
                    .bind(row.auth.1)
                    .execute(&mut *tx)
                    .await?;
                    Ok(())
                }
                .await;
                (tx, got)
            })
            .await
            .map_err(session_error)
        })
    }

    fn revoke(&self, digest: SessionDigest) -> BoxFut<'_, Result<(), StoreError>> {
        let db = &self.db;
        Box::pin(async move {
            db.transact("revoke", Mode::Write, move |mut tx| async move {
                let got: Result<(), Fail> = async {
                    sqlx::query(db.sql("DELETE FROM $S.sessions WHERE digest = $1"))
                        .bind(digest.as_bytes().as_slice())
                        .execute(&mut *tx)
                        .await?;
                    Ok(())
                }
                .await;
                (tx, got)
            })
            .await
            .map_err(session_error)
        })
    }

    fn sessions_of<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
    ) -> BoxFut<'a, Result<Vec<SessionDigest>, StoreError>> {
        let db = &self.db;
        Box::pin(async move {
            db.transact("sessions_of", Mode::Write, move |mut tx| async move {
                let got: Result<Vec<SessionDigest>, Fail> = async {
                    // By the person digest, through its index; every row
                    // has one, since no janiform below the floor, 3, writes
                    // here. The issuer and subject are matched too, so the
                    // digest only finds candidates (ADR-0021 D91).
                    let rows = sqlx::query(db.sql(
                        "SELECT digest FROM $S.sessions \
                         WHERE person_h = $1 AND issuer = $2 AND subject = $3",
                    ))
                    .bind(encode::person_key(
                        issuer.as_str().as_bytes(),
                        subject.as_str().as_bytes(),
                    ))
                    .bind(issuer.as_str().as_bytes())
                    .bind(subject.as_str().as_bytes())
                    .fetch_all(&mut *tx)
                    .await?;
                    rows.iter()
                        .map(|row| Ok(encode::session_digest(col(row, 0)?)?))
                        .collect()
                }
                .await;
                (tx, got)
            })
            .await
            .map_err(session_error)
        })
    }

    fn export(&self, now: SystemTime) -> BoxFut<'_, Result<Vec<SessionRecord>, StoreError>> {
        let db = &self.db;
        Box::pin(async move {
            db.transact_whole("export", Mode::Snapshot, move |mut tx| async move {
                let got = live(&mut tx, db, now).await;
                (tx, got)
            })
            .await
            .map_err(session_error)
        })
    }

    fn import(
        &self,
        sessions: Vec<SessionRecord>,
        now: SystemTime,
    ) -> BoxFut<'_, Result<StoreImport, StoreError>> {
        let db = &self.db;
        Box::pin(async move {
            let rows = sessions
                .iter()
                .map(encode::session_columns)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| session_error(super::backend("import", Fail::from(e))))?;
            let rows = &rows;
            db.transact_whole("import", Mode::Write, move |mut tx| async move {
                let got: Result<StoreImport, Fail> = async {
                    sqlx::query(db.sql("LOCK TABLE $S.sessions IN EXCLUSIVE MODE"))
                        .execute(&mut *tx)
                        .await?;
                    if !live(&mut tx, db, now).await?.is_empty() {
                        return Ok(StoreImport::NotEmpty);
                    }
                    // Every session held is expired, and may go; a plain
                    // insert meets the key's constraint for a digest given
                    // twice, and the whole step is rolled back.
                    sqlx::query(db.sql("DELETE FROM $S.sessions"))
                        .execute(&mut *tx)
                        .await?;
                    for row in rows {
                        sqlx::query(db.sql(
                            "INSERT INTO $S.sessions \
                             (digest, issuer, subject, person_h, expires_s, expires_ns, \
                             auth_s, auth_ns) \
                             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                        ))
                        .bind(row.digest)
                        .bind(row.issuer)
                        .bind(row.subject)
                        .bind(row.person.as_slice())
                        .bind(row.expires.0)
                        .bind(row.expires.1)
                        .bind(row.auth.0)
                        .bind(row.auth.1)
                        .execute(&mut *tx)
                        .await?;
                    }
                    Ok(StoreImport::Imported)
                }
                .await;
                (tx, got)
            })
            .await
            .map_err(session_error)
        })
    }

    fn holds_workspaces(&self) -> BoxFut<'_, Result<bool, StoreError>> {
        Box::pin(async move { self.db.holds_workspaces().await.map_err(session_error) })
    }
}

/// Every session live at `now`, sorted by digest bytes, read on the
/// call's transaction.
async fn live(c: &mut PgConnection, db: &Db, now: SystemTime) -> Result<Vec<SessionRecord>, Fail> {
    let at = encode::split(now)?;
    let rows = sqlx::query(db.sql(
        "SELECT digest, issuer, subject, expires_s, expires_ns, auth_s, auth_ns \
         FROM $S.sessions WHERE (expires_s, expires_ns) > ($1, $2)",
    ))
    .bind(at.0)
    .bind(at.1)
    .fetch_all(&mut *c)
    .await?;
    let mut found = rows
        .iter()
        .map(|row| {
            Ok(encode::session_record(
                encode::session_digest(col(row, 0)?)?,
                col(row, 1)?,
                col(row, 2)?,
                (col(row, 3)?, col(row, 4)?),
                (col(row, 5)?, col(row, 6)?),
            )?)
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    sort_sessions(&mut found);
    Ok(found)
}
