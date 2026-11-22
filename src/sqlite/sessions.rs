//! [`SqliteSessionStore`]: sessions in the SQLite file, by the digest of
//! their id (ADR-0021 D90, D92; ADR-0019 D79, D80).

use crate::principal::{IssuerId, SubjectId};
use crate::session::{SessionDigest, SessionRecord, SessionStore, StoreError};
use crate::sql_encode as encode;
use crate::BoxFut;

use super::{col, Db, Fail, SqliteError};

/// A [`SessionStore`] in the SQLite file, made by
/// [`super::SqliteStore::session_store`], on the file's one connection.
/// A session is one row under the digest of its id: the file, and every
/// copy of it, holds no working cookie (ADR-0021 D92). Each call is one
/// `BEGIN IMMEDIATE` transaction, and waits for the connection behind the
/// calls queued before it, so a session's `load`, on every authenticated
/// request, takes its turn with the grant store's writes (ADR-0021,
/// Consequences).
///
/// A session is kept until it is revoked or replaced: the trait gives a
/// store no clock, so an expired session is kept, and its load answered,
/// until then; the caller checks its expiry.
#[derive(Debug)]
pub struct SqliteSessionStore {
    // `pub(super)` for the structural guard in `super::tests`.
    pub(super) db: Db,
}

impl SqliteSessionStore {
    pub(super) fn new(db: Db) -> Self {
        Self { db }
    }
}

fn session_error(e: SqliteError) -> StoreError {
    StoreError::Backend(Box::new(e))
}

impl SessionStore for SqliteSessionStore {
    fn load(&self, digest: SessionDigest) -> BoxFut<'_, Result<Option<SessionRecord>, StoreError>> {
        let db = &self.db;
        Box::pin(async move {
            db.transact("load", move |mut tx| async move {
                let got: Result<Option<SessionRecord>, Fail> = async {
                    let Some(row) = sqlx::query(
                        "SELECT issuer, subject, expires_s, expires_ns, auth_s, auth_ns \
                         FROM sessions WHERE digest = $1",
                    )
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

    fn save(&self, rec: SessionRecord) -> BoxFut<'_, Result<(), StoreError>> {
        let db = &self.db;
        Box::pin(async move {
            let row = encode::session_columns(&rec)
                .map_err(|e| session_error(super::backend("save", Fail::from(e))))?;
            let row = &row;
            db.transact("save", move |mut tx| async move {
                let got: Result<(), Fail> = async {
                    sqlx::query(
                        "INSERT INTO sessions \
                         (digest, issuer, subject, expires_s, expires_ns, auth_s, auth_ns) \
                         VALUES ($1, $2, $3, $4, $5, $6, $7) \
                         ON CONFLICT (digest) DO UPDATE SET \
                         issuer = excluded.issuer, subject = excluded.subject, \
                         expires_s = excluded.expires_s, expires_ns = excluded.expires_ns, \
                         auth_s = excluded.auth_s, auth_ns = excluded.auth_ns",
                    )
                    .bind(row.digest)
                    .bind(row.issuer)
                    .bind(row.subject)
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
            db.transact("revoke", move |mut tx| async move {
                let got: Result<(), Fail> = async {
                    sqlx::query("DELETE FROM sessions WHERE digest = $1")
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
            db.transact("sessions_of", move |mut tx| async move {
                let got: Result<Vec<SessionDigest>, Fail> = async {
                    let rows = sqlx::query(
                        "SELECT digest FROM sessions WHERE issuer = $1 AND subject = $2",
                    )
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
}
