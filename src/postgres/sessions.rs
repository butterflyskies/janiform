//! [`PostgresSessionStore`]: sessions on Postgres, by the digest of their
//! id (ADR-0021 D90, D92; #25 increment 6's pool and transactions).

use crate::principal::{IssuerId, SubjectId};
use crate::session::{SessionDigest, SessionRecord, SessionStore, StoreError};
use crate::sql_encode as encode;
use crate::BoxFut;

use super::{col, Db, Fail, Mode, PostgresError};

/// A [`SessionStore`] on Postgres, made by
/// [`super::PostgresConfig::session_store`], on a pool of its own. A
/// session is one row under the digest of its id: the database, and every
/// backup of it, holds no working cookie (ADR-0021 D92). Each call is one
/// transaction, as the grant store's are, and locks no row but the
/// session's own.
///
/// A session is kept until it is revoked or replaced: the trait gives a
/// store no clock, so an expired session is kept, and its load answered,
/// until then; the caller checks its expiry.
///
/// Each row also carries the person digest of its issuer and subject,
/// the grant store's key of that principal, which
/// [`SessionStore::sessions_of`] reads through an index (schema version
/// 3). A row a version-2 janiform wrote, running beside this one in a
/// rolling deploy or after a rollback, has none and is still found, by its
/// issuer and subject; one it saved again as another person's keeps the
/// old digest and is not found for the new person until this release
/// saves it again. janiform's callback never saves two records under one
/// digest: each sign-in is a new session id.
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

    fn save(&self, rec: SessionRecord) -> BoxFut<'_, Result<(), StoreError>> {
        let db = &self.db;
        Box::pin(async move {
            let row = encode::session_columns(&rec)
                .map_err(|e| session_error(super::backend("save", Fail::from(e))))?;
            let row = &row;
            db.transact("save", Mode::Write, move |mut tx| async move {
                let got: Result<(), Fail> = async {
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
                    // By the person digest, through its index; a row a
                    // version-2 janiform wrote has none, and is read by its
                    // issuer and subject. Both are matched on every row, so
                    // the digest only finds candidates (ADR-0021 D91).
                    let rows = sqlx::query(db.sql(
                        "SELECT digest FROM $S.sessions \
                         WHERE (person_h = $1 OR person_h IS NULL) \
                         AND issuer = $2 AND subject = $3",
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
}
