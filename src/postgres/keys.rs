//! [`PostgresSigningKeyStore`]: the key ring in one row (ADR-0012,
//! ADR-0014; #25 increment 6).

use crate::keys::{CompareAndSet, KeyRing, KeyStoreError, SigningKeyStore};
use crate::sql_encode as encode;
use crate::BoxFut;

use super::{col, Db, Fail, Mode, PostgresError};

/// A [`SigningKeyStore`] on Postgres (#25 increment 6), made by
/// [`super::PostgresConfig::signing_key_store`]. The ring is one row: its
/// generation and `KeyRing`'s serde form, which carries the private seeds,
/// unencrypted. A host that keeps its keys here has them in this database
/// and in every backup of it, and protects both (ADR-0012); one that keeps
/// them in a secret manager uses its own store for them, beside the
/// Postgres grant store (D2).
///
/// [`SigningKeyStore::replace`] is one conditional `UPDATE` on the
/// generation: one row changed is `Replaced`, none `Conflict` (D5).
#[derive(Debug)]
pub struct PostgresSigningKeyStore {
    db: Db,
}

impl PostgresSigningKeyStore {
    pub(super) fn new(db: Db) -> Self {
        Self { db }
    }
}

fn key_error(e: PostgresError) -> KeyStoreError {
    KeyStoreError::Backend(Box::new(e))
}

impl SigningKeyStore for PostgresSigningKeyStore {
    fn load(&self) -> BoxFut<'_, Result<KeyRing, KeyStoreError>> {
        let db = &self.db;
        Box::pin(async move {
            db.transact("load", Mode::Write, move |mut tx| async move {
                let got: Result<KeyRing, Fail> = async {
                    let row = sqlx::query(db.sql("SELECT ring FROM $S.key_ring WHERE id = 1"))
                        .fetch_optional(&mut *tx)
                        .await?
                        .ok_or(Fail::Decode(
                            "the key ring's row, which schema version 1 makes",
                        ))?;
                    match col::<Option<String>>(&row, 0)? {
                        None => Ok(KeyRing::default()),
                        Some(text) => {
                            serde_json::from_str(&text).map_err(|_| Fail::Decode("the key ring"))
                        }
                    }
                }
                .await;
                (tx, got)
            })
            .await
            .map_err(key_error)
        })
    }

    fn replace(
        &self,
        expected_generation: u64,
        ring: KeyRing,
    ) -> BoxFut<'_, Result<CompareAndSet, KeyStoreError>> {
        let db = &self.db;
        Box::pin(async move {
            let text = serde_json::to_string(&ring)
                .map_err(|e| sqlx::Error::Encode(Box::new(e)))
                .map_err(|e| key_error(super::backend("replace", Fail::from(e))))?;
            let text = &text;
            let ring = &ring;
            db.transact("replace", Mode::Write, move |mut tx| async move {
                let got: Result<CompareAndSet, Fail> = async {
                    let changed = sqlx::query(db.sql(
                        "UPDATE $S.key_ring SET generation = $1, ring = $2 \
                         WHERE id = 1 AND generation = $3",
                    ))
                    .bind(encode::bits(ring.generation()))
                    .bind(text)
                    .bind(encode::bits(expected_generation))
                    .execute(&mut *tx)
                    .await?
                    .rows_affected();
                    Ok(if changed == 1 {
                        CompareAndSet::Replaced
                    } else {
                        CompareAndSet::Conflict
                    })
                }
                .await;
                (tx, got)
            })
            .await
            .map_err(key_error)
        })
    }

    fn holds_workspaces(&self) -> BoxFut<'_, Result<bool, KeyStoreError>> {
        Box::pin(async move { self.db.holds_workspaces().await.map_err(key_error) })
    }
}
