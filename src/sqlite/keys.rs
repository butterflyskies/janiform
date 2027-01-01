//! [`SqliteSigningKeyStore`]: the key ring in one row (ADR-0012,
//! ADR-0014; #72, ADR-0019 D80).

use crate::keys::{CompareAndSet, KeyRing, KeyStoreError, SigningKeyStore};
use crate::sql_encode as encode;
use crate::BoxFut;

use super::{col, Db, Fail, SqliteError};

/// A [`SigningKeyStore`] in the SQLite file (#72), made by
/// [`super::SqliteStore::signing_key_store`], on the file's one
/// connection. The ring is one row: its generation and `KeyRing`'s serde
/// form, which carries the private seeds, unencrypted. They are in the
/// file and in every copy of it, which its owner protects (ADR-0012).
///
/// [`SigningKeyStore::replace`] is one conditional `UPDATE` on the
/// generation, both generations bound as values: one row changed is
/// `Replaced`, none `Conflict` (ADR-0019 D80).
#[derive(Debug)]
pub struct SqliteSigningKeyStore {
    // `pub(super)` for the structural guard in `super::tests`.
    pub(super) db: Db,
}

impl SqliteSigningKeyStore {
    pub(super) fn new(db: Db) -> Self {
        Self { db }
    }
}

fn key_error(e: SqliteError) -> KeyStoreError {
    KeyStoreError::Backend(Box::new(e))
}

impl SigningKeyStore for SqliteSigningKeyStore {
    fn load(&self) -> BoxFut<'_, Result<KeyRing, KeyStoreError>> {
        let db = &self.db;
        Box::pin(async move {
            db.transact("load", move |mut tx| async move {
                let got: Result<KeyRing, Fail> = async {
                    let row = sqlx::query("SELECT ring FROM key_ring WHERE id = 1")
                        .fetch_optional(&mut *tx)
                        .await?
                        .ok_or(Fail::Decode("the key ring's row, which the open makes"))?;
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
            db.transact("replace", move |mut tx| async move {
                let got: Result<CompareAndSet, Fail> = async {
                    // The stored generation is the ring's own, bound: SQL
                    // never computes on it (ADR-0019 D80).
                    let changed = sqlx::query(
                        "UPDATE key_ring SET generation = $1, ring = $2 \
                         WHERE id = 1 AND generation = $3",
                    )
                    .bind(encode::bits(ring.generation()))
                    .bind(text.as_str())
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
