//! [`SqlitePolicyStore`]: the policies in force in the SQLite file, both
//! sources in one row (ADR-0021 D90; ADR-0019 D79, D80).

use std::sync::Arc;

use crate::policy::{gate, Policies, PolicyStore, PolicyStoreError, Probe};
use crate::sql_encode::{self as encode, PolicyCache};
use crate::BoxFut;

use super::{col, Db, Fail, SqliteError};

/// A [`PolicyStore`] in the SQLite file, made by
/// [`super::SqliteStore::policy_store`], on the file's one connection.
/// The policies in force are one row: the two sources
/// [`Policies::parse`] read, and a generation that moves by one at each
/// replacement.
///
/// Every [`PolicyStore::current`] reads the generation, one transaction
/// on the connection, so a replacement is read by every handle at its
/// next call: no check decides on a replaced set (ADR-0022 D95). The
/// handle parses the sources again only when the generation has moved. A
/// call that cannot read the file is a store error, and the check makes
/// no decision. Before anything was written, `current` answers
/// [`PolicyStoreError::Empty`].
///
/// [`SqlitePolicyStore::with_probes`] gates this handle's replacements, in
/// this process, as [`crate::MemoryPolicyStore`]'s probes gate its own.
#[derive(Debug)]
pub struct SqlitePolicyStore {
    // `pub(super)` for the structural guard in `super::tests`.
    pub(super) db: Db,
    pub(super) cache: PolicyCache,
    pub(super) probes: Vec<Probe>,
}

impl SqlitePolicyStore {
    pub(super) fn new(db: Db) -> Self {
        Self {
            db,
            cache: PolicyCache::default(),
            probes: Vec::new(),
        }
    }

    /// Registers `probes`, which every later [`PolicyStore::replace`]
    /// through this handle runs against its candidate before it writes,
    /// refusing it with [`PolicyStoreError::Refused`]. Unlike
    /// [`crate::MemoryPolicyStore::with_probes`], the set already stored is
    /// not run against them: reading it is a call on the file.
    #[must_use]
    pub fn with_probes(mut self, probes: Vec<Probe>) -> Self {
        self.probes = probes;
        self
    }
}

fn policy_error(e: SqliteError) -> PolicyStoreError {
    PolicyStoreError::Backend(Box::new(e))
}

impl PolicyStore for SqlitePolicyStore {
    fn current(&self) -> BoxFut<'_, Result<Arc<Policies>, PolicyStoreError>> {
        let (db, cache) = (&self.db, &self.cache);
        Box::pin(async move {
            let got = db
                .transact("current", move |mut tx| async move {
                    let got: Result<Option<Arc<Policies>>, Fail> = async {
                        let generation: i64 =
                            sqlx::query_scalar("SELECT generation FROM policies WHERE id = 1")
                                .fetch_optional(&mut *tx)
                                .await?
                                .ok_or(Fail::Decode(
                                    "the policies' row, which schema version 2 makes",
                                ))?;
                        if let Some(held) = cache.at(generation) {
                            return Ok(Some(held));
                        }
                        let row = sqlx::query("SELECT policy, schema FROM policies WHERE id = 1")
                            .fetch_one(&mut *tx)
                            .await?;
                        Ok(cache.parse(generation, col(&row, 0)?, col(&row, 1)?)?)
                    }
                    .await;
                    (tx, got)
                })
                .await
                .map_err(policy_error)?;
            got.ok_or(PolicyStoreError::Empty)
        })
    }

    fn replace(&self, policies: Policies) -> BoxFut<'_, Result<(), PolicyStoreError>> {
        let db = &self.db;
        Box::pin(async move {
            gate(&policies, &self.probes).map_err(PolicyStoreError::Refused)?;
            let policies = &policies;
            db.transact("replace", move |mut tx| async move {
                let got: Result<(), Fail> = async {
                    let stored: i64 =
                        sqlx::query_scalar("SELECT generation FROM policies WHERE id = 1")
                            .fetch_optional(&mut *tx)
                            .await?
                            .ok_or(Fail::Decode(
                                "the policies' row, which schema version 2 makes",
                            ))?;
                    // Read and written in one `BEGIN IMMEDIATE` transaction
                    // on the one connection; the next generation is added
                    // in Rust and bound (ADR-0019 D80).
                    let next = encode::next_policy_generation(stored)?;
                    sqlx::query(
                        "UPDATE policies SET generation = $1, policy = $2, schema = $3 \
                         WHERE id = 1",
                    )
                    .bind(next)
                    .bind(policies.policy_source())
                    .bind(policies.schema_source())
                    .execute(&mut *tx)
                    .await?;
                    Ok(())
                }
                .await;
                (tx, got)
            })
            .await
            .map_err(policy_error)
        })
    }

    fn holds_workspaces(&self) -> BoxFut<'_, Result<bool, PolicyStoreError>> {
        Box::pin(async move { self.db.holds_workspaces().await.map_err(policy_error) })
    }
}
