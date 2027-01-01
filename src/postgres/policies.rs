//! [`PostgresPolicyStore`]: the policies in force on Postgres, both
//! sources in one row (ADR-0021 D90; #25 increment 6's pool and
//! transactions).

use std::sync::Arc;

use crate::policy::{gate, Policies, PolicyStore, PolicyStoreError, Probe};
use crate::sql_encode::{self as encode, PolicyCache};
use crate::BoxFut;

use super::{col, Db, Fail, Mode, PostgresError};

/// A [`PolicyStore`] on Postgres, made by
/// [`super::PostgresConfig::policy_store`], on a pool of its own. The
/// policies in force are one row: the two sources [`Policies::parse`]
/// read, and a generation that moves by one at each replacement.
///
/// Every [`PolicyStore::current`] reads the generation, in one read-only
/// snapshot with the sources it reads, so a replacement committed by any
/// instance is read by every instance at its next call: no check decides
/// on a replaced set (ADR-0022 D95). The handle parses the sources again
/// only when the generation has moved. A call that cannot reach the
/// database is a store error, and the check makes no decision; that is
/// the cost of the zero bound, a database outage fails every check that
/// reads policies. Before anything was written, `current` answers
/// [`PolicyStoreError::Empty`].
///
/// A replacement locks the row, so replacements from several instances
/// are serialized and none is lost to another; it takes no other lock.
/// [`PostgresPolicyStore::with_probes`] gates this handle's replacements,
/// in this process: another instance's probes do not run on them.
#[derive(Debug)]
pub struct PostgresPolicyStore {
    db: Db,
    cache: PolicyCache,
    probes: Vec<Probe>,
}

impl PostgresPolicyStore {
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
    /// not run against them: reading it is a call on the database.
    #[must_use]
    pub fn with_probes(mut self, probes: Vec<Probe>) -> Self {
        self.probes = probes;
        self
    }
}

fn policy_error(e: PostgresError) -> PolicyStoreError {
    PolicyStoreError::Backend(Box::new(e))
}

impl PolicyStore for PostgresPolicyStore {
    fn current(&self) -> BoxFut<'_, Result<Arc<Policies>, PolicyStoreError>> {
        let (db, cache) = (&self.db, &self.cache);
        Box::pin(async move {
            // One snapshot: the generation and the sources it names are
            // read together, never a generation and a later write's text.
            let got = db
                .transact("current", Mode::Snapshot, move |mut tx| async move {
                    let got: Result<Option<Arc<Policies>>, Fail> = async {
                        let generation: i64 = sqlx::query_scalar(
                            db.sql("SELECT generation FROM $S.policies WHERE id = 1"),
                        )
                        .fetch_optional(&mut *tx)
                        .await?
                        .ok_or(Fail::Decode(
                            "the policies' row, which schema version 2 makes",
                        ))?;
                        if let Some(held) = cache.at(generation) {
                            return Ok(Some(held));
                        }
                        let row = sqlx::query(
                            db.sql("SELECT policy, schema FROM $S.policies WHERE id = 1"),
                        )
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
            db.transact("replace", Mode::Write, move |mut tx| async move {
                let got: Result<(), Fail> = async {
                    // The row's lock, held to commit, serializes
                    // replacements: the generation read here is the one
                    // the update replaces, and the next is added in Rust
                    // and checked.
                    let stored: i64 = sqlx::query_scalar(
                        db.sql("SELECT generation FROM $S.policies WHERE id = 1 FOR UPDATE"),
                    )
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or(Fail::Decode(
                        "the policies' row, which schema version 2 makes",
                    ))?;
                    let next = encode::next_policy_generation(stored)?;
                    sqlx::query(db.sql(
                        "UPDATE $S.policies SET generation = $1, policy = $2, schema = $3 \
                         WHERE id = 1",
                    ))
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
