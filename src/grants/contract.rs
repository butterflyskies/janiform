//! The `GrantStore` contract a host runs against its own store (#25
//! increment 5; ADR-0003, "Storage contracts run against every backend").
//! Janiform's own tests run it against [`super::MemoryGrantStore`]; a host
//! with another backend calls [`grant_store_contract`] from a test of its
//! own.
//!
//! The cases: a client assertion's `jti` is single-use (invariant 23); a
//! code is taken at most once (11); the admission caps on live codes and
//! grants (30, 43); a refresh token rotates at most once, and a used one
//! revokes its grant even when expired (20); the grant's end is the one
//! given at activation, whatever a rotation's `next` names (20, D6); a
//! revoked grant never rotates again (21); `revoke_subject` advances the
//! generation, and a take after it is at the new one (45);
//! `issue_service` raises a service account's `live_until`, so a
//! revocation after it writes the subject's entry, and an issuance after
//! the revocation answers the new generation (45, 46); the revocation
//! list's entries and their expiry (46). The races run through two
//! handles onto one store.
//!
//! Names and shape are provisional (increment 5).

use std::sync::Arc;

use super::GrantStore;

/// The admission caps of the store under test, as its host set them
/// (invariants 30 and 43): the cases fill each cap and check that the next
/// write is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContractCaps {
    /// Live codes per client.
    pub codes_per_client: usize,
    /// Live codes per principal at one client (D54).
    pub codes_per_principal: usize,
    /// Live codes per principal across all clients (D57).
    pub codes_per_principal_total: usize,
    /// Live grants per principal and per client.
    pub grants: usize,
}

/// One case of the contract the store failed, by name, with what it did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractFailure {
    /// The case, a stable name.
    pub case: &'static str,
    /// What the store answered, and what the case expected.
    pub detail: String,
}

/// Runs every case of the `GrantStore` contract. `open` makes a fresh,
/// empty store and answers two handles onto it, as two instances of a
/// host would hold it; each case calls it once. `caps` are the caps that
/// store was made with.
///
/// The races run their calls together on the caller's task, polled at
/// once, so a networked backend sees them overlap; a backend that answers
/// within one poll sees them in some order, which the contract allows.
///
/// # Errors
///
/// Every case the store failed, in the order run.
pub async fn grant_store_contract<F>(
    open: F,
    caps: ContractCaps,
) -> Result<(), Vec<ContractFailure>>
where
    F: Fn() -> [Arc<dyn GrantStore>; 2],
{
    let _ = (open, caps);
    todo!("increment 5: the host-runnable GrantStore contract")
}
