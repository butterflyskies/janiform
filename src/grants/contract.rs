//! The `GrantStore` contract a host runs against its own store (#25
//! increment 5; ADR-0003, "Storage contracts run against every backend").
//! Janiform's own tests run it against [`super::MemoryGrantStore`]; a host
//! with another backend calls [`grant_store_contract`] from a test of its
//! own.
//!
//! The cases, with the invariant each holds, are listed in the doc of
//! [`grant_store_contract`], where a host reads them.
//!
//! Mutants the new cases of increment 6 are to fail under (ADR-0003),
//! each a defect of the memory store, by its name in
//! `scripts/mutants-contract.sh`, which applies each, runs the contract's
//! test targets, names the cases that failed, and reverts it (`sh
//! scripts/mutants-contract.sh`). The cases given are those that failed in
//! the script's first full run, on 2026-11-08, recorded on #73;
//! `take-split` was run again after the grant races' room changed:
//! - D13, the resource left out of a consent's key (`consent-no-resource`):
//!   `consent_keyed_by_all_four`, `consent_revoke_forgets_only_that_one`;
//! - D13, issuer and subject joined into one string (`consent-joined`):
//!   `consent_keyed_by_all_four`;
//! - D13, a put that keeps what was remembered (`consent-put-keeps`):
//!   `consent_put_replaces`;
//! - D13, a revocation that forgets every consent (`consent-revoke-all`):
//!   `consent_revoke_forgets_only_that_one`;
//! - 30, the cap per principal one too high (`cap-off-by-one`):
//!   `code_cap_per_principal` and `code_cap_race_per_principal`;
//! - 30 and 43, a put that counts under the lock and inserts after an
//!   await (`put-split`, a patch): only the races, `code_cap_race_per_principal`,
//!   `code_cap_race_across_clients` and `code_cap_race_per_client`;
//! - 30, a take that counts live grants and takes after an await
//!   (`take-split`, a patch): only the races, `grant_cap_race_per_client`
//!   and `grant_cap_race_per_principal`;
//! - 51, a cursor one past the last entry (`cursor-skip`):
//!   `revocation_cursor` and `revocation_cursor_race`;
//! - 51, an entry's number taken under the lock and the entry written
//!   after an await, as a bare sequence does (`cursor-gap`, a patch): only
//!   `revocation_cursor_race`.
//!
//! Added for the first round of review of #73 (reviews 2969 and 2970),
//! each with the case it is to fail, not yet confirmed by a run of the
//! script:
//! - 49, `revoke_client` skipping the client's `Pending` grants
//!   (`rc-skips-pending`): `revoke_client`;
//! - D74, `revoke_client` answering its entries and leaving none on the
//!   list (`rc-no-list-entry`): `revoke_client`;
//! - 45 and 46, `revoke_subject` revoking one grant of several
//!   (`rs-one-grant`), leaving no grant entry on the list
//!   (`rs-no-list-entry`), or answering none (`rs-entries-dropped`):
//!   `revoke_subject_reaches_every_grant`; `rs-one-grant-at-two` is the
//!   first judged on the memory store's run at a grant cap of two alone
//!   (review 2977, P3), where the case runs with one `Active` grant and
//!   one `Pending`;
//! - D6 to D8, a fresh take answering a blank `code_challenge`
//!   (`fresh-code-blank`), or `refresh` answering an empty scope
//!   (`view-scope-empty`), a blank resource (`view-resource-blank`) or
//!   the token's expiry for the grant's end (`view-end-wrong`):
//!   `records_come_back_as_stored`;
//! - 30, `Active` grants left out of the grant cap's count
//!   (`active-uncounted`): `grant_cap_counts_active_grants`;
//! - 30 and D47, a grant counted past its `live_until`
//!   (`dead-grant-counted`): `grant_cap_frees_a_dead_grant`;
//! - 30, a code counted at and after its `expires_at`
//!   (`dead-code-counted`): `code_cap_frees_a_dead_code`;
//! - 30, a take refused at the grant cap that leaves its code live, to be
//!   taken once a place is free (`capped-take-unspent`): `grant_cap`.
//!   The first three were caught before only by `tests/grant_store_codes.rs`,
//!   which runs against the memory store alone;
//! - 49, `revoke_client` revoking the grants, then forgetting the codes
//!   after an await (`revoke-client-split`, a patch):
//!   `take_racing_revoke_client`;
//! - 45, `revoke_subject` revoking the grants, then forgetting the codes
//!   and advancing the generation after an await (`revoke-subject-split`,
//!   a patch): `take_racing_revoke_subject`;
//! - 51, `revoke_grant`'s entry numbered under the lock and pushed after
//!   an await (`grant-cursor-gap`, a patch): `revocation_cursor_race`,
//!   which now writes grant entries through `revoke_grant` and
//!   `revoke_client` too;
//! - 51, a subject's replaced entry kept in the old one's place in the
//!   list (`subject-in-place`, a patch): `revocation_cursor`;
//! - 55, a `jti` kept to 255 bytes (`jti-255`), an assertion's `exp`
//!   kept to whole seconds (`exp-whole-seconds`), or a code whose expiry
//!   plus the allowance overflows forgotten at once rather than never
//!   (`never-forgotten`): `values_round_trip`;
//! - D13, a handle that keeps each consent it first read
//!   (`CachedConsents`, a store in `tests/grant_store_contract_handles.rs`,
//!   since the memory store's handles are one object):
//!   `consent_read_again_after_another_handle_writes`;
//! - D35, `charge_issuance` deciding under the lock and storing the
//!   buckets after an await (`charge-split`, a patch, the Tests lens's;
//!   Gwydion's run saw the contract kill it): `issuance_charge_race`.
//!
//! Added for the second round of review of #73 (review 2977), the Tests
//! lens's, each killed in Gwydion's run but `scope-sorted`, which the
//! case named is now to fail:
//! - D6 to D8, a take and a refresh answering the scope sorted
//!   (`scope-sorted`): `records_come_back_as_stored`, which puts it
//!   unsorted;
//! - 55, a tombstone forgotten at once where a live code is kept
//!   (`never-forgotten-tombstone`): `values_round_trip`;
//! - 30, a take counting no grant cap per client
//!   (`grant-cap-client-dropped`), or none per principal
//!   (`grant-cap-principal-dropped`); a grant counted at its
//!   `live_until` (`dead-grant-counted-at-end`) or freed two seconds
//!   before it (`dead-grant-freed-early`); a code counted at its
//!   `expires_at` (`dead-code-counted-at-end`).
//!
//! Added for #74:
//! - D13, an add that replaces what was remembered
//!   (`consent-add-replaces`), or keeps a name given twice twice
//!   (`consent-add-twice`): `consent_add_unites`, confirmed for both by
//!   the script's run at `ea0ec85` on 2026-11-08 (batch job
//!   `20261108T222031Z-taliesin-jf74-mutants-53866d30`), which also
//!   saw `consent-put-keeps` still killed;
//! - D13, an add that reads the consent and writes the union in two
//!   steps (`StaleUnion`, a store in
//!   `tests/grant_store_contract_handles.rs`): only
//!   `consent_add_racing_revoke`, which its own test pins, and which
//!   passed at `ea0ec85` (batch job
//!   `20261108T222024Z-taliesin-jf74-c3-targeted-90f1e824`);
//! - D13, the memory store's add reading under the lock and writing the
//!   union under it again after an await (`consent-add-split`, a
//!   patch): `consent_add_racing_revoke`, confirmed by the script's run
//!   at `5a2f8c9` on 2026-11-09 (batch job
//!   `20261109T000632Z-taliesin-jf74-r2-mutants-7cf0312d`), which also
//!   saw the three mutants above still killed.
//!
//! Added for review 3129, not yet confirmed by a run of the script:
//! - D47, an `Active` grant forgotten at its `live_until`, not at the
//!   later of it and its absolute end (`d47-active-forget`, in
//!   `scripts/mutants-token.sh`, since it mutates `grant_forget`, which
//!   the SQL stores share): `active_grant_kept_until_its_end`.
//!
//! The moved issuance cases keep their mutants in
//! `scripts/mutants-token.sh`.
//!
//! The restart case's mutants are stores in
//! `tests/grant_store_contract_restart.rs`, one losing everything, one
//! losing each family of what a store keeps, one whose reopen has lost
//! each kind of deletion, every take, or its caps, one whose
//! `revoke_client` left the client's grants unrevoked in its data, one
//! whose put kept the wider consent it narrowed (review 2977, P2-1), and
//! one whose reopen hands back the handles it was given; each fails
//! `restart` and no other case. One mutant of the case itself is in the
//! script: jack's check of the lowest code cap deleted
//! (`restart-jack-unchecked`, a patch), which `Unkept::PrincipalCodeCap`
//! is to pass (review 2977, P3). The key store contract's are in `src/keys/contract.rs`.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use super::{
    AssertionUse, CodePut, CodeRecord, CodeTake, GrantActivation, GrantId, GrantStore,
    RefreshIssue, RefreshRotation, RefreshView, Revocation, TokenDigest,
};
use crate::principal::{ClientId, IssuerId, SubjectId};
use crate::BoxFut;

/// The admission caps of the store under test, as its host set them
/// (invariants 30 and 43): the cases fill each cap and check that the next
/// write is refused.
///
/// Open the store for the contract with small caps, and pass the same
/// ones here: each fill costs a call or two per place, so at the memory
/// store's defaults (a grant cap of [`super::DEFAULT_GRANT_CAP`]) a run
/// makes more than half a million calls, each a round trip to a
/// networked store. Every case runs with `grants` of 2 or more and
/// `codes_per_client` and `codes_per_principal_total` of 2 or more;
/// below those, `revoke_client` and `revoke_subject_reaches_every_grant`
/// (a grant cap of 1), or a grant race (a code cap of 1), go to
/// [`ContractRun::not_run`]. Janiform's own tests use 6, 3, 4 and 5.
///
/// Some cases check less when the caps are small or tied, and still pass.
/// `revoke_client` and `revoke_subject_reaches_every_grant` check that a
/// revocation reaches several `Active` grants only at a `grants` of 3 or
/// more; at 2 they run with one `Active` grant and one `Pending`. The
/// restart case checks that a store keeps its cap of live codes per
/// principal at one client only when `codes_per_principal` is below both
/// `codes_per_client` and `codes_per_principal_total`; when it ties with
/// either, the other cap refuses the code, and a store that lost only the
/// cap per principal passes.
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

/// What one call of a contract's `open` answers: two handles onto one
/// fresh, empty store, as two instances of a host would hold it, each
/// best on its own connection or pool so the races reach the backend
/// apart. A store whose handles are one object passes the same `Arc`
/// twice.
///
/// Each says whether the store can be opened again on its data. One that
/// keeps its data apart from the process says how, with
/// [`ContractStores::with_reopen`], and the restart case (invariant 52)
/// runs on it; one that cannot says so, with
/// [`ContractStores::without_restart`], and the contract's answer names
/// the restart case among those not run. A store that says neither fails
/// the restart case: a host's store is never passed with the case skipped
/// unless the host chose to skip it.
///
/// For [`grant_store_contract`], `S` is `dyn GrantStore`; for
/// [`crate::signing_key_store_contract`], `dyn SigningKeyStore`; for
/// [`crate::session_store_contract`], `dyn SessionStore`; and for
/// [`crate::policy_store_contract`], `dyn PolicyStore`.
pub struct ContractStores<S: ?Sized> {
    pub(crate) handles: [Arc<S>; 2],
    pub(crate) restart: Restart<S>,
}

/// What a [`ContractStores`] says of the restart case.
pub(crate) enum Restart<S: ?Sized> {
    /// Neither `with_reopen` nor `without_restart`: the case fails.
    Unsaid,
    /// `without_restart`: the case is named as not run.
    Without,
    /// `with_reopen`: the case runs.
    Reopen(Reopen<S>),
}

/// The restart case's failure for a store that said neither.
pub(crate) const RESTART_UNSAID: &str = "the store's open said neither with_reopen nor \
     without_restart: a store that can be opened again on its data says how, and one that \
     cannot says so, so a skipped restart case is the host's choice";

/// Opens a store again on the data of the one its [`ContractStores`] came
/// from, after every handle onto that one has been dropped.
/// Its error is the one `reopen` gave, displayed.
pub(crate) type Reopen<S> =
    Box<dyn FnOnce() -> BoxFut<'static, Result<[Arc<S>; 2], String>> + Send>;

impl<S: ?Sized> ContractStores<S> {
    /// The two handles onto a fresh, empty store. It must then say whether
    /// it can be opened again, with [`ContractStores::with_reopen`] or
    /// [`ContractStores::without_restart`]; the restart case fails one
    /// that says neither.
    pub fn new(handles: [Arc<S>; 2]) -> Self {
        Self {
            handles,
            restart: Restart::Unsaid,
        }
    }

    /// The store cannot be opened again on its data, as the memory stores
    /// cannot: the restart case is not run, and the contract's answer
    /// names it in [`ContractRun::not_run`].
    #[must_use]
    pub fn without_restart(mut self) -> Self {
        self.restart = Restart::Without;
        self
    }

    /// The store can be opened again: `reopen` answers
    /// two new handles onto the same data, as a host's instances would
    /// hold it after a restart. The restart case drops every handle it
    /// was given before it calls `reopen`, so a store that holds a pool
    /// or a connection in its handles has closed them by then.
    ///
    /// A `reopen` that fails, a connect error say, fails the restart case
    /// with its error, displayed. So does one that answers a handle it was
    /// given, still held after the case dropped them.
    #[must_use]
    pub fn with_reopen<R, Fut, E>(mut self, reopen: R) -> Self
    where
        R: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = Result<[Arc<S>; 2], E>> + Send + 'static,
        E: std::fmt::Display,
    {
        self.restart = Restart::Reopen(Box::new(move || {
            Box::pin(async move { reopen().await.map_err(|e| e.to_string()) })
        }));
        self
    }
}

impl<S: ?Sized> std::fmt::Debug for ContractStores<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let restart = match self.restart {
            Restart::Unsaid => "unsaid",
            Restart::Without => "without",
            Restart::Reopen(_) => "reopen",
        };
        f.debug_struct("ContractStores")
            .field("restart", &restart)
            .finish_non_exhaustive()
    }
}

/// A contract the store passed: every case it ran held. `not_run` names
/// the cases it did not run: the restart case (`restart`,
/// `key_ring_restart`, `session_restart` or `policies_restart`) for a
/// store opened
/// [`ContractStores::without_restart`], and a case whose caps leave it
/// nothing to check (a grant race at a code cap of one, a case that makes
/// two grants at a grant cap of one). A host that claims its store
/// survives a restart checks [`ContractRun::is_complete`]; one whose store
/// cannot, [`ContractRun::ran_all_but`] with the restart case.
#[must_use = "a run that passed may have left cases unrun: read `not_run`, or `is_complete`"]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ContractRun {
    /// The cases not run, by their stable names.
    pub not_run: Vec<&'static str>,
}

impl ContractRun {
    /// Whether every case ran.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.not_run.is_empty()
    }

    /// Whether every case ran but those `allowed` to be skipped. A host
    /// whose store is opened [`ContractStores::without_restart`] checks
    /// `ran_all_but(&["restart"])` (or `&["key_ring_restart"]`), since
    /// [`ContractRun::is_complete`] is never true for it, and so learns
    /// when its caps left another case unrun (review 2977, P3).
    #[must_use]
    pub fn ran_all_but(&self, allowed: &[&str]) -> bool {
        self.not_run.iter().all(|case| allowed.contains(case))
    }
}

/// Runs every case of the `GrantStore` contract against a host's store
/// (ADR-0003).
///
/// # Cases
///
/// The cases: a client assertion's `jti` is single-use (invariant 23); a
/// code is taken at most once (11); the admission caps on live codes and
/// grants (30, 43); a refresh token rotates at most once, and a used one
/// revokes its grant even when expired (20), answering the grant's live
/// entry to the handle whose reuse revoked it (47), while a later reuse
/// may answer that entry again or, from a store that has forgotten the
/// revoked grant, `Unknown` (D47); the grant's end is the one
/// given at activation, whatever a rotation's `next` names (20, D6); a
/// rotation raises the grant's `live_until`, never lowers it (46); a
/// revoked grant never rotates again (21); `revoke_subject` advances the
/// generation, revokes a `Pending` grant too, and a take after it is at
/// the new one (45);
/// `issue_service` raises a service account's `live_until`, so a
/// revocation after it writes the subject's entry, and an issuance after
/// the revocation answers the new generation (45, 46); the revocation
/// list's entries and their expiry (46). From increment 6 the cases that
/// pinned `use_assertion` and `charge_issuance` by example against the
/// memory store alone are the contract's too (`contract/issuance.rs`): a
/// `jti` until its `exp`, across clocks up to 60 s apart (23), and the
/// issuance limit's buckets, clocks and shares (D12a, D35, D57); and
/// remembered consent, keyed by issuer, subject, client and resource,
/// replaced by each put and forgotten one at a time (D13;
/// `contract/consent.rs`). The races run through two handles onto one
/// store: besides those above, every admission cap and the issuance
/// limit are raced, more calls at once than the cap has room for
/// (`contract/races.rs`), and the revocation list's cursor is polled on
/// each handle while entries are written through both, and passes none
/// unread (51; `contract/cursor.rs`). A store that can be opened again
/// on its data also runs `restart`: one of everything it keeps is
/// written, every handle dropped, the store reopened, and each answer
/// must be the one an uninterrupted store gives (52;
/// `contract/restart.rs`). The memory store cannot, says so with
/// `without_restart`, and the contract names `restart` among the cases it
/// did not run; a store that says neither fails `restart`.
///
/// From the first round of review of #73, besides the cases above made
/// stricter: a take and a refresh answer what was put
/// (`records_come_back_as_stored`; D6 to D8); ids at their longest,
/// subjects outside ASCII, instants to the nanosecond and a bound past
/// what a `SystemTime` holds come back unchanged (`values_round_trip`;
/// 55); `revoke_subject` reaches every grant of the principal, and the
/// list (45, 46); an `Active` grant counts toward the grant cap, and a
/// grant or code frees its place when it dies (30, D47); a take raced
/// against `revoke_client` or `revoke_subject` never makes a grant that
/// activates (45, 49); a consent read through one handle is read again
/// after the other writes (D13).
///
/// From #74: `add_consent_scopes` makes the union of what was remembered
/// and the names added (`consent_add_unites`), and an add raced against a
/// revocation of the same consent, through the other handle, does not put
/// back the names revoked (`consent_add_racing_revoke`; D13). The race
/// catches an add that reads, awaits and writes; a pass does not prove an
/// add is one step (the doc of `GrantStore::add_consent_scopes`).
///
/// From the review of the Postgres store: ids holding a NUL, which is
/// UTF-8, come back unchanged through every call that keeps an id, each
/// apart from the id it is cut to at its NUL
/// (`ids_holding_a_nul_round_trip`; 55).
///
/// From review 3129: an `Active` grant with a refresh token is kept, and
/// its token rotates, until the grant's absolute end, past its access
/// tokens' (`active_grant_kept_until_its_end`; D47).
///
/// From janiform#128 (ADR-0023 D105, "What proves it"), the whole-store
/// [`GrantStore::export`] and [`GrantStore::import`]
/// (`contract/export.rs`): an export of one of everything is in canonical
/// order, the same twice and through either handle, and holds no revoked
/// grant (`export_is_canonical`); and, each given a second fresh store as
/// the target, an export imported into an empty store answers every call
/// the restart case asks as the source does, but the issuance limit's
/// state and the list's cursor, which no export carries
/// (`export_imported_answers_as_the_source`; 52 against the target); an
/// import into a store holding any one kind of record is `NotEmpty` and
/// changes nothing (`import_into_a_store_holding_anything_is_not_empty`);
/// an import holding a record under a key another of its records holds, in
/// any section, fails and leaves the store empty, and the export then goes
/// in whole (`import_failing_part_way_leaves_the_store_empty`; D104's
/// one-step write, which this shows for a refused record, not that a
/// store's import is atomic); and an
/// export at a `now` past a record's forgetting does not hold it, while a
/// store holding only what it may forget, and the issuance limit's state,
/// is empty and takes an import (`export_holds_nothing_the_store_may_forget`).
/// They run on every store, the memory store included: none needs a
/// reopen.
///
/// # Running it
///
/// `open` makes a fresh,
/// empty store and answers two handles onto it ([`ContractStores`]); each
/// case awaits it once, so a networked backend can connect, or make a
/// schema of its own, for each case. An `open` that fails, a connect
/// error say, fails that case with its error, displayed; the cases after
/// it still run. `caps` are the caps that store was made with.
///
/// Each case needs a store of its own, as fresh as the first: the cases
/// use fixed client ids, subjects, `jti`s and grant ids, which would
/// collide in a store two cases shared. A SQL backend gives each case a
/// fresh schema, or database, not fresh handles onto one.
///
/// The races run their calls together on the caller's task, polled at
/// once, so a networked backend sees them overlap; a backend that answers
/// within one poll sees them in some order, which the contract allows.
/// The calls overlap only at their await points: for a networked backend
/// on two connections, the design's case, that is where they reach the
/// database apart, but a store that is racy only between threads of one
/// process, with no await between its steps, is not caught.
///
/// # What it does not check
///
/// Invariants 53, 54 and 56 (design page, "The Postgres store") are the
/// adapter's own, and no case can tell a store that breaks them from one
/// that keeps them: an error is never answered as a result (53); no
/// error or log line carries a value of a call (54); no answer depends
/// on a connection's session defaults (56). A host's adapter tests them
/// itself.
///
/// The restart case's check that a reopen answers new handles sees only
/// the very `Arc`s it was given: a reopen that answers new handles onto
/// state shared in the process, a cache or an in-memory table, passes it
/// without a restart having lost anything a real one would. That the
/// reopened store reads its data from where it is kept is the host's to
/// make true.
///
/// # Errors
///
/// Every case the store failed, in the order run.
pub async fn grant_store_contract<F, Fut, E>(
    open: F,
    caps: ContractCaps,
) -> Result<ContractRun, Vec<ContractFailure>>
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<ContractStores<dyn GrantStore>, E>>,
    E: std::fmt::Display,
{
    let mut failures = Vec::new();
    let mut run_ = ContractRun::default();
    for (case, run) in cases() {
        if !room_for(case, caps) {
            run_.not_run.push(case);
            continue;
        }
        let stores = match open().await {
            Ok(stores) => stores.handles,
            Err(e) => {
                failures.push(ContractFailure {
                    case,
                    detail: format!("open failed: {e}"),
                });
                continue;
            }
        };
        if let Err(detail) = run(stores, caps).await {
            failures.push(ContractFailure { case, detail });
        }
    }
    for (case, run) in export::pair_cases() {
        let (source, target) = match (open().await, open().await) {
            (Ok(source), Ok(target)) => (source.handles, target.handles),
            (Err(e), _) | (_, Err(e)) => {
                failures.push(ContractFailure {
                    case,
                    detail: format!("open failed: {e}"),
                });
                continue;
            }
        };
        if let Err(detail) = run(source, target, caps).await {
            failures.push(ContractFailure { case, detail });
        }
    }
    match open().await {
        Err(e) => failures.push(ContractFailure {
            case: "restart",
            detail: format!("open failed: {e}"),
        }),
        Ok(stores) => match stores.restart {
            Restart::Reopen(reopen) => {
                if let Err(detail) = restart::restart(stores.handles, reopen, caps).await {
                    failures.push(ContractFailure {
                        case: "restart",
                        detail,
                    });
                }
            }
            Restart::Without => run_.not_run.push("restart"),
            Restart::Unsaid => failures.push(ContractFailure {
                case: "restart",
                detail: RESTART_UNSAID.into(),
            }),
        },
    }
    if failures.is_empty() {
        Ok(run_)
    } else {
        Err(failures)
    }
}

/// Whether `caps` leave `case` something to check. A grant race puts one
/// code per racer, so a code cap of one leaves it a lone take, which
/// races nothing and would pass any store: it is named among the cases
/// not run instead. `revoke_client` makes three grants at one client,
/// and `revoke_subject_reaches_every_grant` three of one principal, or
/// two, one `Active` and one `Pending`, at a grant cap of two; at a cap
/// of one there is no second grant to reach.
fn room_for(case: &str, caps: ContractCaps) -> bool {
    match case {
        "revoke_client" | "revoke_subject_reaches_every_grant" => caps.grants >= 2,
        "grant_cap_race_per_client" => races::RACERS.min(caps.codes_per_client) >= 2,
        "grant_cap_race_per_principal" => races::RACERS.min(caps.codes_per_principal_total) >= 2,
        _ => true,
    }
}

/// What one case answers: `Err` with what the store did.
type Outcome = Result<(), String>;

/// One case: it is given two handles onto a fresh store, and the caps.
type Case = fn([Arc<dyn GrantStore>; 2], ContractCaps) -> BoxFut<'static, Outcome>;

/// Every case, by its stable name, in the order run.
fn cases() -> Vec<(&'static str, Case)> {
    vec![
        ("assertion_single_use", |s, _| {
            Box::pin(assertion_single_use(s))
        }),
        ("code_taken_once", |s, _| Box::pin(code_taken_once(s))),
        ("records_come_back_as_stored", |s, _| {
            Box::pin(records_come_back_as_stored(s))
        }),
        ("code_cap_per_principal", |s, c| {
            Box::pin(code_cap_per_principal(s, c))
        }),
        ("code_cap_across_clients", |s, c| {
            Box::pin(code_cap_across_clients(s, c))
        }),
        ("code_cap_per_client", |s, c| {
            Box::pin(code_cap_per_client(s, c))
        }),
        ("grant_cap", |s, c| Box::pin(grant_cap(s, c))),
        ("grant_cap_counts_active_grants", |s, c| {
            Box::pin(grant_cap_counts_active_grants(s, c))
        }),
        ("grant_cap_frees_a_dead_grant", |s, c| {
            Box::pin(grant_cap_frees_a_dead_grant(s, c))
        }),
        ("code_cap_frees_a_dead_code", |s, c| {
            Box::pin(code_cap_frees_a_dead_code(s, c))
        }),
        ("active_grant_kept_until_its_end", |s, _| {
            Box::pin(active_grant_kept_until_its_end(s))
        }),
        ("refresh_single_use", |s, _| Box::pin(refresh_single_use(s))),
        ("refresh_reuse_revokes_even_expired", |s, _| {
            Box::pin(refresh_reuse_revokes_even_expired(s))
        }),
        ("refresh_reuse_answers_the_grants_entry", |s, _| {
            Box::pin(refresh_reuse_answers_the_grants_entry(s))
        }),
        ("refresh_dead_at_its_expiry", |s, _| {
            Box::pin(refresh_dead_at_its_expiry(s))
        }),
        ("refresh_grant_end_from_activation", |s, _| {
            Box::pin(refresh_grant_end_from_activation(s))
        }),
        ("revoked_grant_never_rotates_or_activates", |s, _| {
            Box::pin(revoked_grant_never_rotates_or_activates(s))
        }),
        ("refresh_rotation_raises_live_until", |s, _| {
            Box::pin(refresh_rotation_raises_live_until(s))
        }),
        ("revoke_subject_advances_the_generation", |s, _| {
            Box::pin(revoke_subject_advances_the_generation(s))
        }),
        ("revoke_subject_revokes_a_pending_grant", |s, _| {
            Box::pin(revoke_subject_revokes_a_pending_grant(s))
        }),
        ("revoke_subject_reaches_every_grant", |s, c| {
            Box::pin(revoke_subject_reaches_every_grant(s, c))
        }),
        ("revoke_subject_forgets_a_code_not_yet_taken", |s, _| {
            Box::pin(revoke_subject_forgets_a_code_not_yet_taken(s))
        }),
        ("issue_service_raises_live_until", |s, _| {
            Box::pin(issue_service_raises_live_until(s))
        }),
        ("issue_service_racing_revoke_subject", |s, _| {
            Box::pin(issue_service_racing_revoke_subject(s))
        }),
        ("revocation_entries_live_until_their_until", |s, _| {
            Box::pin(revocation_entries_live_until_their_until(s))
        }),
        ("revocation_cursor", |s, _| Box::pin(revocation_cursor(s))),
        ("revoke_client", |s, c| Box::pin(revoke_client(s, c))),
        ("revoke_client_forgets_a_code_not_yet_taken", |s, _| {
            Box::pin(revoke_client_forgets_a_code_not_yet_taken(s))
        }),
        ("assertion_until_exp", |s, _| {
            Box::pin(issuance::assertion_until_exp(s))
        }),
        ("issuance_buckets", |s, _| {
            Box::pin(issuance::issuance_buckets(s))
        }),
        ("issuance_clock_far_ahead", |s, _| {
            Box::pin(issuance::issuance_clock_far_ahead(s))
        }),
        ("issuance_clock_far_behind", |s, _| {
            Box::pin(issuance::issuance_clock_far_behind(s))
        }),
        ("issuance_one_clock_behind", |s, _| {
            Box::pin(issuance::issuance_one_clock_behind(s))
        }),
        ("issuance_two_clocks_behind_by_different_amounts", |s, _| {
            Box::pin(issuance::issuance_two_clocks_behind_by_different_amounts(s))
        }),
        ("issuance_two_clocks_hours_behind", |s, _| {
            Box::pin(issuance::issuance_two_clocks_hours_behind(s))
        }),
        ("issuance_two_clocks_behind_90_s_apart", |s, _| {
            Box::pin(issuance::issuance_two_clocks_behind_90_s_apart(s))
        }),
        ("issuance_one_clock_flapping_far_behind", |s, _| {
            Box::pin(issuance::issuance_one_clock_flapping_far_behind(s))
        }),
        ("issuance_one_clock_flapping_within_the_window", |s, _| {
            Box::pin(issuance::issuance_one_clock_flapping_within_the_window(s))
        }),
        ("issuance_trusted_refusal_ends_a_dispute", |s, _| {
            Box::pin(issuance::issuance_trusted_refusal_ends_a_dispute(s))
        }),
        ("issuance_giving_way_ends_every_dispute", |s, _| {
            Box::pin(issuance::issuance_giving_way_ends_every_dispute(s))
        }),
        (
            "issuance_give_way_starts_no_cooldown_for_another",
            |s, _| {
                Box::pin(issuance::issuance_give_way_starts_no_cooldown_for_another(
                    s,
                ))
            },
        ),
        ("issuance_cooldown_ends_at_exactly_60_s", |s, _| {
            Box::pin(issuance::issuance_cooldown_ends_at_exactly_60_s(s))
        }),
        (
            "issuance_cooldown_outlives_give_ways_made_before_it",
            |s, _| Box::pin(issuance::issuance_cooldown_outlives_give_ways_made_before_it(s)),
        ),
        ("issuance_give_way_again_is_the_latest", |s, _| {
            Box::pin(issuance::issuance_give_way_again_is_the_latest(s))
        }),
        ("issuance_cooldown_wait_is_at_most_60_s", |s, _| {
            Box::pin(issuance::issuance_cooldown_wait_is_at_most_60_s(s))
        }),
        ("issuance_shares", |s, _| {
            Box::pin(issuance::issuance_shares(s))
        }),
        ("values_round_trip", |s, _| {
            Box::pin(values::values_round_trip(s))
        }),
        ("ids_holding_a_nul_round_trip", |s, _| {
            Box::pin(values::ids_holding_a_nul_round_trip(s))
        }),
        ("export_is_canonical", |s, c| {
            Box::pin(export::export_is_canonical(s, c))
        }),
        ("consent_remembered_across_handles", |s, _| {
            Box::pin(consent::consent_remembered_across_handles(s))
        }),
        ("consent_keyed_by_all_four", |s, _| {
            Box::pin(consent::consent_keyed_by_all_four(s))
        }),
        ("consent_put_replaces", |s, _| {
            Box::pin(consent::consent_put_replaces(s))
        }),
        ("consent_revoke_forgets_only_that_one", |s, _| {
            Box::pin(consent::consent_revoke_forgets_only_that_one(s))
        }),
        ("consent_read_again_after_another_handle_writes", |s, _| {
            Box::pin(consent::consent_read_again_after_another_handle_writes(s))
        }),
        ("consent_add_unites", |s, _| {
            Box::pin(consent::consent_add_unites(s))
        }),
        ("consent_add_racing_revoke", |s, _| {
            Box::pin(consent::consent_add_racing_revoke(s))
        }),
        ("code_cap_race_per_principal", |s, c| {
            Box::pin(races::code_cap_race_per_principal(s, c))
        }),
        ("code_cap_race_across_clients", |s, c| {
            Box::pin(races::code_cap_race_across_clients(s, c))
        }),
        ("code_cap_race_per_client", |s, c| {
            Box::pin(races::code_cap_race_per_client(s, c))
        }),
        ("grant_cap_race_per_client", |s, c| {
            Box::pin(races::grant_cap_race_per_client(s, c))
        }),
        ("grant_cap_race_per_principal", |s, c| {
            Box::pin(races::grant_cap_race_per_principal(s, c))
        }),
        ("take_racing_revoke_client", |s, _| {
            Box::pin(races::take_racing_revoke_client(s))
        }),
        ("take_racing_revoke_subject", |s, _| {
            Box::pin(races::take_racing_revoke_subject(s))
        }),
        ("issuance_charge_race", |s, _| {
            Box::pin(races::issuance_charge_race(s))
        }),
        ("revocation_cursor_race", |s, _| {
            Box::pin(cursor::revocation_cursor_race(s))
        }),
    ]
}

/// Answers `Pending` once, waking at once, so the other futures of a
/// [`join_all`] are polled before the caller goes on.
async fn yield_once() {
    let mut yielded = false;
    std::future::poll_fn(move |cx| {
        if yielded {
            Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
}

/// Every future of `all` polled together on this task, in turn, until
/// each has answered: a networked backend sees the calls overlap.
pub(crate) struct JoinAll<T> {
    pending: Vec<Option<BoxFut<'static, T>>>,
    done: Vec<Option<T>>,
}

pub(crate) fn join_all<T>(all: Vec<BoxFut<'static, T>>) -> JoinAll<T> {
    let done = all.iter().map(|_| None).collect();
    JoinAll {
        pending: all.into_iter().map(Some).collect(),
        done,
    }
}

// Nothing is ever pinned through a `JoinAll`: its futures are boxed, and
// its answers are only moved out.
impl<T> Unpin for JoinAll<T> {}

impl<T> Future for JoinAll<T> {
    type Output = Vec<T>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Vec<T>> {
        let this = self.get_mut();
        for (slot, done) in this.pending.iter_mut().zip(this.done.iter_mut()) {
            if let Some(fut) = slot {
                if let Poll::Ready(v) = fut.as_mut().poll(cx) {
                    *done = Some(v);
                    *slot = None;
                }
            }
        }
        if this.pending.iter().all(Option::is_none) {
            Poll::Ready(
                this.done
                    .iter_mut()
                    .map(|d| d.take().expect("every future has answered"))
                    .collect(),
            )
        } else {
            Poll::Pending
        }
    }
}

/// Fails the case with the message unless `cond` holds.
macro_rules! ensure {
    ($cond:expr, $($arg:tt)*) => {
        if !$cond {
            return Err(format!($($arg)*));
        }
    };
}

/// Fails the case unless `got` equals `want`, naming what was asked.
macro_rules! ensure_eq {
    ($got:expr, $want:expr, $($arg:tt)*) => {{
        let (got, want) = ($got, $want);
        if got != want {
            return Err(format!(
                "{}: answered {:?}, the contract says {:?}",
                format!($($arg)*),
                got,
                want
            ));
        }
    }};
}

mod consent;
mod cursor;
mod export;
mod issuance;
mod races;
mod restart;
mod values;

/// A store call's answer, or the case's failure naming the call.
fn ok<T>(what: &str, got: Result<T, super::GrantStoreError>) -> Result<T, String> {
    got.map_err(|e| format!("{what}: the store failed: {e}"))
}

const T0: u64 = 2_000_000_000;
const UPSTREAM: &str = "https://idp.contract.test";
const OWN: &str = "https://as.contract.test/oauth";
const RESOURCE: &str = "https://app.contract.test/mcp";
const DAY: u64 = 86_400;

fn at(secs: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
}

/// A code of `client` for `subject` at the contract's upstream, live
/// until `T0 + 120`.
fn code(name: &str, client: &str, subject: &str) -> CodeRecord {
    CodeRecord {
        digest: TokenDigest::of(&format!("contract-code-{name}")),
        client_id: ClientId::new(client),
        redirect_uri: "https://client.contract.test/cb".into(),
        code_challenge: "c".repeat(43),
        subject: SubjectId::new(subject),
        issuer: IssuerId::new(UPSTREAM),
        scope: vec!["read".into()],
        resource: RESOURCE.into(),
        expires_at: at(T0 + 120),
        refresh_token: true,
    }
}

/// A refresh token `token` expiring at `expires`, in a grant that ends at
/// `T0 + 30` days.
fn issue(token: &str, expires: u64) -> RefreshIssue {
    RefreshIssue {
        digest: TokenDigest::of(token),
        expires_at: at(expires),
        grant_ends_at: at(T0 + 30 * DAY),
    }
}

/// A grant `name` of `client` for `subject`, active at `T0` with the
/// refresh token `token` (7 days) and live until `T0 + 400`.
async fn active(
    store: &dyn GrantStore,
    name: &str,
    client: &str,
    subject: &str,
    token: &str,
) -> Result<GrantId, String> {
    let c = code(name, client, subject);
    let digest = c.digest;
    let put = ok("put_code", store.put_code(c, at(T0)).await)?;
    ensure!(put == CodePut::Stored, "put_code of {name}: {put:?}");
    let grant = GrantId::new(format!("contract-grant-{name}"));
    let took = ok("take_code", store.take_code(&digest, &grant, at(T0)).await)?;
    ensure!(
        matches!(took, CodeTake::Fresh { .. }),
        "take_code of {name}: {took:?}"
    );
    let activated = ok(
        "activate_grant",
        store
            .activate_grant(&grant, Some(issue(token, T0 + 7 * DAY)), at(T0 + 400))
            .await,
    )?;
    ensure!(
        activated == GrantActivation::Activated,
        "activate_grant of {name}: {activated:?}"
    );
    Ok(grant)
}

/// A client assertion's `jti` is single-use until its `exp`, across
/// handles, and per client (invariant 23).
async fn assertion_single_use([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let client = ClientId::new("contract-client");
    let other = ClientId::new("contract-other");
    let exp = at(T0 + 60);
    let first = ok(
        "use_assertion",
        a.use_assertion(&client, "j", exp, at(T0)).await,
    )?;
    ensure!(first == AssertionUse::Fresh, "a first use: {first:?}");
    let again = ok(
        "use_assertion",
        b.use_assertion(&client, "j", exp, at(T0 + 1)).await,
    )?;
    ensure!(again == AssertionUse::Replayed, "a second use: {again:?}");
    let theirs = ok(
        "use_assertion",
        b.use_assertion(&other, "j", exp, at(T0)).await,
    )?;
    ensure!(
        theirs == AssertionUse::Fresh,
        "another client's same jti: {theirs:?}"
    );
    let racing: Vec<BoxFut<'static, Result<AssertionUse, super::GrantStoreError>>> = (0..8)
        .map(|i| {
            let s = if i % 2 == 0 { a.clone() } else { b.clone() };
            let client = client.clone();
            Box::pin(async move { s.use_assertion(&client, "race", exp, at(T0)).await })
                as BoxFut<'static, _>
        })
        .collect();
    let mut fresh = 0;
    for got in join_all(racing).await {
        if ok("use_assertion", got)? == AssertionUse::Fresh {
            fresh += 1;
        }
    }
    ensure!(fresh == 1, "{fresh} of 8 racing uses were fresh");
    Ok(())
}

/// A code is taken at most once under concurrency, and every other take
/// is told the first one's grant (invariant 11).
async fn code_taken_once([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let c = code("once", "contract-client", "alice");
    let digest = c.digest;
    ensure!(
        ok("put_code", a.put_code(c, at(T0)).await)? == CodePut::Stored,
        "put_code refused a first code"
    );
    let racing: Vec<BoxFut<'static, _>> = (0..8)
        .map(|i| {
            let s = if i % 2 == 0 { a.clone() } else { b.clone() };
            let grant = GrantId::new(format!("contract-take-{i}"));
            Box::pin(async move {
                let got = s.take_code(&digest, &grant, at(T0 + 1)).await;
                (grant, got)
            }) as BoxFut<'static, _>
        })
        .collect();
    let mut fresh = Vec::new();
    let mut redeemed = Vec::new();
    for (grant, got) in join_all(racing).await {
        match ok("take_code", got)? {
            CodeTake::Fresh { .. } => fresh.push(grant),
            CodeTake::Redeemed { grant } => redeemed.push(grant),
            other => return Err(format!("a racing take answered {other:?}")),
        }
    }
    ensure!(fresh.len() == 1, "{} takes were fresh", fresh.len());
    ensure!(
        redeemed.iter().all(|g| *g == fresh[0]),
        "a replay was told another grant: {redeemed:?}"
    );
    Ok(())
}

/// A scope of two names out of sorted order, so a store that sorted the
/// scope it stores does not answer it unchanged (review 2977, P3).
fn unsorted() -> Vec<String> {
    vec!["notes:write".into(), "notes:read".into()]
}

/// What a store answers is what was put: a fresh take answers the code
/// as stored, every field, and `refresh` reads back what activation gave
/// and what the code held (D6, D7, D8, D12). A store that answered a
/// blank field, or the token's expiry for the grant's end, passed the
/// cases that read only a view's `used` and `revoked`; one that sorted a
/// scope passed while each scope was put sorted.
async fn records_come_back_as_stored([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let mut c = code("rt", "contract-client", "alice");
    c.scope = unsorted();
    c.refresh_token = false;
    let (want, digest) = (c.clone(), c.digest);
    ensure_eq!(
        ok("put_code", a.put_code(c, at(T0)).await)?,
        CodePut::Stored,
        "a first code"
    );
    let took = ok(
        "take_code",
        b.take_code(&digest, &GrantId::new("contract-grant-rt"), at(T0 + 1))
            .await,
    )?;
    ensure_eq!(
        took,
        CodeTake::Fresh {
            code: want,
            generation: 0
        },
        "the take of a code put through the other handle"
    );
    let mut v = code("rv", "contract-client-2", "bob");
    v.scope = unsorted();
    let digest = v.digest;
    ok("put_code", a.put_code(v, at(T0)).await)?;
    let grant = GrantId::new("contract-grant-rv");
    let took = ok("take_code", a.take_code(&digest, &grant, at(T0)).await)?;
    ensure!(
        matches!(took, CodeTake::Fresh { .. }),
        "the take of bob's code: {took:?}"
    );
    ensure_eq!(
        ok(
            "activate_grant",
            a.activate_grant(
                &grant,
                Some(issue("contract-rv0", T0 + 7 * DAY)),
                at(T0 + 400)
            )
            .await
        )?,
        GrantActivation::Activated,
        "the activation of bob's grant"
    );
    let view = ok("refresh", b.refresh(&TokenDigest::of("contract-rv0")).await)?;
    ensure_eq!(
        view,
        Some(RefreshView {
            grant,
            client_id: ClientId::new("contract-client-2"),
            subject: SubjectId::new("bob"),
            issuer: IssuerId::new(UPSTREAM),
            scope: unsorted(),
            resource: RESOURCE.to_string(),
            generation: 0,
            expires_at: at(T0 + 7 * DAY),
            grant_ends_at: at(T0 + 30 * DAY),
            used: false,
            revoked: false,
        }),
        "the refresh token activation stored, read through the other handle"
    );
    Ok(())
}

/// Stores codes from `make` until `n` are held, then expects the next
/// refused.
async fn fill_codes(
    store: &dyn GrantStore,
    n: usize,
    make: impl Fn(usize) -> CodeRecord,
    cap: &str,
) -> Outcome {
    for i in 0..n {
        let got = ok("put_code", store.put_code(make(i), at(T0)).await)?;
        ensure!(
            got == CodePut::Stored,
            "code {i} of {n} refused below the {cap}: {got:?}"
        );
    }
    let over = ok("put_code", store.put_code(make(n), at(T0)).await)?;
    ensure!(
        over == CodePut::AtCapacity,
        "a code over the {cap} was {over:?}"
    );
    Ok(())
}

/// One principal's live codes at one client stop at the lowest cap that
/// holds them (invariant 30, D54).
async fn code_cap_per_principal([a, _]: [Arc<dyn GrantStore>; 2], caps: ContractCaps) -> Outcome {
    let n = caps
        .codes_per_principal
        .min(caps.codes_per_principal_total)
        .min(caps.codes_per_client);
    fill_codes(
        &*a,
        n,
        |i| code(&format!("pp-{i}"), "contract-client", "alice"),
        "cap per principal",
    )
    .await
}

/// One principal's live codes across clients stop at the cap across
/// clients, one code at each client (invariant 43, D57).
async fn code_cap_across_clients([a, _]: [Arc<dyn GrantStore>; 2], caps: ContractCaps) -> Outcome {
    fill_codes(
        &*a,
        caps.codes_per_principal_total,
        |i| code(&format!("pt-{i}"), &format!("contract-client-{i}"), "alice"),
        "cap across clients",
    )
    .await
}

/// One client's live codes stop at its cap, one code of each principal
/// (invariant 30).
async fn code_cap_per_client([a, _]: [Arc<dyn GrantStore>; 2], caps: ContractCaps) -> Outcome {
    fill_codes(
        &*a,
        caps.codes_per_client,
        |i| {
            code(
                &format!("pc-{i}"),
                "contract-client",
                &format!("person-{i}"),
            )
        },
        "cap per client",
    )
    .await
}

/// One principal's live grants stop at the cap: the take over it spends
/// the code and reserves nothing, so once a place is free that code is
/// still never taken; a revoked grant frees its place (invariant 30,
/// D47).
async fn grant_cap([a, b]: [Arc<dyn GrantStore>; 2], caps: ContractCaps) -> Outcome {
    let mut first = None;
    let mut refused = None;
    for i in 0..=caps.grants {
        let c = code(&format!("g-{i}"), "contract-client", "alice");
        let digest = c.digest;
        let put = ok("put_code", a.put_code(c, at(T0)).await)?;
        ensure!(put == CodePut::Stored, "code {i} refused: {put:?}");
        let grant = GrantId::new(format!("contract-gcap-{i}"));
        let took = ok("take_code", b.take_code(&digest, &grant, at(T0)).await)?;
        if i < caps.grants {
            ensure!(
                matches!(took, CodeTake::Fresh { .. }),
                "take {i} below the grant cap: {took:?}"
            );
            first.get_or_insert(grant);
        } else {
            ensure!(
                took == CodeTake::AtCapacity,
                "a take over the grant cap was {took:?}"
            );
            refused = Some(digest);
        }
    }
    if let Some(first) = first {
        ok("revoke_grant", a.revoke_grant(&first, at(T0)).await)?;
        if let Some(digest) = refused {
            let again = ok(
                "take_code",
                a.take_code(&digest, &GrantId::new("contract-gcap-again"), at(T0))
                    .await,
            )?;
            ensure!(
                !matches!(again, CodeTake::Fresh { .. }),
                "the code a take over the cap was refused, taken again once a place was free: \
                 {again:?}"
            );
        }
        let c = code("g-freed", "contract-client", "alice");
        let digest = c.digest;
        ok("put_code", a.put_code(c, at(T0)).await)?;
        let took = ok(
            "take_code",
            b.take_code(&digest, &GrantId::new("contract-gcap-freed"), at(T0))
                .await,
        )?;
        ensure!(
            matches!(took, CodeTake::Fresh { .. }),
            "a revoked grant did not free its place: {took:?}"
        );
    }
    Ok(())
}

/// A code of `client` for `subject`, live until `T0 + 1000`, so it can
/// be put and taken after the contract's other codes are dead.
fn late_code(name: &str, client: &str, subject: &str) -> CodeRecord {
    CodeRecord {
        expires_at: at(T0 + 1000),
        ..code(name, client, subject)
    }
}

/// Puts `late_code(name, client, subject)` at `T0 + secs` and takes it
/// then, answering the take.
async fn put_and_take(
    store: &dyn GrantStore,
    name: &str,
    client: &str,
    subject: &str,
    secs: u64,
) -> Result<CodeTake, String> {
    let c = late_code(name, client, subject);
    let digest = c.digest;
    let put = ok("put_code", store.put_code(c, at(T0 + secs)).await)?;
    ensure!(put == CodePut::Stored, "put_code of {name}: {put:?}");
    ok(
        "take_code",
        store
            .take_code(
                &digest,
                &GrantId::new(format!("contract-grant-{name}")),
                at(T0 + secs),
            )
            .await,
    )
}

/// An `Active` grant counts toward the cap of live grants as a `Pending`
/// one does: with the cap filled by activated grants, the next take is
/// refused (invariant 30). A store that counted only `Pending` grants
/// would let a principal hold any number once each was activated.
async fn grant_cap_counts_active_grants(
    [a, b]: [Arc<dyn GrantStore>; 2],
    caps: ContractCaps,
) -> Outcome {
    for i in 0..caps.grants {
        active(
            &*a,
            &format!("ga-{i}"),
            "contract-client",
            "alice",
            &format!("contract-ga-{i}"),
        )
        .await?;
    }
    ensure_eq!(
        put_and_take(&*b, "ga-over", "contract-client", "alice", 1).await?,
        CodeTake::AtCapacity,
        "a take over a cap filled by active grants"
    );
    Ok(())
}

/// An active grant's place in the cap of live grants is freed at the
/// `live_until` its activation gave, and not a second before (invariant
/// 30, D47). A store that counted a grant past its `live_until` would
/// refuse a principal for good once the cap had been reached.
async fn grant_cap_frees_a_dead_grant(
    [a, b]: [Arc<dyn GrantStore>; 2],
    caps: ContractCaps,
) -> Outcome {
    for i in 0..caps.grants {
        active(
            &*a,
            &format!("gd-{i}"),
            "contract-client",
            "alice",
            &format!("contract-gd-{i}"),
        )
        .await?;
    }
    // At another client, so only alice's own cap is reached.
    ensure_eq!(
        put_and_take(&*b, "gd-before", "contract-client-2", "alice", 399).await?,
        CodeTake::AtCapacity,
        "a take a second before the grants' live_until, T0 + 400"
    );
    let at_end = put_and_take(&*b, "gd-at", "contract-client-2", "alice", 400).await?;
    ensure!(
        matches!(at_end, CodeTake::Fresh { .. }),
        "a take at the grants' live_until, T0 + 400: {at_end:?}"
    );
    Ok(())
}

/// An `Active` grant with a refresh token is kept until its absolute end,
/// though its access tokens died long before (D47): a take two days after
/// its `live_until`, at which a store forgets every grant it may, leaves
/// it, and its refresh token reads back and rotates. A store that forgot
/// an active grant at its `live_until` would log out every refresh-token
/// user once their access token expired.
async fn active_grant_kept_until_its_end([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let grant = active(&*a, "kept", "contract-client", "alice", "contract-kept0").await?;
    let later = T0 + 2 * DAY;
    let c = CodeRecord {
        expires_at: at(later + 120),
        ..code("kept-later", "contract-client-2", "bob")
    };
    let digest = c.digest;
    let put = ok("put_code", a.put_code(c, at(later)).await)?;
    ensure!(put == CodePut::Stored, "put_code two days on: {put:?}");
    let took = ok(
        "take_code",
        a.take_code(
            &digest,
            &GrantId::new("contract-grant-kept-later"),
            at(later),
        )
        .await,
    )?;
    ensure!(
        matches!(took, CodeTake::Fresh { .. }),
        "take_code two days on: {took:?}"
    );
    let token = TokenDigest::of("contract-kept0");
    let view = ok("refresh", b.refresh(&token).await)?;
    ensure!(
        view.as_ref()
            .is_some_and(|v| v.grant == grant && !v.used && !v.revoked),
        "the refresh token of a grant whose access tokens died at T0 + 400 and which ends at \
         T0 + 30 days, read two days on, after a take: {view:?}"
    );
    let rotated = ok(
        "rotate_refresh",
        b.rotate_refresh(
            &token,
            issue("contract-kept1", later + 7 * DAY),
            at(later + 1),
            at(later + 401),
        )
        .await,
    )?;
    ensure_eq!(
        rotated,
        RefreshRotation::Rotated(grant),
        "a rotation two days after the grant's live_until"
    );
    Ok(())
}

/// A code's place in the code caps is freed at its `expires_at`, and not
/// a second before (invariant 30). A store that counted a dead code would
/// refuse a principal for good once the cap had been reached.
async fn code_cap_frees_a_dead_code(
    [a, b]: [Arc<dyn GrantStore>; 2],
    caps: ContractCaps,
) -> Outcome {
    let n = caps
        .codes_per_principal
        .min(caps.codes_per_principal_total)
        .min(caps.codes_per_client);
    for i in 0..n {
        let got = ok(
            "put_code",
            a.put_code(code(&format!("cd-{i}"), "contract-client", "alice"), at(T0))
                .await,
        )?;
        ensure!(got == CodePut::Stored, "code {i} of {n}: {got:?}");
    }
    let put = |name: &'static str, secs: u64| {
        let b = b.clone();
        async move {
            ok(
                "put_code",
                b.put_code(late_code(name, "contract-client", "alice"), at(T0 + secs))
                    .await,
            )
        }
    };
    ensure_eq!(
        put("cd-before", 119).await?,
        CodePut::AtCapacity,
        "a code a second before the others' expires_at, T0 + 120"
    );
    ensure_eq!(
        put("cd-at", 120).await?,
        CodePut::Stored,
        "a code at the others' expires_at, T0 + 120"
    );
    Ok(())
}

/// Of concurrent rotations of one refresh token through two handles,
/// exactly one rotates, and the grant is then revoked (invariant 20).
/// While the store still holds the grant, every other call is a reuse
/// that answers the grant's live entry. A store that has forgotten the
/// revoked grant (D47) may answer `Unknown` to the calls ordered after
/// the revocation, but one call still met the reuse that revoked it and
/// answered its entry, and the list holds every entry answered. No call
/// but the one rotates.
///
/// A store that both forgets the revoked grant and answers `Unknown`,
/// without revoking, to a reuse racing the rotation stays undetectable
/// here: a later racer's reuse revokes the grant, and the store then
/// reads as one that forgot it.
async fn refresh_single_use([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let grant = active(&*a, "r", "contract-client", "alice", "contract-r0").await?;
    let racing: Vec<BoxFut<'static, _>> = (0..8)
        .map(|i| {
            let s = if i % 2 == 0 { a.clone() } else { b.clone() };
            Box::pin(async move {
                let next = issue(&format!("contract-r1-{i}"), T0 + 8 * DAY);
                let got = s
                    .rotate_refresh(
                        &TokenDigest::of("contract-r0"),
                        next,
                        at(T0 + 1),
                        at(T0 + 401),
                    )
                    .await;
                (i, got)
            }) as BoxFut<'static, _>
        })
        .collect();
    let mut answers = Vec::new();
    for (i, got) in join_all(racing).await {
        answers.push((i, ok("rotate_refresh", got)?));
    }
    let held = ok("refresh", a.refresh(&TokenDigest::of("contract-r0")).await)?.is_some();
    let (mut rotated, mut answered) = (Vec::new(), Vec::new());
    for (i, got) in answers {
        match got {
            RefreshRotation::Rotated(g) if g == grant => rotated.push(i),
            RefreshRotation::Reused { grant: g, entry } if g == grant => {
                ensure!(
                    matches!(
                        &entry,
                        Some(Revocation::Grant { grant: g, until })
                            if *g == grant && at(T0 + 1) < *until
                    ),
                    "a racing reuse answered no live entry for its grant: {entry:?}"
                );
                answered.extend(entry);
            }
            // Ordered after the revocation, of a grant the store forgot.
            RefreshRotation::Unknown if !held => {}
            RefreshRotation::Unknown => {
                return Err(
                    "a racing reuse answered Unknown, its grant still held: the reuse may not \
                     have revoked it"
                        .into(),
                )
            }
            other => return Err(format!("a racing rotation answered {other:?}")),
        }
    }
    ensure!(rotated.len() == 1, "{} rotations rotated", rotated.len());
    // Implied while the grant is held (every other call is a reuse); of
    // a forgotten grant, the one call that met the revoking reuse.
    ensure!(
        !answered.is_empty(),
        "no racing call met the reuse that revokes the grant"
    );
    let winner = TokenDigest::of(&format!("contract-r1-{}", rotated[0]));
    let view = ok("refresh", a.refresh(&winner).await)?;
    ensure!(
        view.as_ref().is_none_or(|v| v.revoked),
        "a reuse left the grant live: {view:?}"
    );
    let again = ok(
        "rotate_refresh",
        b.rotate_refresh(
            &winner,
            issue("contract-r2", T0 + 9 * DAY),
            at(T0 + 2),
            at(T0 + 402),
        )
        .await,
    )?;
    ensure!(
        again == RefreshRotation::Unknown,
        "the winner's token of a revoked grant rotated: {again:?}"
    );
    let page = ok(
        "revocations_since",
        b.revocations_since(None, at(T0 + 1)).await,
    )?;
    ensure!(
        answered.iter().all(|entry| page.entries.contains(entry)),
        "an answered entry is not on the list: {answered:?}, {:?}",
        page.entries
    );
    Ok(())
}

/// A used token presented after its own expiry still revokes its grant,
/// and the grant's current token then never rotates (invariants 20, 21).
async fn refresh_reuse_revokes_even_expired([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let grant = active(&*a, "e", "contract-client", "alice", "contract-e0").await?;
    let then = T0 + 6 * DAY;
    let first = ok(
        "rotate_refresh",
        a.rotate_refresh(
            &TokenDigest::of("contract-e0"),
            issue("contract-e1", then + 7 * DAY),
            at(then),
            at(then + 400),
        )
        .await,
    )?;
    ensure!(
        first == RefreshRotation::Rotated(grant.clone()),
        "a current token's rotation: {first:?}"
    );
    let view = ok("refresh", b.refresh(&TokenDigest::of("contract-e0")).await)?;
    ensure!(
        view.as_ref().is_some_and(|v| v.used && !v.revoked),
        "a used digest is read as used, its grant live: {view:?}"
    );
    let late = T0 + 8 * DAY;
    let reused = ok(
        "rotate_refresh",
        b.rotate_refresh(
            &TokenDigest::of("contract-e0"),
            issue("contract-e2", late + 7 * DAY),
            at(late),
            at(late + 400),
        )
        .await,
    )?;
    ensure!(
        reused
            == RefreshRotation::Reused {
                grant: grant.clone(),
                entry: None,
            },
        "an expired used token presented again, past every live_until: {reused:?}"
    );
    let current = ok(
        "rotate_refresh",
        a.rotate_refresh(
            &TokenDigest::of("contract-e1"),
            issue("contract-e3", late + 7 * DAY),
            at(late),
            at(late + 400),
        )
        .await,
    )?;
    ensure!(
        current == RefreshRotation::Unknown,
        "the current token of a grant a reuse revoked: {current:?}"
    );
    Ok(())
}

/// The reuse that revokes a grant answers its live entry, and the list
/// holds it: the instance that revoked holds that entry at once
/// (invariant 47), and has no other call to read it from. A later reuse
/// finds the grant revoked and writes nothing again. A store that keeps
/// the revoked grant answers it as a reuse with the same entry; one that
/// has forgotten it, as D47 allows from the revocation on, answers
/// `Unknown`. Either way the later call rotates nothing, so the token it
/// offered as `next` never refreshes.
async fn refresh_reuse_answers_the_grants_entry([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let grant = active(&*a, "u", "contract-client", "alice", "contract-u0").await?;
    let presented = TokenDigest::of("contract-u0");
    let first = ok(
        "rotate_refresh",
        a.rotate_refresh(
            &presented,
            issue("contract-u1", T0 + 8 * DAY),
            at(T0 + 1),
            at(T0 + 401),
        )
        .await,
    )?;
    ensure!(
        first == RefreshRotation::Rotated(grant.clone()),
        "a current token's rotation: {first:?}"
    );
    let mut answered = Vec::new();
    for (i, s) in [&b, &a].into_iter().enumerate() {
        let now = T0 + 2 + i as u64;
        let got = ok(
            "rotate_refresh",
            s.rotate_refresh(
                &presented,
                issue(&format!("contract-u2-{i}"), T0 + 8 * DAY),
                at(now),
                at(now + 400),
            )
            .await,
        )?;
        match got {
            RefreshRotation::Reused {
                grant: g,
                entry:
                    Some(
                        ref entry @ Revocation::Grant {
                            grant: ref e,
                            until,
                        },
                    ),
            } if g == grant && *e == grant && at(now) < until => answered.push(entry.clone()),
            // The grant this loop's first reuse revoked, forgotten (D47).
            RefreshRotation::Unknown if i == 1 => {}
            other => {
                return Err(format!(
                    "reuse {} of a used token, its grant live until T0 + 401: {other:?}",
                    i + 1
                ))
            }
        }
    }
    ensure!(
        answered.iter().all(|entry| *entry == answered[0]),
        "a second reuse answered another entry: {answered:?}"
    );
    let later = ok(
        "rotate_refresh",
        b.rotate_refresh(
            &TokenDigest::of("contract-u2-1"),
            issue("contract-u3", T0 + 8 * DAY),
            at(T0 + 4),
            at(T0 + 404),
        )
        .await,
    )?;
    ensure!(
        later == RefreshRotation::Unknown,
        "the next token a later reuse offered rotated: {later:?}"
    );
    let page = ok(
        "revocations_since",
        b.revocations_since(None, at(T0 + 4)).await,
    )?;
    ensure!(
        page.entries.contains(&answered[0]),
        "the answered entry is not on the list: {:?}",
        page.entries
    );
    Ok(())
}

/// A refresh token is dead at its own expiry and live a second before
/// (invariant 44, step 4, at the store).
async fn refresh_dead_at_its_expiry([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let live = active(&*a, "x1", "contract-client", "alice", "contract-x1").await?;
    let expires = T0 + 7 * DAY;
    let before = ok(
        "rotate_refresh",
        b.rotate_refresh(
            &TokenDigest::of("contract-x1"),
            issue("contract-x1b", expires + 7 * DAY),
            at(expires - 1),
            at(expires + 399),
        )
        .await,
    )?;
    ensure!(
        before == RefreshRotation::Rotated(live),
        "a second before its expiry: {before:?}"
    );
    active(&*a, "x2", "contract-client", "bob", "contract-x2").await?;
    let at_expiry = ok(
        "rotate_refresh",
        b.rotate_refresh(
            &TokenDigest::of("contract-x2"),
            issue("contract-x2b", expires + 7 * DAY),
            at(expires),
            at(expires + 400),
        )
        .await,
    )?;
    ensure!(
        at_expiry == RefreshRotation::Unknown,
        "at its expiry: {at_expiry:?}"
    );
    Ok(())
}

/// The grant's end is the one given at activation: a rotation's `next`
/// naming a later end cannot move it (D6).
async fn refresh_grant_end_from_activation([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let c = code("end", "contract-client", "alice");
    let digest = c.digest;
    ok("put_code", a.put_code(c, at(T0)).await)?;
    let grant = GrantId::new("contract-grant-end");
    ok("take_code", a.take_code(&digest, &grant, at(T0)).await)?;
    let end = T0 + 10 * DAY;
    let first = RefreshIssue {
        digest: TokenDigest::of("contract-n0"),
        expires_at: at(T0 + 7 * DAY),
        grant_ends_at: at(end),
    };
    let activated = ok(
        "activate_grant",
        a.activate_grant(&grant, Some(first), at(T0 + 400)).await,
    )?;
    ensure!(
        activated == GrantActivation::Activated,
        "activate_grant: {activated:?}"
    );
    let later = |token: &str, expires: u64| RefreshIssue {
        digest: TokenDigest::of(token),
        expires_at: at(expires),
        grant_ends_at: at(end + 50 * DAY),
    };
    let then = T0 + 6 * DAY;
    let rotated = ok(
        "rotate_refresh",
        b.rotate_refresh(
            &TokenDigest::of("contract-n0"),
            later("contract-n1", end + 5 * DAY),
            at(then),
            at(then + 400),
        )
        .await,
    )?;
    ensure!(
        rotated == RefreshRotation::Rotated(grant.clone()),
        "a rotation before the end: {rotated:?}"
    );
    let past = ok(
        "rotate_refresh",
        a.rotate_refresh(
            &TokenDigest::of("contract-n1"),
            later("contract-n2", end + 6 * DAY),
            at(end),
            at(end + 400),
        )
        .await,
    )?;
    ensure!(
        past == RefreshRotation::Unknown,
        "a token rotated at the end activation gave: {past:?}"
    );
    Ok(())
}

/// A revoked grant never rotates, and a revoked `Pending` one never
/// activates: revocation is sticky (invariant 21).
async fn revoked_grant_never_rotates_or_activates([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let grant = active(&*a, "v", "contract-client", "alice", "contract-v0").await?;
    ok("revoke_grant", b.revoke_grant(&grant, at(T0 + 1)).await)?;
    let got = ok(
        "rotate_refresh",
        a.rotate_refresh(
            &TokenDigest::of("contract-v0"),
            issue("contract-v1", T0 + 8 * DAY),
            at(T0 + 2),
            at(T0 + 402),
        )
        .await,
    )?;
    ensure!(
        got == RefreshRotation::Unknown,
        "a revoked grant's token rotated: {got:?}"
    );
    let c = code("pending", "contract-client", "alice");
    let digest = c.digest;
    ok("put_code", a.put_code(c, at(T0)).await)?;
    let pending = GrantId::new("contract-grant-pending");
    ok("take_code", a.take_code(&digest, &pending, at(T0)).await)?;
    ok("revoke_grant", b.revoke_grant(&pending, at(T0)).await)?;
    let activated = ok(
        "activate_grant",
        a.activate_grant(&pending, None, at(T0 + 400)).await,
    )?;
    ensure!(
        activated == GrantActivation::Revoked,
        "a revoked pending grant activated: {activated:?}"
    );
    Ok(())
}

/// `revoke_subject` revokes that principal's grants and no other's, and
/// advances the generation; a take after it is at the new generation
/// (invariant 45).
async fn revoke_subject_advances_the_generation([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    active(&*a, "s-alice", "contract-client", "alice", "contract-sa").await?;
    active(&*a, "s-bob", "contract-client", "bob", "contract-sb").await?;
    let old = ok("refresh", a.refresh(&TokenDigest::of("contract-sa")).await)?
        .ok_or("an active grant's refresh token is not held")?
        .generation;
    let revoked = ok(
        "revoke_subject",
        b.revoke_subject(
            &IssuerId::new(UPSTREAM),
            &SubjectId::new("alice"),
            at(T0 + 1),
        )
        .await,
    )?;
    ensure!(
        revoked.generation > old,
        "the generation went from {old} to {}",
        revoked.generation
    );
    let alices = ok("rotate_refresh", {
        a.rotate_refresh(
            &TokenDigest::of("contract-sa"),
            issue("contract-sa1", T0 + 8 * DAY),
            at(T0 + 2),
            at(T0 + 402),
        )
        .await
    })?;
    ensure!(
        alices == RefreshRotation::Unknown,
        "a revoked subject's grant rotated: {alices:?}"
    );
    let bobs = ok("rotate_refresh", {
        a.rotate_refresh(
            &TokenDigest::of("contract-sb"),
            issue("contract-sb1", T0 + 8 * DAY),
            at(T0 + 2),
            at(T0 + 402),
        )
        .await
    })?;
    ensure!(
        matches!(bobs, RefreshRotation::Rotated(_)),
        "another principal's grant: {bobs:?}"
    );
    let c = code("s-after", "contract-client", "alice");
    let digest = c.digest;
    ok("put_code", a.put_code(c, at(T0 + 3)).await)?;
    let took = ok(
        "take_code",
        b.take_code(&digest, &GrantId::new("contract-grant-s-after"), at(T0 + 3))
            .await,
    )?;
    match took {
        CodeTake::Fresh { generation, .. } if generation == revoked.generation => Ok(()),
        other => Err(format!(
            "a take after the revocation, at generation {}: {other:?}",
            revoked.generation
        )),
    }
}

/// A rotation raises the grant's `live_until` to the later of its old
/// value and the one given, never lowers it (D12a): a revocation after
/// activation's `live_until` but before the rotation's writes the grant's
/// entry, until the rotation's. A store that kept activation's value, or
/// took the last rotation's, would write none, and the grant's access
/// tokens from the rotation would stay open everywhere but the store.
async fn refresh_rotation_raises_live_until([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let grant = active(&*a, "l", "contract-client", "alice", "contract-l0").await?;
    for (from, to, now, live_until) in [
        ("contract-l0", "contract-l1", T0 + 300, T0 + 700),
        ("contract-l1", "contract-l2", T0 + 301, T0 + 450),
    ] {
        let got = ok(
            "rotate_refresh",
            b.rotate_refresh(
                &TokenDigest::of(from),
                issue(to, T0 + 8 * DAY),
                at(now),
                at(live_until),
            )
            .await,
        )?;
        ensure!(
            got == RefreshRotation::Rotated(grant.clone()),
            "a current token's rotation at {now}: {got:?}"
        );
    }
    let want = Revocation::Grant {
        grant: grant.clone(),
        until: at(T0 + 700),
    };
    let entry = ok("revoke_grant", a.revoke_grant(&grant, at(T0 + 500)).await)?;
    ensure!(
        entry.as_ref() == Some(&want),
        "revoked at T0 + 500, past activation's live_until (T0 + 400) and \
         short of the first rotation's (T0 + 700): {entry:?}"
    );
    let page = ok(
        "revocations_since",
        b.revocations_since(None, at(T0 + 500)).await,
    )?;
    ensure!(
        page.entries.contains(&want),
        "the entry is on the list: {:?}",
        page.entries
    );
    Ok(())
}

/// `revoke_subject` revokes a `Pending` grant of the principal too: a
/// take ordered before it made the grant at the old generation, so its
/// activation after the revocation fails (invariant 45). A store that
/// revoked only active grants would let that sign-in activate at the old
/// generation.
async fn revoke_subject_revokes_a_pending_grant([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let c = code("p", "contract-client", "alice");
    let digest = c.digest;
    ok("put_code", a.put_code(c, at(T0)).await)?;
    let grant = GrantId::new("contract-grant-p");
    let took = ok("take_code", a.take_code(&digest, &grant, at(T0)).await)?;
    ensure!(
        matches!(took, CodeTake::Fresh { .. }),
        "take_code of p: {took:?}"
    );
    ok(
        "revoke_subject",
        b.revoke_subject(
            &IssuerId::new(UPSTREAM),
            &SubjectId::new("alice"),
            at(T0 + 1),
        )
        .await,
    )?;
    let activated = ok(
        "activate_grant",
        a.activate_grant(
            &grant,
            Some(issue("contract-p0", T0 + 7 * DAY)),
            at(T0 + 400),
        )
        .await,
    )?;
    ensure!(
        activated == GrantActivation::Revoked,
        "a Pending grant activated after revoke_subject: {activated:?}"
    );
    Ok(())
}

/// `revoke_subject` reaches every grant of the principal, at every
/// client: it answers a grant entry for each active one and writes each
/// to the list, none rotates after it, and its `Pending` grant never
/// activates; another principal's grant at the same client still
/// rotates (invariants 45, 46). A store that revoked one grant of
/// several, or answered or listed none, passed the cases with one grant
/// each. At a grant cap of two, alice holds one `Active` grant and the
/// `Pending` one, which is still two to reach (review 2977, P3).
async fn revoke_subject_reaches_every_grant(
    [a, b]: [Arc<dyn GrantStore>; 2],
    caps: ContractCaps,
) -> Outcome {
    let both = caps.grants >= 3;
    let mut want = vec![active(&*a, "ra-1", "contract-client-1", "alice", "contract-ra1").await?];
    if both {
        want.push(active(&*a, "ra-2", "contract-client-2", "alice", "contract-ra2").await?);
    }
    active(&*a, "ra-bob", "contract-client-1", "bob", "contract-rab").await?;
    let c = code("ra-3", "contract-client-3", "alice");
    let digest = c.digest;
    ok("put_code", a.put_code(c, at(T0)).await)?;
    let g3 = GrantId::new("contract-grant-ra-3");
    let took = ok("take_code", a.take_code(&digest, &g3, at(T0)).await)?;
    ensure!(
        matches!(took, CodeTake::Fresh { .. }),
        "alice's third take: {took:?}"
    );
    let revoked = ok(
        "revoke_subject",
        b.revoke_subject(
            &IssuerId::new(UPSTREAM),
            &SubjectId::new("alice"),
            at(T0 + 1),
        )
        .await,
    )?;
    let want: Vec<_> = want
        .into_iter()
        .map(|grant| Revocation::Grant {
            grant,
            until: at(T0 + 400),
        })
        .collect();
    ensure!(
        revoked.entries.len() == want.len() && want.iter().all(|e| revoked.entries.contains(e)),
        "an entry for each of alice's active grants, {want:?}: {revoked:?}"
    );
    let page = ok(
        "revocations_since",
        a.revocations_since(None, at(T0 + 1)).await,
    )?;
    ensure!(
        want.iter().all(|e| page.entries.contains(e)),
        "the entries revoke_subject answered, {want:?}, on the list: {:?}",
        page.entries
    );
    let tokens = [
        ("contract-ra1", true),
        ("contract-ra2", true),
        ("contract-rab", false),
    ];
    for (t, revoked) in tokens
        .into_iter()
        .filter(|(t, _)| both || *t != "contract-ra2")
    {
        let rotated = ok(
            "rotate_refresh",
            a.rotate_refresh(
                &TokenDigest::of(t),
                issue(&format!("{t}-next"), T0 + 8 * DAY),
                at(T0 + 2),
                at(T0 + 402),
            )
            .await,
        )?;
        ensure!(
            matches!(rotated, RefreshRotation::Rotated(_)) != revoked,
            "{t}: {rotated:?}"
        );
    }
    ensure_eq!(
        ok(
            "activate_grant",
            a.activate_grant(&g3, Some(issue("contract-ra3", T0 + 7 * DAY)), at(T0 + 400))
                .await
        )?,
        GrantActivation::Revoked,
        "alice's Pending grant, after revoke_subject"
    );
    Ok(())
}

/// A code put before `revoke_subject` and taken after it is not
/// redeemed: its take would read the new generation and make a grant
/// with a refresh token for the person just revoked (invariant 45;
/// review 2941, P1-1). Another subject's code, put before it at the same
/// client, still takes `Fresh`, and so does a code of the same subject at
/// another issuer, so the store forgets only the principal's codes: the
/// issuer and the subject together, not the subject alone.
async fn revoke_subject_forgets_a_code_not_yet_taken([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let mine = code("rs-alice", "contract-client", "alice");
    let theirs = code("rs-bob", "contract-client", "bob");
    let elsewhere = CodeRecord {
        issuer: IssuerId::new(OWN),
        ..code("rs-alice-own", "contract-client", "alice")
    };
    let (mine_digest, theirs_digest, elsewhere_digest) =
        (mine.digest, theirs.digest, elsewhere.digest);
    for (name, c) in [
        ("rs-alice", mine),
        ("rs-bob", theirs),
        ("rs-alice-own", elsewhere),
    ] {
        let put = ok("put_code", a.put_code(c, at(T0)).await)?;
        ensure!(put == CodePut::Stored, "put_code of {name}: {put:?}");
    }
    ok(
        "revoke_subject",
        b.revoke_subject(
            &IssuerId::new(UPSTREAM),
            &SubjectId::new("alice"),
            at(T0 + 1),
        )
        .await,
    )?;
    let took = ok(
        "take_code",
        a.take_code(
            &mine_digest,
            &GrantId::new("contract-grant-rs-alice"),
            at(T0 + 2),
        )
        .await,
    )?;
    ensure!(
        !matches!(took, CodeTake::Fresh { .. }),
        "a code put before revoke_subject was redeemed after it: {took:?}"
    );
    let took = ok(
        "take_code",
        a.take_code(
            &theirs_digest,
            &GrantId::new("contract-grant-rs-bob"),
            at(T0 + 2),
        )
        .await,
    )?;
    ensure!(
        matches!(took, CodeTake::Fresh { .. }),
        "another subject's code, put before revoke_subject: {took:?}"
    );
    let took = ok(
        "take_code",
        a.take_code(
            &elsewhere_digest,
            &GrantId::new("contract-grant-rs-alice-own"),
            at(T0 + 2),
        )
        .await,
    )?;
    ensure!(
        matches!(took, CodeTake::Fresh { .. }),
        "the same subject's code at another issuer, put before revoke_subject: {took:?}"
    );
    Ok(())
}

/// A code put before `revoke_client` and taken after it is not
/// redeemed (invariant 49; review 2941, P1-1). Another client's code for
/// the same person, put before it, still takes `Fresh`, so the store
/// forgets only that client's codes.
async fn revoke_client_forgets_a_code_not_yet_taken([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let doc = "https://meta.contract.test/app";
    let mine = code("rc-doc", doc, "alice");
    let theirs = code("rc-other", "contract-client", "alice");
    let (mine_digest, theirs_digest) = (mine.digest, theirs.digest);
    for (name, c) in [("rc-doc", mine), ("rc-other", theirs)] {
        let put = ok("put_code", a.put_code(c, at(T0)).await)?;
        ensure!(put == CodePut::Stored, "put_code of {name}: {put:?}");
    }
    ok(
        "revoke_client",
        b.revoke_client(&ClientId::new(doc), at(T0 + 1)).await,
    )?;
    let took = ok(
        "take_code",
        a.take_code(
            &mine_digest,
            &GrantId::new("contract-grant-rc-doc"),
            at(T0 + 2),
        )
        .await,
    )?;
    ensure!(
        !matches!(took, CodeTake::Fresh { .. }),
        "a code put before revoke_client was redeemed after it: {took:?}"
    );
    let took = ok(
        "take_code",
        a.take_code(
            &theirs_digest,
            &GrantId::new("contract-grant-rc-other"),
            at(T0 + 2),
        )
        .await,
    )?;
    ensure!(
        matches!(took, CodeTake::Fresh { .. }),
        "another client's code, put before revoke_client: {took:?}"
    );
    Ok(())
}

/// `issue_service` answers the subject's generation and raises its
/// `live_until`, never lowers it; a revocation after it writes the
/// subject's entry until then, and an issuance after the revocation is at
/// the new generation (invariants 45, 46).
async fn issue_service_raises_live_until([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let issuer = IssuerId::new(OWN);
    let svc = SubjectId::new("contract-svc");
    let first = ok(
        "issue_service",
        a.issue_service(&issuer, &svc, at(T0 + 300)).await,
    )?;
    ensure!(first == 0, "a subject with no record: generation {first}");
    ok(
        "issue_service",
        b.issue_service(&issuer, &svc, at(T0 + 100)).await,
    )?;
    let revoked = ok(
        "revoke_subject",
        b.revoke_subject(&issuer, &svc, at(T0 + 1)).await,
    )?;
    let entry = Revocation::Subject {
        issuer: issuer.clone(),
        subject: svc.clone(),
        below: revoked.generation,
        until: at(T0 + 300),
    };
    ensure!(
        revoked.generation > 0 && revoked.entries.contains(&entry),
        "the subject's entry until the highest live_until: {revoked:?}"
    );
    let after = ok(
        "issue_service",
        a.issue_service(&issuer, &svc, at(T0 + 301)).await,
    )?;
    ensure!(
        after == revoked.generation,
        "an issuance after the revocation: generation {after}"
    );
    Ok(())
}

/// Issuances racing one `revoke_subject` are each ordered wholly before
/// it, and covered by its entry, or after it, at the new generation
/// (invariants 45, 46).
async fn issue_service_racing_revoke_subject([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    /// One racing call's answer.
    enum Raced {
        /// An issuance: the generation answered, and its `live_until`.
        Issued(u64, u64),
        /// The revocation.
        Revoked(super::SubjectRevocation),
    }
    let issuer = IssuerId::new(OWN);
    let svc = SubjectId::new("contract-svc-race");
    let mut all: Vec<BoxFut<'static, Result<Raced, String>>> = Vec::new();
    for i in 0..8u64 {
        let s = if i % 2 == 0 { a.clone() } else { b.clone() };
        let (iss, sub) = (issuer.clone(), svc.clone());
        all.push(Box::pin(async move {
            let until = T0 + 100 + i;
            let g = ok(
                "issue_service",
                s.issue_service(&iss, &sub, at(until)).await,
            )?;
            Ok(Raced::Issued(g, until))
        }));
        if i == 3 {
            let (s, iss, sub) = (b.clone(), issuer.clone(), svc.clone());
            all.push(Box::pin(async move {
                let r = ok("revoke_subject", s.revoke_subject(&iss, &sub, at(T0)).await)?;
                Ok(Raced::Revoked(r))
            }));
        }
    }
    let mut issued = Vec::new();
    let mut revoked = None;
    for answer in join_all(all).await {
        match answer? {
            Raced::Issued(g, until) => issued.push((g, until)),
            Raced::Revoked(r) => revoked = Some(r),
        }
    }
    let revoked = revoked.ok_or("the revocation did not answer")?;
    let covered = revoked.entries.iter().find_map(|e| match e {
        Revocation::Subject { below, until, .. } if *below == revoked.generation => Some(*until),
        _ => None,
    });
    for (g, until) in issued {
        if g < revoked.generation {
            ensure!(
                covered.is_some_and(|c| c >= at(until)),
                "an issuance at generation {g}, before the cutoff {}, is not covered: {revoked:?}",
                revoked.generation
            );
        } else {
            ensure!(
                g == revoked.generation,
                "an issuance after the revocation at generation {g}, not {}",
                revoked.generation
            );
        }
    }
    Ok(())
}

/// Each entry is read until its `until` and not from then on; a revoked
/// grant's entry is answered by the revocation; a subject revoked twice
/// holds one entry, its newest cutoff (invariant 46).
async fn revocation_entries_live_until_their_until([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let grant = active(&*a, "l", "contract-client", "alice", "contract-l0").await?;
    let written = ok("revoke_grant", b.revoke_grant(&grant, at(T0 + 1)).await)?;
    let grant_entry = Revocation::Grant {
        grant: grant.clone(),
        until: at(T0 + 400),
    };
    ensure!(
        written.as_ref() == Some(&grant_entry),
        "revoke_grant answered {written:?}"
    );
    let own = IssuerId::new(OWN);
    ok(
        "revoke_token",
        a.revoke_token(&own, "contract-jti", at(T0 + 200), at(T0 + 1))
            .await,
    )?;
    let svc = SubjectId::new("contract-svc-twice");
    ok(
        "issue_service",
        a.issue_service(&own, &svc, at(T0 + 300)).await,
    )?;
    ok(
        "revoke_subject",
        a.revoke_subject(&own, &svc, at(T0 + 1)).await,
    )?;
    let last = ok(
        "revoke_subject",
        b.revoke_subject(&own, &svc, at(T0 + 2)).await,
    )?
    .generation;
    let read = |now: u64| {
        let b = b.clone();
        async move {
            ok(
                "revocations_since",
                b.revocations_since(None, at(now)).await,
            )
        }
    };
    let early = read(T0 + 10).await?.entries;
    ensure!(early.contains(&grant_entry), "the grant entry: {early:?}");
    ensure!(
        early.contains(&Revocation::Token {
            issuer: own.clone(),
            jti: "contract-jti".into(),
            until: at(T0 + 200)
        }),
        "the token entry: {early:?}"
    );
    let cutoffs: Vec<u64> = early
        .iter()
        .filter_map(|e| match e {
            Revocation::Subject { subject, below, .. } if *subject == svc => Some(*below),
            _ => None,
        })
        .collect();
    ensure!(
        cutoffs == [last],
        "one subject entry, the newest cutoff {last}: {early:?}"
    );
    let mid = read(T0 + 200).await?.entries;
    ensure!(
        !mid.iter().any(|e| matches!(e, Revocation::Token { .. })),
        "a token entry read at its until: {mid:?}"
    );
    ensure!(
        mid.contains(&grant_entry),
        "the grant entry before its until: {mid:?}"
    );
    let late = read(T0 + 400).await?.entries;
    ensure!(
        !late.contains(&grant_entry),
        "a grant entry read at its until: {late:?}"
    );
    Ok(())
}

/// A read after a cursor returns only what was written after it, with a
/// later cursor (invariant 47's poll), and a subject's entry replaced by
/// a later revocation is written after the cursor, so a poller already
/// past the old one reads the new cutoff (51).
async fn revocation_cursor([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let own = IssuerId::new(OWN);
    ok(
        "revoke_token",
        a.revoke_token(&own, "contract-one", at(T0 + 300), at(T0))
            .await,
    )?;
    let first = ok("revocations_since", b.revocations_since(None, at(T0)).await)?;
    ensure!(first.entries.len() == 1, "the first read: {first:?}");
    ok(
        "revoke_token",
        a.revoke_token(&own, "contract-two", at(T0 + 300), at(T0))
            .await,
    )?;
    let second = ok(
        "revocations_since",
        b.revocations_since(Some(first.cursor), at(T0)).await,
    )?;
    let want = Revocation::Token {
        issuer: own.clone(),
        jti: "contract-two".into(),
        until: at(T0 + 300),
    };
    ensure!(
        second.entries == [want] && second.cursor > first.cursor,
        "the read after {:?}: {second:?}",
        first.cursor
    );
    // A subject revoked again replaces its entry with the new cutoff, and
    // a poller already past the old entry reads the new one: it is
    // written after the cursor, not in the old one's place (51, D12a).
    let svc = SubjectId::new("contract-svc-cursor");
    ok(
        "issue_service",
        a.issue_service(&own, &svc, at(T0 + 300)).await,
    )?;
    ok("revoke_subject", a.revoke_subject(&own, &svc, at(T0)).await)?;
    let third = ok(
        "revocations_since",
        b.revocations_since(Some(second.cursor), at(T0)).await,
    )?;
    let again = ok("revoke_subject", a.revoke_subject(&own, &svc, at(T0)).await)?;
    let newest = Revocation::Subject {
        issuer: own.clone(),
        subject: svc,
        below: again.generation,
        until: at(T0 + 300),
    };
    let fourth = ok(
        "revocations_since",
        b.revocations_since(Some(third.cursor), at(T0)).await,
    )?;
    ensure!(
        fourth.entries == [newest.clone()] && fourth.cursor > third.cursor,
        "the read after {:?}, past the subject's first entry, its newest {newest:?}: {fourth:?}",
        third.cursor
    );
    Ok(())
}

/// `revoke_client` revokes every grant of that client, whoever's, and no
/// other client's, answering a grant entry for each active one and
/// writing it to the list (D74). A `Pending` grant of the client, its code
/// taken before the revocation, is revoked too and never activates
/// (invariant 49): a store that revoked only active grants would let that
/// sign-in mint tokens for a client whose document no longer names it.
/// At a grant cap of two, the client holds one `Active` grant, alice's,
/// and the `Pending` one (review 2977, P3).
async fn revoke_client([a, b]: [Arc<dyn GrantStore>; 2], caps: ContractCaps) -> Outcome {
    let doc = "https://meta.contract.test/app";
    let both = caps.grants >= 3;
    let mut want = vec![active(&*a, "c-a", doc, "alice", "contract-ca").await?];
    if both {
        want.push(active(&*a, "c-b", doc, "bob", "contract-cb").await?);
    }
    active(&*a, "c-w", "contract-client", "alice", "contract-cw").await?;
    let c = code("c-p", doc, "carol");
    let digest = c.digest;
    ensure_eq!(
        ok("put_code", a.put_code(c, at(T0)).await)?,
        CodePut::Stored,
        "carol's code at the client"
    );
    let pending = GrantId::new("contract-grant-c-p");
    let took = ok("take_code", a.take_code(&digest, &pending, at(T0)).await)?;
    ensure!(
        matches!(took, CodeTake::Fresh { .. }),
        "carol's take before the revocation: {took:?}"
    );
    let written = ok(
        "revoke_client",
        b.revoke_client(&ClientId::new(doc), at(T0 + 1)).await,
    )?;
    let want: Vec<_> = want
        .into_iter()
        .map(|grant| Revocation::Grant {
            grant,
            until: at(T0 + 400),
        })
        .collect();
    ensure!(
        written.len() == want.len() && want.iter().all(|e| written.contains(e)),
        "one grant entry for each active grant revoked, {want:?}: {written:?}"
    );
    let page = ok(
        "revocations_since",
        a.revocations_since(None, at(T0 + 1)).await,
    )?;
    ensure!(
        want.iter().all(|e| page.entries.contains(e)),
        "the entries revoke_client answered, {want:?}, on the list: {:?}",
        page.entries
    );
    ensure_eq!(
        ok(
            "activate_grant",
            a.activate_grant(
                &pending,
                Some(issue("contract-cp", T0 + 7 * DAY)),
                at(T0 + 400)
            )
            .await
        )?,
        GrantActivation::Revoked,
        "the client's Pending grant, its code taken before revoke_client"
    );
    let tokens = [
        ("contract-ca", true),
        ("contract-cb", true),
        ("contract-cw", false),
    ];
    for (t, revoked) in tokens
        .into_iter()
        .filter(|(t, _)| both || *t != "contract-cb")
    {
        let rotated = ok(
            "rotate_refresh",
            a.rotate_refresh(
                &TokenDigest::of(t),
                issue(&format!("{t}-next"), T0 + 8 * DAY),
                at(T0 + 2),
                at(T0 + 402),
            )
            .await,
        )?;
        ensure!(
            matches!(rotated, RefreshRotation::Rotated(_)) != revoked,
            "{t}: {rotated:?}"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{room_for, ContractCaps, ContractRun};

    /// A grant race with a code cap of one would race a lone take, so it
    /// is not run; with two codes it is.
    #[test]
    fn a_grant_race_with_room_for_one_racer_is_not_run() {
        let caps = |codes| ContractCaps {
            codes_per_client: codes,
            codes_per_principal: codes,
            codes_per_principal_total: codes,
            grants: 5,
        };
        for case in ["grant_cap_race_per_client", "grant_cap_race_per_principal"] {
            assert!(!room_for(case, caps(1)), "{case} at a code cap of one");
            assert!(room_for(case, caps(2)), "{case} at a code cap of two");
        }
        assert!(room_for("grant_cap", caps(1)));
    }

    /// `ran_all_but` is false once a case outside those allowed went
    /// unrun, and true with nothing unrun.
    #[test]
    fn ran_all_but_names_a_case_left_unrun_beyond_those_allowed() {
        let run = |not_run: Vec<&'static str>| ContractRun { not_run };
        assert!(run(vec![]).ran_all_but(&["restart"]));
        assert!(run(vec!["restart"]).ran_all_but(&["restart"]));
        assert!(!run(vec!["restart"]).ran_all_but(&[]));
        assert!(!run(vec!["revoke_client", "restart"]).ran_all_but(&["restart"]));
    }

    /// The cases that reach every grant run at a grant cap of two, with
    /// one `Active` grant and one `Pending`, and not at one (review 2977,
    /// P3).
    #[test]
    fn the_every_grant_cases_run_at_a_grant_cap_of_two() {
        let caps = |grants| ContractCaps {
            codes_per_client: 6,
            codes_per_principal: 3,
            codes_per_principal_total: 4,
            grants,
        };
        for case in ["revoke_client", "revoke_subject_reaches_every_grant"] {
            assert!(!room_for(case, caps(1)), "{case} at a grant cap of one");
            assert!(room_for(case, caps(2)), "{case} at a grant cap of two");
        }
    }
}
