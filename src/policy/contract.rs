//! The `PolicyStore` contract a host runs against its own store (ADR-0003,
//! "Storage contracts run against every backend"; ADR-0021 D90).
//! Janiform's own tests run it against [`super::MemoryPolicyStore`] and,
//! behind their features, the SQLite and Postgres policy stores; a host
//! with another backend calls [`policy_store_contract`] from a test of its
//! own.
//!
//! The cases: a replaced set is read back through the other handle with
//! both its sources byte for byte, comments and non-ASCII text included;
//! a handle that has read a set reads the one the other handle replaced it
//! with, at its next `current`, so no instance decides on a replaced set
//! (the bound ADR-0021 D90 asks for, zero by ADR-0022 D95); of replacements sent at once
//! through both handles that have each read the set before, and each
//! read again as it answers, the set read after is one of them whole, its
//! policies and its schema from the same call, both handles read the same
//! one, and both read a ninth replacement made after; and, for a store
//! that can be opened again, the set in force survives a restart
//! (invariant 52).
//!
//! Probes are not in the contract: they are the replacing handle's, in
//! its own process (ADR-0022 D97), and each store's tests check its own.
//! Nor is what a store answers before anything was written: the memory
//! store is made with a set, and a durable store answers
//! [`super::PolicyStoreError::Empty`].
//!
//! Mutants these cases are to fail under (ADR-0003), not yet confirmed by
//! a run of `scripts/mutants-contract.sh`, which does not name them, each
//! failing at least the case named:
//! - a handle that keeps the first set it read:
//!   `policies_reread_after_another_handle_replaces`;
//! - `replace` as a no-op: `policies_replaced_are_read_back_exactly`;
//! - a store that writes the policies and the schema in two steps:
//!   `policies_replace_race`.
//!
//! The race overlaps only at await points, so a store whose replacements
//! lose the row's lock passes it unless the interleaving happens to show
//! it; the Postgres store's own
//! `concurrent_replacements_each_move_the_generation` holds the row and
//! fails that store every time.
//!
//! Names and shape are provisional.

use std::future::Future;
use std::sync::Arc;

use super::{Policies, PolicyStore, PolicyStoreError};
use crate::grants::contract::{
    join_all, ContractFailure, ContractRun, ContractStores, Reopen, Restart, RESTART_UNSAID,
};
use crate::BoxFut;

/// The restart case's stable name.
const RESTART: &str = "policies_restart";

/// Runs every case of the `PolicyStore` contract against a host's store
/// (ADR-0003). The cases: a replaced set is read back with its sources
/// byte for byte; a handle reads the set another handle replaced, at its
/// next `current`; of replacements at once, the set read after is one of
/// them whole, both handles read it and a replacement after it; and the
/// set in force survives a restart (52). As for
/// [`crate::grant_store_contract`], the races overlap only at await
/// points, and invariants 53, 54 and 56 are the adapter's own.
///
/// `open` makes a fresh store and answers two handles onto it
/// ([`ContractStores`]), with no probes; each case awaits it once and
/// needs a store of its own. What a fresh store holds is not read. An
/// `open` that fails fails that case with its error, displayed. The
/// restart case, `policies_restart`, runs for a store opened with
/// [`ContractStores::with_reopen`], is named in [`ContractRun::not_run`]
/// for one opened [`ContractStores::without_restart`], and fails one that
/// says neither.
///
/// # Errors
///
/// Every case the store failed, in the order run.
pub async fn policy_store_contract<F, Fut, E>(open: F) -> Result<ContractRun, Vec<ContractFailure>>
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<ContractStores<dyn PolicyStore>, E>>,
    E: std::fmt::Display,
{
    let mut failures = Vec::new();
    let mut run_ = ContractRun::default();
    for (case, run) in cases() {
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
        if let Err(detail) = run(stores).await {
            failures.push(ContractFailure { case, detail });
        }
    }
    match open().await {
        Err(e) => failures.push(ContractFailure {
            case: RESTART,
            detail: format!("open failed: {e}"),
        }),
        Ok(stores) => match stores.restart {
            Restart::Reopen(reopen) => {
                if let Err(detail) = restart(stores.handles, reopen).await {
                    failures.push(ContractFailure {
                        case: RESTART,
                        detail,
                    });
                }
            }
            Restart::Without => run_.not_run.push(RESTART),
            Restart::Unsaid => failures.push(ContractFailure {
                case: RESTART,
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

/// What one case answers: `Err` with what the store did.
type Outcome = Result<(), String>;

/// One case: it is given two handles onto a fresh store.
type Case = fn([Arc<dyn PolicyStore>; 2]) -> BoxFut<'static, Outcome>;

fn cases() -> Vec<(&'static str, Case)> {
    vec![
        ("policies_replaced_are_read_back_exactly", |s| {
            Box::pin(policies_replaced_are_read_back_exactly(s))
        }),
        ("policies_reread_after_another_handle_replaces", |s| {
            Box::pin(policies_reread_after_another_handle_replaces(s))
        }),
        ("policies_replace_race", |s| {
            Box::pin(policies_replace_race(s))
        }),
    ]
}

/// Fails the case with the message unless `cond` holds.
macro_rules! ensure {
    ($cond:expr, $($arg:tt)*) => {
        if !$cond {
            return Err(format!($($arg)*));
        }
    };
}

fn ok<T>(what: &str, got: Result<T, PolicyStoreError>) -> Result<T, String> {
    got.map_err(|e| format!("{what}: the store failed: {e}"))
}

async fn current(store: &dyn PolicyStore) -> Result<Arc<Policies>, String> {
    ok("current", store.current().await)
}

async fn replace(store: &dyn PolicyStore, policies: Policies) -> Outcome {
    ok("replace", store.replace(policies).await)
}

/// The two sources of a set, as a pair that compares.
fn sources(p: &Policies) -> (String, String) {
    (p.policy_source().to_string(), p.schema_source().to_string())
}

/// A set named by `tag`, in both its sources: a comment in the policies
/// and an entity type of its own in the schema, so two sets differ in
/// both, and a set read back from the policies of one and the schema of
/// another matches neither.
fn set(tag: &str) -> Policies {
    let policy = format!(
        "// set {tag}: ノート ☃\n\
         permit(principal, action == Action::\"read\", resource)\n  \
         when {{ principal.subject == \"ålice {tag}\" }};\n"
    );
    let schema = format!(
        "entity Doc;\n\
         entity Tag{tag};\n\
         action read appliesTo {{ principal: [Janiform::Principal], resource: [Doc] }};\n"
    );
    Policies::parse(&policy, &schema).expect("the contract's policy sets validate")
}

/// A replaced set is read back through the other handle, both its sources
/// byte for byte; a second replacement through the other handle is read
/// back through the first.
async fn policies_replaced_are_read_back_exactly([a, b]: [Arc<dyn PolicyStore>; 2]) -> Outcome {
    let first = set("1");
    replace(&*a, first.clone()).await?;
    let read = current(&*b).await?;
    ensure!(
        sources(&read) == sources(&first),
        "the set replaced, read through the other handle: {:?}, not {:?}",
        sources(&read),
        sources(&first)
    );
    let second = set("2");
    replace(&*b, second.clone()).await?;
    let read = current(&*a).await?;
    ensure!(
        sources(&read) == sources(&second),
        "a second set, read through the first handle: {:?}, not {:?}",
        sources(&read),
        sources(&second)
    );
    Ok(())
}

/// A handle that has read a set reads the one the other handle replaced it
/// with, at its next `current`: a tightened policy on one instance is in
/// force on every other from the next check (ADR-0022 D95's bound, zero
/// here). A store whose handle kept the first set it read would go on
/// allowing what the replacement forbids.
async fn policies_reread_after_another_handle_replaces(
    [a, b]: [Arc<dyn PolicyStore>; 2],
) -> Outcome {
    replace(&*a, set("1")).await?;
    for (h, s) in [("first", &a), ("second", &b)] {
        let read = current(&**s).await?;
        ensure!(
            sources(&read) == sources(&set("1")),
            "the first set, through the {h} handle: {:?}",
            sources(&read)
        );
    }
    replace(&*b, set("2")).await?;
    let read = current(&*a).await?;
    ensure!(
        sources(&read) == sources(&set("2")),
        "read again through the first handle, after the second replaced: {:?}",
        sources(&read)
    );
    replace(&*a, set("3")).await?;
    let read = current(&*b).await?;
    ensure!(
        sources(&read) == sources(&set("3")),
        "read again through the second handle, after the first replaced: {:?}",
        sources(&read)
    );
    Ok(())
}

/// Of eight replacements sent at once through both handles, each of which
/// has read the set before the race and reads again as each replacement
/// answers, each answers, and the set read after, through both handles,
/// is one of them whole: its policies and its schema from the same call.
/// A ninth replacement after the race is read through both: a handle that
/// held a set from the race does not keep it (review 3221, P2-B).
async fn policies_replace_race([a, b]: [Arc<dyn PolicyStore>; 2]) -> Outcome {
    replace(&*a, set("0")).await?;
    for (h, s) in [("first", &a), ("second", &b)] {
        let read = current(&**s).await?;
        ensure!(
            sources(&read) == sources(&set("0")),
            "before the race, through the {h} handle: {:?}",
            sources(&read)
        );
    }
    let racing: Vec<BoxFut<'static, Result<(), PolicyStoreError>>> = (1..=8u8)
        .map(|i| {
            let s = if i % 2 == 0 { a.clone() } else { b.clone() };
            let candidate = set(&format!("r{i}"));
            Box::pin(async move {
                s.replace(candidate).await?;
                s.current().await.map(|_| ())
            }) as BoxFut<'static, _>
        })
        .collect();
    for got in join_all(racing).await {
        ok("replace and current", got)?;
    }
    let first = sources(&*current(&*a).await?);
    let second = sources(&*current(&*b).await?);
    ensure!(
        first == second,
        "after the race the two handles read two sets: {first:?} and {second:?}"
    );
    let whole = (1..=8u8).any(|i| sources(&set(&format!("r{i}"))) == first);
    ensure!(
        whole,
        "after the race the set read is none of the eight whole: {first:?}"
    );
    replace(&*a, set("r9")).await?;
    for (h, s) in [("first", &a), ("second", &b)] {
        let read = current(&**s).await?;
        ensure!(
            sources(&read) == sources(&set("r9")),
            "a replacement after the race, through the {h} handle: {:?}",
            sources(&read)
        );
    }
    Ok(())
}

/// After every handle is dropped and the store opened again, on new
/// handles, it reads the set last put in force (invariant 52).
async fn restart([a, b]: [Arc<dyn PolicyStore>; 2], reopen: Reopen<dyn PolicyStore>) -> Outcome {
    replace(&*a, set("1")).await?;
    replace(&*b, set("2")).await?;
    // A reopen answers new handles: one that handed back these would pass
    // the checks below without a restart.
    let given = [Arc::downgrade(&a), Arc::downgrade(&b)];
    let dropped = |when: &str| -> Outcome {
        ensure!(
            given.iter().all(|w| w.upgrade().is_none()),
            "a handle the restart case was given and dropped is still held {when}: a reopen \
             answers new handles onto the same data, not the ones it was given"
        );
        Ok(())
    };
    drop((a, b));
    dropped("before reopen")?;
    let [c, d] = reopen().await.map_err(|e| format!("reopen failed: {e}"))?;
    dropped("after reopen")?;
    for (h, s) in [("first", &c), ("second", &d)] {
        let read = current(&**s).await?;
        ensure!(
            sources(&read) == sources(&set("2")),
            "the set in force after the restart, through the {h} handle: {:?}",
            sources(&read)
        );
    }
    Ok(())
}
