//! The `PolicyStore` contract a host runs against its own store
//! (ADR-0003, "Storage contracts run against every backend"; ADR-0021
//! D90):
//!
//! - `MemoryPolicyStore` passes it, and names the restart case as not
//!   run, since it cannot be opened again;
//! - a store that can be reopened on its policies, on new handles, passes
//!   the restart case too, and one whose reopen loses them fails it, and
//!   only it;
//! - a store whose handle keeps the first set it read fails the case that
//!   reads again after the other handle replaced, and the race, whose
//!   handles read before it, and no other: on another instance it would
//!   go on deciding on a replaced set;
//! - an `open` that fails fails every case with its error.
//!
//! The SQLite and Postgres policy stores run it in `tests/sqlite_store.rs`
//! and `tests/postgres_store.rs`.

use std::convert::Infallible;
use std::sync::{Arc, Mutex};

use janiform::{
    policy_store_contract, BoxFut, ContractRun, ContractStores, MemoryPolicyStore, Policies,
    PolicyStore, PolicyStoreError,
};

const SCHEMA: &str =
    "entity Doc; action read appliesTo { principal: [Janiform::Principal], resource: [Doc] };";

/// A fresh memory store, holding a set of its own.
fn fresh() -> Arc<MemoryPolicyStore> {
    Arc::new(MemoryPolicyStore::new(
        Policies::parse("// the fresh store's own\n", SCHEMA).unwrap(),
    ))
}

fn opened(store: Arc<dyn PolicyStore>) -> Result<ContractStores<dyn PolicyStore>, Infallible> {
    Ok(ContractStores::new([store.clone(), store]).without_restart())
}

/// The memory store passes, and says it ran no restart.
#[tokio::test]
async fn the_memory_store_passes_the_policy_store_contract() {
    let got = policy_store_contract(|| async { opened(fresh()) }).await;
    assert_eq!(
        got,
        Ok(ContractRun {
            not_run: vec!["policies_restart"]
        })
    );
}

/// A handle onto a memory store's policies: a reopen makes new ones onto
/// the same policies, as a host's instances would after a restart.
struct Handle(Arc<MemoryPolicyStore>);

impl PolicyStore for Handle {
    fn current(&self) -> BoxFut<'_, Result<Arc<Policies>, PolicyStoreError>> {
        self.0.current()
    }

    fn replace(&self, policies: Policies) -> BoxFut<'_, Result<(), PolicyStoreError>> {
        PolicyStore::replace(&*self.0, policies)
    }
}

fn handles(data: &Arc<MemoryPolicyStore>) -> [Arc<dyn PolicyStore>; 2] {
    let s: Arc<dyn PolicyStore> = Arc::new(Handle(data.clone()));
    [s.clone(), s]
}

/// A memory store that can be reopened, on new handles: on the same
/// policies when `keeps`, on a fresh store's otherwise.
async fn reopenable(keeps: bool) -> Result<ContractStores<dyn PolicyStore>, Infallible> {
    let data = fresh();
    let kept = data.clone();
    Ok(
        ContractStores::new(handles(&data)).with_reopen(move || async move {
            let data = if keeps { kept } else { fresh() };
            Ok::<_, Infallible>(handles(&data))
        }),
    )
}

/// A store reopened on its policies passes the restart case; one whose
/// reopen loses them fails it, and nothing else (invariant 52).
#[tokio::test]
async fn the_restart_case_passes_kept_policies_and_fails_lost_ones() {
    let kept = policy_store_contract(|| reopenable(true)).await;
    assert_eq!(kept, Ok(ContractRun { not_run: vec![] }));
    let lost = policy_store_contract(|| reopenable(false))
        .await
        .unwrap_err();
    let cases: Vec<_> = lost.iter().map(|f| f.case).collect();
    assert_eq!(cases, ["policies_restart"], "{lost:?}");
}

/// One instance's handle over a shared store: its first `current` is kept
/// and answered from then on; `replace` goes straight to the store.
struct FirstReadKept(Arc<MemoryPolicyStore>, Mutex<Option<Arc<Policies>>>);

impl PolicyStore for FirstReadKept {
    fn current(&self) -> BoxFut<'_, Result<Arc<Policies>, PolicyStoreError>> {
        Box::pin(async move {
            let kept = self.1.lock().unwrap().clone();
            if let Some(p) = kept {
                return Ok(p);
            }
            let p = self.0.current().await?;
            *self.1.lock().unwrap() = Some(p.clone());
            Ok(p)
        })
    }

    fn replace(&self, policies: Policies) -> BoxFut<'_, Result<(), PolicyStoreError>> {
        PolicyStore::replace(&*self.0, policies)
    }
}

/// A store whose handle never reads again fails the case that reads after
/// the other handle replaced the set, and the race, whose handles read
/// the set before it, and no other.
#[tokio::test]
async fn the_contract_fails_a_store_whose_handle_never_reads_again() {
    let failures = policy_store_contract(|| async {
        let data = fresh();
        let handle =
            || -> Arc<dyn PolicyStore> { Arc::new(FirstReadKept(data.clone(), Mutex::new(None))) };
        Ok::<_, Infallible>(ContractStores::new([handle(), handle()]).without_restart())
    })
    .await
    .expect_err("a handle that keeps the first set it read passed");
    let cases: Vec<_> = failures.iter().map(|f| f.case).collect();
    assert_eq!(
        cases,
        [
            "policies_reread_after_another_handle_replaces",
            "policies_replace_race"
        ],
        "{failures:?}"
    );
}

/// An `open` that fails fails every case by name with its error, the
/// restart case included.
#[tokio::test]
async fn an_open_that_fails_fails_each_case_with_its_error() {
    let failures =
        policy_store_contract(|| async { Err::<ContractStores<dyn PolicyStore>, _>("down") })
            .await
            .unwrap_err();
    assert!(failures.len() > 1, "{failures:?}");
    assert!(
        failures.iter().all(|f| f.detail == "open failed: down"),
        "{failures:?}"
    );
    assert_eq!(failures.last().map(|f| f.case), Some("policies_restart"));
}
