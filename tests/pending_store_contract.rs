//! The `PendingStore` contract a host runs against its own store
//! (ADR-0024 Consequences; ADR-0003, "Storage contracts run against every
//! backend"):
//!
//! - `MemoryPendingStore` passes it, and names the restart case as not
//!   run, since it cannot be opened again;
//! - a store that can be reopened on its rows, on new handles, passes the
//!   restart case too, and one whose reopen loses them fails it, and only
//!   it; so does one that says nothing of a restart;
//! - below a cap of 2, the cases that hold two rows of a kind are named
//!   as not run;
//! - the recorded mutants (ADR-0003, tier 1): a reference store written
//!   here, which passes every case, with one rule broken at a time
//!   (`Fault`), each failing exactly the cases named in the doc of
//!   `src/pending/contract.rs` and no other;
//! - an `open` that fails fails every case with its error.
//!
//! The reference store reads the system clock, as the contract asks: the
//! cases that let a row die wait for it on tokio's timer.

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, SystemTime};

use janiform::{
    pending_store_contract, BoxFut, ContractRun, ContractStores, MemoryPendingStore, PendingBind,
    PendingContractCaps, PendingKey, PendingKind, PendingMark, PendingPrincipal, PendingPut,
    PendingRow, PendingStore, PendingStoreError, PendingTake, SystemClock,
};

/// The caps every store here is opened with, and the contract told.
const CAPS: PendingContractCaps = PendingContractCaps {
    logins: 3,
    authorizations: 4,
};

/// Every case but the restart case, in the order run.
const CASES: [&str; 12] = [
    "pending_cap_per_kind",
    "pending_refused_never_evicts",
    "pending_put_under_a_held_key_exists",
    "pending_dead_rows_hold_no_slot",
    "pending_no_dead_row_after_any_call",
    "pending_take_expired_and_unknown",
    "pending_taken_once_as_put",
    "pending_bind_answers",
    "pending_mark_stale_answers",
    "pending_remove_and_unmark_of_a_missing_row",
    "pending_put_race_at_the_cap",
    "pending_take_race",
];

/// Two handles onto `store`, one object, for a store that cannot be
/// opened again.
fn opened(store: Arc<dyn PendingStore>) -> Result<ContractStores<dyn PendingStore>, Infallible> {
    Ok(ContractStores::new([store.clone(), store]).without_restart())
}

fn memory() -> Arc<dyn PendingStore> {
    Arc::new(
        MemoryPendingStore::new(Arc::new(SystemClock)).with_caps(CAPS.logins, CAPS.authorizations),
    )
}

/// The cases a run failed, by name, in the order run.
async fn failed(fault: Fault) -> Vec<&'static str> {
    let got =
        pending_store_contract(|| async { opened(Arc::new(Reference::new(fault))) }, CAPS).await;
    match got {
        Ok(run) => {
            assert_eq!(run.not_run, ["pending_restart"]);
            Vec::new()
        }
        Err(failures) => {
            for f in &failures {
                println!("{}: {}", f.case, f.detail);
            }
            failures.iter().map(|f| f.case).collect()
        }
    }
}

/// The memory store passes, and says it ran no restart.
#[tokio::test]
async fn the_memory_store_passes_the_pending_store_contract() {
    let got = pending_store_contract(|| async { opened(memory()) }, CAPS).await;
    assert_eq!(
        got,
        Ok(ContractRun {
            not_run: vec!["pending_restart"]
        })
    );
}

/// Below a cap of 2, only the cases that fill a cap run: the others hold
/// two rows of a kind at once, and are named as not run, the restart
/// case with them.
#[tokio::test]
async fn below_a_cap_of_two_the_cases_holding_two_rows_are_not_run() {
    let caps = PendingContractCaps {
        logins: 1,
        authorizations: 0,
    };
    let got = pending_store_contract(
        || async {
            opened(Arc::new(
                MemoryPendingStore::new(Arc::new(SystemClock)).with_caps(1, 0),
            ))
        },
        caps,
    )
    .await
    .expect("the memory store at caps of 1 and 0");
    let mut want: Vec<&str> = CASES
        .iter()
        .copied()
        .filter(|c| {
            ![
                "pending_cap_per_kind",
                "pending_refused_never_evicts",
                "pending_dead_rows_hold_no_slot",
                "pending_put_race_at_the_cap",
            ]
            .contains(c)
        })
        .collect();
    want.push("pending_restart");
    assert_eq!(got.not_run, want);
}

/// A handle onto a memory store's rows: a reopen makes new ones onto the
/// same rows, as a host's instances would after a restart.
struct Handle(Arc<dyn PendingStore>);

impl PendingStore for Handle {
    fn put(
        &self,
        key: PendingKey,
        row: PendingRow,
        lifetime: Duration,
    ) -> BoxFut<'_, Result<PendingPut, PendingStoreError>> {
        self.0.put(key, row, lifetime)
    }

    fn take(&self, key: PendingKey) -> BoxFut<'_, Result<PendingTake, PendingStoreError>> {
        self.0.take(key)
    }

    fn bind(
        &self,
        key: PendingKey,
        who: PendingPrincipal,
    ) -> BoxFut<'_, Result<PendingBind, PendingStoreError>> {
        self.0.bind(key, who)
    }

    fn mark_stale(&self, key: PendingKey) -> BoxFut<'_, Result<PendingMark, PendingStoreError>> {
        self.0.mark_stale(key)
    }

    fn unmark_stale(&self, key: PendingKey) -> BoxFut<'_, Result<(), PendingStoreError>> {
        self.0.unmark_stale(key)
    }

    fn remove(&self, key: PendingKey) -> BoxFut<'_, Result<(), PendingStoreError>> {
        self.0.remove(key)
    }
}

fn handles(data: &Arc<dyn PendingStore>) -> [Arc<dyn PendingStore>; 2] {
    let s: Arc<dyn PendingStore> = Arc::new(Handle(data.clone()));
    [s.clone(), s]
}

/// A memory store that can be reopened, on new handles: on the same rows
/// when `keeps`, on none otherwise.
async fn reopenable(keeps: bool) -> Result<ContractStores<dyn PendingStore>, Infallible> {
    let data = memory();
    let kept = data.clone();
    Ok(
        ContractStores::new(handles(&data)).with_reopen(move || async move {
            let data = if keeps { kept } else { memory() };
            Ok::<_, Infallible>(handles(&data))
        }),
    )
}

/// A store reopened on its rows passes the restart case; one whose reopen
/// loses them fails it, and nothing else.
#[tokio::test]
async fn the_restart_case_passes_kept_rows_and_fails_lost_ones() {
    let kept = pending_store_contract(|| reopenable(true), CAPS).await;
    assert_eq!(kept, Ok(ContractRun { not_run: vec![] }));
    let lost = pending_store_contract(|| reopenable(false), CAPS)
        .await
        .unwrap_err();
    let cases: Vec<_> = lost.iter().map(|f| f.case).collect();
    assert_eq!(cases, ["pending_restart"], "{lost:?}");
}

/// A store whose `open` says nothing of a restart fails the restart case.
#[tokio::test]
async fn a_store_that_says_nothing_of_a_restart_fails_the_restart_case() {
    let failures = pending_store_contract(
        || async {
            let s = memory();
            Ok::<_, Infallible>(ContractStores::new([s.clone(), s]))
        },
        CAPS,
    )
    .await
    .unwrap_err();
    let cases: Vec<_> = failures.iter().map(|f| f.case).collect();
    assert_eq!(cases, ["pending_restart"], "{failures:?}");
}

/// An `open` that fails fails every case by name with its error, the
/// restart case included.
#[tokio::test]
async fn an_open_that_fails_fails_each_case_with_its_error() {
    let failures = pending_store_contract(
        || async { Err::<ContractStores<dyn PendingStore>, _>("down") },
        CAPS,
    )
    .await
    .unwrap_err();
    let cases: Vec<_> = failures.iter().map(|f| f.case).collect();
    let mut want = CASES.to_vec();
    want.push("pending_restart");
    assert_eq!(cases, want);
    assert!(
        failures.iter().all(|f| f.detail == "open failed: down"),
        "{failures:?}"
    );
}

/// The reference store with no fault passes, so each mutant's failures
/// below are its fault's.
#[tokio::test]
async fn the_reference_store_passes() {
    assert_eq!(failed(Fault::None).await, Vec::<&str>::new());
}

/// A take that reads its row in one step and deletes it in another, with
/// an await between: both racing takes hand the row out (the model's
/// `SplitTake`).
#[tokio::test]
async fn a_take_split_in_two_steps_fails_the_take_race() {
    assert_eq!(failed(Fault::SplitTake).await, ["pending_take_race"]);
}

/// A put that counts in one step and inserts in another, with an await
/// between: both racing puts at one short of the cap are created (the
/// model's `SplitBound`).
#[tokio::test]
async fn a_put_that_counts_then_inserts_fails_the_put_race() {
    assert_eq!(
        failed(Fault::SplitCountAndInsert).await,
        ["pending_put_race_at_the_cap"]
    );
}

/// Readers that skip dead rows, and nothing that removes them: the dead
/// hold cap slots, and are still held after a call (the model's
/// `SkipDeadRows`).
#[tokio::test]
async fn a_store_that_skips_dead_rows_without_removing_them_fails_the_sweep_cases() {
    assert_eq!(
        failed(Fault::SkipDeadRows).await,
        [
            "pending_dead_rows_hold_no_slot",
            "pending_no_dead_row_after_any_call"
        ]
    );
}

/// A bind to another person that rebinds the row instead of discarding it
/// (the model's `BindOverwrites`; D18a, D44).
#[tokio::test]
async fn a_bind_that_rebinds_fails_the_bind_case() {
    assert_eq!(failed(Fault::BindRebinds).await, ["pending_bind_answers"]);
}

/// A put that answers `Exists` for a dead row still under its key, as a
/// unique-key conflict on a plain `INSERT` does before anything sweeps.
#[tokio::test]
async fn a_put_that_conflicts_on_a_dead_rows_key_fails_the_held_key_case() {
    assert_eq!(
        failed(Fault::DeadKeyConflicts).await,
        ["pending_put_under_a_held_key_exists"]
    );
}

/// The one rule the reference store breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// None: every rule kept.
    None,
    /// A take reads its row, awaits, then deletes it.
    SplitTake,
    /// A put counts, awaits, then inserts.
    SplitCountAndInsert,
    /// No call removes a dead row; every reader skips one, a take judging
    /// its own row; the cap counts every row held, dead or alive.
    SkipDeadRows,
    /// A bind to another person binds the row to them.
    BindRebinds,
    /// A put answers `Exists` for any row under its key, dead or alive,
    /// judged before the dead are removed: a plain `INSERT` hitting the
    /// key. The dead are still removed, so only the conflict is wrong.
    DeadKeyConflicts,
}

/// The reference store's rows, each with its `expires_at`.
type Rows = HashMap<PendingKey, (PendingRow, SystemTime)>;

/// A pending store written from the trait's doc alone, on the system
/// clock, one lock taken per step, with `fault` broken.
struct Reference {
    fault: Fault,
    rows: Mutex<Rows>,
}

impl Reference {
    fn new(fault: Fault) -> Self {
        Self {
            fault,
            rows: Mutex::new(HashMap::new()),
        }
    }

    /// The rows, and the clock read under their lock, every dead row
    /// removed first unless the fault is `SkipDeadRows`.
    fn step(&self) -> (std::sync::MutexGuard<'_, Rows>, SystemTime) {
        let mut rows = self.rows.lock().unwrap();
        let now = SystemTime::now();
        if self.fault != Fault::SkipDeadRows {
            rows.retain(|_, (_, until)| now < *until);
        }
        (rows, now)
    }

    fn cap(kind: PendingKind) -> usize {
        match kind {
            PendingKind::Login => CAPS.logins,
            PendingKind::Authorization => CAPS.authorizations,
        }
    }

    /// Whether `key` holds a row live at `now`, and how many rows of its
    /// kind count against the cap. Every row held is counted: the step
    /// removed the dead, but for `SkipDeadRows`, which keeps them.
    fn count(rows: &Rows, key: PendingKey, now: SystemTime) -> (bool, usize) {
        let held = rows.get(&key).is_some_and(|(_, until)| now < *until);
        let n = rows.keys().filter(|k| k.kind() == key.kind()).count();
        (held, n)
    }

    /// The authorization under `key`, if a live one is held.
    fn authorization(
        rows: &mut Rows,
        key: PendingKey,
        now: SystemTime,
    ) -> Option<&mut janiform::PendingAuthorization> {
        match rows.get_mut(&key) {
            Some((PendingRow::Authorization(a), until)) if now < *until => Some(a),
            _ => None,
        }
    }
}

/// Answers `Pending` once, waking at once: a racing call is polled here.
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

impl PendingStore for Reference {
    fn put(
        &self,
        key: PendingKey,
        row: PendingRow,
        lifetime: Duration,
    ) -> BoxFut<'_, Result<PendingPut, PendingStoreError>> {
        Box::pin(async move {
            if self.fault == Fault::DeadKeyConflicts {
                // The conflict is judged on every row under the key, dead or
                // alive; the dead are still removed after it.
                let conflict = self.rows.lock().unwrap().contains_key(&key);
                drop(self.step());
                if conflict {
                    return Ok(PendingPut::Exists);
                }
            }
            let until = {
                let (mut rows, now) = self.step();
                let (held, n) = Self::count(&rows, key, now);
                if held {
                    return Ok(PendingPut::Exists);
                }
                if n >= Self::cap(key.kind()) {
                    return Ok(PendingPut::AtCapacity);
                }
                let until = now + lifetime;
                if self.fault != Fault::SplitCountAndInsert {
                    rows.insert(key, (row, until));
                    return Ok(PendingPut::Created);
                }
                until
            };
            yield_once().await;
            self.rows.lock().unwrap().insert(key, (row, until));
            Ok(PendingPut::Created)
        })
    }

    fn take(&self, key: PendingKey) -> BoxFut<'_, Result<PendingTake, PendingStoreError>> {
        Box::pin(async move {
            if self.fault == Fault::SplitTake {
                let answer = {
                    let mut rows = self.rows.lock().unwrap();
                    let now = SystemTime::now();
                    let answer = match rows.get(&key) {
                        Some((row, until)) if now < *until => PendingTake::Taken(row.clone()),
                        Some(_) => PendingTake::Expired,
                        None => PendingTake::Unknown,
                    };
                    rows.retain(|k, (_, until)| *k == key || now < *until);
                    answer
                };
                yield_once().await;
                self.rows.lock().unwrap().remove(&key);
                return Ok(answer);
            }
            // The take judges its own row before the step's sweep.
            let mut rows = self.rows.lock().unwrap();
            let now = SystemTime::now();
            let answer = match rows.remove(&key) {
                Some((row, until)) if now < until => PendingTake::Taken(row),
                Some(_) => PendingTake::Expired,
                None => PendingTake::Unknown,
            };
            if self.fault != Fault::SkipDeadRows {
                rows.retain(|_, (_, until)| now < *until);
            }
            Ok(answer)
        })
    }

    fn bind(
        &self,
        key: PendingKey,
        who: PendingPrincipal,
    ) -> BoxFut<'_, Result<PendingBind, PendingStoreError>> {
        Box::pin(async move {
            let (mut rows, now) = self.step();
            let Some(row) = Self::authorization(&mut rows, key, now) else {
                return Ok(PendingBind::Gone);
            };
            match &row.principal {
                Some(bound) if *bound != who && self.fault != Fault::BindRebinds => {
                    rows.remove(&key);
                    Ok(PendingBind::Discarded)
                }
                _ => {
                    row.principal = Some(who);
                    Ok(PendingBind::Bound(row.clone()))
                }
            }
        })
    }

    fn mark_stale(&self, key: PendingKey) -> BoxFut<'_, Result<PendingMark, PendingStoreError>> {
        Box::pin(async move {
            let (mut rows, now) = self.step();
            Ok(match Self::authorization(&mut rows, key, now) {
                None => PendingMark::Gone,
                Some(row) if row.stale => PendingMark::Already,
                Some(row) => {
                    row.stale = true;
                    PendingMark::First
                }
            })
        })
    }

    fn unmark_stale(&self, key: PendingKey) -> BoxFut<'_, Result<(), PendingStoreError>> {
        Box::pin(async move {
            let (mut rows, now) = self.step();
            if let Some(row) = Self::authorization(&mut rows, key, now) {
                row.stale = false;
            }
            Ok(())
        })
    }

    fn remove(&self, key: PendingKey) -> BoxFut<'_, Result<(), PendingStoreError>> {
        Box::pin(async move {
            let (mut rows, _) = self.step();
            rows.remove(&key);
            Ok(())
        })
    }
}
