//! The pending store against its model (ADR-0024, "The model" and
//! Consequences: "the model as that suite's oracle"): `MemoryPendingStore`
//! on a `ManualClock` agrees with the model's `Store` on every generated
//! sequence of calls, ticks and races, answer by answer and row by row.
//! The test itself, and how the model's keys, rows, ticks and answers map
//! onto the trait's, is `agrees_with_the_model` in
//! `tests/common/pending_model.rs`, which each backend calls once.
//!
//! # Mutants
//!
//! The model's store-level faults, each as a broken store in
//! `tests/common/pending.rs` (ADR-0003, tier 1), the contract suite's
//! other broken store, and one that only the rows held after a step show,
//! each seen to fail here; each test runs it on every
//! `cargo test`. With each, a shrunk sequence it failed on (`L0` is the
//! login key of flow 0, `A0` the authorization's; a put is live one
//! tick unless said):
//! - `SplitTake` (`Fault::SplitTake`): put `L1`; two takes of `L1` at
//!   once both answer `Taken`.
//! - `TakeDeadRow` (`Fault::TakeDeadRow`): put `L2`; a tick; a take of
//!   `L2` answers `Taken`, where the model answers `Expired`.
//! - `SkipDeadRows` (`Fault::SkipDeadRows`): put `A0`; a tick; put `L0`:
//!   the dead `A0` is still held after it.
//! - `SplitBound` (`Fault::SplitCountAndInsert`): two puts of `L0` at
//!   once both answer `Created`, where one order gives `Created` and
//!   `Exists`.
//! - `SplitStaleMark` (`Fault::SplitStaleMark`): put `A2`; two stale
//!   marks of `A2` at once both answer `First`.
//! - `BindOverwrites` (`Fault::BindRebinds`): put `A0` bound to person 0;
//!   a bind of `A0` to person 1 answers `Bound`, where the model answers
//!   `Discarded`.
//! - A put that conflicts on a dead row's key (`Fault::DeadKeyConflicts`):
//!   put `L2`; two ticks; put `L2` again answers `Exists`, where the
//!   model, which removes the dead row first, answers `Created`.
//! - A refused put that skips its sweep (`Fault::RefusedPutSkipsSweep`):
//!   put `A0`; put `L1` live two ticks (two puts of `L1` at once, one
//!   `Created`); a tick; put `L1` again answers `Exists`, as the model
//!   does, but the dead `A0` is still held after it. Every answer agrees:
//!   the rows held after the step are what fail, read from `A0`.
//!
//! The model's `IgnoreFailedWrite` is a route's fault, not a store's, and
//! has no store here.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use janiform::{ManualClock, MemoryPendingStore, PendingStore};
use proptest::test_runner::TestError;

#[path = "common/pending_model.rs"]
mod pending_model;

#[path = "common/pending.rs"]
mod reference;

use pending_model::{agrees_with_the_model, Step, AUTHORIZATION_CAP, LOGIN_CAP};
use reference::{Fault, Reference};

fn t0() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000)
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn the_memory_store_agrees_with_the_model() {
    let clock = Arc::new(ManualClock::new(t0()));
    let store = MemoryPendingStore::new(clock.clone()).with_caps(LOGIN_CAP, AUTHORIZATION_CAP);
    agrees_with_the_model(&runtime(), Arc::new(store), clock).unwrap();
}

/// The reference store, with `fault`, against the model.
fn reference(fault: Fault) -> Result<(), TestError<Vec<Step>>> {
    let clock = Arc::new(ManualClock::new(t0()));
    let store: Arc<dyn PendingStore> = Arc::new(Reference::new(
        fault,
        clock.clone(),
        LOGIN_CAP,
        AUTHORIZATION_CAP,
    ));
    agrees_with_the_model(&runtime(), store, clock)
}

/// The shrunk sequence the reference store with `fault` fails on; panics
/// if it passes.
fn fails(fault: Fault) -> Vec<Step> {
    match reference(fault) {
        Err(TestError::Fail(why, steps)) => {
            println!("{fault:?}: {why}\n{steps:?}");
            steps
        }
        other => panic!("the reference store with {fault:?} agreed with the model: {other:?}"),
    }
}

/// The reference store with no fault agrees, so each mutant's failure
/// below is its fault's.
#[test]
fn the_reference_store_agrees_with_the_model() {
    reference(Fault::None).unwrap();
}

/// Two takes of one row at once both hand it out (the model's
/// `SplitTake`).
#[test]
fn a_take_split_in_two_steps_disagrees() {
    fails(Fault::SplitTake);
}

/// A take of a row the clock has passed hands it out (`TakeDeadRow`).
#[test]
fn a_take_of_a_dead_row_that_hands_it_out_disagrees() {
    fails(Fault::TakeDeadRow);
}

/// A dead row is still held after a call (`SkipDeadRows`).
#[test]
fn a_store_that_skips_dead_rows_without_removing_them_disagrees() {
    fails(Fault::SkipDeadRows);
}

/// Two puts at once both pass the count (`SplitBound`).
#[test]
fn a_put_that_counts_then_inserts_disagrees() {
    fails(Fault::SplitCountAndInsert);
}

/// Two stale marks at once both answer `First` (`SplitStaleMark`).
#[test]
fn a_stale_mark_split_in_two_steps_disagrees() {
    fails(Fault::SplitStaleMark);
}

/// A bind to another person rebinds the row (`BindOverwrites`).
#[test]
fn a_bind_that_rebinds_disagrees() {
    fails(Fault::BindRebinds);
}

/// A put under a dead row's key, before any call removed it, answers
/// `Exists`.
#[test]
fn a_put_that_conflicts_on_a_dead_rows_key_disagrees() {
    fails(Fault::DeadKeyConflicts);
}

/// A put it refuses leaves a dead row held: the refusal returns before its
/// sweep.
#[test]
fn a_refused_put_that_skips_its_sweep_disagrees() {
    fails(Fault::RefusedPutSkipsSweep);
}
