//! The workspace store against its model (ADR-0030, "What proves it"):
//! `MemoryWorkspaceStore` on a `ManualClock` agrees with the model's `Store`
//! on every generated sequence of calls, ticks and races, answer by answer
//! and row by row. The test itself, and how the model's people, calls and
//! answers map onto the trait's, is `agrees_with_the_model` in
//! `tests/common/workspace_model.rs`, which each backend calls once.
//!
//! The recorded mutants (ADR-0003, tier 1) are the faults of the reference
//! store in `tests/common/workspaces.rs` that are listed in `MUTANTS`: each
//! is seen to disagree on every run. Other faults there break a rule the
//! model has too, and are held by the contract suite alone: random calls come
//! to some of them too seldom.
#![cfg(feature = "workspaces")]

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use janiform::{ManualClock, MemoryWorkspaceStore};
use proptest::test_runner::TestError;

#[path = "common/workspace_model.rs"]
mod workspace_model;

#[path = "common/workspaces.rs"]
mod reference;

use reference::{Fault, Reference};
use workspace_model::{agrees_with_the_model, Step};

/// The faults this test has to catch.
const MUTANTS: [Fault; 27] = [
    Fault::DeleteKeepsInvitations,
    Fault::LastManagerRemoved,
    Fault::LastManagerDemoted,
    Fault::LastManagerBlocked,
    Fault::AgentsCount,
    Fault::BlockedCount,
    Fault::ManagerLostInTwoSteps,
    Fault::RuleGivesManage,
    Fault::BlockSparesRules,
    Fault::BlockEndsMembership,
    Fault::RemovalLiftsBlock,
    Fault::BlockedKeepsYes,
    Fault::HostSaysYes,
    Fault::YesOutlivesAccess,
    Fault::InvitationNotSpent,
    Fault::SpentInTwoSteps,
    Fault::MakerCheckedOnlyWhenMade,
    Fault::MakerCheckedApart,
    Fault::AnyoneInvites,
    Fault::MemberOverwritten,
    Fault::BlockedJoins,
    Fault::OfferIsForAnyone,
    Fault::OffersPileUp,
    Fault::OfferOutlivesRemoval,
    Fault::OfferEndedApart,
    Fault::NeverRunsOut,
    Fault::UnchangedRecorded,
];

fn clock() -> Arc<ManualClock> {
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000);
    Arc::new(ManualClock::new(t0))
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn the_memory_store_agrees_with_the_model() {
    let clock = clock();
    let store = MemoryWorkspaceStore::new(clock.clone());
    agrees_with_the_model(&runtime(), Arc::new(store), clock).unwrap();
}

/// The reference store, with `fault`, against the model.
fn reference(fault: Fault) -> Result<(), TestError<Vec<Step>>> {
    let clock = clock();
    let store = Reference::new(fault, clock.clone());
    agrees_with_the_model(&runtime(), Arc::new(store), clock)
}

/// The reference store with no fault agrees, so each mutant's failure is
/// its fault's.
#[test]
fn the_reference_store_agrees_with_the_model() {
    reference(Fault::None).unwrap();
}

/// Each broken rule disagrees with the model on some sequence.
#[test]
fn each_broken_rule_disagrees_with_the_model() {
    let mut agreed = Vec::new();
    for fault in MUTANTS {
        match reference(fault) {
            Err(TestError::Fail(why, steps)) => println!("{fault:?}: {why}\n{steps:?}"),
            Err(other) => panic!("{fault:?}: {other}"),
            Ok(()) => agreed.push(fault),
        }
    }
    assert!(agreed.is_empty(), "agreed with the model: {agreed:?}");
}
