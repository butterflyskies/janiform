//! The `WorkspaceStore` contract a host runs against its own store
//! (ADR-0030 D127; ADR-0003, "Storage contracts run against every
//! backend"):
//!
//! - `MemoryWorkspaceStore` passes it, and names the restart case as not
//!   run, since it cannot be opened again;
//! - a store that can be reopened on its rows, on new handles, passes the
//!   restart case too, and one whose reopen loses them fails it, and only
//!   it; so does one that says nothing of a restart;
//! - the recorded mutants (ADR-0003, tier 1): a reference store, in
//!   `tests/common/workspaces.rs`, which passes every case, with one rule
//!   broken at a time (`Fault`), each failing exactly the cases named for it
//!   in [`MUTANTS`], which between them name every case;
//! - an event whose write failed is acted on when it is tried again.
#![cfg(feature = "workspaces")]

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::sync::Arc;

use janiform::*;

#[path = "common/workspaces.rs"]
mod reference;

use reference::{Fault, Reference, WEEK};

const RESTART: &str = "workspace_restart";

/// Each fault, and the cases it fails, in the order run.
const MUTANTS: &[(Fault, &[&str])] = &[
    (
        Fault::MadeForAnyone,
        &[
            "workspace_made_with_its_manager",
            "workspace_first_refusal_is_answered",
        ],
    ),
    (
        Fault::NameFreedByDelete,
        &["workspace_name_and_id_given_once"],
    ),
    (
        Fault::NameTakenInTwoSteps,
        &["workspace_race_name_taken_twice"],
    ),
    (
        Fault::DeleteKeepsInvitations,
        &["workspace_delete_ends_everything"],
    ),
    (
        Fault::IssuerIgnored,
        &[
            "workspace_member_answers",
            "workspace_namesake_is_someone_else",
            "workspace_offer_answered_by_its_recipient",
            "workspace_removal_ends_their_offer",
        ],
    ),
    (
        Fault::MakerIssuerIgnored,
        &["workspace_namesake_is_someone_else"],
    ),
    (
        Fault::BlockIssuerIgnored,
        &["workspace_namesake_is_someone_else"],
    ),
    (
        Fault::YesIssuerIgnored,
        &["workspace_namesake_is_someone_else"],
    ),
    (
        Fault::FreshnessIssuerIgnored,
        &["workspace_namesake_is_someone_else"],
    ),
    (
        Fault::LastManagerRemoved,
        &[
            "workspace_last_manager_stays",
            "workspace_is_apart_from_another",
            "workspace_history_leaves_out_refusals",
            "workspace_race_last_two_managers",
        ],
    ),
    (
        Fault::LastManagerDemoted,
        &[
            "workspace_last_manager_stays",
            "workspace_is_apart_from_another",
            "workspace_history_leaves_out_refusals",
            "workspace_race_last_two_managers",
        ],
    ),
    (
        Fault::LastManagerBlocked,
        &[
            "workspace_last_manager_stays",
            "workspace_is_apart_from_another",
            "workspace_history_leaves_out_refusals",
            "workspace_race_last_two_managers",
        ],
    ),
    (
        Fault::AgentsCount,
        &[
            "workspace_last_manager_stays",
            "workspace_race_last_two_managers",
        ],
    ),
    (
        Fault::BlockedCount,
        &[
            "workspace_last_manager_stays",
            "workspace_race_last_two_managers",
        ],
    ),
    (
        Fault::ManagersElsewhereCount,
        &["workspace_is_apart_from_another"],
    ),
    (
        Fault::ManagerLostInTwoSteps,
        &["workspace_race_last_two_managers"],
    ),
    (
        Fault::RemovedEverywhere,
        &["workspace_is_apart_from_another"],
    ),
    (
        Fault::RuleRemovedEverywhere,
        &["workspace_is_apart_from_another"],
    ),
    (
        Fault::UnblockedEverywhere,
        &["workspace_is_apart_from_another"],
    ),
    (Fault::RulesPileUp, &["workspace_rule_answers"]),
    (
        Fault::RuleGivesManage,
        &[
            "workspace_rule_never_gives_manage",
            "workspace_history_leaves_out_refusals",
        ],
    ),
    (
        Fault::BlockSparesRules,
        &[
            "workspace_block_beats_everything",
            "workspace_join_keeps_a_blocked_person_out",
        ],
    ),
    (
        Fault::BlockEndsMembership,
        &[
            "workspace_last_manager_stays",
            "workspace_block_beats_everything",
            "workspace_join_needs_its_maker",
            "workspace_removal_ends_their_offer",
        ],
    ),
    (
        Fault::RemovalLiftsBlock,
        &[
            "workspace_block_beats_everything",
            "workspace_removal_ends_their_offer",
        ],
    ),
    (
        Fault::BlockedKeepsYes,
        &[
            "workspace_block_beats_everything",
            "workspace_race_yes_while_access_ends",
        ],
    ),
    (Fault::HostSaysYes, &["workspace_yes_is_apart_from_access"]),
    (
        Fault::YesOutlivesAccess,
        &[
            "workspace_block_beats_everything",
            "workspace_yes_ends_with_the_last_way_in",
            "workspace_race_yes_while_access_ends",
        ],
    ),
    (
        Fault::WayInCheckedApart,
        &["workspace_race_yes_while_access_ends"],
    ),
    (
        Fault::YesShowsEverywhere,
        &["workspace_is_apart_from_another"],
    ),
    (
        Fault::HiddenEverywhere,
        &["workspace_is_apart_from_another"],
    ),
    (
        Fault::InvitationNotSpent,
        &[
            "workspace_invitation_used_once",
            "workspace_race_one_place_taken_twice",
        ],
    ),
    (
        Fault::SpentInTwoSteps,
        &[
            "workspace_race_one_place_taken_twice",
            "workspace_race_one_guest_comes_in_twice",
            "workspace_race_maker_loses_manage",
        ],
    ),
    (
        Fault::MakerCheckedOnlyWhenMade,
        &[
            "workspace_join_needs_its_maker",
            "workspace_first_refusal_is_answered",
            "workspace_race_maker_loses_manage",
        ],
    ),
    (
        Fault::MakerCheckedApart,
        &["workspace_race_maker_loses_manage"],
    ),
    (
        Fault::MemberCheckedApart,
        &["workspace_race_one_guest_comes_in_twice"],
    ),
    (
        Fault::AddedMemberCheckedApart,
        &["workspace_race_one_guest_comes_in_twice"],
    ),
    (
        Fault::AnyoneInvites,
        &[
            "workspace_is_apart_from_another",
            "workspace_namesake_is_someone_else",
            "workspace_join_needs_its_maker",
            "workspace_first_refusal_is_answered",
            "workspace_history_leaves_out_refusals",
        ],
    ),
    (
        Fault::ManagersElsewhereInvite,
        &["workspace_is_apart_from_another"],
    ),
    (
        Fault::MemberOverwritten,
        &[
            "workspace_join_never_changes_a_member",
            "workspace_history_leaves_out_refusals",
            "workspace_race_one_guest_comes_in_twice",
            "workspace_race_removed_while_accepting",
        ],
    ),
    (
        Fault::BlockedJoins,
        &[
            "workspace_join_keeps_a_blocked_person_out",
            "workspace_first_refusal_is_answered",
            "workspace_history_leaves_out_refusals",
        ],
    ),
    (
        Fault::CreateLooksAtNameFirst,
        &["workspace_first_refusal_is_answered"],
    ),
    (
        Fault::AddLooksAtMemberFirst,
        &["workspace_first_refusal_is_answered"],
    ),
    (
        Fault::AcceptLooksAtMemberFirst,
        &["workspace_first_refusal_is_answered"],
    ),
    (
        Fault::AcceptLooksAtBlockFirst,
        &["workspace_first_refusal_is_answered"],
    ),
    (
        Fault::InviteLooksAtLifetimeFirst,
        &["workspace_first_refusal_is_answered"],
    ),
    (
        Fault::OfferLooksAtBlockFirst,
        &["workspace_first_refusal_is_answered"],
    ),
    (
        Fault::OfferIsForAnyone,
        &[
            "workspace_offer_answered_by_its_recipient",
            "workspace_history_leaves_out_refusals",
        ],
    ),
    (
        Fault::OffersPileUp,
        &[
            "workspace_offer_replaces_the_one_waiting",
            "workspace_history_of_every_change",
            "workspace_race_two_offers_to_one_person",
        ],
    ),
    (Fault::DeadOfferReplaced, &["workspace_join_runs_out"]),
    (
        Fault::RefusedOfferReplaces,
        &["workspace_offer_replaces_the_one_waiting"],
    ),
    (
        Fault::MemberSpendsOffer,
        &["workspace_join_never_changes_a_member"],
    ),
    (
        Fault::OfferOutlivesRemoval,
        &[
            "workspace_removal_ends_their_offer",
            "workspace_race_removed_while_accepting",
        ],
    ),
    (
        Fault::OfferEndedApart,
        &["workspace_race_removed_while_accepting"],
    ),
    (
        Fault::OfferEndedBySubject,
        &["workspace_removal_ends_their_offer"],
    ),
    (
        Fault::OffersEndedEverywhere,
        &["workspace_removal_ends_their_offer"],
    ),
    (
        Fault::OffersEndedForEveryone,
        &[
            "workspace_join_needs_its_maker",
            "workspace_removal_ends_their_offer",
            "workspace_race_maker_loses_manage",
        ],
    ),
    (Fault::NeverRunsOut, &["workspace_join_runs_out"]),
    (
        Fault::AnyLifetime,
        &[
            "workspace_offer_replaces_the_one_waiting",
            "workspace_join_runs_out",
            "workspace_first_refusal_is_answered",
            "workspace_history_leaves_out_refusals",
        ],
    ),
    (
        Fault::EveryoneIsThoseSeen,
        &[
            "workspace_generations_move_apart",
            "workspace_event_acted_on_for_each_target",
        ],
    ),
    (
        Fault::FloorFalls,
        &[
            "workspace_floors_only_rise",
            "workspace_race_two_changes_to_attributes",
        ],
    ),
    (
        Fault::FloorsRaisedAllOrNone,
        &["workspace_floors_only_rise"],
    ),
    (
        Fault::FloorMovesGeneration,
        &[
            "workspace_floors_only_rise",
            "workspace_race_two_changes_to_attributes",
        ],
    ),
    (
        Fault::OnlyLastEvent,
        &[
            "workspace_event_acted_on_once",
            "workspace_event_acted_on_for_each_target",
            "workspace_event_receipt_runs_out",
            "workspace_race_two_changes_to_attributes",
        ],
    ),
    (Fault::EventIdAlone, &["workspace_event_acted_on_once"]),
    (
        Fault::ReceiptForAnyTarget,
        &[
            "workspace_namesake_is_someone_else",
            "workspace_event_acted_on_for_each_target",
        ],
    ),
    (
        Fault::ReceiptIssuerIgnored,
        &["workspace_namesake_is_someone_else"],
    ),
    (
        Fault::EveryonesReceiptIsAPersons,
        &["workspace_event_acted_on_for_each_target"],
    ),
    (
        Fault::APersonsReceiptIsEveryones,
        &["workspace_event_acted_on_for_each_target"],
    ),
    (
        Fault::EveryoneIsTheNamelessPerson,
        &["workspace_event_acted_on_for_each_target"],
    ),
    (
        Fault::ReceiptNeverRunsOut,
        &["workspace_event_receipt_runs_out"],
    ),
    (
        Fault::RepeatRenewsReceipt,
        &["workspace_event_receipt_runs_out"],
    ),
    (
        Fault::ReceiptBeforeChange,
        &["workspace_event_receipt_with_its_change"],
    ),
    (
        Fault::ReceiptAfterChange,
        &[
            "workspace_event_receipt_with_its_change",
            "workspace_race_event_delivered_twice",
        ],
    ),
    (
        Fault::ReceiptCheckedApart,
        &["workspace_race_event_delivered_twice"],
    ),
    (
        Fault::GenerationReadApart,
        &["workspace_race_two_changes_to_attributes"],
    ),
    (
        Fault::EveryonesGenerationReadApart,
        &["workspace_race_two_changes_to_attributes"],
    ),
    (
        Fault::FloorsReadApart,
        &["workspace_race_two_changes_to_attributes"],
    ),
    (
        Fault::FloorWritesGenerationBack,
        &["workspace_race_two_changes_to_attributes"],
    ),
    (
        Fault::ReceiptsWrittenBack,
        &["workspace_race_two_changes_to_attributes"],
    ),
    (
        Fault::WaitingOfferReadApart,
        &["workspace_race_two_offers_to_one_person"],
    ),
    (
        Fault::ReceiptForLastPerson,
        &["workspace_event_acted_on_for_each_target"],
    ),
    (
        Fault::CreateLooksAtIdFirst,
        &["workspace_first_refusal_is_answered"],
    ),
    (
        Fault::InviteLooksAtMakerFirst,
        &["workspace_first_refusal_is_answered"],
    ),
    (
        Fault::InviteLooksAtIdFirst,
        &["workspace_first_refusal_is_answered"],
    ),
    (
        Fault::OfferLooksAtMakerFirst,
        &["workspace_first_refusal_is_answered"],
    ),
    (
        Fault::OfferLooksAtLifetimeFirst,
        &["workspace_first_refusal_is_answered"],
    ),
    (
        Fault::OfferLooksAtIdFirst,
        &["workspace_first_refusal_is_answered"],
    ),
    (
        Fault::OfferLooksAtMemberFirst,
        &["workspace_first_refusal_is_answered"],
    ),
    (
        Fault::UnchangedRecorded,
        &["workspace_history_leaves_out_refusals"],
    ),
    (
        Fault::HistoryInItsOwnStep,
        &["workspace_race_history_with_its_change"],
    ),
];

/// Two handles onto `store`, one object, for a store that cannot be
/// opened again.
fn opened(
    store: Arc<dyn WorkspaceStore>,
) -> Result<ContractStores<dyn WorkspaceStore>, Infallible> {
    Ok(ContractStores::new([store.clone(), store]).without_restart())
}

fn memory() -> Arc<dyn WorkspaceStore> {
    Arc::new(MemoryWorkspaceStore::new(Arc::new(SystemClock)))
}

/// The cases the reference store with `fault` fails, in the order run.
async fn failed(fault: Fault) -> Vec<&'static str> {
    let got = workspace_store_contract(|| async {
        opened(Arc::new(Reference::new(fault, Arc::new(SystemClock))))
    })
    .await;
    match got {
        Ok(run) => {
            assert_eq!(run.not_run, [RESTART]);
            Vec::new()
        }
        Err(failures) => {
            for f in &failures {
                println!("{fault:?}: {}: {}", f.case, f.detail);
            }
            failures.iter().map(|f| f.case).collect()
        }
    }
}

/// The memory store passes, and says it ran no restart.
#[tokio::test]
async fn the_memory_store_passes_the_workspace_store_contract() {
    let got = workspace_store_contract(|| async { opened(memory()) }).await;
    assert_eq!(
        got,
        Ok(ContractRun {
            not_run: vec![RESTART]
        })
    );
}

/// The reference store with no fault passes, so each mutant's failures
/// are its fault's.
#[tokio::test]
async fn the_reference_store_passes() {
    assert_eq!(failed(Fault::None).await, Vec::<&str>::new());
}

/// Every mutant fails exactly the cases named for it.
#[tokio::test]
async fn each_broken_rule_fails_the_cases_named_for_it() {
    let mut wrong = Vec::new();
    for (fault, want) in MUTANTS {
        let got = failed(*fault).await;
        if got != *want {
            wrong.push(format!("{fault:?} failed {got:?}, not {want:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Every case but the restart case is failed by some mutant, so none
/// passes whatever a store does. An `open` that fails fails every case by
/// name with its error, which is how the cases are listed here.
#[tokio::test]
async fn every_case_has_a_mutant_and_an_open_that_fails_fails_each() {
    let failures =
        workspace_store_contract(|| async { Err::<ContractStores<dyn WorkspaceStore>, _>("down") })
            .await
            .unwrap_err();
    assert!(
        failures.iter().all(|f| f.detail == "open failed: down"),
        "{failures:?}"
    );
    let cases: BTreeSet<_> = failures.iter().map(|f| f.case).collect();
    assert_eq!(cases.len(), failures.len(), "two cases have one name");
    let mut caught: BTreeSet<_> = MUTANTS.iter().flat_map(|(_, c)| *c).copied().collect();
    caught.insert(RESTART);
    assert_eq!(caught, cases);
}

/// A handle onto a memory store's rows: a reopen makes new ones onto the
/// same rows, as a host's instances would after a restart.
struct Handle(Arc<dyn WorkspaceStore>);

macro_rules! forward {
    ($($method:ident($($arg:ident: $of:ty),*) -> $answer:ty;)*) => {
        impl WorkspaceStore for Handle {
            $(fn $method(&self, $($arg: $of),*) -> BoxFut<'_, Result<$answer, WorkspaceStoreError>> {
                self.0.$method($($arg),*)
            })*
        }
    };
}

forward! {
    create(new: NewWorkspace, by: Actor) -> WorkspaceCreate;
    delete(at: WorkspaceId, by: Actor) -> WorkspaceDelete;
    add_member(at: WorkspaceId, member: WorkspaceMember, host: &'static str) -> MemberAdd;
    set_grant(at: WorkspaceId, who: WorkspacePerson, to: WorkspaceGrant, by: Actor) -> GrantSet;
    remove_member(at: WorkspaceId, who: WorkspacePerson, by: Actor) -> MemberRemove;
    set_rule(at: WorkspaceId, rule: WorkspaceRule, by: Actor) -> RuleSet;
    remove_rule(at: WorkspaceId, name: AttributeName, is: AttributeValue, by: Actor) -> RuleRemove;
    block(at: WorkspaceId, block: WorkspaceBlock, by: Actor) -> MemberBlock;
    unblock(at: WorkspaceId, who: WorkspacePerson, by: Actor) -> MemberUnblock;
    invite(new: NewInvitation, by: Actor) -> InvitationPut;
    invitation(digest: InvitationDigest) -> Option<(Workspace, WorkspaceInvitation)>;
    accept_invitation(digest: InvitationDigest, who: WorkspacePerson) -> WorkspaceJoin;
    withdraw_invitation(at: WorkspaceId, id: InvitationId, by: Actor) -> Withdraw;
    make_offer(new: NewOffer, by: Actor) -> OfferPut;
    offers_to(who: WorkspacePerson) -> Vec<(Workspace, WorkspaceOffer)>;
    accept_offer(id: OfferId, who: WorkspacePerson, kind: MemberKind) -> WorkspaceJoin;
    decline_offer(id: OfferId, who: WorkspacePerson) -> Withdraw;
    withdraw_offer(at: WorkspaceId, id: OfferId, by: Actor) -> Withdraw;
    show_in_searches(at: WorkspaceId, who: WorkspacePerson) -> SearchShow;
    hide_from_searches(at: WorkspaceId, who: WorkspacePerson) -> ();
    access(name: WorkspaceName, who: WorkspacePerson) -> WorkspaceAccess;
    roster(at: WorkspaceId) -> Option<WorkspaceRoster>;
    history(at: WorkspaceId, before: Option<u64>, limit: usize) -> Vec<WorkspaceHistoryRow>;
    freshness(who: WorkspacePerson) -> AttributeFreshness;
    move_generation(who: WorkspacePerson, event: Option<EventReceipt>) -> AttributesChange;
    move_everyones_generation(event: Option<EventReceipt>) -> AttributesChange;
    raise_floors(who: WorkspacePerson, names: BTreeSet<AttributeName>, revision: u64) -> ();
}

fn handles(data: &Arc<dyn WorkspaceStore>) -> [Arc<dyn WorkspaceStore>; 2] {
    let s: Arc<dyn WorkspaceStore> = Arc::new(Handle(data.clone()));
    [s.clone(), s]
}

/// A memory store that can be reopened, on new handles: on the same rows
/// when `keeps`, on none otherwise.
async fn reopenable(keeps: bool) -> Result<ContractStores<dyn WorkspaceStore>, Infallible> {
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
    let kept = workspace_store_contract(|| reopenable(true)).await;
    assert_eq!(kept, Ok(ContractRun { not_run: vec![] }));
    let lost = workspace_store_contract(|| reopenable(false))
        .await
        .unwrap_err();
    let cases: Vec<_> = lost.iter().map(|f| f.case).collect();
    assert_eq!(cases, [RESTART], "{lost:?}");
}

/// A store whose `open` says nothing of a restart fails the restart case.
#[tokio::test]
async fn a_store_that_says_nothing_of_a_restart_fails_the_restart_case() {
    let failures = workspace_store_contract(|| async {
        let s = memory();
        Ok::<_, Infallible>(ContractStores::new([s.clone(), s]))
    })
    .await
    .unwrap_err();
    let cases: Vec<_> = failures.iter().map(|f| f.case).collect();
    assert_eq!(cases, [RESTART], "{failures:?}");
}

/// A move of Bob's generation whose write fails, then the same event
/// again: what the second try answered, and the generation after it.
async fn failed_then_tried_again(fault: Fault) -> (AttributesChange, u64) {
    let store = Reference::new(fault, Arc::new(SystemClock));
    let bob = WorkspacePerson {
        issuer: IssuerId::new("https://idp.test"),
        subject: SubjectId::new("bob"),
    };
    let event = Some(EventReceipt {
        event: AttributeEvent {
            source: "directory".into(),
            id: "42".into(),
        },
        lifetime: WEEK,
    });
    store.fail_next_change();
    store
        .move_generation(bob.clone(), event.clone())
        .await
        .expect_err("the write that fails");
    let again = store.move_generation(bob.clone(), event).await.unwrap();
    (again, store.freshness(bob).await.unwrap().person)
}

/// A write that fails leaves no receipt, so the retry makes the change. A
/// receipt written first, in a step of its own, turns the retry into a
/// repeat, and the change is never made.
#[tokio::test]
async fn an_event_whose_write_failed_is_acted_on_when_tried_again() {
    assert_eq!(
        failed_then_tried_again(Fault::None).await,
        (AttributesChange::Applied, 1)
    );
    assert_eq!(
        failed_then_tried_again(Fault::ReceiptBeforeChange).await,
        (AttributesChange::Repeat, 0)
    );
}
