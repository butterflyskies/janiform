//! The `WorkspaceStore` contract a host runs against its own store
//! (ADR-0030 D127; ADR-0003, "Storage contracts run against every
//! backend"). A host calls [`workspace_store_contract`] from a test of its
//! own.
//!
//! The cases, each by its stable name, with the rule it holds. "An
//! invitation or an offer" means that the case runs once for each.
//! - `workspace_made_with_its_manager`: a workspace and its first manager
//!   are made in one step; the maker has said yes to it in searches, and
//!   someone the host names has not; a person can't make one with someone
//!   else as its manager (D133, D134);
//! - `workspace_name_and_id_given_once`: a name or an id that is or was a
//!   workspace's is refused, also after a delete (D128);
//! - `workspace_delete_ends_everything`: after a delete every call answers
//!   as for a workspace that was never made;
//! - `workspace_member_answers`: each answer of adding, changing and
//!   removing a member; one subject at two issuers is two people;
//! - `workspace_last_manager_stays`: the only one who can manage can't be
//!   removed, leave, step down or be blocked, and an agent or a blocked
//!   manager doesn't count as another (D134);
//! - `workspace_rule_answers`: one rule for each attribute and value, and
//!   each answer of setting and removing one (D138);
//! - `workspace_rule_never_gives_manage`: such a rule is refused, new or in
//!   place of another (D138);
//! - `workspace_block_beats_everything`: someone blocked has no membership
//!   and no rules in the answer to a request, can't be added, and has their
//!   membership back once the block is lifted, which removing them doesn't
//!   do; their yes ends with it, and they can't say it again (D138);
//! - `workspace_yes_is_apart_from_access`: a yes gives no membership,
//!   ending it takes none, and the history doesn't mention it (D138);
//! - `workspace_yes_ends_with_the_last_way_in`: a yes ends with a block, and
//!   when neither a membership nor a rule is left, and not before (D138);
//! - `workspace_is_apart_from_another`: a change in one workspace leaves the
//!   same people as they were in another, and someone who manages only that
//!   one lets nobody in here, and isn't another manager here;
//! - `workspace_namesake_is_someone_else`: one subject at two issuers is two
//!   people to a block, to who may let others in, to a yes, and to
//!   generations, floors and an event's receipt;
//! - `workspace_invitation_used_once`: an invitation is shown as it was
//!   made, showing it changes nothing, it makes one member with its roles,
//!   and is then gone; a withdrawn one is gone (D133);
//! - `workspace_offer_answered_by_its_recipient`: only the one it names
//!   sees, accepts or declines an offer, as a person or as an agent (D133);
//! - `workspace_offer_replaces_the_one_waiting`: one offer waits for each
//!   workspace and recipient, and one that is refused replaces none (D133);
//! - `workspace_join_runs_out`: an invitation or an offer is dead at its
//!   end, a new offer doesn't replace a dead one, and one for more than seven
//!   days is refused (D133);
//! - `workspace_join_needs_its_maker`: someone who can't manage makes no
//!   invitation or offer, and one whose maker was removed, stepped down or
//!   was blocked adds nobody and isn't spent (D133);
//! - `workspace_join_never_changes_a_member`: a member who accepts an
//!   invitation or an offer keeps their roles, and it isn't spent (D133);
//! - `workspace_removal_ends_their_offer`: someone removed, or who left,
//!   can't come back by an offer made before that; a new one, another
//!   workspace's, or one to someone else, still works (D133);
//! - `workspace_join_keeps_a_blocked_person_out`: someone blocked who
//!   accepts an invitation or an offer stays out, and it isn't spent (D138);
//! - `workspace_first_refusal_is_answered`: a call that could be refused for
//!   two reasons answers the first in its doc's order: making a workspace
//!   looks at the actor, the id, then the name; the host's add at a block
//!   before a membership; accepting at the maker, a block, then a
//!   membership; an invitation or an offer at the workspace, the maker, the
//!   lifetime, then its id; and an offer after that at a block, then a
//!   membership;
//! - `workspace_generations_move_apart`: one person's generation and
//!   everyone's start at 0 and move by one, each alone (D140);
//! - `workspace_floors_only_rise`: a floor never falls, is one person's for
//!   one attribute, and moves no generation (D140);
//! - `workspace_event_acted_on_once`: events A, B and A again from one
//!   source move a generation twice, one id from two sources moves it
//!   twice, and a repeat changes nothing (D140);
//! - `workspace_event_acted_on_for_each_target`: one event moves each person
//!   it is about, and everyone, once each, in either order (D140);
//! - `workspace_event_receipt_runs_out`: a receipt older than its lifetime
//!   no longer counts, each one ends on its own, and a repeat of the event
//!   doesn't lengthen it (D140);
//! - `workspace_event_receipt_with_its_change`: a call abandoned in the
//!   middle and tried again has made its change exactly once (D140);
//! - `workspace_history_of_every_change`: one row for each kind of change,
//!   in order, with its actor and without a session or a secret, read in
//!   pages, and still there after a delete (D135);
//! - `workspace_history_leaves_out_refusals`: a call that refuses, or finds
//!   nothing to change, leaves no row (D135);
//! - `workspace_race_last_two_managers`: two managers remove, demote or
//!   block each other at once, in every pairing: one of them still manages
//!   (D134);
//! - `workspace_race_one_place_taken_twice`: an invitation used by two
//!   people at once, or an offer accepted twice at once, adds one member
//!   (D133);
//! - `workspace_race_one_guest_comes_in_twice`: someone who uses two
//!   invitations at once, or one while they accept an offer or the host adds
//!   them, is one member (D133);
//! - `workspace_race_yes_while_access_ends`: someone says yes while the last
//!   thing that could let them in ends: no yes is held after both (D138);
//! - `workspace_race_event_delivered_twice`: one event that reaches two
//!   instances at once moves one person's generation once, and everyone's
//!   once (D140);
//! - `workspace_race_two_changes_to_attributes`: of two changes at once to
//!   one person's generation or floors, or to everyone's generation, neither
//!   is lost, and neither is an event's receipt (D140);
//! - `workspace_race_two_offers_to_one_person`: of two offers made at once to
//!   one person in one workspace, one replaces the other (D133);
//! - `workspace_race_maker_loses_manage`: an invitation or an offer is
//!   accepted while its maker is removed, demoted or blocked: nobody joins
//!   after that change (D133);
//! - `workspace_race_removed_while_accepting`: a member is removed while
//!   they accept an offer: they end up out (D133);
//! - `workspace_race_name_taken_twice`: of two workspaces made at once with
//!   one name, one is (D128);
//! - `workspace_race_history_with_its_change`: a change that can be seen
//!   has its row (D135);
//! - `workspace_restart`, for a store that can be opened again on its data:
//!   everything above is kept, spent names, invitations and receipts too.
//!
//! The recorded mutants (ADR-0003, tier 1) are the faults of the reference
//! store in `tests/common/workspaces.rs`. `tests/workspace_store_contract.rs`
//! names the cases each one fails, and holds that every case but the
//! restart case is failed by some fault.
//!
//! The two calls of a race are polled together on the caller's task, so a
//! store that awaits between its check and its write lets the other call in
//! there. Where the two are of different kinds and either can come first,
//! the race is run in both orders. A store that answers within one poll is
//! seen in the order polled, which the contract allows.

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use super::*;
use crate::grants::contract::{
    join_all, ContractFailure, ContractRun, ContractStores, Reopen, Restart, RESTART_UNSAID,
};
use crate::principal::{IssuerId, Principal, SessionId, SubjectId};

/// Fails the case with the message unless `cond` holds.
macro_rules! ensure {
    ($cond:expr, $($arg:tt)*) => {
        if !$cond {
            return Err(format!($($arg)*));
        }
    };
}

/// Fails the case unless the answer is the one expected.
macro_rules! ensure_eq {
    ($got:expr, $want:expr, $($arg:tt)*) => {{
        let (got, want) = ($got, $want);
        if got != want {
            return Err(format!("{}: {got:?}, not {want:?}", format!($($arg)*)));
        }
    }};
}

/// The answer of one call; fails the case if the store fails.
macro_rules! call {
    ($store:ident.$method:ident($($arg:expr),* $(,)?)) => {
        $store
            .$method($($arg),*)
            .await
            .map_err(|e| format!(concat!(stringify!($method), ": the store failed: {}"), e))?
    };
}

mod attributes;
mod history;
mod joining;
mod members;
mod races;
mod restart;

/// The restart case's stable name.
const RESTART: &str = "workspace_restart";

/// The lifetime of what a case keeps: far longer than any run.
const LIVE: Duration = Duration::from_secs(3_600);

/// The lifetime of what a case lets run out.
const SHORT: Duration = Duration::from_millis(25);

/// How long a case waits for something made with [`SHORT`] to run out.
const DIE: Duration = Duration::from_millis(75);

/// What one case answers: `Err` with what the store did.
type Outcome = Result<(), String>;

/// Two handles onto one fresh store.
type Handles = [Arc<dyn WorkspaceStore>; 2];

/// One case, given two handles onto a fresh store.
type Case = fn(Handles) -> BoxFut<'static, Outcome>;

/// The cases, by stable name, each from the function of the same name.
macro_rules! cases {
    ($($module:ident::$case:ident),* $(,)?) => {
        [$((stringify!($case), (|s| Box::pin($module::$case(s))) as Case)),*]
    };
}

/// Every case but the restart case, in the order run.
const CASES: [(&str, Case); 40] = cases![
    members::workspace_made_with_its_manager,
    members::workspace_name_and_id_given_once,
    members::workspace_delete_ends_everything,
    members::workspace_member_answers,
    members::workspace_last_manager_stays,
    members::workspace_rule_answers,
    members::workspace_rule_never_gives_manage,
    members::workspace_block_beats_everything,
    members::workspace_yes_is_apart_from_access,
    members::workspace_yes_ends_with_the_last_way_in,
    members::workspace_is_apart_from_another,
    members::workspace_namesake_is_someone_else,
    joining::workspace_invitation_used_once,
    joining::workspace_offer_answered_by_its_recipient,
    joining::workspace_offer_replaces_the_one_waiting,
    joining::workspace_join_runs_out,
    joining::workspace_join_needs_its_maker,
    joining::workspace_join_never_changes_a_member,
    joining::workspace_removal_ends_their_offer,
    joining::workspace_join_keeps_a_blocked_person_out,
    joining::workspace_first_refusal_is_answered,
    attributes::workspace_generations_move_apart,
    attributes::workspace_floors_only_rise,
    attributes::workspace_event_acted_on_once,
    attributes::workspace_event_acted_on_for_each_target,
    attributes::workspace_event_receipt_runs_out,
    attributes::workspace_event_receipt_with_its_change,
    history::workspace_history_of_every_change,
    history::workspace_history_leaves_out_refusals,
    races::workspace_race_last_two_managers,
    races::workspace_race_one_place_taken_twice,
    races::workspace_race_one_guest_comes_in_twice,
    races::workspace_race_yes_while_access_ends,
    races::workspace_race_event_delivered_twice,
    races::workspace_race_two_changes_to_attributes,
    races::workspace_race_two_offers_to_one_person,
    races::workspace_race_maker_loses_manage,
    races::workspace_race_removed_while_accepting,
    races::workspace_race_name_taken_twice,
    races::workspace_race_history_with_its_change,
];

/// Runs every case of the `WorkspaceStore` contract against a host's store
/// (ADR-0030 D127; ADR-0003). In short, the cases hold that:
///
/// - someone can always manage a workspace, also when two managers remove,
///   demote or block each other at once;
/// - a name is given once; a block beats a membership and every rule; no
///   rule gives `Manage`;
/// - an invitation or an offer is used once, runs out, changes no member,
///   lets in nobody who is blocked, and is worth no more than its maker, in
///   the step that adds the member too;
/// - a yes to a workspace in searches is apart from access;
/// - a change in one workspace leaves every other as it was, and one subject
///   at two issuers is two people;
/// - generations move, floors only rise, and an event is acted on once for
///   each person it is about, and once for everyone;
/// - each change has its history row, and a refusal none;
/// - and, for a store that can be opened again, all of it survives a
///   restart.
///
/// `open` makes a fresh, empty store, and answers two handles onto it
/// ([`ContractStores`]). Each case awaits it once and needs a store of its
/// own. An `open` that fails fails that case with its error, displayed. The
/// restart case, `workspace_restart`, runs for a store opened with
/// [`ContractStores::with_reopen`], is named in [`ContractRun::not_run`]
/// for one opened [`ContractStores::without_restart`], and fails one that
/// says neither.
///
/// No call is given a clock reading, so a case that needs something to run
/// out makes it with a lifetime of 25 ms and waits 75 ms on tokio's timer. One
/// that needs a second call within that time tries longer lifetimes, up to
/// 1.6 s, on a store too slow for it.
/// Run the contract on a tokio runtime whose timer is not paused, against a
/// store whose clock moves with real time and keeps more than whole
/// seconds.
///
/// ```
/// use std::{convert::Infallible, sync::Arc};
/// use janiform::{
///     workspace_store_contract, ContractStores, MemoryWorkspaceStore, SystemClock,
///     WorkspaceStore,
/// };
///
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() {
/// let run = workspace_store_contract(|| async {
///     let store: Arc<dyn WorkspaceStore> =
///         Arc::new(MemoryWorkspaceStore::new(Arc::new(SystemClock)));
///     Ok::<_, Infallible>(ContractStores::new([store.clone(), store]).without_restart())
/// })
/// .await
/// .expect("the store keeps the contract");
/// assert!(run.ran_all_but(&["workspace_restart"]));
/// # }
/// ```
///
/// # Errors
///
/// Every case the store failed, in the order run.
pub async fn workspace_store_contract<F, Fut, E>(
    open: F,
) -> Result<ContractRun, Vec<ContractFailure>>
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<ContractStores<dyn WorkspaceStore>, E>>,
    E: std::fmt::Display,
{
    let mut failures = Vec::new();
    let mut run_ = ContractRun::default();
    for (case, run) in CASES {
        let outcome = match open().await {
            Ok(stores) => run(stores.handles).await,
            Err(e) => Err(format!("open failed: {e}")),
        };
        if let Err(detail) = outcome {
            failures.push(ContractFailure { case, detail });
        }
    }
    let outcome = match open().await {
        Err(e) => Err(format!("open failed: {e}")),
        Ok(stores) => match stores.restart {
            Restart::Reopen(reopen) => restart::workspace_restart(stores.handles, reopen).await,
            Restart::Without => {
                run_.not_run.push(RESTART);
                Ok(())
            }
            Restart::Unsaid => Err(RESTART_UNSAID.into()),
        },
    };
    if let Err(detail) = outcome {
        failures.push(ContractFailure {
            case: RESTART,
            detail,
        });
    }
    if failures.is_empty() {
        Ok(run_)
    } else {
        Err(failures)
    }
}

/// Waits until something made before it with [`SHORT`] has run out.
async fn let_run_out() {
    tokio::time::sleep(DIE).await;
}

/// The person `subject` at the provider `https://idp.test`.
fn person(subject: &str) -> WorkspacePerson {
    WorkspacePerson {
        issuer: IssuerId::new("https://idp.test"),
        subject: SubjectId::new(subject),
    }
}

/// Someone else with `subject`: theirs at the provider `https://other.test`.
fn namesake(subject: &str) -> WorkspacePerson {
    WorkspacePerson {
        issuer: IssuerId::new("https://other.test"),
        ..person(subject)
    }
}

/// `subject` as an actor.
fn by(subject: &str) -> Actor {
    acting(person(subject))
}

/// `who` as an actor, with a session, which no row may keep.
fn acting(who: WorkspacePerson) -> Actor {
    Actor::Person(Principal {
        subject: who.subject,
        issuer: who.issuer,
        session: Some(SessionId::new("session-secret")),
    })
}

/// `subject` as a row names them.
fn row_by(subject: &str) -> WorkspaceActor {
    WorkspaceActor::Person(person(subject))
}

/// The host as an actor, and as the label [`WorkspaceStore::add_member`]
/// takes.
const HOST: &str = "contract-host";

fn name(name: &str) -> WorkspaceName {
    WorkspaceName::new(name).expect("the contract's names are well formed")
}

/// The id of the workspace the contract makes under `name`.
fn id(name: &str) -> WorkspaceId {
    WorkspaceId::new(format!("id-{name}"))
}

/// A workspace named `at`, its title in more than ASCII.
fn workspace(at: &str) -> Workspace {
    Workspace {
        id: id(at),
        name: name(at),
        title: format!("Títle \"{at}\" ノート"),
    }
}

/// `role`, without `Manage`.
fn role(role: &str) -> WorkspaceGrant {
    WorkspaceGrant {
        roles: BTreeSet::from([RoleName::new(role)]),
        manage: false,
    }
}

/// `role`, with `Manage`.
fn managing(role_: &str) -> WorkspaceGrant {
    WorkspaceGrant {
        manage: true,
        ..role(role_)
    }
}

/// A member called `subject`, whose label is not their subject.
fn member(subject: &str, kind: MemberKind, grant: WorkspaceGrant) -> WorkspaceMember {
    WorkspaceMember {
        who: person(subject),
        kind,
        grant,
        label: format!("{subject}, ünchecked"),
    }
}

/// Alice's workspace `at`, not yet made.
fn new_workspace(at: &str, manager: &str) -> NewWorkspace {
    NewWorkspace {
        workspace: workspace(at),
        manager: person(manager),
        roles: role("admin").roles,
        label: format!("{manager}, ünchecked"),
    }
}

/// Makes the workspace `at`, with Alice as its one manager.
async fn alices(s: &dyn WorkspaceStore, at: &str) -> Result<WorkspaceId, String> {
    let got = call!(s.create(new_workspace(at, "alice"), by("alice")));
    ensure_eq!(got, WorkspaceCreate::Created, "Alice makes {at}");
    Ok(id(at))
}

/// Has the host add a member.
async fn add(s: &dyn WorkspaceStore, at: &WorkspaceId, new: WorkspaceMember) -> Outcome {
    let who = new.who.subject.clone();
    let got = call!(s.add_member(at.clone(), new, HOST));
    ensure_eq!(got, MemberAdd::Added, "the host adds {}", who.as_str());
    Ok(())
}

/// Has Alice block `subject`.
async fn block(s: &dyn WorkspaceStore, at: &WorkspaceId, subject: &str) -> Outcome {
    let got = call!(s.block(at.clone(), a_block(subject), by("alice")));
    ensure_eq!(got, MemberBlock::Blocked, "a block of {subject}");
    Ok(())
}

fn a_block(subject: &str) -> WorkspaceBlock {
    WorkspaceBlock {
        who: person(subject),
        label: format!("{subject}, kept out"),
    }
}

/// A rule: `team` is `value`.
fn team(value: &str, grant: WorkspaceGrant) -> WorkspaceRule {
    WorkspaceRule {
        attribute: AttributeName::new("team"),
        value: AttributeValue::Text(value.into()),
        grant,
    }
}

/// Has Alice set a rule.
async fn set_rule(s: &dyn WorkspaceStore, at: &WorkspaceId, rule: WorkspaceRule) -> Outcome {
    let got = call!(s.set_rule(at.clone(), rule.clone(), by("alice")));
    ensure_eq!(got, RuleSet::Set, "setting {rule:?}");
    Ok(())
}

/// How `subject` stands at the address `at`.
async fn standing(
    s: &dyn WorkspaceStore,
    at: &str,
    subject: &str,
) -> Result<WorkspaceStanding, String> {
    Ok(call!(s.access(name(at), person(subject))).standing)
}

/// `subject`'s membership at `at`; fails the case if they are blocked or
/// there is no such workspace.
async fn membership(
    s: &dyn WorkspaceStore,
    at: &str,
    subject: &str,
) -> Result<Option<WorkspaceMember>, String> {
    match standing(s, at, subject).await? {
        WorkspaceStanding::Open { member, .. } => Ok(member),
        other => Err(format!("{subject} at {at}: {other:?}, not Open")),
    }
}

/// Whether `subject` has said yes to `at`; fails the case as
/// [`membership`] does.
async fn in_searches(s: &dyn WorkspaceStore, at: &str, subject: &str) -> Result<bool, String> {
    match standing(s, at, subject).await? {
        WorkspaceStanding::Open { in_searches, .. } => Ok(in_searches),
        other => Err(format!("{subject} at {at}: {other:?}, not Open")),
    }
}

/// What the managers of a live workspace see.
async fn roster(s: &dyn WorkspaceStore, at: &WorkspaceId) -> Result<WorkspaceRoster, String> {
    call!(s.roster(at.clone())).ok_or_else(|| format!("no roster of {at:?}, which is live"))
}

/// A workspace's whole history, oldest first.
async fn history_of(
    s: &dyn WorkspaceStore,
    at: &WorkspaceId,
) -> Result<Vec<WorkspaceHistoryRow>, String> {
    let mut rows = call!(s.history(at.clone(), None, 1_000));
    rows.reverse();
    Ok(rows)
}
