//! The workspace model checked over every order of its calls within its
//! bounds (ADR-0030, "What proves it"; ADR-0024 is the pattern), with
//! Stateright's breadth-first search on one thread.
//!
//! Bounds ([`Config::small`]): Alice, who made the workspace, Bob, who may
//! be a second manager, and Carol, who may come in as a person or as an
//! agent; one rule; one invitation and one offer to Carol, each made once
//! by Alice or Bob and lasting one tick, over ticks 0 and 1. Any call is
//! made at any time, whoever could or couldn't manage by then.
//!
//! Properties, each with the mutants it was seen to fail under and the
//! length of a shortest counterexample, in actions (ADR-0003), are the rows
//! of [`COUNTEREXAMPLES`]. The lengths are pinned exactly, as stateright
//! is: a change to the model that moves one changes the table with it.
//!
//! The model's own reachability is checked too: each `sometimes` property
//! must find an example, so a model in which nobody can join, or nobody is
//! ever refused, fails rather than passing vacuously.

use janiform_workspace_model::{properties as p, Action, Config, Fault, State, WorkspaceModel};
use stateright::{Checker, HasDiscoveries, Model, Property};

/// The model as Stateright sees it.
struct Checked(WorkspaceModel);

const MANAGED: &str = "someone can always manage";
const ONCE: &str = "an invitation or an offer is used once";
const MAKER: &str = "one is worth no more than its maker";
const KEPT_OUT: &str = "a block keeps out";
const UNCHANGED: &str = "accepting never changes a member";
const WAY_IN: &str = "a yes needs a way in";
const STANDS: &str = "a removal stands";

/// Each fault, a property it breaks, and the actions it takes.
const COUNTEREXAMPLES: [(Fault, &str, usize); 12] = [
    (Fault::SplitLoss, MANAGED, 5),
    (Fault::BlockUnguarded, MANAGED, 1),
    (Fault::AgentsCount, MANAGED, 2),
    (Fault::BlockedCount, MANAGED, 3),
    (Fault::SplitAccept, ONCE, 5),
    (Fault::SplitAccept, MAKER, 5),
    (Fault::SplitAccept, KEPT_OUT, 4),
    (Fault::MakerCheckedOnlyWhenMade, MAKER, 4),
    (Fault::BlockedJoins, KEPT_OUT, 3),
    (Fault::MemberOverwritten, UNCHANGED, 2),
    (Fault::YesOutlivesAccess, WAY_IN, 2),
    (Fault::OfferOutlivesRemoval, STANDS, 4),
];

impl Model for Checked {
    type State = State;
    type Action = Action;

    fn init_states(&self) -> Vec<State> {
        vec![self.0.init_state()]
    }

    fn actions(&self, s: &State, out: &mut Vec<Action>) {
        self.0.actions(s, out);
    }

    fn next_state(&self, s: &State, a: Action) -> Option<State> {
        self.0.step(s, a)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always(MANAGED, |_, s| p::someone_can_manage(s)),
            Property::always(ONCE, |_, s| p::used_once(s)),
            Property::always(MAKER, |_, s| p::worth_no_more_than_its_maker(s)),
            Property::always(KEPT_OUT, |_, s| p::a_block_keeps_out(s)),
            Property::always(UNCHANGED, |_, s| p::a_member_is_never_changed(s)),
            Property::always(WAY_IN, |_, s| p::a_yes_needs_a_way_in(s)),
            Property::always(STANDS, |_, s| p::a_removal_stands(s)),
            Property::sometimes("someone joins", |_, s| p::someone_joins(s)),
            Property::sometimes("the maker leaves", |_, s| p::the_maker_leaves(s)),
            Property::sometimes("a maker is refused", |_, s| p::a_maker_is_refused(s)),
            Property::sometimes("the last manager is kept", |_, s| {
                p::the_last_manager_is_kept(s)
            }),
            Property::sometimes("someone is too late", |_, s| p::someone_is_too_late(s)),
        ]
    }
}

#[test]
fn every_property_holds_in_every_order_within_the_bounds() {
    let checker = Checked(WorkspaceModel::new(Config::small()))
        .checker()
        .spawn_bfs()
        .join();
    eprintln!(
        "states: {} unique, {} visited; depth {}",
        checker.unique_state_count(),
        checker.state_count(),
        checker.max_depth()
    );
    checker.assert_properties();
}

/// The length, in actions, of a shortest counterexample `fault` gives for
/// `property`, found with the depth raised one action at a time, since
/// Stateright keeps the last violation it meets and not the first. `None`
/// when there is none within 8 actions.
fn counterexample(fault: Fault, property: &'static str) -> Option<usize> {
    (0..=8).find_map(|len| {
        let checker = Checked(WorkspaceModel::new(Config::small().with_fault(fault)))
            .checker()
            .target_max_depth(len + 2)
            .finish_when(HasDiscoveries::AnyOf([property].into()))
            .spawn_bfs()
            .join();
        let actions = checker.discovery(property)?.into_actions();
        eprintln!("{fault:?} against {property}: {actions:?}");
        Some(actions.len())
    })
}

#[test]
fn each_fault_breaks_its_property_in_the_fewest_actions() {
    let mut wrong = Vec::new();
    for (fault, property, want) in COUNTEREXAMPLES {
        let got = counterexample(fault, property);
        if got != Some(want) {
            wrong.push(format!("{fault:?} against {property}: {got:?}, not {want}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
