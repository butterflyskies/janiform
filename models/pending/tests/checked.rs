//! The pending-row model checked over every interleaving within its bounds
//! (ADR-0024), with Stateright's breadth-first search on one thread.
//!
//! Bounds ([`Config::small`]): three instances; one plain login and one
//! authorization, started signed out or under a session too old for it;
//! two people who may sign in; a lifetime of two ticks over ticks 0 to 4;
//! a bound of one row of each kind, so the plain login and the
//! authorization's login compete for one slot; three requests per leg of a
//! flow (the request and its replays); the store up, down, or committing
//! then failing, changing at any step; any request in flight may be
//! dropped. About 524,000 states, 4.1 million transitions, depth 23.
//!
//! Properties, each with the mutant it was seen to fail under and the
//! length of a shortest counterexample, in actions (ADR-0003). The mutants
//! are [`Fault`]s of the model, kept so that the claim is checked on every
//! run:
//! - (a) one take per row: [`Fault::SplitTake`], 6;
//! - (b) no dead row finishes: [`Fault::TakeDeadRow`], 5;
//! - (b) the store removes dead rows: [`Fault::SkipDeadRows`], 4;
//! - (c) sent on only when saved, the write acknowledged:
//!   [`Fault::IgnoreFailedWrite`], 2;
//! - (d) within the bound: [`Fault::SplitBound`], 6;
//! - (d) refused only at the bound: [`Fault::SkipDeadRows`], 5;
//! - a stale refusal recorded once: [`Fault::SplitStaleMark`], 11;
//! - an authorization finishes only for its bound person:
//!   [`Fault::BindOverwrites`], 6.
//!
//! The lengths are pinned exactly, as stateright is: a change to the model
//! that moves a shortest counterexample changes its test with it.
//!
//! The model's own reachability is checked too: each `sometimes` property
//! must find an example, so a model that cannot finish a login, refuse at
//! the bound or see a dead row fails rather than passing vacuously. Two of
//! them back what ADR-0024 says the design allows: a take answering
//! `Unknown` for a row another call removed when it died, and a browser
//! sent on with a row that died between its write and the redirect.

use janiform_pending_model::{properties as p, Action, Config, Fault, PendingModel, State};
use stateright::{Checker, HasDiscoveries, Model, Property};

/// The model as Stateright sees it.
struct Checked(PendingModel);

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
        self.0.step(s, a).map(|(next, _)| next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always(ONE_TAKE, |m, s| p::one_take_per_row(&m.0, s)),
            Property::always(NO_DEAD_FINISH, |m, s| p::no_dead_row_finishes(&m.0, s)),
            Property::always(DEAD_REMOVED, |m, s| p::store_removes_dead_rows(&m.0, s)),
            Property::always(SAVED_FIRST, |m, s| p::sent_on_only_when_saved(&m.0, s)),
            Property::always(BOUND, |m, s| p::within_bound(&m.0, s)),
            Property::always(AT_BOUND_ONLY, |m, s| p::refused_only_at_bound(&m.0, s)),
            Property::always(STALE_ONCE, |m, s| p::stale_recorded_once(&m.0, s)),
            Property::always(BOUND_PERSON, |m, s| {
                p::finishes_only_for_the_bound_person(&m.0, s)
            }),
            Property::sometimes("a login finishes", |m, s| p::a_login_finishes(&m.0, s)),
            Property::sometimes("an authorization finishes", |m, s| {
                p::an_authorization_finishes(&m.0, s)
            }),
            Property::sometimes("a start is refused at the bound", |m, s| {
                p::a_start_is_refused_at_the_bound(&m.0, s)
            }),
            Property::sometimes("a start is refused by a failed write", |m, s| {
                p::a_start_is_refused_by_a_failed_write(&m.0, s)
            }),
            Property::sometimes("a dead row is refused", |m, s| {
                p::a_dead_row_is_refused(&m.0, s)
            }),
            Property::sometimes("an authorization is discarded", |m, s| {
                p::an_authorization_is_discarded(&m.0, s)
            }),
            Property::sometimes("a stale refusal is recorded", |m, s| {
                p::a_stale_refusal_is_recorded(&m.0, s)
            }),
            Property::sometimes("a swept row answers unknown", |m, s| {
                p::a_swept_row_answers_unknown(&m.0, s)
            }),
            Property::sometimes("a browser is sent on with a row gone", |m, s| {
                p::a_browser_is_sent_on_with_a_row_gone(&m.0, s)
            }),
        ]
    }
}

const ONE_TAKE: &str = "(a) one take per row";
const NO_DEAD_FINISH: &str = "(b) no dead row finishes";
const DEAD_REMOVED: &str = "(b) the store removes dead rows";
const SAVED_FIRST: &str = "(c) sent on only when saved";
const BOUND: &str = "(d) within the bound";
const AT_BOUND_ONLY: &str = "(d) refused only at the bound";
const STALE_ONCE: &str = "a stale refusal is recorded once";
const BOUND_PERSON: &str = "an authorization finishes only for its bound person";

/// Runs the search to completion on one thread.
fn check(config: Config) -> impl Checker<Checked> {
    Checked(PendingModel::new(config))
        .checker()
        .spawn_bfs()
        .join()
}

/// The length, in actions, of a shortest counterexample `fault` gives for
/// `property`, found by the checker with its depth raised one action at a
/// time. Stateright keeps the last violation it meets, not the first, so a
/// search without the depth bound reports some counterexample, not a
/// shortest one. Panics when there is none within 40 actions.
fn counterexample(fault: Fault, property: &'static str) -> usize {
    for len in 0..=40 {
        let checker = Checked(PendingModel::new(Config::small().with_fault(fault)))
            .checker()
            .target_max_depth(len + 2)
            .finish_when(HasDiscoveries::AnyOf([property].into()))
            .spawn_bfs()
            .join();
        if let Some(path) = checker.discovery(property) {
            let actions = path.into_actions();
            eprintln!("{fault:?} against {property}: {actions:?}");
            return actions.len();
        }
    }
    panic!("{fault:?} gave no counterexample to {property} within 40 actions");
}

#[test]
fn every_property_holds_over_every_interleaving_within_the_bounds() {
    let checker = check(Config::small());
    eprintln!(
        "states: {} unique, {} visited; depth {}",
        checker.unique_state_count(),
        checker.state_count(),
        checker.max_depth()
    );
    checker.assert_properties();
}

#[test]
fn a_take_split_into_a_read_and_a_delete_lets_two_instances_finish_one_row() {
    assert_eq!(counterexample(Fault::SplitTake, ONE_TAKE), 6);
}

#[test]
fn a_take_that_hands_out_a_dead_row_finishes_an_expired_login() {
    assert_eq!(counterexample(Fault::TakeDeadRow, NO_DEAD_FINISH), 5);
}

#[test]
fn a_store_that_only_skips_dead_rows_keeps_them() {
    assert_eq!(counterexample(Fault::SkipDeadRows, DEAD_REMOVED), 4);
}

#[test]
fn a_login_that_ignores_a_failed_write_starts_on_an_unsaved_state() {
    assert_eq!(counterexample(Fault::IgnoreFailedWrite, SAVED_FIRST), 2);
}

#[test]
fn a_bound_counted_apart_from_its_insert_lets_two_rows_past_it() {
    assert_eq!(counterexample(Fault::SplitBound, BOUND), 6);
}

#[test]
fn dead_rows_left_in_the_store_refuse_a_start_under_the_bound() {
    assert_eq!(counterexample(Fault::SkipDeadRows, AT_BOUND_ONLY), 5);
}

#[test]
fn a_stale_mark_split_into_a_read_and_a_write_records_twice() {
    assert_eq!(counterexample(Fault::SplitStaleMark, STALE_ONCE), 11);
}

#[test]
fn a_bind_that_overwrites_another_person_finishes_for_the_wrong_one() {
    assert_eq!(counterexample(Fault::BindOverwrites, BOUND_PERSON), 6);
}
