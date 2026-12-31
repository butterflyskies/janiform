//! A model of one workspace: its members, blocks, invitations and offers,
//! and who has said yes to it (ADR-0030).
//!
//! The model is plain data and a step function, with no dependency at all,
//! so that it can serve two checks:
//!
//! - the model checker in `tests/`, which explores every order of the calls
//!   below within small bounds, and checks the properties in [`properties`]
//!   in every state it reaches;
//! - the oracle test in janiform, `agrees_with_the_model`
//!   (`tests/common/workspace_model.rs`), which drives a `WorkspaceStore` and
//!   [`Store::apply`] with the same calls and compares each answer.
//!
//! # What is modelled
//!
//! Any caller makes any call at any time: whether a policy would allow it is
//! decided before the store is asked, and the decision can be old by then.
//! A caller who tries again after a lost answer is one more call, so a store
//! that fails needs no state of its own here. Each call is one step, which
//! is what the trait asks of a store. The faults that split a call let every
//! other call in between its two halves.
//!
//! Time moves in whole ticks, on the store's clock. A role is a number,
//! since the store reads none. A workspace has one rule or none, since only
//! whether there is any rule matters to a yes.
//!
//! What the model leaves out, the contract suite holds: names and ids given
//! once, the rules' own values, the history, generations, floors and events.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

/// A point in model time, in ticks.
pub type Tick = u8;

/// An invitation or an offer, by its id. An id is used once.
pub type Id = u8;

/// Someone, by number. Number 0 makes the workspace.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Person(pub u8);

/// A person or an agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// Someone who signs in.
    Person,
    /// An agent that is a member as itself.
    Agent,
}

/// What a membership gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Grant {
    /// A role.
    pub role: u8,
    /// Whether it has `Manage`.
    pub manage: bool,
}

/// A member, as the store holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Member {
    /// A person or an agent.
    pub kind: Kind,
    /// What the membership gives.
    pub grant: Grant,
}

/// An invitation or an offer, as the store holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Place {
    /// Who made it: `None` for the host.
    pub maker: Option<Person>,
    /// Who an offer is made to: `None` for an invitation.
    pub to: Option<Person>,
    /// What it gives.
    pub grant: Grant,
    /// The tick at which it is dead.
    pub expires: Tick,
}

/// A deliberate bug, to show that a property can fail (ADR-0003). `None` in
/// [`Config::fault`] is the design.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Fault {
    /// The last manager is looked for in one call, and removed, demoted or
    /// blocked in a second.
    SplitLoss,
    /// The last manager can be blocked.
    BlockUnguarded,
    /// An agent with `Manage` counts as a manager.
    AgentsCount,
    /// A blocked manager counts as one.
    BlockedCount,
    /// An invitation is checked in one call, and spent in a second.
    SplitAccept,
    /// Whether its maker can manage is checked only when it is made.
    MakerCheckedOnlyWhenMade,
    /// Someone blocked can accept.
    BlockedJoins,
    /// Accepting gives a member the new roles.
    MemberOverwritten,
    /// A yes stays when nothing could let its giver in.
    YesOutlivesAccess,
    /// An offer to someone who is removed still waits.
    OfferOutlivesRemoval,
}

/// One call of the store.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Call {
    /// The host adds a member.
    Add(Person, Kind, Grant),
    /// A member's grant is changed.
    SetGrant(Person, Grant),
    /// A member is removed, or leaves.
    Remove(Person),
    /// The rule is set, giving `Manage` or not.
    SetRule {
        /// Whether it would give `Manage`.
        manage: bool,
    },
    /// The rule is removed.
    RemoveRule,
    /// Someone is blocked.
    Block(Person),
    /// A block is lifted.
    Unblock(Person),
    /// An invitation, or an offer if it is `to` someone, is made to last
    /// `life` ticks.
    Make {
        /// Its id.
        id: Id,
        /// Who makes it: `None` for the host.
        maker: Option<Person>,
        /// Who an offer is made to.
        to: Option<Person>,
        /// What it gives.
        grant: Grant,
        /// How long it lasts.
        life: Tick,
    },
    /// Someone accepts an invitation, as a person.
    AcceptInvitation(Id, Person),
    /// Someone accepts an offer.
    AcceptOffer(Id, Person, Kind),
    /// An invitation or an offer is withdrawn.
    Withdraw(Id),
    /// Someone declines an offer.
    Decline(Id, Person),
    /// Someone says yes to finding the workspace in searches.
    Show(Person),
    /// Someone takes it out of their searches.
    Hide(Person),
    /// The workspace is deleted.
    Delete,
}

/// What a call answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Said {
    /// It is done.
    Done,
    /// An offer was made in place of this one.
    Replaced(Id),
    /// There is no such workspace.
    NoWorkspace,
    /// No such member.
    NotAMember,
    /// Nothing to change.
    Unchanged,
    /// Nobody else could manage.
    LastManager,
    /// They are blocked.
    Blocked,
    /// They are blocked already.
    AlreadyBlocked,
    /// They are not blocked.
    NotBlocked,
    /// They are a member already.
    AlreadyMember,
    /// The rule would give `Manage`.
    GivesManage,
    /// There is no rule.
    NoRule,
    /// The maker can't manage.
    MakerCannotManage,
    /// The id is held.
    Exists,
    /// No such invitation or offer waits.
    Gone,
    /// Nothing could let them in.
    NoWayIn,
}

/// The workspace, as the store holds it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Store {
    /// Whether it has not been deleted.
    pub live: bool,
    /// Its members.
    pub members: BTreeMap<Person, Member>,
    /// Who is blocked.
    pub blocked: BTreeSet<Person>,
    /// Whether it has a rule.
    pub ruled: bool,
    /// Who has said yes to it in searches.
    pub shown: BTreeSet<Person>,
    /// The invitations and offers that wait.
    pub places: BTreeMap<Id, Place>,
}

/// What a call that was split decided on, for its second half.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Decided {
    /// The call.
    pub call: Call,
    /// The invitation or offer it read.
    pub place: Option<Place>,
}

impl Store {
    /// A workspace Person 0 has just made: they manage it in role 0, and
    /// have said yes to it.
    pub fn made() -> Self {
        let grant = Grant {
            role: 0,
            manage: true,
        };
        let maker = Member {
            kind: Kind::Person,
            grant,
        };
        Self {
            live: true,
            members: BTreeMap::from([(Person(0), maker)]),
            blocked: BTreeSet::new(),
            ruled: false,
            shown: BTreeSet::from([Person(0)]),
            places: BTreeMap::new(),
        }
    }

    /// Whether `who` can manage: a person, by their own grant, not blocked
    /// (ADR-0030 D134).
    pub fn manages(&self, who: Person) -> bool {
        !self.blocked.contains(&who)
            && self
                .members
                .get(&who)
                .is_some_and(|m| m.grant.manage && m.kind == Kind::Person)
    }

    /// Whether `maker` may let others in: the host always may.
    pub fn may_let_in(&self, maker: Option<Person>) -> bool {
        maker.is_none_or(|who| self.manages(who))
    }

    /// Whether anything could let `who` in (ADR-0030 D138).
    pub fn way_in(&self, who: Person) -> bool {
        !self.blocked.contains(&who) && (self.ruled || self.members.contains_key(&who))
    }

    fn last_manager(&self, who: Person, f: Option<Fault>) -> bool {
        self.manages(who)
            && !self.members.iter().any(|(p, m)| {
                *p != who
                    && m.grant.manage
                    && (m.kind == Kind::Person || f == Some(Fault::AgentsCount))
                    && (!self.blocked.contains(p) || f == Some(Fault::BlockedCount))
            })
    }

    fn end_yeses(&mut self, f: Option<Fault>) {
        if f != Some(Fault::YesOutlivesAccess) {
            let kept = self.shown.iter().filter(|p| self.way_in(**p)).copied();
            self.shown = kept.collect();
        }
    }

    /// Takes `who` out of the members, and ends the offer that waits for
    /// them, so that only a new one lets them back in (ADR-0030 D133).
    fn take_out(&mut self, who: Person, f: Option<Fault>) {
        self.members.remove(&who);
        self.end_yeses(f);
        if f != Some(Fault::OfferOutlivesRemoval) {
            self.places.retain(|_, p| p.to != Some(who));
        }
    }

    /// The one that waits under `id`, dead ones apart. Dead ones are
    /// forgotten, since no call can tell them from ones never made.
    fn waiting(&mut self, id: Id, now: Tick) -> Option<Place> {
        self.places.retain(|_, p| now < p.expires);
        self.places.get(&id).copied()
    }

    /// Makes `who` a member through `place`, on the terms of ADR-0030 D133.
    /// The answer is the first refusal in the trait's order.
    fn join(&mut self, id: Id, place: Place, who: Person, kind: Kind, f: Option<Fault>) -> Said {
        if !self.may_let_in(place.maker) && f != Some(Fault::MakerCheckedOnlyWhenMade) {
            return Said::MakerCannotManage;
        }
        if self.blocked.contains(&who) && f != Some(Fault::BlockedJoins) {
            return Said::Blocked;
        }
        if self.members.contains_key(&who) && f != Some(Fault::MemberOverwritten) {
            return Said::AlreadyMember;
        }
        self.enter(id, place, who, kind);
        Said::Done
    }

    fn enter(&mut self, id: Id, place: Place, who: Person, kind: Kind) {
        let grant = place.grant;
        self.members.insert(who, Member { kind, grant });
        self.shown.insert(who);
        self.places.remove(&id);
    }

    /// One call at `now`: what it answers.
    pub fn apply(&mut self, call: Call, now: Tick, f: Option<Fault>) -> Said {
        if !self.live {
            return match call {
                Call::AcceptInvitation(..)
                | Call::AcceptOffer(..)
                | Call::Withdraw(_)
                | Call::Decline(..) => Said::Gone,
                Call::Hide(_) => Said::Done,
                _ => Said::NoWorkspace,
            };
        }
        match call {
            Call::Add(who, kind, grant) => {
                if self.blocked.contains(&who) {
                    return Said::Blocked;
                }
                if self.members.contains_key(&who) {
                    return Said::AlreadyMember;
                }
                self.members.insert(who, Member { kind, grant });
            }
            Call::SetGrant(who, grant) => {
                let last = self.last_manager(who, f);
                let Some(member) = self.members.get_mut(&who) else {
                    return Said::NotAMember;
                };
                if member.grant == grant {
                    return Said::Unchanged;
                }
                if last && !grant.manage {
                    return Said::LastManager;
                }
                member.grant = grant;
            }
            Call::Remove(who) => {
                if !self.members.contains_key(&who) {
                    return Said::NotAMember;
                }
                if self.last_manager(who, f) {
                    return Said::LastManager;
                }
                self.take_out(who, f);
            }
            Call::SetRule { manage: true } => return Said::GivesManage,
            Call::SetRule { manage: false } => {
                if self.ruled {
                    return Said::Unchanged;
                }
                self.ruled = true;
            }
            Call::RemoveRule => {
                if !self.ruled {
                    return Said::NoRule;
                }
                self.ruled = false;
                self.end_yeses(f);
            }
            Call::Block(who) => {
                if self.blocked.contains(&who) {
                    return Said::AlreadyBlocked;
                }
                if self.last_manager(who, f) && f != Some(Fault::BlockUnguarded) {
                    return Said::LastManager;
                }
                self.blocked.insert(who);
                self.end_yeses(f);
            }
            Call::Unblock(who) => {
                if !self.blocked.remove(&who) {
                    return Said::NotBlocked;
                }
            }
            Call::Make {
                id,
                maker,
                to,
                grant,
                life,
            } => {
                if !self.may_let_in(maker) {
                    return Said::MakerCannotManage;
                }
                if self.waiting(id, now).is_some() {
                    return Said::Exists;
                }
                let mut replaced = None;
                if let Some(to) = to {
                    if self.blocked.contains(&to) {
                        return Said::Blocked;
                    }
                    if self.members.contains_key(&to) {
                        return Said::AlreadyMember;
                    }
                    let theirs = self.places.iter().find(|(_, p)| p.to == Some(to));
                    replaced = theirs.map(|(id, _)| *id);
                }
                if let Some(old) = replaced {
                    self.places.remove(&old);
                }
                let place = Place {
                    maker,
                    to,
                    grant,
                    expires: now.saturating_add(life),
                };
                self.places.insert(id, place);
                if let Some(old) = replaced {
                    return Said::Replaced(old);
                }
            }
            Call::AcceptInvitation(id, who) => {
                return match self.waiting(id, now) {
                    Some(place) if place.to.is_none() => self.join(id, place, who, Kind::Person, f),
                    _ => Said::Gone,
                };
            }
            Call::AcceptOffer(id, who, kind) => {
                return match self.waiting(id, now) {
                    Some(place) if place.to == Some(who) => self.join(id, place, who, kind, f),
                    _ => Said::Gone,
                };
            }
            Call::Withdraw(id) => {
                if self.waiting(id, now).is_none() {
                    return Said::Gone;
                }
                self.places.remove(&id);
            }
            Call::Decline(id, who) => {
                if self.waiting(id, now).is_none_or(|p| p.to != Some(who)) {
                    return Said::Gone;
                }
                self.places.remove(&id);
            }
            Call::Show(who) => {
                if !self.way_in(who) {
                    return Said::NoWayIn;
                }
                self.shown.insert(who);
            }
            Call::Hide(who) => {
                self.shown.remove(&who);
            }
            Call::Delete => {
                *self = Self {
                    live: false,
                    members: BTreeMap::new(),
                    blocked: BTreeSet::new(),
                    ruled: false,
                    shown: BTreeSet::new(),
                    places: BTreeMap::new(),
                };
            }
        }
        Said::Done
    }

    /// The first half of a call that `f` splits: what it decides, or what
    /// it answers now. It changes nothing.
    fn decide(&self, call: Call, now: Tick, f: Option<Fault>) -> Result<Decided, Said> {
        let mut copy = self.clone();
        match copy.apply(call, now, f) {
            Said::Done => {}
            said => return Err(said),
        }
        let place = match call {
            Call::AcceptInvitation(id, _) | Call::AcceptOffer(id, ..) => {
                self.places.get(&id).copied()
            }
            _ => None,
        };
        Ok(Decided { call, place })
    }

    /// The second half: does what was decided, whatever holds by now.
    fn carry_out(&mut self, decided: Decided, f: Option<Fault>) {
        if !self.live {
            return;
        }
        match (decided.call, decided.place) {
            (Call::AcceptInvitation(id, who), Some(place)) => {
                self.enter(id, place, who, Kind::Person);
            }
            (Call::AcceptOffer(id, who, kind), Some(place)) => self.enter(id, place, who, kind),
            (Call::SetGrant(who, grant), _) => {
                if let Some(m) = self.members.get_mut(&who) {
                    m.grant = grant;
                }
            }
            (Call::Remove(who), _) => self.take_out(who, f),
            (Call::Block(who), _) => {
                self.blocked.insert(who);
                self.end_yeses(f);
            }
            _ => {}
        }
    }
}

/// Whether `f` splits `call` in two.
fn splits(f: Option<Fault>, call: Call) -> bool {
    match f {
        Some(Fault::SplitLoss) => {
            matches!(call, Call::SetGrant(..) | Call::Remove(_) | Call::Block(_))
        }
        Some(Fault::SplitAccept) => {
            matches!(call, Call::AcceptInvitation(..) | Call::AcceptOffer(..))
        }
        _ => false,
    }
}

/// The bounds of one model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// Instances sharing the store, each with one call in flight.
    pub instances: usize,
    /// The last tick.
    pub horizon: Tick,
    /// How long an invitation or an offer lasts.
    pub life: Tick,
    /// The bug in this model, if any.
    pub fault: Option<Fault>,
}

impl Config {
    /// Two instances; Alice, who made the workspace, Bob, who may be a
    /// second manager, and Carol, who may come in as a person or as an
    /// agent; one invitation and one offer to Carol, each made once; ticks
    /// 0 and 1, with a lifetime of one.
    pub fn small() -> Self {
        Self {
            instances: 2,
            horizon: 1,
            life: 1,
            fault: None,
        }
    }

    /// The same model with `fault`.
    pub fn with_fault(mut self, fault: Fault) -> Self {
        self.fault = Some(fault);
        self
    }
}

/// What the steps did that a property needs and the state does not show.
/// Nothing here feeds back into the steps.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct History {
    /// Every id an invitation or an offer was made under.
    pub made: BTreeSet<Id>,
    /// How many people came in through each.
    pub used: BTreeMap<Id, u8>,
    /// Someone came in through one whose maker could not manage then.
    pub joined_on_no_right: bool,
    /// Someone came in while blocked.
    pub joined_blocked: bool,
    /// Accepting changed someone who was a member.
    pub member_changed: bool,
    /// The offers made to someone before they were removed.
    pub before_removal: BTreeSet<Id>,
    /// Someone came back in through one of those.
    pub came_back: bool,
    /// An accept was refused because its maker could not manage.
    pub saw_maker_refused: bool,
    /// The last manager was kept by the guard.
    pub saw_last_manager: bool,
    /// Someone accepted one that had run out.
    pub saw_gone: bool,
}

/// The whole model state.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct State {
    /// The store's clock.
    pub now: Tick,
    /// The workspace.
    pub store: Store,
    /// Each instance's call in flight, between the halves of a split one.
    pub in_flight: Vec<Option<Decided>>,
    /// What the properties read.
    pub history: History,
}

/// One step.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    /// The clock moves one tick.
    Tick,
    /// An instance makes a call.
    Ask {
        /// The instance.
        at: usize,
        /// The call.
        call: Call,
    },
    /// An instance's split call takes its second half.
    Continue {
        /// The instance.
        at: usize,
    },
}

/// The model: a configuration, and the functions over [`State`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceModel {
    /// Its bounds.
    pub config: Config,
}

const ALICE: Person = Person(0);
const BOB: Person = Person(1);
const CAROL: Person = Person(2);
const INVITATION: Id = 0;
const OFFER: Id = 1;
const READER: Grant = Grant {
    role: 1,
    manage: false,
};
const MANAGER: Grant = Grant {
    role: 0,
    manage: true,
};

impl WorkspaceModel {
    /// A model with `config`'s bounds.
    pub fn new(config: Config) -> Self {
        Self { config }
    }

    /// The one initial state: Alice has just made the workspace.
    pub fn init_state(&self) -> State {
        State {
            now: 0,
            store: Store::made(),
            in_flight: vec![None; self.config.instances],
            history: History::default(),
        }
    }

    /// Every call the checker tries.
    fn calls(&self) -> Vec<Call> {
        let life = self.config.life;
        let mut calls = vec![
            Call::Add(BOB, Kind::Person, MANAGER),
            Call::Add(CAROL, Kind::Agent, MANAGER),
            Call::SetRule { manage: false },
            Call::RemoveRule,
            Call::Show(CAROL),
            Call::Hide(CAROL),
            Call::Withdraw(INVITATION),
            Call::Decline(OFFER, CAROL),
            Call::Delete,
            Call::AcceptOffer(OFFER, CAROL, Kind::Agent),
            Call::AcceptOffer(OFFER, CAROL, Kind::Person),
        ];
        for who in [ALICE, BOB, CAROL] {
            calls.extend([
                Call::SetGrant(who, READER),
                Call::SetGrant(who, MANAGER),
                Call::Remove(who),
                Call::Block(who),
                Call::Unblock(who),
                Call::AcceptInvitation(INVITATION, who),
            ]);
        }
        for maker in [ALICE, BOB] {
            for (id, to) in [(INVITATION, None), (OFFER, Some(CAROL))] {
                calls.push(Call::Make {
                    id,
                    maker: Some(maker),
                    to,
                    grant: MANAGER,
                    life,
                });
            }
        }
        calls
    }

    /// Every action enabled in `s`, in a fixed order. Only a call that a
    /// fault splits needs a second instance, so the others are made by the
    /// first.
    pub fn actions(&self, s: &State, out: &mut Vec<Action>) {
        if s.now < self.config.horizon {
            out.push(Action::Tick);
        }
        for (at, decided) in s.in_flight.iter().enumerate() {
            if decided.is_some() {
                out.push(Action::Continue { at });
            }
        }
        let Some(at) = s.in_flight.iter().position(Option::is_none) else {
            return;
        };
        for call in self.calls() {
            let again = matches!(call, Call::Make { id, .. } if s.history.made.contains(&id));
            if !again {
                out.push(Action::Ask { at, call });
            }
        }
    }

    /// Applies `a` to `s`. `None` when `a` is not enabled in `s`, or
    /// changes nothing.
    pub fn step(&self, s: &State, a: Action) -> Option<State> {
        let f = self.config.fault;
        let mut n = s.clone();
        match a {
            Action::Tick => {
                n.now = n.now.checked_add(1).filter(|t| *t <= self.config.horizon)?;
            }
            Action::Ask { at, call } if splits(f, call) => match s.store.decide(call, s.now, f) {
                Ok(decided) => *n.in_flight.get_mut(at)? = Some(decided),
                Err(said) => self.note(s, &mut n, call, said, None),
            },
            Action::Ask { call, .. } => {
                let place = match call {
                    Call::AcceptInvitation(id, _) | Call::AcceptOffer(id, ..) => {
                        s.store.places.get(&id).copied()
                    }
                    _ => None,
                };
                let said = n.store.apply(call, s.now, f);
                self.note(s, &mut n, call, said, place);
            }
            Action::Continue { at } => {
                let decided = n.in_flight.get_mut(at)?.take()?;
                n.store.carry_out(decided, f);
                // Nothing is carried out in a workspace deleted in between.
                if s.store.live {
                    self.note(s, &mut n, decided.call, Said::Done, decided.place);
                }
            }
        }
        (n != *s).then_some(n)
    }

    /// Records in `n` what `call` did to `s`.
    fn note(&self, s: &State, n: &mut State, call: Call, said: Said, place: Option<Place>) {
        let history = &mut n.history;
        let (id, who) = match call {
            Call::Make { id, .. } if matches!(said, Said::Done | Said::Replaced(_)) => {
                history.made.insert(id);
                return;
            }
            Call::Remove(who) if said == Said::Done => {
                let theirs = s.store.places.iter().filter(|(_, p)| p.to == Some(who));
                history.before_removal.extend(theirs.map(|(id, _)| *id));
                return;
            }
            Call::AcceptInvitation(id, who) | Call::AcceptOffer(id, who, _) => (id, who),
            _ => {
                history.saw_last_manager |= said == Said::LastManager;
                return;
            }
        };
        history.saw_maker_refused |= said == Said::MakerCannotManage;
        history.saw_gone |= said == Said::Gone && place.is_some();
        let (Said::Done, Some(place)) = (said, place) else {
            return;
        };
        *history.used.entry(id).or_insert(0) += 1;
        history.joined_on_no_right |= !s.store.may_let_in(place.maker);
        history.came_back |= history.before_removal.contains(&id);
        history.joined_blocked |= s.store.blocked.contains(&who);
        history.member_changed |= s.store.members.contains_key(&who);
    }
}

/// The properties, as functions of one state.
pub mod properties {
    use super::{Person, State};

    /// Someone can always manage a workspace that is not deleted (ADR-0030
    /// D134).
    pub fn someone_can_manage(s: &State) -> bool {
        !s.store.live || s.store.members.keys().any(|who| s.store.manages(*who))
    }

    /// At most one person comes in through an invitation or an offer
    /// (D133).
    pub fn used_once(s: &State) -> bool {
        s.history.used.values().all(|n| *n <= 1)
    }

    /// Nobody comes in through one whose maker can't manage at that step
    /// (D133).
    pub fn worth_no_more_than_its_maker(s: &State) -> bool {
        !s.history.joined_on_no_right
    }

    /// Nobody comes in while they are blocked (D138).
    pub fn a_block_keeps_out(s: &State) -> bool {
        !s.history.joined_blocked
    }

    /// Nobody who was removed comes back by an offer made before that
    /// (D133).
    pub fn a_removal_stands(s: &State) -> bool {
        !s.history.came_back
    }

    /// Accepting never changes a member (D133).
    pub fn a_member_is_never_changed(s: &State) -> bool {
        !s.history.member_changed
    }

    /// A yes is held only while something could let its giver in (D138).
    pub fn a_yes_needs_a_way_in(s: &State) -> bool {
        s.store.shown.iter().all(|who| s.store.way_in(*who))
    }

    /// Reachable: someone comes in through an invitation or an offer.
    pub fn someone_joins(s: &State) -> bool {
        !s.history.used.is_empty()
    }

    /// Reachable: whoever made the workspace is no member of it, and it
    /// still has a manager.
    pub fn the_maker_leaves(s: &State) -> bool {
        s.store.live && !s.store.members.contains_key(&Person(0))
    }

    /// Reachable: an accept is refused for its maker.
    pub fn a_maker_is_refused(s: &State) -> bool {
        s.history.saw_maker_refused
    }

    /// Reachable: the last manager is kept.
    pub fn the_last_manager_is_kept(s: &State) -> bool {
        s.history.saw_last_manager
    }

    /// Reachable: someone is too late for an invitation or an offer.
    pub fn someone_is_too_late(s: &State) -> bool {
        s.history.saw_gone
    }
}
