//! A workspace store written from the `WorkspaceStore` trait's doc alone,
//! with one rule broken at a time (`Fault`): the recorded mutants (ADR-0003,
//! tier 1) of the store's contract suite
//! (`tests/workspace_store_contract.rs`) and, for those it lists, of its
//! model oracle (`tests/workspace_store_model.rs`).
//!
//! Every write is a function on the whole `World`. A fault that splits a
//! call in two runs it on a copy, lets another call in, and then forces the
//! decision it made on the store as it is by then.
#![allow(dead_code)] // each test binary uses a different part of this

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, SystemTime};

use janiform::*;

/// The one rule the reference store breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// None: every rule kept.
    None,
    /// A person can make a workspace with someone else as its manager.
    MadeForAnyone,
    /// A delete frees the name.
    NameFreedByDelete,
    /// Whether a name is free is read in one step, and it is taken in
    /// another.
    NameTakenInTwoSteps,
    /// A delete leaves the invitations and offers, which still work.
    DeleteKeepsInvitations,
    /// Two people with one subject are one person.
    IssuerIgnored,
    /// They are one person when a maker is checked.
    MakerIssuerIgnored,
    /// They are one person to a block.
    BlockIssuerIgnored,
    /// They are one person when a yes is read.
    YesIssuerIgnored,
    /// They are one person when generations and floors are read.
    FreshnessIssuerIgnored,
    /// The last manager can be removed.
    LastManagerRemoved,
    /// The last manager can step down.
    LastManagerDemoted,
    /// The last manager can be blocked.
    LastManagerBlocked,
    /// An agent with `Manage` counts as a manager for the last one's sake.
    AgentsCount,
    /// A blocked manager counts as one.
    BlockedCount,
    /// A manager of any workspace counts as one.
    ManagersElsewhereCount,
    /// The last manager is looked for in one step, and removed, demoted or
    /// blocked in another.
    ManagerLostInTwoSteps,
    /// Someone removed is removed from every workspace.
    RemovedEverywhere,
    /// A rule removed is removed from every workspace.
    RuleRemovedEverywhere,
    /// A block lifted is lifted in every workspace.
    UnblockedEverywhere,
    /// A rule set again is a second rule.
    RulesPileUp,
    /// A rule can give `Manage`.
    RuleGivesManage,
    /// Someone blocked is answered as someone who is no member, with the
    /// rules.
    BlockSparesRules,
    /// A block removes the membership.
    BlockEndsMembership,
    /// Removing a blocked member lifts the block.
    RemovalLiftsBlock,
    /// A blocked member keeps their yes, and can say it again.
    BlockedKeepsYes,
    /// Being added by the host is a yes in searches.
    HostSaysYes,
    /// A yes stays when nothing could let its giver in.
    YesOutlivesAccess,
    /// Whether anything could let someone in is checked in a step before the
    /// one that holds their yes.
    WayInCheckedApart,
    /// A yes to one workspace shows in every one.
    YesShowsEverywhere,
    /// Hiding one workspace hides every one.
    HiddenEverywhere,
    /// A used invitation still waits.
    InvitationNotSpent,
    /// An invitation or an offer is checked in one step, and spent in
    /// another.
    SpentInTwoSteps,
    /// Whether its maker can manage is checked only when an invitation or
    /// an offer is made.
    MakerCheckedOnlyWhenMade,
    /// Whether the maker can manage is checked in a step before the one
    /// that adds the member.
    MakerCheckedApart,
    /// Whether someone who accepts is a member already is checked in a step
    /// before the one that adds them.
    MemberCheckedApart,
    /// The same, when the host adds them.
    AddedMemberCheckedApart,
    /// Anyone can make an invitation or an offer.
    AnyoneInvites,
    /// Someone who manages any workspace can make one for every other.
    ManagersElsewhereInvite,
    /// Accepting gives a member the new roles.
    MemberOverwritten,
    /// Someone blocked can accept.
    BlockedJoins,
    /// Anyone can accept or decline an offer.
    OfferIsForAnyone,
    /// A second offer to one person waits beside the first.
    OffersPileUp,
    /// A new offer is said to replace one that ran out.
    DeadOfferReplaced,
    /// An offer refused as too long ends the one that waits.
    RefusedOfferReplaces,
    /// An offer that a member accepts is spent.
    MemberSpendsOffer,
    /// An offer to someone who is removed still waits.
    OfferOutlivesRemoval,
    /// The offer to someone removed is ended in a step after the removal.
    OfferEndedApart,
    /// A removal ends the offer to anyone with that subject.
    OfferEndedBySubject,
    /// A removal ends their offers from every workspace.
    OffersEndedEverywhere,
    /// A removal ends the offers to everyone at that issuer.
    OffersEndedForEveryone,
    /// An invitation or an offer has no end.
    NeverRunsOut,
    /// One can be made for any time.
    AnyLifetime,
    /// Everyone's generation reaches only people it holds something about.
    EveryoneIsThoseSeen,
    /// A floor is set, and not only raised.
    FloorFalls,
    /// When one of several floors is higher already, none is raised.
    FloorsRaisedAllOrNone,
    /// Raising a floor moves the person's generation too.
    FloorMovesGeneration,
    /// Only the last event is kept.
    OnlyLastEvent,
    /// An event is known by its id alone.
    EventIdAlone,
    /// A receipt is held for the event alone, and counts for every target.
    ReceiptForAnyTarget,
    /// Two people with one subject are one person when a receipt is looked
    /// for.
    ReceiptIssuerIgnored,
    /// Everyone's receipt counts as each person's.
    EveryonesReceiptIsAPersons,
    /// A person's receipt counts as everyone's.
    APersonsReceiptIsEveryones,
    /// A receipt for everyone is held as one for the person whose issuer and
    /// subject are both empty.
    EveryoneIsTheNamelessPerson,
    /// An event's receipt has no end.
    ReceiptNeverRunsOut,
    /// A repeat holds the event's receipt for the repeat's own lifetime.
    RepeatRenewsReceipt,
    /// The receipt is written before the change, in a step of its own.
    ReceiptBeforeChange,
    /// The receipt is written after the change, in a step of its own.
    ReceiptAfterChange,
    /// Whether the receipt is held is checked in a step before the one that
    /// writes it with the change.
    ReceiptCheckedApart,
    /// Two events that move one person's generation at once each add one to
    /// what it was before both.
    GenerationReadApart,
    /// The same, for everyone's generation.
    EveryonesGenerationReadApart,
    /// Floors are read in a step before the one that writes them.
    FloorsReadApart,
    /// Raising a floor writes back the generation read in a step before.
    FloorWritesGenerationBack,
    /// An event's receipt is written with the receipts read in a step before,
    /// in place of those held by then.
    ReceiptsWrittenBack,
    /// The offer that waits for someone is looked for in a step before the
    /// one that makes a new offer to them.
    WaitingOfferReadApart,
    /// An event's receipt is held for the last person it was about.
    ReceiptForLastPerson,
    /// Someone who makes a workspace for another is told that its id is taken.
    CreateLooksAtIdFirst,
    /// A workspace whose name and id are both taken is refused for its name.
    CreateLooksAtNameFirst,
    /// The host is told that a blocked member is a member.
    AddLooksAtMemberFirst,
    /// A blocked member who accepts is told that they are a member.
    AcceptLooksAtMemberFirst,
    /// Someone blocked who accepts is told so, though the maker can't manage.
    AcceptLooksAtBlockFirst,
    /// A stranger's invitation to a workspace that isn't there is refused for
    /// its maker.
    InviteLooksAtMakerFirst,
    /// Someone who can't manage is told that their invitation is too long.
    InviteLooksAtLifetimeFirst,
    /// An invitation that is too long, under an id that is held, is refused
    /// for the id.
    InviteLooksAtIdFirst,
    /// `InviteLooksAtMakerFirst`, for an offer.
    OfferLooksAtMakerFirst,
    /// `InviteLooksAtLifetimeFirst`, for an offer.
    OfferLooksAtLifetimeFirst,
    /// `InviteLooksAtIdFirst`, for an offer.
    OfferLooksAtIdFirst,
    /// An offer to someone blocked, under an id that is held, is refused for
    /// the block.
    OfferLooksAtBlockFirst,
    /// An offer to a blocked member is refused for the membership.
    OfferLooksAtMemberFirst,
    /// A call that finds nothing to change leaves a history row.
    UnchangedRecorded,
    /// The history row is written after the change, in a step of its own.
    HistoryInItsOwnStep,
}

#[derive(Clone)]
struct Space {
    workspace: Workspace,
    live: bool,
    members: Vec<WorkspaceMember>,
    rules: Vec<WorkspaceRule>,
    blocks: Vec<WorkspaceBlock>,
    yes: Vec<WorkspacePerson>,
    rows: Vec<WorkspaceHistoryRow>,
}

/// Whose generation an event moves: one person's, or everyone's.
type Target = Option<WorkspacePerson>;

#[derive(Clone)]
struct World {
    fault: Fault,
    now: SystemTime,
    /// Whether the call's checks were made in an earlier step.
    decided: bool,
    names: HashSet<WorkspaceName>,
    spaces: HashMap<WorkspaceId, Space>,
    invitations: Vec<(InvitationDigest, WorkspaceInvitation)>,
    offers: Vec<WorkspaceOffer>,
    freshness: HashMap<WorkspacePerson, AttributeFreshness>,
    everyone: u64,
    receipts: Vec<(AttributeEvent, Target, SystemTime)>,
    /// Rows not written yet, for `HistoryInItsOwnStep`.
    late: Vec<(WorkspaceId, WorkspaceActor, WorkspaceChange)>,
}

impl World {
    /// Whether a check refuses: `wrong`, unless it was made already.
    fn refuse(&self, wrong: bool) -> bool {
        wrong && !self.decided
    }

    fn same(&self, a: &WorkspacePerson, b: &WorkspacePerson) -> bool {
        self.same_to(Fault::IssuerIgnored, a, b)
    }

    /// Whether `a` and `b` are one person, where `ignored` is the fault that
    /// leaves out the issuer.
    fn same_to(&self, ignored: Fault, a: &WorkspacePerson, b: &WorkspacePerson) -> bool {
        let ignores = self.fault == ignored || self.fault == Fault::IssuerIgnored;
        a.subject == b.subject && (a.issuer == b.issuer || ignores)
    }

    /// The workspaces a call about `at` reads or changes: only that one, or
    /// every live one if `everywhere` is the fault.
    fn reach(&self, at: &WorkspaceId, everywhere: Fault) -> Vec<WorkspaceId> {
        if self.fault == everywhere {
            let live = self.spaces.iter().filter(|(_, s)| s.live);
            live.map(|(at, _)| at.clone()).collect()
        } else {
            vec![at.clone()]
        }
    }

    fn space(&self, at: &WorkspaceId) -> Option<&Space> {
        self.spaces.get(at).filter(|s| s.live)
    }

    /// The live workspace `at`, which the caller has found.
    fn found(&mut self, at: &WorkspaceId) -> &mut Space {
        self.spaces.get_mut(at).expect("the caller found it")
    }

    fn member(&self, at: &WorkspaceId, who: &WorkspacePerson) -> Option<&WorkspaceMember> {
        let members = &self.spaces.get(at)?.members;
        members.iter().find(|m| self.same(&m.who, who))
    }

    fn blocked(&self, at: &WorkspaceId, who: &WorkspacePerson) -> bool {
        let blocks = self.spaces.get(at).map(|s| &s.blocks);
        blocks.is_some_and(|all| {
            all.iter()
                .any(|b| self.same_to(Fault::BlockIssuerIgnored, &b.who, who))
        })
    }

    fn manages(&self, at: &WorkspaceId, who: &WorkspacePerson) -> bool {
        !self.blocked(at, who)
            && self
                .member(at, who)
                .is_some_and(|m| m.grant.manage && m.kind == MemberKind::Person)
    }

    /// Whether `who` manages and no one else counts as managing.
    fn last(&self, at: &WorkspaceId, who: &WorkspacePerson) -> bool {
        let another = |at: &WorkspaceId| {
            self.spaces[at].members.iter().any(|m| {
                !self.same(&m.who, who)
                    && m.grant.manage
                    && (m.kind == MemberKind::Person || self.fault == Fault::AgentsCount)
                    && (!self.blocked(at, &m.who) || self.fault == Fault::BlockedCount)
            })
        };
        let counted = self.reach(at, Fault::ManagersElsewhereCount);
        self.manages(at, who) && !counted.iter().any(another)
    }

    fn maker_ok(&self, at: &WorkspaceId, maker: &WorkspaceActor) -> bool {
        match maker {
            WorkspaceActor::Host(_) => true,
            WorkspaceActor::Person(who) if self.fault == Fault::MakerIssuerIgnored => {
                let mut members = self.spaces[at].members.iter().map(|m| &m.who);
                members.any(|m| m.subject == who.subject && self.manages(at, m))
            }
            WorkspaceActor::Person(who) => {
                let counted = self.reach(at, Fault::ManagersElsewhereInvite);
                counted.iter().any(|at| self.manages(at, who))
            }
        }
    }

    /// What `made_by` is refused for before an invitation or an offer is
    /// looked at any closer: the workspace, and the maker.
    fn cannot_make(&self, at: &WorkspaceId, made_by: &WorkspaceActor) -> [bool; 2] {
        let there = self.space(at).is_some();
        let may = match made_by {
            WorkspaceActor::Person(_) if !there => false,
            _ => self.maker_ok(at, made_by) || self.fault == Fault::AnyoneInvites,
        };
        [!there, !may]
    }

    fn waits(&self, until: SystemTime) -> bool {
        self.now < until || self.fault == Fault::NeverRunsOut
    }

    fn record(&mut self, at: &WorkspaceId, by: WorkspaceActor, change: WorkspaceChange) {
        if self.fault == Fault::HistoryInItsOwnStep {
            self.late.push((at.clone(), by, change));
            return;
        }
        let now = self.now;
        let rows = &mut self.found(at).rows;
        rows.push(WorkspaceHistoryRow {
            seq: rows.len() as u64 + 1,
            at: now,
            by,
            change,
        });
    }

    fn write_late(&mut self) {
        self.fault = Fault::None;
        for (at, by, change) in std::mem::take(&mut self.late) {
            self.record(&at, by, change);
        }
        self.fault = Fault::HistoryInItsOwnStep;
    }

    fn end_yeses(&mut self, at: &WorkspaceId) {
        if self.fault == Fault::YesOutlivesAccess {
            return;
        }
        let kept = self.spaces[at]
            .yes
            .iter()
            .filter(|who| self.way_in(at, who))
            .cloned()
            .collect();
        self.found(at).yes = kept;
    }

    fn way_in(&self, at: &WorkspaceId, who: &WorkspacePerson) -> bool {
        let ruled = !self.spaces[at].rules.is_empty();
        let member = self.member(at, who).is_some();
        let open = !self.blocked(at, who) || (member && self.fault == Fault::BlockedKeepsYes);
        open && (ruled || member)
    }

    fn create(&mut self, new: &NewWorkspace, by: &Actor) -> WorkspaceCreate {
        let by = WorkspaceActor::from(by);
        let own = by == WorkspaceActor::Person(new.manager.clone());
        let host = matches!(by, WorkspaceActor::Host(_));
        let taken = self.spaces.contains_key(&new.workspace.id);
        if taken && self.fault == Fault::CreateLooksAtIdFirst {
            return WorkspaceCreate::IdTaken;
        }
        if !own && !host && self.fault != Fault::MadeForAnyone {
            return WorkspaceCreate::NotTheActor;
        }
        let named = self.names.contains(&new.workspace.name);
        if named && self.fault == Fault::CreateLooksAtNameFirst {
            return WorkspaceCreate::NameTaken;
        }
        if self.refuse(taken) {
            return WorkspaceCreate::IdTaken;
        }
        if self.refuse(named) {
            return WorkspaceCreate::NameTaken;
        }
        let manager = WorkspaceMember {
            who: new.manager.clone(),
            kind: MemberKind::Person,
            grant: WorkspaceGrant {
                roles: new.roles.clone(),
                manage: true,
            },
            label: new.label.clone(),
        };
        self.names.insert(new.workspace.name.clone());
        self.spaces.insert(
            new.workspace.id.clone(),
            Space {
                workspace: new.workspace.clone(),
                live: true,
                members: vec![manager.clone()],
                rules: vec![],
                blocks: vec![],
                yes: if own {
                    vec![new.manager.clone()]
                } else {
                    vec![]
                },
                rows: vec![],
            },
        );
        self.record(&new.workspace.id, by, WorkspaceChange::Made(manager));
        WorkspaceCreate::Created
    }

    fn delete(&mut self, at: &WorkspaceId, by: &Actor) -> WorkspaceDelete {
        let Some(space) = self.space(at) else {
            return WorkspaceDelete::NoWorkspace;
        };
        let name = space.workspace.name.clone();
        self.found(at).live = false;
        if self.fault == Fault::NameFreedByDelete {
            self.names.remove(&name);
        }
        if self.fault != Fault::DeleteKeepsInvitations {
            self.invitations.retain(|(_, i)| i.workspace != *at);
            self.offers.retain(|o| o.workspace != *at);
        }
        self.record(at, by.into(), WorkspaceChange::Deleted);
        WorkspaceDelete::Deleted
    }

    fn add(&mut self, at: &WorkspaceId, new: &WorkspaceMember, host: &str) -> MemberAdd {
        if self.space(at).is_none() {
            return MemberAdd::NoWorkspace;
        }
        let already = self.member(at, &new.who).is_some();
        if already && self.fault == Fault::AddLooksAtMemberFirst {
            return MemberAdd::AlreadyMember;
        }
        if self.blocked(at, &new.who) {
            return MemberAdd::Blocked;
        }
        if already && self.fault != Fault::AddedMemberCheckedApart {
            return MemberAdd::AlreadyMember;
        }
        let says_yes = self.fault == Fault::HostSaysYes;
        let space = self.found(at);
        space.members.push(new.clone());
        if says_yes {
            space.yes.push(new.who.clone());
        }
        let change = WorkspaceChange::Joined {
            member: new.clone(),
            through: JoinedThrough::Host,
        };
        self.record(at, WorkspaceActor::Host(host.into()), change);
        MemberAdd::Added
    }

    fn set_grant(
        &mut self,
        at: &WorkspaceId,
        who: &WorkspacePerson,
        to: &WorkspaceGrant,
        by: &Actor,
    ) -> GrantSet {
        if self.space(at).is_none() {
            return GrantSet::NoWorkspace;
        }
        let Some(from) = self.member(at, who).map(|m| m.grant.clone()) else {
            return GrantSet::NotAMember;
        };
        let change = WorkspaceChange::GrantSet {
            who: who.clone(),
            from: from.clone(),
            to: to.clone(),
        };
        if from == *to {
            if self.fault == Fault::UnchangedRecorded {
                self.record(at, by.into(), change);
            }
            return GrantSet::Unchanged;
        }
        let last = !to.manage && self.last(at, who);
        if self.refuse(last && self.fault != Fault::LastManagerDemoted) {
            return GrantSet::LastManager;
        }
        let i = self.spaces[at]
            .members
            .iter()
            .position(|m| self.same(&m.who, who))
            .expect("the member found above");
        self.found(at).members[i].grant = to.clone();
        self.record(at, by.into(), change);
        GrantSet::Changed
    }

    fn drop_member(&mut self, at: &WorkspaceId, who: &WorkspacePerson) {
        let left = self.spaces[at]
            .members
            .iter()
            .filter(|m| !self.same(&m.who, who))
            .cloned()
            .collect();
        self.found(at).members = left;
    }

    fn remove(&mut self, at: &WorkspaceId, who: &WorkspacePerson, by: &Actor) -> MemberRemove {
        if self.space(at).is_none() {
            return MemberRemove::NoWorkspace;
        }
        if self.member(at, who).is_none() {
            return MemberRemove::NotAMember;
        }
        if self.refuse(self.last(at, who) && self.fault != Fault::LastManagerRemoved) {
            return MemberRemove::LastManager;
        }
        for at in self.reach(at, Fault::RemovedEverywhere) {
            self.drop_member(&at, who);
        }
        if self.fault == Fault::RemovalLiftsBlock {
            self.drop_block(at, who);
        }
        self.end_yeses(at);
        self.record(at, by.into(), WorkspaceChange::Removed(who.clone()));
        if !matches!(
            self.fault,
            Fault::OfferOutlivesRemoval | Fault::OfferEndedApart
        ) {
            self.drop_offer_to(at, who);
        }
        MemberRemove::Removed
    }

    fn drop_offer_to(&mut self, at: &WorkspaceId, who: &WorkspacePerson) {
        let fault = self.fault;
        self.offers.retain(|o| {
            let here = o.workspace == *at || fault == Fault::OffersEndedEverywhere;
            let subject = o.to.subject == who.subject || fault == Fault::OffersEndedForEveryone;
            let issuer = o.to.issuer == who.issuer
                || matches!(fault, Fault::IssuerIgnored | Fault::OfferEndedBySubject);
            !(here && subject && issuer)
        });
    }

    fn set_rule(&mut self, at: &WorkspaceId, rule: &WorkspaceRule, by: &Actor) -> RuleSet {
        let Some(space) = self.space(at) else {
            return RuleSet::NoWorkspace;
        };
        if rule.grant.manage && self.fault != Fault::RuleGivesManage {
            return RuleSet::GivesManage;
        }
        let change = WorkspaceChange::RuleSet(rule.clone());
        if space.rules.contains(rule) {
            if self.fault == Fault::UnchangedRecorded {
                self.record(at, by.into(), change);
            }
            return RuleSet::Unchanged;
        }
        let piles = self.fault == Fault::RulesPileUp;
        let rules = &mut self.found(at).rules;
        rules.retain(|r| piles || r.attribute != rule.attribute || r.value != rule.value);
        rules.push(rule.clone());
        self.record(at, by.into(), change);
        RuleSet::Set
    }

    fn remove_rule(
        &mut self,
        at: &WorkspaceId,
        attribute: &AttributeName,
        value: &AttributeValue,
        by: &Actor,
    ) -> RuleRemove {
        let Some(space) = self.space(at) else {
            return RuleRemove::NoWorkspace;
        };
        let named = |r: &WorkspaceRule| r.attribute == *attribute && r.value == *value;
        let Some(rule) = space.rules.iter().find(|r| named(r)).cloned() else {
            return RuleRemove::NoRule;
        };
        for at in self.reach(at, Fault::RuleRemovedEverywhere) {
            self.found(&at).rules.retain(|r| !named(r));
        }
        self.end_yeses(at);
        self.record(at, by.into(), WorkspaceChange::RuleRemoved(rule));
        RuleRemove::Removed
    }

    fn block(&mut self, at: &WorkspaceId, block: &WorkspaceBlock, by: &Actor) -> MemberBlock {
        if self.space(at).is_none() {
            return MemberBlock::NoWorkspace;
        }
        if self.blocked(at, &block.who) {
            return MemberBlock::AlreadyBlocked;
        }
        if self.refuse(self.last(at, &block.who) && self.fault != Fault::LastManagerBlocked) {
            return MemberBlock::LastManager;
        }
        self.found(at).blocks.push(block.clone());
        if self.fault == Fault::BlockEndsMembership {
            self.drop_member(at, &block.who);
        }
        self.end_yeses(at);
        self.record(at, by.into(), WorkspaceChange::Blocked(block.clone()));
        MemberBlock::Blocked
    }

    fn drop_block(&mut self, at: &WorkspaceId, who: &WorkspacePerson) {
        let left = self.spaces[at]
            .blocks
            .iter()
            .filter(|b| !self.same(&b.who, who))
            .cloned()
            .collect();
        self.found(at).blocks = left;
    }

    fn unblock(&mut self, at: &WorkspaceId, who: &WorkspacePerson, by: &Actor) -> MemberUnblock {
        if self.space(at).is_none() {
            return MemberUnblock::NoWorkspace;
        }
        if !self.blocked(at, who) {
            return MemberUnblock::NotBlocked;
        }
        for at in self.reach(at, Fault::UnblockedEverywhere) {
            self.drop_block(&at, who);
        }
        self.record(at, by.into(), WorkspaceChange::Unblocked(who.clone()));
        MemberUnblock::Unblocked
    }

    fn invite(&mut self, new: &NewInvitation, by: &Actor) -> InvitationPut {
        let made_by = WorkspaceActor::from(by);
        let taken = |(digest, i): &(InvitationDigest, WorkspaceInvitation)| {
            self.waits(i.expires_at) && (*digest == new.digest || i.id == new.id)
        };
        let [nowhere, unfit] = self.cannot_make(&new.workspace, &made_by);
        let too_long = new.lifetime > INVITATION_LIFETIME && self.fault != Fault::AnyLifetime;
        let refusals = [
            (nowhere, InvitationPut::NoWorkspace),
            (unfit, InvitationPut::MakerCannotManage),
            (too_long, InvitationPut::TooLong),
            (self.invitations.iter().any(taken), InvitationPut::Exists),
        ];
        let early = match self.fault {
            Fault::InviteLooksAtMakerFirst => 1,
            Fault::InviteLooksAtLifetimeFirst => 2,
            Fault::InviteLooksAtIdFirst => 3,
            _ => 0,
        };
        if let Some(refused) = first_refusal(refusals, early) {
            return refused;
        }
        let invitation = WorkspaceInvitation {
            id: new.id.clone(),
            workspace: new.workspace.clone(),
            grant: new.grant.clone(),
            label: new.label.clone(),
            made_by: made_by.clone(),
            made_at: self.now,
            expires_at: self.now + new.lifetime,
        };
        self.invitations.push((new.digest, invitation));
        let change = WorkspaceChange::Invited {
            id: new.id.clone(),
            grant: new.grant.clone(),
            label: new.label.clone(),
        };
        self.record(&new.workspace, made_by, change);
        InvitationPut::Invited
    }

    /// The live invitation under `digest`.
    fn invitation(&self, digest: &InvitationDigest) -> Option<WorkspaceInvitation> {
        self.invitations
            .iter()
            .find(|(d, i)| d == digest && self.waits(i.expires_at))
            .map(|(_, i)| i.clone())
    }

    /// The live offer `id`.
    fn offer(&self, id: &OfferId) -> Option<WorkspaceOffer> {
        self.offers
            .iter()
            .find(|o| o.id == *id && self.waits(o.expires_at))
            .cloned()
    }

    fn join(
        &mut self,
        at: &WorkspaceId,
        maker: &WorkspaceActor,
        new: WorkspaceMember,
        through: JoinedThrough,
    ) -> WorkspaceJoin {
        let live = self.space(at).is_some() || self.fault == Fault::DeleteKeepsInvitations;
        if !live {
            return WorkspaceJoin::Gone;
        }
        let unchecked = matches!(
            self.fault,
            Fault::MakerCheckedOnlyWhenMade | Fault::MakerCheckedApart
        );
        let blocked = self.blocked(at, &new.who);
        if blocked && self.fault == Fault::AcceptLooksAtBlockFirst {
            return WorkspaceJoin::Blocked;
        }
        if self.refuse(!self.maker_ok(at, maker) && !unchecked) {
            return WorkspaceJoin::MakerCannotManage;
        }
        if self.member(at, &new.who).is_some() && self.fault == Fault::AcceptLooksAtMemberFirst {
            return WorkspaceJoin::AlreadyMember;
        }
        if self.refuse(blocked && self.fault != Fault::BlockedJoins) {
            return WorkspaceJoin::Blocked;
        }
        if self.fault == Fault::MemberOverwritten {
            self.drop_member(at, &new.who);
        }
        let already = self.member(at, &new.who).is_some();
        if self.refuse(already && self.fault != Fault::MemberCheckedApart) {
            return WorkspaceJoin::AlreadyMember;
        }
        let who = new.who.clone();
        let space = self.found(at);
        space.members.push(new.clone());
        space.yes.push(who.clone());
        let workspace = space.workspace.clone();
        let change = WorkspaceChange::Joined {
            member: new,
            through,
        };
        self.record(at, WorkspaceActor::Person(who), change);
        WorkspaceJoin::Joined(workspace)
    }

    fn accept_invitation(
        &mut self,
        held: &WorkspaceInvitation,
        who: &WorkspacePerson,
    ) -> WorkspaceJoin {
        let new = WorkspaceMember {
            who: who.clone(),
            kind: MemberKind::Person,
            grant: held.grant.clone(),
            label: held.label.clone(),
        };
        let through = JoinedThrough::Invitation(held.id.clone());
        let answer = self.join(&held.workspace, &held.made_by, new, through);
        let spent = matches!(answer, WorkspaceJoin::Joined(_));
        if spent && self.fault != Fault::InvitationNotSpent {
            self.invitations.retain(|(_, i)| i.id != held.id);
        }
        answer
    }

    fn accept_offer(
        &mut self,
        held: &WorkspaceOffer,
        who: &WorkspacePerson,
        kind: MemberKind,
    ) -> WorkspaceJoin {
        let new = WorkspaceMember {
            who: who.clone(),
            kind,
            grant: held.grant.clone(),
            label: held.label.clone(),
        };
        let through = JoinedThrough::Offer(held.id.clone());
        let answer = self.join(&held.workspace, &held.made_by, new, through);
        let already = answer == WorkspaceJoin::AlreadyMember;
        if matches!(answer, WorkspaceJoin::Joined(_))
            || (already && self.fault == Fault::MemberSpendsOffer)
        {
            self.offers.retain(|o| o.id != held.id);
        }
        answer
    }

    fn withdraw_invitation(&mut self, at: &WorkspaceId, id: &InvitationId, by: &Actor) -> Withdraw {
        let held = self
            .invitations
            .iter()
            .any(|(_, i)| i.id == *id && i.workspace == *at && self.waits(i.expires_at));
        if !held {
            return Withdraw::Gone;
        }
        self.invitations.retain(|(_, i)| i.id != *id);
        let change = WorkspaceChange::InvitationWithdrawn(id.clone());
        self.record(at, by.into(), change);
        Withdraw::Withdrawn
    }

    /// The offer that a new one to `to` replaces.
    fn waiting_offer(&self, at: &WorkspaceId, to: &WorkspacePerson) -> Option<OfferId> {
        let waiting = self.offers.iter().find(|o| {
            let waits = self.waits(o.expires_at) || self.fault == Fault::DeadOfferReplaced;
            o.workspace == *at && self.same(&o.to, to) && waits
        });
        waiting
            .filter(|_| self.fault != Fault::OffersPileUp)
            .map(|o| o.id.clone())
    }

    /// Makes an offer. `read` is the one it replaces, where that was read in
    /// an earlier step.
    fn make_offer(
        &mut self,
        new: &NewOffer,
        by: &Actor,
        read: Option<Option<OfferId>>,
    ) -> OfferPut {
        let made_by = WorkspaceActor::from(by);
        let at = &new.workspace;
        let [nowhere, unfit] = self.cannot_make(at, &made_by);
        let too_long = new.lifetime > INVITATION_LIFETIME && self.fault != Fault::AnyLifetime;
        let refusals = [
            (nowhere, OfferPut::NoWorkspace),
            (unfit, OfferPut::MakerCannotManage),
            (too_long, OfferPut::TooLong),
            (self.offer(&new.id).is_some(), OfferPut::Exists),
            (self.blocked(at, &new.to), OfferPut::Blocked),
            (self.member(at, &new.to).is_some(), OfferPut::AlreadyMember),
        ];
        let early = match self.fault {
            Fault::OfferLooksAtMakerFirst => 1,
            Fault::OfferLooksAtLifetimeFirst => 2,
            Fault::OfferLooksAtIdFirst => 3,
            Fault::OfferLooksAtBlockFirst => 4,
            Fault::OfferLooksAtMemberFirst => 5,
            _ => 0,
        };
        if let Some(refused) = first_refusal(refusals, early) {
            if refused == OfferPut::TooLong && self.fault == Fault::RefusedOfferReplaces {
                self.drop_offer_to(at, &new.to);
            }
            return refused;
        }
        let replaced = read.unwrap_or_else(|| self.waiting_offer(at, &new.to));
        self.offers.retain(|o| Some(&o.id) != replaced.as_ref());
        self.offers.push(WorkspaceOffer {
            id: new.id.clone(),
            workspace: at.clone(),
            to: new.to.clone(),
            grant: new.grant.clone(),
            label: new.label.clone(),
            message: new.message.clone(),
            made_by: made_by.clone(),
            made_at: self.now,
            expires_at: self.now + new.lifetime,
        });
        let change = WorkspaceChange::Offered {
            id: new.id.clone(),
            to: new.to.clone(),
            grant: new.grant.clone(),
            label: new.label.clone(),
            replaced: replaced.clone(),
        };
        self.record(at, made_by, change);
        OfferPut::Offered { replaced }
    }

    /// The live offer `id`, if it is made to `who`.
    fn offer_to(&self, id: &OfferId, who: &WorkspacePerson) -> Option<WorkspaceOffer> {
        self.offer(id)
            .filter(|o| self.same(&o.to, who) || self.fault == Fault::OfferIsForAnyone)
    }

    fn end_offer(
        &mut self,
        held: Option<WorkspaceOffer>,
        by: WorkspaceActor,
        change: fn(OfferId) -> WorkspaceChange,
    ) -> Withdraw {
        let Some(held) = held else {
            return Withdraw::Gone;
        };
        self.offers.retain(|o| o.id != held.id);
        self.record(&held.workspace, by, change(held.id));
        Withdraw::Withdrawn
    }

    fn offers_to(&self, who: &WorkspacePerson) -> Vec<(Workspace, WorkspaceOffer)> {
        let open = |o: &&WorkspaceOffer| {
            let at = &o.workspace;
            self.same(&o.to, who)
                && self.waits(o.expires_at)
                && self.maker_ok(at, &o.made_by)
                && !self.blocked(at, who)
                && self.member(at, who).is_none()
        };
        let with = |o: &WorkspaceOffer| (self.spaces[&o.workspace].workspace.clone(), o.clone());
        self.offers.iter().filter(open).map(with).collect()
    }

    fn freshness(&self, who: &WorkspacePerson) -> AttributeFreshness {
        let held = self
            .freshness
            .iter()
            .find(|(held, _)| self.same_to(Fault::FreshnessIssuerIgnored, held, who))
            .map(|(_, freshness)| freshness.clone());
        if held.is_none() && self.fault == Fault::EveryoneIsThoseSeen {
            return AttributeFreshness::default();
        }
        AttributeFreshness {
            everyone: self.everyone,
            ..held.unwrap_or_default()
        }
    }

    fn standing(&self, name: &WorkspaceName, who: &WorkspacePerson) -> WorkspaceStanding {
        let named = |s: &&Space| s.live && s.workspace.name == *name;
        let Some(space) = self.spaces.values().find(named) else {
            return WorkspaceStanding::NoWorkspace;
        };
        let workspace = space.workspace.clone();
        let blocked = self.blocked(&workspace.id, who);
        if blocked && self.fault != Fault::BlockSparesRules {
            return WorkspaceStanding::Blocked(workspace);
        }
        let shown = self.reach(&workspace.id, Fault::YesShowsEverywhere);
        let mut yeses = shown.iter().flat_map(|at| &self.spaces[at].yes);
        WorkspaceStanding::Open {
            member: self
                .member(&workspace.id, who)
                .filter(|_| !blocked)
                .cloned(),
            rules: space.rules.clone(),
            in_searches: yeses.any(|w| self.same_to(Fault::YesIssuerIgnored, w, who)),
            workspace,
        }
    }

    fn roster(&self, at: &WorkspaceId) -> Option<WorkspaceRoster> {
        let space = self.space(at)?.clone();
        let invitations = self.invitations.iter().map(|(_, i)| i);
        Some(WorkspaceRoster {
            workspace: space.workspace,
            members: space.members,
            rules: space.rules,
            blocks: space.blocks,
            invitations: invitations
                .filter(|i| i.workspace == *at && self.waits(i.expires_at))
                .cloned()
                .collect(),
            offers: self
                .offers
                .iter()
                .filter(|o| o.workspace == *at && self.waits(o.expires_at))
                .cloned()
                .collect(),
        })
    }

    /// Whether `event`'s receipt for `target` is held.
    fn acted_on(&self, event: &AttributeEvent, target: &Target) -> bool {
        self.receipts.iter().any(|(held, held_for, until)| {
            let live = self.now < *until || self.fault == Fault::ReceiptNeverRunsOut;
            let source = held.source == event.source || self.fault == Fault::EventIdAlone;
            live && source && held.id == event.id && self.same_target(held_for, target)
        })
    }

    /// Whether a receipt for `held` counts as one for `target`.
    fn same_target(&self, held: &Target, target: &Target) -> bool {
        let nameless = |who: &WorkspacePerson| {
            self.fault == Fault::EveryoneIsTheNamelessPerson
                && who.issuer.as_str().is_empty()
                && who.subject.as_str().is_empty()
        };
        self.fault == Fault::ReceiptForAnyTarget
            || match (held, target) {
                (Some(held), Some(who)) => self.same_to(Fault::ReceiptIssuerIgnored, held, who),
                (None, None) => true,
                (None, Some(who)) => {
                    self.fault == Fault::EveryonesReceiptIsAPersons || nameless(who)
                }
                (Some(held), None) => {
                    self.fault == Fault::APersonsReceiptIsEveryones || nameless(held)
                }
            }
    }

    fn write_receipt(&mut self, receipt: Option<&EventReceipt>, target: &Target) {
        let Some(EventReceipt { event, lifetime }) = receipt else {
            return;
        };
        if self.fault == Fault::OnlyLastEvent {
            self.receipts.clear();
        }
        if self.fault == Fault::ReceiptForLastPerson && target.is_some() {
            self.receipts
                .retain(|(held, held_for, _)| held != event || held_for.is_none());
        }
        let until = self.now + *lifetime;
        self.receipts.push((event.clone(), target.clone(), until));
    }
}

/// The first of `refusals`, in their order, that holds. The one at `early`,
/// unless that is 0, is looked at before the one it comes after.
fn first_refusal<T, const N: usize>(mut refusals: [(bool, T); N], early: usize) -> Option<T> {
    refusals.swap(early.saturating_sub(1), early);
    let mut held = refusals.into_iter().filter(|(holds, _)| *holds);
    held.next().map(|(_, refusal)| refusal)
}

/// A workspace store written from the trait's doc alone, on `clock`, with
/// `fault` broken.
pub struct Reference {
    clock: Arc<dyn Clock>,
    world: Mutex<World>,
    fails: AtomicBool,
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

type Answer<'a, T> = BoxFut<'a, Result<T, WorkspaceStoreError>>;

impl Reference {
    pub fn new(fault: Fault, clock: Arc<dyn Clock>) -> Self {
        Self {
            world: Mutex::new(World {
                fault,
                now: clock.now(),
                decided: false,
                names: HashSet::new(),
                spaces: HashMap::new(),
                invitations: vec![],
                offers: vec![],
                freshness: HashMap::new(),
                everyone: 0,
                receipts: vec![],
                late: vec![],
            }),
            clock,
            fails: AtomicBool::new(false),
        }
    }

    /// Has the next call that acts on an event fail where it makes its
    /// change.
    pub fn fail_next_change(&self) {
        self.fails.store(true, Ordering::SeqCst);
    }

    /// Under `apart`, a fault that makes one check of `op` in a step of its
    /// own: that step. It answers what `op` would if that is `refusal`, which
    /// `op` itself no longer looks for, and else lets another call in.
    async fn checked_apart<T: PartialEq>(
        &self,
        apart: Fault,
        refusal: T,
        op: &(impl Fn(&mut World) -> T + Sync),
    ) -> Option<T> {
        let answer = {
            let mut copy = self.step().clone();
            if copy.fault != apart {
                return None;
            }
            copy.fault = Fault::None;
            op(&mut copy)
        };
        if answer == refusal {
            return Some(refusal);
        }
        yield_once().await;
        None
    }

    /// Under `apart`, a fault that reads what a call writes in a step of its
    /// own: that read, after which it lets another call in.
    async fn read_apart<T>(&self, apart: Fault, read: impl FnOnce(&World) -> T) -> Option<T> {
        let read = {
            let world = self.step();
            if world.fault != apart {
                return None;
            }
            read(&world)
        };
        yield_once().await;
        Some(read)
    }

    /// The world, its `now` read from the clock.
    fn step(&self) -> std::sync::MutexGuard<'_, World> {
        let mut world = self.world.lock().unwrap();
        world.now = self.clock.now();
        world
    }

    /// One write, in one step, or in two if `split` is the store's fault.
    fn write<'a, T: Send + 'a>(
        &'a self,
        split: Fault,
        done: impl Fn(&T) -> bool + Send + 'a,
        op: impl Fn(&mut World) -> T + Send + 'a,
    ) -> Answer<'a, T> {
        Box::pin(async move {
            let fault = self.step().fault;
            let answer = if fault == split && split != Fault::None {
                let answer = {
                    let mut copy = self.step().clone();
                    op(&mut copy)
                };
                yield_once().await;
                if done(&answer) {
                    let mut world = self.step();
                    world.decided = true;
                    op(&mut world);
                    world.decided = false;
                }
                answer
            } else {
                op(&mut self.step())
            };
            if fault == Fault::HistoryInItsOwnStep {
                yield_once().await;
                self.step().write_late();
            }
            Ok(answer)
        })
    }

    /// One write no fault splits.
    fn once<'a, T: Send + 'a>(&'a self, op: impl Fn(&mut World) -> T + Send + 'a) -> Answer<'a, T> {
        self.write(Fault::None, |_| true, op)
    }

    fn read<'a, T: Send + 'a>(&'a self, op: impl FnOnce(&World) -> T + Send + 'a) -> Answer<'a, T> {
        Box::pin(async move { Ok(op(&self.step())) })
    }

    /// Accepts what `find` finds, by `op`.
    fn accept<'a, H: Send + Sync + 'a>(
        &'a self,
        find: impl Fn(&World) -> Option<H> + Send + Sync + 'a,
        op: impl Fn(&mut World, &H) -> WorkspaceJoin + Send + Sync + 'a,
    ) -> Answer<'a, WorkspaceJoin> {
        Box::pin(async move {
            let whole = |world: &mut World| match find(world) {
                None => WorkspaceJoin::Gone,
                Some(held) => op(world, &held),
            };
            for (apart, refusal) in [
                (Fault::MakerCheckedApart, WorkspaceJoin::MakerCannotManage),
                (Fault::MemberCheckedApart, WorkspaceJoin::AlreadyMember),
            ] {
                if let Some(refused) = self.checked_apart(apart, refusal, &whole).await {
                    return Ok(refused);
                }
            }
            // What was found is kept between the two steps of a split.
            let found = Mutex::new(None);
            self.write(
                Fault::SpentInTwoSteps,
                |answer| matches!(answer, WorkspaceJoin::Joined(_)),
                |world| {
                    let mut found = found.lock().unwrap();
                    if found.is_none() {
                        *found = find(world);
                    }
                    match &*found {
                        None => WorkspaceJoin::Gone,
                        Some(held) => op(world, held),
                    }
                },
            )
            .await
        })
    }

    /// Makes `change` unless `receipt`'s event was acted on for `target`.
    fn on_event<'a>(
        &'a self,
        receipt: Option<EventReceipt>,
        target: Target,
        change: impl Fn(&mut World) + Send + 'a,
    ) -> Answer<'a, AttributesChange> {
        Box::pin(async move {
            let failure = || WorkspaceStoreError::Backend("the write failed".into());
            let receipts = |w: &World| w.receipts.clone();
            let read = self.read_apart(Fault::ReceiptsWrittenBack, receipts).await;
            let fault = {
                let mut world = self.step();
                let held = |r: &EventReceipt| world.acted_on(&r.event, &target);
                if receipt.as_ref().is_some_and(held) {
                    if world.fault == Fault::RepeatRenewsReceipt {
                        world.write_receipt(receipt.as_ref(), &target);
                    }
                    return Ok(AttributesChange::Repeat);
                }
                match world.fault {
                    Fault::ReceiptBeforeChange => world.write_receipt(receipt.as_ref(), &target),
                    Fault::ReceiptAfterChange => change(&mut world),
                    Fault::ReceiptCheckedApart => {}
                    _ => {
                        if self.fails.swap(false, Ordering::SeqCst) {
                            return Err(failure());
                        }
                        change(&mut world);
                        if let Some(read) = read {
                            world.receipts = read;
                        }
                        world.write_receipt(receipt.as_ref(), &target);
                        return Ok(AttributesChange::Applied);
                    }
                }
                world.fault
            };
            yield_once().await;
            if self.fails.swap(false, Ordering::SeqCst) {
                return Err(failure());
            }
            let mut world = self.step();
            if fault != Fault::ReceiptAfterChange {
                change(&mut world);
            }
            if fault != Fault::ReceiptBeforeChange {
                world.write_receipt(receipt.as_ref(), &target);
            }
            Ok(AttributesChange::Applied)
        })
    }
}

impl WorkspaceStore for Reference {
    fn create(&self, new: NewWorkspace, by: Actor) -> Answer<'_, WorkspaceCreate> {
        self.write(
            Fault::NameTakenInTwoSteps,
            |a| *a == WorkspaceCreate::Created,
            move |w| w.create(&new, &by),
        )
    }

    fn delete(&self, at: WorkspaceId, by: Actor) -> Answer<'_, WorkspaceDelete> {
        self.once(move |w| w.delete(&at, &by))
    }

    fn add_member(
        &self,
        at: WorkspaceId,
        member: WorkspaceMember,
        host: &'static str,
    ) -> Answer<'_, MemberAdd> {
        Box::pin(async move {
            let op = move |w: &mut World| w.add(&at, &member, host);
            let refusal = MemberAdd::AlreadyMember;
            let apart = self.checked_apart(Fault::AddedMemberCheckedApart, refusal, &op);
            match apart.await {
                Some(refused) => Ok(refused),
                None => self.once(op).await,
            }
        })
    }

    fn set_grant(
        &self,
        at: WorkspaceId,
        who: WorkspacePerson,
        grant: WorkspaceGrant,
        by: Actor,
    ) -> Answer<'_, GrantSet> {
        self.write(
            Fault::ManagerLostInTwoSteps,
            |a| *a == GrantSet::Changed,
            move |w| w.set_grant(&at, &who, &grant, &by),
        )
    }

    fn remove_member(
        &self,
        at: WorkspaceId,
        who: WorkspacePerson,
        by: Actor,
    ) -> Answer<'_, MemberRemove> {
        Box::pin(async move {
            let (space, person) = (at.clone(), who.clone());
            let answer = self
                .write(
                    Fault::ManagerLostInTwoSteps,
                    |a| *a == MemberRemove::Removed,
                    move |w| w.remove(&at, &who, &by),
                )
                .await?;
            if self.step().fault == Fault::OfferEndedApart && answer == MemberRemove::Removed {
                yield_once().await;
                self.step().drop_offer_to(&space, &person);
            }
            Ok(answer)
        })
    }

    fn set_rule(&self, at: WorkspaceId, rule: WorkspaceRule, by: Actor) -> Answer<'_, RuleSet> {
        self.once(move |w| w.set_rule(&at, &rule, &by))
    }

    fn remove_rule(
        &self,
        at: WorkspaceId,
        attribute: AttributeName,
        value: AttributeValue,
        by: Actor,
    ) -> Answer<'_, RuleRemove> {
        self.once(move |w| w.remove_rule(&at, &attribute, &value, &by))
    }

    fn block(&self, at: WorkspaceId, block: WorkspaceBlock, by: Actor) -> Answer<'_, MemberBlock> {
        self.write(
            Fault::ManagerLostInTwoSteps,
            |a| *a == MemberBlock::Blocked,
            move |w| w.block(&at, &block, &by),
        )
    }

    fn unblock(
        &self,
        at: WorkspaceId,
        who: WorkspacePerson,
        by: Actor,
    ) -> Answer<'_, MemberUnblock> {
        self.once(move |w| w.unblock(&at, &who, &by))
    }

    fn invite(&self, new: NewInvitation, by: Actor) -> Answer<'_, InvitationPut> {
        self.once(move |w| w.invite(&new, &by))
    }

    fn invitation(
        &self,
        digest: InvitationDigest,
    ) -> Answer<'_, Option<(Workspace, WorkspaceInvitation)>> {
        self.read(move |w| {
            let held = w.invitation(&digest)?;
            let space = w.space(&held.workspace)?;
            w.maker_ok(&held.workspace, &held.made_by)
                .then(|| (space.workspace.clone(), held))
        })
    }

    fn accept_invitation(
        &self,
        digest: InvitationDigest,
        who: WorkspacePerson,
    ) -> Answer<'_, WorkspaceJoin> {
        self.accept(
            move |w| w.invitation(&digest),
            move |w, held| w.accept_invitation(held, &who),
        )
    }

    fn withdraw_invitation(
        &self,
        at: WorkspaceId,
        id: InvitationId,
        by: Actor,
    ) -> Answer<'_, Withdraw> {
        self.once(move |w| w.withdraw_invitation(&at, &id, &by))
    }

    fn make_offer(&self, new: NewOffer, by: Actor) -> Answer<'_, OfferPut> {
        Box::pin(async move {
            let waiting = |w: &World| w.waiting_offer(&new.workspace, &new.to);
            let read = self.read_apart(Fault::WaitingOfferReadApart, waiting).await;
            self.once(move |w| w.make_offer(&new, &by, read.clone()))
                .await
        })
    }

    fn offers_to(&self, who: WorkspacePerson) -> Answer<'_, Vec<(Workspace, WorkspaceOffer)>> {
        self.read(move |w| w.offers_to(&who))
    }

    fn accept_offer(
        &self,
        id: OfferId,
        who: WorkspacePerson,
        kind: MemberKind,
    ) -> Answer<'_, WorkspaceJoin> {
        let to = who.clone();
        self.accept(
            move |w| w.offer_to(&id, &to),
            move |w, held| w.accept_offer(held, &who, kind),
        )
    }

    fn decline_offer(&self, id: OfferId, who: WorkspacePerson) -> Answer<'_, Withdraw> {
        self.once(move |w| {
            let held = w.offer_to(&id, &who);
            let by = WorkspaceActor::Person(who.clone());
            w.end_offer(held, by, WorkspaceChange::OfferDeclined)
        })
    }

    fn withdraw_offer(&self, at: WorkspaceId, id: OfferId, by: Actor) -> Answer<'_, Withdraw> {
        self.once(move |w| {
            let held = w.offer(&id).filter(|o| o.workspace == at);
            w.end_offer(held, (&by).into(), WorkspaceChange::OfferWithdrawn)
        })
    }

    fn show_in_searches(&self, at: WorkspaceId, who: WorkspacePerson) -> Answer<'_, SearchShow> {
        Box::pin(async move {
            let op = move |w: &mut World| {
                if w.space(&at).is_none() {
                    return SearchShow::NoWorkspace;
                }
                if !w.way_in(&at, &who) && w.fault != Fault::WayInCheckedApart {
                    return SearchShow::NoWayIn;
                }
                w.found(&at).yes.push(who.clone());
                SearchShow::Shown
            };
            let refusal = SearchShow::NoWayIn;
            let apart = self.checked_apart(Fault::WayInCheckedApart, refusal, &op);
            match apart.await {
                Some(refused) => Ok(refused),
                None => self.once(op).await,
            }
        })
    }

    fn hide_from_searches(&self, at: WorkspaceId, who: WorkspacePerson) -> Answer<'_, ()> {
        self.once(move |w| {
            if w.space(&at).is_some() {
                for at in w.reach(&at, Fault::HiddenEverywhere) {
                    w.found(&at).yes.retain(|y| *y != who);
                }
            }
        })
    }

    fn access(&self, name: WorkspaceName, who: WorkspacePerson) -> Answer<'_, WorkspaceAccess> {
        self.read(move |w| WorkspaceAccess {
            standing: w.standing(&name, &who),
            freshness: w.freshness(&who),
        })
    }

    fn roster(&self, at: WorkspaceId) -> Answer<'_, Option<WorkspaceRoster>> {
        self.read(move |w| w.roster(&at))
    }

    fn history(
        &self,
        at: WorkspaceId,
        before: Option<u64>,
        limit: usize,
    ) -> Answer<'_, Vec<WorkspaceHistoryRow>> {
        self.read(move |w| {
            let mut rows = w.spaces.get(&at).map_or(vec![], |s| s.rows.clone());
            rows.retain(|r| r.seq < before.unwrap_or(u64::MAX));
            rows.reverse();
            rows.truncate(limit);
            rows
        })
    }

    fn freshness(&self, who: WorkspacePerson) -> Answer<'_, AttributeFreshness> {
        self.read(move |w| w.freshness(&who))
    }

    fn move_generation(
        &self,
        who: WorkspacePerson,
        event: Option<EventReceipt>,
    ) -> Answer<'_, AttributesChange> {
        Box::pin(async move {
            let person = |w: &World| w.freshness(&who).person;
            let read = self.read_apart(Fault::GenerationReadApart, person).await;
            self.on_event(event, Some(who.clone()), move |w| {
                let person = &mut w.freshness.entry(who.clone()).or_default().person;
                *person = read.unwrap_or(*person) + 1;
            })
            .await
        })
    }

    fn move_everyones_generation(
        &self,
        event: Option<EventReceipt>,
    ) -> Answer<'_, AttributesChange> {
        Box::pin(async move {
            let apart = Fault::EveryonesGenerationReadApart;
            let read = self.read_apart(apart, |w| w.everyone).await;
            self.on_event(event, None, move |w| {
                w.everyone = read.unwrap_or(w.everyone) + 1;
            })
            .await
        })
    }

    fn raise_floors(
        &self,
        who: WorkspacePerson,
        names: BTreeSet<AttributeName>,
        revision: u64,
    ) -> Answer<'_, ()> {
        Box::pin(async move {
            let floors = |w: &World| w.freshness(&who).floors;
            let floors = self.read_apart(Fault::FloorsReadApart, floors).await;
            let person = |w: &World| w.freshness(&who).person;
            let apart = Fault::FloorWritesGenerationBack;
            let person = self.read_apart(apart, person).await;
            self.once(move |w| {
                let fault = w.fault;
                let held = w.freshness.entry(who.clone()).or_default();
                if let Some(read) = &floors {
                    held.floors = read.clone();
                }
                held.person = person.unwrap_or(held.person);
                let higher = |name| held.floors.get(name).is_some_and(|floor| *floor > revision);
                if fault == Fault::FloorsRaisedAllOrNone && names.iter().any(higher) {
                    return;
                }
                for name in &names {
                    let floor = held.floors.entry(name.clone()).or_insert(revision);
                    if revision > *floor || fault == Fault::FloorFalls {
                        *floor = revision;
                    }
                }
                if fault == Fault::FloorMovesGeneration {
                    held.person += 1;
                }
            })
            .await
        })
    }
}

/// Seven days, spelled out apart from the constants under test.
pub const WEEK: Duration = Duration::from_secs(604_800);
