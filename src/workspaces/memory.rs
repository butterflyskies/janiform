//! [`MemoryWorkspaceStore`]: workspaces in this process's memory.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use super::*;
use crate::clock::Clock;

/// An in-process workspace store, for one instance, tests and examples:
/// what it holds does not survive a restart and is not shared between
/// processes. Its clock is the host's [`Clock`] (ADR-0004). Everything is
/// behind one lock, taken once per call.
///
/// A call that moves a generation reads through every receipt held, so an
/// event about many people takes time that grows with their square: in a
/// release build, about a millisecond in all for 1,000 people, and seconds
/// for 50,000.
pub struct MemoryWorkspaceStore {
    clock: Arc<dyn Clock>,
    tables: Mutex<Tables>,
}

/// Lists how much is held, never a row.
impl std::fmt::Debug for MemoryWorkspaceStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let tables = self.tables();
        f.debug_struct("MemoryWorkspaceStore")
            .field("workspaces", &tables.workspaces.len())
            .field("invitations", &tables.invitations.len())
            .field("offers", &tables.offers.len())
            .finish_non_exhaustive()
    }
}

#[derive(Default)]
struct Tables {
    /// Every name ever given, and the workspace it was given to.
    names: HashMap<WorkspaceName, WorkspaceId>,
    workspaces: HashMap<WorkspaceId, Held>,
    invitations: HashMap<InvitationDigest, WorkspaceInvitation>,
    offers: HashMap<OfferId, WorkspaceOffer>,
    people: HashMap<WorkspacePerson, Attributes>,
    everyone: u64,
    /// The receipts, each with the instant it stops counting.
    receipts: HashMap<(AttributeEvent, Target), SystemTime>,
}

/// Whose generation an event moved.
#[derive(PartialEq, Eq, Hash)]
enum Target {
    Person(WorkspacePerson),
    Everyone,
}

/// What is held about one person's attributes: never a value.
#[derive(Default)]
struct Attributes {
    generation: u64,
    floors: BTreeMap<AttributeName, u64>,
}

/// A workspace that was made: its history, and the rest until it is
/// deleted.
struct Held {
    live: Option<Live>,
    history: History,
}

#[derive(Default)]
struct History(Vec<WorkspaceHistoryRow>);

impl History {
    fn record(&mut self, at: SystemTime, by: WorkspaceActor, change: WorkspaceChange) {
        self.0.push(WorkspaceHistoryRow {
            seq: self.0.len() as u64 + 1,
            at,
            by,
            change,
        });
    }
}

struct Live {
    workspace: Workspace,
    members: Vec<WorkspaceMember>,
    rules: Vec<WorkspaceRule>,
    blocks: Vec<WorkspaceBlock>,
    /// Who said yes to finding it in searches.
    shown: HashSet<WorkspacePerson>,
}

impl Live {
    fn member(&self, who: &WorkspacePerson) -> Option<&WorkspaceMember> {
        self.members.iter().find(|m| m.who == *who)
    }

    fn blocked(&self, who: &WorkspacePerson) -> bool {
        self.blocks.iter().any(|b| b.who == *who)
    }

    /// Whether `member` can manage: a person, by their own grant, and not
    /// blocked (ADR-0030 D134).
    fn manages(&self, member: &WorkspaceMember) -> bool {
        member.kind == MemberKind::Person && member.grant.manage && !self.blocked(&member.who)
    }

    /// Whether `who` can manage and nobody else can.
    fn is_last_manager(&self, who: &WorkspacePerson) -> bool {
        self.member(who).is_some_and(|m| self.manages(m))
            && !self
                .members
                .iter()
                .any(|m| m.who != *who && self.manages(m))
    }

    /// Whether `by` may let others in: the host, or someone who can
    /// manage.
    fn may_let_in(&self, by: &WorkspaceActor) -> bool {
        match by {
            WorkspaceActor::Host(_) => true,
            WorkspaceActor::Person(who) => self.member(who).is_some_and(|m| self.manages(m)),
        }
    }

    /// Whether anything could let `who` in: a membership or some rule, and
    /// no block.
    fn has_way_in(&self, who: &WorkspacePerson) -> bool {
        !self.blocked(who) && (!self.rules.is_empty() || self.member(who).is_some())
    }

    /// Ends the yes of everyone whom nothing could let in any more.
    fn end_lost_yeses(&mut self) {
        let mut shown = std::mem::take(&mut self.shown);
        shown.retain(|who| self.has_way_in(who));
        self.shown = shown;
    }
}

/// An invitation or an offer that `member` is accepting.
struct Accepting {
    workspace: WorkspaceId,
    made_by: WorkspaceActor,
    member: WorkspaceMember,
    through: JoinedThrough,
}

impl Tables {
    fn live(&self, id: &WorkspaceId) -> Option<&Live> {
        self.workspaces.get(id)?.live.as_ref()
    }

    /// The live workspace `id`, and its history, for a change to both.
    fn live_mut(&mut self, id: &WorkspaceId) -> Option<(&mut Live, &mut History)> {
        let held = self.workspaces.get_mut(id)?;
        Some((held.live.as_mut()?, &mut held.history))
    }

    fn offer(&self, id: &OfferId, now: SystemTime) -> Option<&WorkspaceOffer> {
        self.offers.get(id).filter(|o| now < o.expires_at)
    }

    /// Makes the member, unless something forbids it. The caller spends
    /// the invitation or the offer when this answers `Joined`.
    fn join(&mut self, now: SystemTime, accepting: Accepting) -> WorkspaceJoin {
        let Accepting {
            workspace,
            made_by,
            member,
            through,
        } = accepting;
        let Some((live, history)) = self.live_mut(&workspace) else {
            return WorkspaceJoin::Gone;
        };
        if !live.may_let_in(&made_by) {
            return WorkspaceJoin::MakerCannotManage;
        }
        if live.blocked(&member.who) {
            return WorkspaceJoin::Blocked;
        }
        if live.member(&member.who).is_some() {
            return WorkspaceJoin::AlreadyMember;
        }
        live.shown.insert(member.who.clone());
        live.members.push(member.clone());
        let by = WorkspaceActor::Person(member.who.clone());
        history.record(now, by, WorkspaceChange::Joined { member, through });
        WorkspaceJoin::Joined(live.workspace.clone())
    }

    fn freshness(&self, who: &WorkspacePerson) -> AttributeFreshness {
        let held = self.people.get(who);
        AttributeFreshness {
            person: held.map_or(0, |a| a.generation),
            everyone: self.everyone,
            floors: held.map(|a| a.floors.clone()).unwrap_or_default(),
        }
    }

    /// Makes `change`, which is `target`'s, unless a receipt for the event
    /// and `target` is held, and holds theirs. A `change` that fails has
    /// changed nothing, and leaves no receipt.
    fn on_event(
        &mut self,
        now: SystemTime,
        event: Option<EventReceipt>,
        target: Target,
        change: impl FnOnce(&mut Self) -> Result<(), WorkspaceStoreError>,
    ) -> Result<AttributesChange, WorkspaceStoreError> {
        self.receipts.retain(|_, until| now < *until);
        let receipt = match event {
            None => None,
            Some(EventReceipt { event, lifetime }) => {
                let key = (event, target);
                if self.receipts.contains_key(&key) {
                    return Ok(AttributesChange::Repeat);
                }
                Some((key, after(now, lifetime)?))
            }
        };
        change(self)?;
        self.receipts.extend(receipt);
        Ok(AttributesChange::Applied)
    }
}

fn after(now: SystemTime, lifetime: Duration) -> Result<SystemTime, WorkspaceStoreError> {
    now.checked_add(lifetime)
        .ok_or_else(|| WorkspaceStoreError::Backend("a lifetime past the clock's range".into()))
}

fn moved(generation: u64) -> Result<u64, WorkspaceStoreError> {
    generation
        .checked_add(1)
        .ok_or_else(|| WorkspaceStoreError::Backend("a generation past its range".into()))
}

impl MemoryWorkspaceStore {
    /// An empty store that reads `clock`.
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            tables: Mutex::new(Tables::default()),
        }
    }

    /// The tables, and the store's `now`, read under the lock so that each
    /// call's clock reading and its step are one.
    fn step(&self) -> (MutexGuard<'_, Tables>, SystemTime) {
        let tables = self.tables();
        let now = self.clock.now();
        (tables, now)
    }

    fn tables(&self) -> MutexGuard<'_, Tables> {
        // A panic while holding the lock cannot leave the tables
        // half-written: each call reads the clock and makes every check
        // before its first write, and no write after that can panic.
        self.tables.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn create_now(&self, new: NewWorkspace, by: &Actor) -> WorkspaceCreate {
        let (mut tables, now) = self.step();
        let by = WorkspaceActor::from(by);
        let NewWorkspace {
            workspace,
            manager,
            roles,
            label,
        } = new;
        let own = match &by {
            WorkspaceActor::Person(who) if *who != manager => return WorkspaceCreate::NotTheActor,
            WorkspaceActor::Person(_) => true,
            WorkspaceActor::Host(_) => false,
        };
        if tables.workspaces.contains_key(&workspace.id) {
            return WorkspaceCreate::IdTaken;
        }
        if tables.names.contains_key(&workspace.name) {
            return WorkspaceCreate::NameTaken;
        }
        let member = WorkspaceMember {
            who: manager.clone(),
            kind: MemberKind::Person,
            grant: WorkspaceGrant {
                roles,
                manage: true,
            },
            label,
        };
        let mut history = History::default();
        history.record(now, by, WorkspaceChange::Made(member.clone()));
        tables
            .names
            .insert(workspace.name.clone(), workspace.id.clone());
        tables.workspaces.insert(
            workspace.id.clone(),
            Held {
                live: Some(Live {
                    workspace,
                    members: vec![member],
                    rules: Vec::new(),
                    blocks: Vec::new(),
                    shown: own.then_some(manager).into_iter().collect(),
                }),
                history,
            },
        );
        WorkspaceCreate::Created
    }

    fn delete_now(&self, id: &WorkspaceId, by: &Actor) -> WorkspaceDelete {
        let (mut tables, now) = self.step();
        let Some(held) = tables.workspaces.get_mut(id) else {
            return WorkspaceDelete::NoWorkspace;
        };
        if held.live.take().is_none() {
            return WorkspaceDelete::NoWorkspace;
        }
        held.history
            .record(now, by.into(), WorkspaceChange::Deleted);
        tables.invitations.retain(|_, i| i.workspace != *id);
        tables.offers.retain(|_, o| o.workspace != *id);
        WorkspaceDelete::Deleted
    }

    fn add_now(&self, id: &WorkspaceId, member: WorkspaceMember, host: &str) -> MemberAdd {
        let (mut tables, now) = self.step();
        let Some((live, history)) = tables.live_mut(id) else {
            return MemberAdd::NoWorkspace;
        };
        if live.blocked(&member.who) {
            return MemberAdd::Blocked;
        }
        if live.member(&member.who).is_some() {
            return MemberAdd::AlreadyMember;
        }
        live.members.push(member.clone());
        history.record(
            now,
            WorkspaceActor::Host(host.to_owned()),
            WorkspaceChange::Joined {
                member,
                through: JoinedThrough::Host,
            },
        );
        MemberAdd::Added
    }

    fn set_grant_now(
        &self,
        id: &WorkspaceId,
        who: WorkspacePerson,
        to: WorkspaceGrant,
        by: &Actor,
    ) -> GrantSet {
        let (mut tables, now) = self.step();
        let Some((live, history)) = tables.live_mut(id) else {
            return GrantSet::NoWorkspace;
        };
        let last = live.is_last_manager(&who);
        let Some(member) = live.members.iter_mut().find(|m| m.who == who) else {
            return GrantSet::NotAMember;
        };
        if member.grant == to {
            return GrantSet::Unchanged;
        }
        if last && !to.manage {
            return GrantSet::LastManager;
        }
        let from = std::mem::replace(&mut member.grant, to.clone());
        history.record(now, by.into(), WorkspaceChange::GrantSet { who, from, to });
        GrantSet::Changed
    }

    fn remove_now(&self, id: &WorkspaceId, who: WorkspacePerson, by: &Actor) -> MemberRemove {
        let (mut tables, now) = self.step();
        let Some((live, history)) = tables.live_mut(id) else {
            return MemberRemove::NoWorkspace;
        };
        if live.member(&who).is_none() {
            return MemberRemove::NotAMember;
        }
        if live.is_last_manager(&who) {
            return MemberRemove::LastManager;
        }
        live.members.retain(|m| m.who != who);
        live.end_lost_yeses();
        history.record(now, by.into(), WorkspaceChange::Removed(who.clone()));
        tables
            .offers
            .retain(|_, o| o.workspace != *id || o.to != who);
        MemberRemove::Removed
    }

    fn set_rule_now(&self, id: &WorkspaceId, rule: WorkspaceRule, by: &Actor) -> RuleSet {
        let (mut tables, now) = self.step();
        let Some((live, history)) = tables.live_mut(id) else {
            return RuleSet::NoWorkspace;
        };
        if rule.grant.manage {
            return RuleSet::GivesManage;
        }
        let same = |r: &&mut WorkspaceRule| r.attribute == rule.attribute && r.value == rule.value;
        match live.rules.iter_mut().find(same) {
            Some(held) if *held == rule => return RuleSet::Unchanged,
            Some(held) => *held = rule.clone(),
            None => live.rules.push(rule.clone()),
        }
        history.record(now, by.into(), WorkspaceChange::RuleSet(rule));
        RuleSet::Set
    }

    fn remove_rule_now(
        &self,
        id: &WorkspaceId,
        attribute: &AttributeName,
        value: &AttributeValue,
        by: &Actor,
    ) -> RuleRemove {
        let (mut tables, now) = self.step();
        let Some((live, history)) = tables.live_mut(id) else {
            return RuleRemove::NoWorkspace;
        };
        let Some(at) = live
            .rules
            .iter()
            .position(|r| r.attribute == *attribute && r.value == *value)
        else {
            return RuleRemove::NoRule;
        };
        let rule = live.rules.remove(at);
        live.end_lost_yeses();
        history.record(now, by.into(), WorkspaceChange::RuleRemoved(rule));
        RuleRemove::Removed
    }

    fn block_now(&self, id: &WorkspaceId, block: WorkspaceBlock, by: &Actor) -> MemberBlock {
        let (mut tables, now) = self.step();
        let Some((live, history)) = tables.live_mut(id) else {
            return MemberBlock::NoWorkspace;
        };
        if live.blocked(&block.who) {
            return MemberBlock::AlreadyBlocked;
        }
        if live.is_last_manager(&block.who) {
            return MemberBlock::LastManager;
        }
        live.blocks.push(block.clone());
        live.end_lost_yeses();
        history.record(now, by.into(), WorkspaceChange::Blocked(block));
        MemberBlock::Blocked
    }

    fn unblock_now(&self, id: &WorkspaceId, who: WorkspacePerson, by: &Actor) -> MemberUnblock {
        let (mut tables, now) = self.step();
        let Some((live, history)) = tables.live_mut(id) else {
            return MemberUnblock::NoWorkspace;
        };
        if !live.blocked(&who) {
            return MemberUnblock::NotBlocked;
        }
        live.blocks.retain(|b| b.who != who);
        history.record(now, by.into(), WorkspaceChange::Unblocked(who));
        MemberUnblock::Unblocked
    }

    fn invite_now(
        &self,
        new: NewInvitation,
        by: &Actor,
    ) -> Result<InvitationPut, WorkspaceStoreError> {
        let (mut tables, now) = self.step();
        tables.invitations.retain(|_, i| now < i.expires_at);
        let made_by = WorkspaceActor::from(by);
        let Some(live) = tables.live(&new.workspace) else {
            return Ok(InvitationPut::NoWorkspace);
        };
        if !live.may_let_in(&made_by) {
            return Ok(InvitationPut::MakerCannotManage);
        }
        if new.lifetime > INVITATION_LIFETIME {
            return Ok(InvitationPut::TooLong);
        }
        if tables.invitations.contains_key(&new.digest)
            || tables.invitations.values().any(|i| i.id == new.id)
        {
            return Ok(InvitationPut::Exists);
        }
        let invitation = WorkspaceInvitation {
            id: new.id,
            workspace: new.workspace,
            grant: new.grant,
            label: new.label,
            made_by,
            made_at: now,
            expires_at: after(now, new.lifetime)?,
        };
        if let Some((_, history)) = tables.live_mut(&invitation.workspace) {
            history.record(
                now,
                invitation.made_by.clone(),
                WorkspaceChange::Invited {
                    id: invitation.id.clone(),
                    grant: invitation.grant.clone(),
                    label: invitation.label.clone(),
                },
            );
        }
        tables.invitations.insert(new.digest, invitation);
        Ok(InvitationPut::Invited)
    }

    fn invitation_now(
        &self,
        digest: &InvitationDigest,
    ) -> Option<(Workspace, WorkspaceInvitation)> {
        let (tables, now) = self.step();
        let invitation = tables.invitations.get(digest)?;
        let live = tables.live(&invitation.workspace)?;
        (now < invitation.expires_at && live.may_let_in(&invitation.made_by))
            .then(|| (live.workspace.clone(), invitation.clone()))
    }

    fn accept_invitation_now(
        &self,
        digest: &InvitationDigest,
        who: WorkspacePerson,
    ) -> WorkspaceJoin {
        let (mut tables, now) = self.step();
        let Some(held) = tables
            .invitations
            .get(digest)
            .filter(|i| now < i.expires_at)
            .cloned()
        else {
            return WorkspaceJoin::Gone;
        };
        let answer = tables.join(
            now,
            Accepting {
                workspace: held.workspace,
                made_by: held.made_by,
                member: WorkspaceMember {
                    who,
                    kind: MemberKind::Person,
                    grant: held.grant,
                    label: held.label,
                },
                through: JoinedThrough::Invitation(held.id),
            },
        );
        if matches!(answer, WorkspaceJoin::Joined(_)) {
            tables.invitations.remove(digest);
        }
        answer
    }

    fn withdraw_invitation_now(
        &self,
        workspace: &WorkspaceId,
        id: InvitationId,
        by: &Actor,
    ) -> Withdraw {
        let (mut tables, now) = self.step();
        let waits =
            |i: &WorkspaceInvitation| i.id == id && i.workspace == *workspace && now < i.expires_at;
        let Some(digest) = tables
            .invitations
            .iter()
            .find_map(|(digest, i)| waits(i).then_some(*digest))
        else {
            return Withdraw::Gone;
        };
        tables.invitations.remove(&digest);
        if let Some((_, history)) = tables.live_mut(workspace) {
            history.record(now, by.into(), WorkspaceChange::InvitationWithdrawn(id));
        }
        Withdraw::Withdrawn
    }

    fn make_offer_now(&self, new: NewOffer, by: &Actor) -> Result<OfferPut, WorkspaceStoreError> {
        let (mut tables, now) = self.step();
        tables.offers.retain(|_, o| now < o.expires_at);
        let made_by = WorkspaceActor::from(by);
        let Some(live) = tables.live(&new.workspace) else {
            return Ok(OfferPut::NoWorkspace);
        };
        if !live.may_let_in(&made_by) {
            return Ok(OfferPut::MakerCannotManage);
        }
        if new.lifetime > INVITATION_LIFETIME {
            return Ok(OfferPut::TooLong);
        }
        if tables.offers.contains_key(&new.id) {
            return Ok(OfferPut::Exists);
        }
        if live.blocked(&new.to) {
            return Ok(OfferPut::Blocked);
        }
        if live.member(&new.to).is_some() {
            return Ok(OfferPut::AlreadyMember);
        }
        let replaced = tables
            .offers
            .values()
            .find(|o| o.workspace == new.workspace && o.to == new.to)
            .map(|o| o.id.clone());
        let offer = WorkspaceOffer {
            id: new.id,
            workspace: new.workspace,
            to: new.to,
            grant: new.grant,
            label: new.label,
            message: new.message,
            made_by,
            made_at: now,
            expires_at: after(now, new.lifetime)?,
        };
        if let Some(id) = &replaced {
            tables.offers.remove(id);
        }
        if let Some((_, history)) = tables.live_mut(&offer.workspace) {
            history.record(
                now,
                offer.made_by.clone(),
                WorkspaceChange::Offered {
                    id: offer.id.clone(),
                    to: offer.to.clone(),
                    grant: offer.grant.clone(),
                    label: offer.label.clone(),
                    replaced: replaced.clone(),
                },
            );
        }
        tables.offers.insert(offer.id.clone(), offer);
        Ok(OfferPut::Offered { replaced })
    }

    fn offers_now(&self, who: &WorkspacePerson) -> Vec<(Workspace, WorkspaceOffer)> {
        let (tables, now) = self.step();
        tables
            .offers
            .values()
            .filter(|o| o.to == *who && now < o.expires_at)
            .filter_map(|o| {
                let live = tables.live(&o.workspace)?;
                let open =
                    live.may_let_in(&o.made_by) && !live.blocked(who) && live.member(who).is_none();
                open.then(|| (live.workspace.clone(), o.clone()))
            })
            .collect()
    }

    fn accept_offer_now(
        &self,
        id: &OfferId,
        who: WorkspacePerson,
        kind: MemberKind,
    ) -> WorkspaceJoin {
        let (mut tables, now) = self.step();
        let Some(held) = tables.offer(id, now).filter(|o| o.to == who).cloned() else {
            return WorkspaceJoin::Gone;
        };
        let answer = tables.join(
            now,
            Accepting {
                workspace: held.workspace,
                made_by: held.made_by,
                member: WorkspaceMember {
                    who,
                    kind,
                    grant: held.grant,
                    label: held.label,
                },
                through: JoinedThrough::Offer(held.id),
            },
        );
        if matches!(answer, WorkspaceJoin::Joined(_)) {
            tables.offers.remove(id);
        }
        answer
    }

    /// Ends the offer `id` if it waits and `theirs` accepts it, and records
    /// it as `change`.
    fn end_offer_now(
        &self,
        id: OfferId,
        by: WorkspaceActor,
        theirs: impl FnOnce(&WorkspaceOffer) -> bool,
        change: fn(OfferId) -> WorkspaceChange,
    ) -> Withdraw {
        let (mut tables, now) = self.step();
        let Some(workspace) = tables
            .offer(&id, now)
            .filter(|o| theirs(o))
            .map(|o| o.workspace.clone())
        else {
            return Withdraw::Gone;
        };
        tables.offers.remove(&id);
        if let Some((_, history)) = tables.live_mut(&workspace) {
            history.record(now, by, change(id));
        }
        Withdraw::Withdrawn
    }

    fn show_now(&self, id: &WorkspaceId, who: WorkspacePerson) -> SearchShow {
        let mut tables = self.tables();
        let Some((live, _)) = tables.live_mut(id) else {
            return SearchShow::NoWorkspace;
        };
        if !live.has_way_in(&who) {
            return SearchShow::NoWayIn;
        }
        live.shown.insert(who);
        SearchShow::Shown
    }

    fn hide_now(&self, id: &WorkspaceId, who: &WorkspacePerson) {
        if let Some((live, _)) = self.tables().live_mut(id) {
            live.shown.remove(who);
        }
    }

    fn access_now(&self, name: &WorkspaceName, who: &WorkspacePerson) -> WorkspaceAccess {
        let tables = self.tables();
        let live = tables.names.get(name).and_then(|id| tables.live(id));
        let standing = match live {
            None => WorkspaceStanding::NoWorkspace,
            Some(live) if live.blocked(who) => WorkspaceStanding::Blocked(live.workspace.clone()),
            Some(live) => WorkspaceStanding::Open {
                workspace: live.workspace.clone(),
                member: live.member(who).cloned(),
                rules: live.rules.clone(),
                in_searches: live.shown.contains(who),
            },
        };
        WorkspaceAccess {
            standing,
            freshness: tables.freshness(who),
        }
    }

    fn roster_now(&self, id: &WorkspaceId) -> Option<WorkspaceRoster> {
        let (tables, now) = self.step();
        let live = tables.live(id)?;
        Some(WorkspaceRoster {
            workspace: live.workspace.clone(),
            members: live.members.clone(),
            rules: live.rules.clone(),
            blocks: live.blocks.clone(),
            invitations: tables
                .invitations
                .values()
                .filter(|i| i.workspace == *id && now < i.expires_at)
                .cloned()
                .collect(),
            offers: tables
                .offers
                .values()
                .filter(|o| o.workspace == *id && now < o.expires_at)
                .cloned()
                .collect(),
        })
    }

    fn history_now(
        &self,
        id: &WorkspaceId,
        before: Option<u64>,
        limit: usize,
    ) -> Vec<WorkspaceHistoryRow> {
        let tables = self.tables();
        let rows = tables.workspaces.get(id).map(|held| &held.history.0);
        rows.into_iter()
            .flatten()
            .rev()
            .filter(|row| before.is_none_or(|b| row.seq < b))
            .take(limit)
            .cloned()
            .collect()
    }

    fn move_generation_now(
        &self,
        who: WorkspacePerson,
        event: Option<EventReceipt>,
    ) -> Result<AttributesChange, WorkspaceStoreError> {
        let (mut tables, now) = self.step();
        tables.on_event(now, event, Target::Person(who.clone()), |t| {
            let held = t.people.entry(who).or_default();
            held.generation = moved(held.generation)?;
            Ok(())
        })
    }

    fn move_everyones_generation_now(
        &self,
        event: Option<EventReceipt>,
    ) -> Result<AttributesChange, WorkspaceStoreError> {
        let (mut tables, now) = self.step();
        tables.on_event(now, event, Target::Everyone, |t| {
            t.everyone = moved(t.everyone)?;
            Ok(())
        })
    }

    fn raise_floors_now(
        &self,
        who: WorkspacePerson,
        names: BTreeSet<AttributeName>,
        revision: u64,
    ) {
        let mut tables = self.tables();
        let held = tables.people.entry(who).or_default();
        for name in names {
            let floor = held.floors.entry(name).or_insert(revision);
            *floor = revision.max(*floor);
        }
    }
}

impl WorkspaceStore for MemoryWorkspaceStore {
    fn create(
        &self,
        new: NewWorkspace,
        by: Actor,
    ) -> BoxFut<'_, Result<WorkspaceCreate, WorkspaceStoreError>> {
        Box::pin(async move { Ok(self.create_now(new, &by)) })
    }

    fn delete(
        &self,
        workspace: WorkspaceId,
        by: Actor,
    ) -> BoxFut<'_, Result<WorkspaceDelete, WorkspaceStoreError>> {
        Box::pin(async move { Ok(self.delete_now(&workspace, &by)) })
    }

    fn add_member(
        &self,
        workspace: WorkspaceId,
        member: WorkspaceMember,
        host: &'static str,
    ) -> BoxFut<'_, Result<MemberAdd, WorkspaceStoreError>> {
        Box::pin(async move { Ok(self.add_now(&workspace, member, host)) })
    }

    fn set_grant(
        &self,
        workspace: WorkspaceId,
        who: WorkspacePerson,
        grant: WorkspaceGrant,
        by: Actor,
    ) -> BoxFut<'_, Result<GrantSet, WorkspaceStoreError>> {
        Box::pin(async move { Ok(self.set_grant_now(&workspace, who, grant, &by)) })
    }

    fn remove_member(
        &self,
        workspace: WorkspaceId,
        who: WorkspacePerson,
        by: Actor,
    ) -> BoxFut<'_, Result<MemberRemove, WorkspaceStoreError>> {
        Box::pin(async move { Ok(self.remove_now(&workspace, who, &by)) })
    }

    fn set_rule(
        &self,
        workspace: WorkspaceId,
        rule: WorkspaceRule,
        by: Actor,
    ) -> BoxFut<'_, Result<RuleSet, WorkspaceStoreError>> {
        Box::pin(async move { Ok(self.set_rule_now(&workspace, rule, &by)) })
    }

    fn remove_rule(
        &self,
        workspace: WorkspaceId,
        attribute: AttributeName,
        value: AttributeValue,
        by: Actor,
    ) -> BoxFut<'_, Result<RuleRemove, WorkspaceStoreError>> {
        Box::pin(async move { Ok(self.remove_rule_now(&workspace, &attribute, &value, &by)) })
    }

    fn block(
        &self,
        workspace: WorkspaceId,
        block: WorkspaceBlock,
        by: Actor,
    ) -> BoxFut<'_, Result<MemberBlock, WorkspaceStoreError>> {
        Box::pin(async move { Ok(self.block_now(&workspace, block, &by)) })
    }

    fn unblock(
        &self,
        workspace: WorkspaceId,
        who: WorkspacePerson,
        by: Actor,
    ) -> BoxFut<'_, Result<MemberUnblock, WorkspaceStoreError>> {
        Box::pin(async move { Ok(self.unblock_now(&workspace, who, &by)) })
    }

    fn invite(
        &self,
        new: NewInvitation,
        by: Actor,
    ) -> BoxFut<'_, Result<InvitationPut, WorkspaceStoreError>> {
        Box::pin(async move { self.invite_now(new, &by) })
    }

    fn invitation(
        &self,
        digest: InvitationDigest,
    ) -> BoxFut<'_, Result<Option<(Workspace, WorkspaceInvitation)>, WorkspaceStoreError>> {
        Box::pin(async move { Ok(self.invitation_now(&digest)) })
    }

    fn accept_invitation(
        &self,
        digest: InvitationDigest,
        who: WorkspacePerson,
    ) -> BoxFut<'_, Result<WorkspaceJoin, WorkspaceStoreError>> {
        Box::pin(async move { Ok(self.accept_invitation_now(&digest, who)) })
    }

    fn withdraw_invitation(
        &self,
        workspace: WorkspaceId,
        id: InvitationId,
        by: Actor,
    ) -> BoxFut<'_, Result<Withdraw, WorkspaceStoreError>> {
        Box::pin(async move { Ok(self.withdraw_invitation_now(&workspace, id, &by)) })
    }

    fn make_offer(
        &self,
        new: NewOffer,
        by: Actor,
    ) -> BoxFut<'_, Result<OfferPut, WorkspaceStoreError>> {
        Box::pin(async move { self.make_offer_now(new, &by) })
    }

    fn offers_to(
        &self,
        who: WorkspacePerson,
    ) -> BoxFut<'_, Result<Vec<(Workspace, WorkspaceOffer)>, WorkspaceStoreError>> {
        Box::pin(async move { Ok(self.offers_now(&who)) })
    }

    fn accept_offer(
        &self,
        id: OfferId,
        who: WorkspacePerson,
        kind: MemberKind,
    ) -> BoxFut<'_, Result<WorkspaceJoin, WorkspaceStoreError>> {
        Box::pin(async move { Ok(self.accept_offer_now(&id, who, kind)) })
    }

    fn decline_offer(
        &self,
        id: OfferId,
        who: WorkspacePerson,
    ) -> BoxFut<'_, Result<Withdraw, WorkspaceStoreError>> {
        Box::pin(async move {
            let by = WorkspaceActor::Person(who.clone());
            Ok(self.end_offer_now(id, by, |o| o.to == who, WorkspaceChange::OfferDeclined))
        })
    }

    fn withdraw_offer(
        &self,
        workspace: WorkspaceId,
        id: OfferId,
        by: Actor,
    ) -> BoxFut<'_, Result<Withdraw, WorkspaceStoreError>> {
        Box::pin(async move {
            let theirs = |o: &WorkspaceOffer| o.workspace == workspace;
            Ok(self.end_offer_now(id, (&by).into(), theirs, WorkspaceChange::OfferWithdrawn))
        })
    }

    fn show_in_searches(
        &self,
        workspace: WorkspaceId,
        who: WorkspacePerson,
    ) -> BoxFut<'_, Result<SearchShow, WorkspaceStoreError>> {
        Box::pin(async move { Ok(self.show_now(&workspace, who)) })
    }

    fn hide_from_searches(
        &self,
        workspace: WorkspaceId,
        who: WorkspacePerson,
    ) -> BoxFut<'_, Result<(), WorkspaceStoreError>> {
        Box::pin(async move {
            self.hide_now(&workspace, &who);
            Ok(())
        })
    }

    fn access(
        &self,
        name: WorkspaceName,
        who: WorkspacePerson,
    ) -> BoxFut<'_, Result<WorkspaceAccess, WorkspaceStoreError>> {
        Box::pin(async move { Ok(self.access_now(&name, &who)) })
    }

    fn roster(
        &self,
        workspace: WorkspaceId,
    ) -> BoxFut<'_, Result<Option<WorkspaceRoster>, WorkspaceStoreError>> {
        Box::pin(async move { Ok(self.roster_now(&workspace)) })
    }

    fn history(
        &self,
        workspace: WorkspaceId,
        before: Option<u64>,
        limit: usize,
    ) -> BoxFut<'_, Result<Vec<WorkspaceHistoryRow>, WorkspaceStoreError>> {
        Box::pin(async move { Ok(self.history_now(&workspace, before, limit)) })
    }

    fn freshness(
        &self,
        who: WorkspacePerson,
    ) -> BoxFut<'_, Result<AttributeFreshness, WorkspaceStoreError>> {
        Box::pin(async move { Ok(self.tables().freshness(&who)) })
    }

    fn move_generation(
        &self,
        who: WorkspacePerson,
        event: Option<EventReceipt>,
    ) -> BoxFut<'_, Result<AttributesChange, WorkspaceStoreError>> {
        Box::pin(async move { self.move_generation_now(who, event) })
    }

    fn move_everyones_generation(
        &self,
        event: Option<EventReceipt>,
    ) -> BoxFut<'_, Result<AttributesChange, WorkspaceStoreError>> {
        Box::pin(async move { self.move_everyones_generation_now(event) })
    }

    fn raise_floors(
        &self,
        who: WorkspacePerson,
        names: BTreeSet<AttributeName>,
        revision: u64,
    ) -> BoxFut<'_, Result<(), WorkspaceStoreError>> {
        Box::pin(async move {
            self.raise_floors_now(who, names, revision);
            Ok(())
        })
    }
}
