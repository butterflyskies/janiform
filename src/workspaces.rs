//! Workspaces, their members and who may join them (ADR-0030): the
//! host-supplied [`WorkspaceStore`], its rows and answers, and
//! [`MemoryWorkspaceStore`].
//!
//! The rules every store keeps (ADR-0030):
//! - **Every call is one read, check and write.** A caller names no
//!   expected state. Each check is on what the store holds at that step,
//!   and a call that fails has changed nothing.
//! - **Someone can always manage** (D134). A workspace is made with its
//!   first manager. After that, no call leaves it without a member who is a
//!   person, has `Manage` by name and is not blocked.
//! - **A name and an id are given once** (D128), a deleted workspace's
//!   included.
//! - **A block beats everything** (D138): a membership, every rule, an
//!   invitation and an offer.
//! - **An invitation or an offer is worth no more than its maker** (D133).
//!   Whether they can manage is checked when it is made, and again in the
//!   step that spends it and adds the member. A host never loses its right.
//! - **The history is written with the change** (D135): one row for each
//!   change, in the same step, and none for a refusal or for a call that
//!   changed nothing.
//! - **The clock is the store's.** No call is given a `now`. What has an
//!   end is dead from that instant.
//!
//! **What a store does not check.** Except for the maker of an invitation
//! or an offer, it doesn't ask whether an actor may do what they do: a
//! policy decides that before the call (D129). It takes the word of its
//! caller that a [`WorkspaceGrant`] has `Manage` or not, and that whoever
//! accepts an offer is a person or an agent.

use std::collections::BTreeSet;
use std::time::Duration;

use crate::audit::Actor;
use crate::BoxFut;

mod answers;
pub(crate) mod contract;
mod memory;
#[cfg(all(test, any(feature = "postgres", feature = "sqlite")))]
pub(crate) mod odd_texts;
mod rows;

pub use answers::{
    AttributeFreshness, AttributesChange, GrantSet, InvitationPut, MemberAdd, MemberBlock,
    MemberRemove, MemberUnblock, OfferPut, RuleRemove, RuleSet, SearchShow, Withdraw,
    WorkspaceAccess, WorkspaceCreate, WorkspaceDelete, WorkspaceJoin, WorkspaceRoster,
    WorkspaceStanding,
};
pub use memory::MemoryWorkspaceStore;
pub use rows::{
    AttributeEvent, AttributeName, AttributeValue, InvitationDigest, InvitationId, JoinedThrough,
    MemberKind, NewInvitation, NewOffer, NewWorkspace, OfferId, RoleName, Workspace,
    WorkspaceActor, WorkspaceBlock, WorkspaceChange, WorkspaceGrant, WorkspaceHistoryRow,
    WorkspaceId, WorkspaceInvitation, WorkspaceMember, WorkspaceName, WorkspaceNameError,
    WorkspaceOffer, WorkspacePerson, WorkspaceRule,
};

/// How long an invitation or an offer works: seven days (ADR-0030 D133). A
/// store refuses a longer one.
pub const INVITATION_LIFETIME: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// How long janiform has a store hold the receipt of an event it acted on:
/// seven days (ADR-0030 D140). After that, a repeat of the event is treated
/// as a new one. It then makes janiform ask the source again, and while the
/// source is down it can take away a good answer that can't be replaced.
pub const EVENT_RECEIPT_LIFETIME: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// An event a call acts on, and how long its receipt is held. The receipt is
/// for the event and the call's target, which is one person or everyone
/// (ADR-0030 D140).
///
/// A store in SQL needs a column that says which of the two it is, since both
/// of a person's names can be empty, and no column of the key can be null: a
/// null equals nothing, so a repeat would count as new.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventReceipt {
    /// The event.
    pub event: AttributeEvent,
    /// How long the store holds the receipt, from its `now`. Janiform
    /// passes [`EVENT_RECEIPT_LIFETIME`].
    pub lifetime: Duration,
}

/// A workspace store failed. The call changed nothing, unless the backend
/// lost its answer after the change was made: then a second try is
/// answered from what is held.
#[derive(Debug, thiserror::Error)]
pub enum WorkspaceStoreError {
    /// The backend reported an error.
    #[error("workspace store backend error: {0}")]
    Backend(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// Host-supplied storage for workspaces (ADR-0030 D127), shared by every
/// instance of the host.
///
/// **Unfinished.** Expect breaking changes to everything behind the
/// `workspaces` feature in 0.2.0, and maybe in later minor releases: this
/// trait, its types and [`crate::workspace_store_contract`]. A patch release
/// doesn't break them.
///
/// The rules every call keeps are these:
///
/// - each call is one atomic read, check and write. A change is judged at one
///   time on the store's clock, and that is the time its history row has. It
///   may become visible to other calls a little later. A call that leaves
///   something out because it has ended does not miss a change to the same
///   workspace that used it before its end. All of this holds while the store's
///   clock is not set back;
/// - a workspace always has a member who can manage it: a
///   [`MemberKind::Person`] whose own grant has
///   [`manage`](WorkspaceGrant::manage), and who is not blocked;
/// - a change writes its history row in the same step, and a refusal
///   writes none.
///
/// Where a call could be refused for several reasons, it answers the first
/// in the order its doc gives.
///
/// Methods return boxed futures so the trait is dyn-compatible and can be
/// held as `Arc<dyn WorkspaceStore>`. Janiform ships it in memory
/// ([`MemoryWorkspaceStore`]), with the feature `sqlite` in an embedded SQLite
/// file (`SqliteWorkspaceStore`), and with the feature `postgres` in a Postgres
/// database (`PostgresWorkspaceStore`); [`crate::workspace_store_contract`]
/// is the contract a store passes.
pub trait WorkspaceStore: Send + Sync + 'static {
    /// Makes a workspace with its first manager in it.
    ///
    /// Refusals: [`WorkspaceCreate::NotTheActor`] when the actor is a
    /// person and not the manager, [`WorkspaceCreate::IdTaken`], and
    /// [`WorkspaceCreate::NameTaken`]. A name or an id is taken once any
    /// workspace has had it, a deleted one too.
    ///
    /// Someone who makes their own workspace has said yes to it in
    /// searches. Someone the host names has not.
    fn create(
        &self,
        new: NewWorkspace,
        by: Actor,
    ) -> BoxFut<'_, Result<WorkspaceCreate, WorkspaceStoreError>>;

    /// Deletes a workspace: its members, rules, blocks, invitations,
    /// offers and every yes to it. Its name and id stay spent, and its
    /// history stays and ends with [`WorkspaceChange::Deleted`].
    fn delete(
        &self,
        workspace: WorkspaceId,
        by: Actor,
    ) -> BoxFut<'_, Result<WorkspaceDelete, WorkspaceStoreError>>;

    /// Adds a member as the host, under the label `host` in the history
    /// ([`Actor::Host`]). There is no such call for a person: one who
    /// could add another without asking could fill their searches (ADR-0030
    /// D133), and makes an offer instead. For the same reason the new
    /// member has not said yes to it in searches.
    ///
    /// Refusals: [`MemberAdd::NoWorkspace`], [`MemberAdd::Blocked`], and
    /// [`MemberAdd::AlreadyMember`].
    fn add_member(
        &self,
        workspace: WorkspaceId,
        member: WorkspaceMember,
        host: &'static str,
    ) -> BoxFut<'_, Result<MemberAdd, WorkspaceStoreError>>;

    /// Gives a member `grant` in place of what they have. This is also how
    /// someone steps down.
    ///
    /// Refusals: [`GrantSet::NoWorkspace`], [`GrantSet::NotAMember`],
    /// [`GrantSet::Unchanged`], and [`GrantSet::LastManager`] when it takes
    /// `Manage` from the only one who can manage.
    fn set_grant(
        &self,
        workspace: WorkspaceId,
        who: WorkspacePerson,
        grant: WorkspaceGrant,
        by: Actor,
    ) -> BoxFut<'_, Result<GrantSet, WorkspaceStoreError>>;

    /// Removes a member. Someone who leaves is removed by themselves.
    ///
    /// It is a loss of access if the workspace has no rules, since nothing
    /// else could let them in, so it then ends their yes too
    /// ([`WorkspaceStore::show_in_searches`]). While there are rules, the
    /// yes stays.
    ///
    /// Removal ends any pending offer for that person in that workspace. The
    /// removal row alone doesn't tell you whether there was one. The offer
    /// ends in the same step, so that only a new one lets them back in. An
    /// invitation can't be ended this way, since the store doesn't know whom
    /// it was meant for: to keep out someone who may hold one, block them.
    ///
    /// Refusals: [`MemberRemove::NoWorkspace`],
    /// [`MemberRemove::NotAMember`], and [`MemberRemove::LastManager`].
    fn remove_member(
        &self,
        workspace: WorkspaceId,
        who: WorkspacePerson,
        by: Actor,
    ) -> BoxFut<'_, Result<MemberRemove, WorkspaceStoreError>>;

    /// Puts a rule in force, in place of the one for the same attribute
    /// and value if there is one.
    ///
    /// Refusals: [`RuleSet::NoWorkspace`], [`RuleSet::GivesManage`], and
    /// [`RuleSet::Unchanged`].
    fn set_rule(
        &self,
        workspace: WorkspaceId,
        rule: WorkspaceRule,
        by: Actor,
    ) -> BoxFut<'_, Result<RuleSet, WorkspaceStoreError>>;

    /// Removes the rule for `attribute` and `value`. With the last rule
    /// goes the yes of everyone who is no member, since nothing could let
    /// them in any more.
    fn remove_rule(
        &self,
        workspace: WorkspaceId,
        attribute: AttributeName,
        value: AttributeValue,
        by: Actor,
    ) -> BoxFut<'_, Result<RuleRemove, WorkspaceStoreError>>;

    /// Keeps someone out, member or not. A membership stays held, and
    /// counts for nothing until the block is lifted. Their yes ends.
    ///
    /// Refusals: [`MemberBlock::NoWorkspace`],
    /// [`MemberBlock::AlreadyBlocked`], and [`MemberBlock::LastManager`].
    fn block(
        &self,
        workspace: WorkspaceId,
        block: WorkspaceBlock,
        by: Actor,
    ) -> BoxFut<'_, Result<MemberBlock, WorkspaceStoreError>>;

    /// Lifts a block. Nothing else does.
    fn unblock(
        &self,
        workspace: WorkspaceId,
        who: WorkspacePerson,
        by: Actor,
    ) -> BoxFut<'_, Result<MemberUnblock, WorkspaceStoreError>>;

    /// Makes an invitation, held by its digest. `by` is its maker: the
    /// host, or a person who can manage the workspace.
    ///
    /// Refusals: [`InvitationPut::NoWorkspace`],
    /// [`InvitationPut::MakerCannotManage`], [`InvitationPut::TooLong`],
    /// and [`InvitationPut::Exists`].
    fn invite(
        &self,
        new: NewInvitation,
        by: Actor,
    ) -> BoxFut<'_, Result<InvitationPut, WorkspaceStoreError>>;

    /// The invitation whose secret has this digest, and its workspace, for
    /// the page that asks whether to join. It changes nothing. `None` if
    /// none waits, or if its maker can't manage the workspace now.
    fn invitation(
        &self,
        digest: InvitationDigest,
    ) -> BoxFut<'_, Result<Option<(Workspace, WorkspaceInvitation)>, WorkspaceStoreError>>;

    /// Spends an invitation and makes `who` a member, a
    /// [`MemberKind::Person`], in one step. They have said yes to the
    /// workspace in searches.
    ///
    /// Refusals, none of which spends it: [`WorkspaceJoin::Gone`],
    /// [`WorkspaceJoin::MakerCannotManage`], [`WorkspaceJoin::Blocked`],
    /// and [`WorkspaceJoin::AlreadyMember`].
    fn accept_invitation(
        &self,
        digest: InvitationDigest,
        who: WorkspacePerson,
    ) -> BoxFut<'_, Result<WorkspaceJoin, WorkspaceStoreError>>;

    /// Withdraws an invitation of this workspace.
    fn withdraw_invitation(
        &self,
        workspace: WorkspaceId,
        id: InvitationId,
        by: Actor,
    ) -> BoxFut<'_, Result<Withdraw, WorkspaceStoreError>>;

    /// Offers a place to a named person or agent. `by` is its maker: the
    /// host, or a person who can manage the workspace. It replaces an
    /// offer that waits for the same person in the same workspace.
    ///
    /// Refusals: [`OfferPut::NoWorkspace`],
    /// [`OfferPut::MakerCannotManage`], [`OfferPut::TooLong`],
    /// [`OfferPut::Exists`], [`OfferPut::Blocked`], and
    /// [`OfferPut::AlreadyMember`].
    fn make_offer(
        &self,
        new: NewOffer,
        by: Actor,
    ) -> BoxFut<'_, Result<OfferPut, WorkspaceStoreError>>;

    /// The offers `who` could accept now, each with its workspace, in no
    /// particular order. It changes nothing.
    fn offers_to(
        &self,
        who: WorkspacePerson,
    ) -> BoxFut<'_, Result<Vec<(Workspace, WorkspaceOffer)>, WorkspaceStoreError>>;

    /// Spends an offer made to `who` and makes them a member of `kind`, in
    /// one step, on the same terms as
    /// [`WorkspaceStore::accept_invitation`]. `kind` comes from how the
    /// caller signed in, never from the offer (ADR-0030 D133).
    fn accept_offer(
        &self,
        id: OfferId,
        who: WorkspacePerson,
        kind: MemberKind,
    ) -> BoxFut<'_, Result<WorkspaceJoin, WorkspaceStoreError>>;

    /// Declines an offer made to `who`. One made to someone else answers
    /// [`Withdraw::Gone`].
    fn decline_offer(
        &self,
        id: OfferId,
        who: WorkspacePerson,
    ) -> BoxFut<'_, Result<Withdraw, WorkspaceStoreError>>;

    /// Withdraws an offer of this workspace.
    fn withdraw_offer(
        &self,
        workspace: WorkspaceId,
        id: OfferId,
        by: Actor,
    ) -> BoxFut<'_, Result<Withdraw, WorkspaceStoreError>>;

    /// Holds a person's yes to finding the workspace in their searches
    /// (ADR-0030 D138). It gives no access, and the workspace's history
    /// doesn't mention it, since that is for its managers to read. A yes
    /// already held answers [`SearchShow::Shown`] too.
    ///
    /// The store keeps a yes only while something could let the person in:
    /// a membership, or any rule, and no block. When a call ends the last
    /// of these, it ends the yes, so that they are asked again if they come
    /// back. A person who no longer matches a rule is the caller's to see,
    /// who then calls [`WorkspaceStore::hide_from_searches`].
    fn show_in_searches(
        &self,
        workspace: WorkspaceId,
        who: WorkspacePerson,
    ) -> BoxFut<'_, Result<SearchShow, WorkspaceStoreError>>;

    /// Takes the workspace out of a person's searches. Their access is as
    /// it was. None held changes nothing.
    fn hide_from_searches(
        &self,
        workspace: WorkspaceId,
        who: WorkspacePerson,
    ) -> BoxFut<'_, Result<(), WorkspaceStoreError>>;

    /// What a request by `who` at the address `name` needs, from one
    /// consistent read.
    fn access(
        &self,
        name: WorkspaceName,
        who: WorkspacePerson,
    ) -> BoxFut<'_, Result<WorkspaceAccess, WorkspaceStoreError>>;

    /// What a workspace's managers see, from one consistent read. `None`
    /// for no such workspace.
    fn roster(
        &self,
        workspace: WorkspaceId,
    ) -> BoxFut<'_, Result<Option<WorkspaceRoster>, WorkspaceStoreError>>;

    /// At most `limit` rows of a workspace's history, newest first: those
    /// before the row numbered `before`, or the newest. A deleted
    /// workspace's are still held. None for an id no workspace has had.
    fn history(
        &self,
        workspace: WorkspaceId,
        before: Option<u64>,
        limit: usize,
    ) -> BoxFut<'_, Result<Vec<WorkspaceHistoryRow>, WorkspaceStoreError>>;

    /// The generations and floors a lookup of `who`'s attributes has to be
    /// as fresh as, read again once it has finished (ADR-0030 D140).
    fn freshness(
        &self,
        who: WorkspacePerson,
    ) -> BoxFut<'_, Result<AttributeFreshness, WorkspaceStoreError>>;

    /// Moves a person's generation up by one, so that no instance uses an
    /// answer about them from before.
    ///
    /// With an `event`, the store holds its receipt for `who`, written in
    /// the same step. While that is held, a call that names the same source,
    /// id and person changes nothing and answers
    /// [`AttributesChange::Repeat`]. A receipt for someone else, or for
    /// everyone, doesn't count here. So an event about two people is a call
    /// for each, and if only the first went in, trying both again makes the
    /// second's change alone. An app that uses one id for two different
    /// events about one person loses the second.
    ///
    /// Each receipt is held for its own lifetime, whatever comes after it,
    /// and once that is over a repeat of the event is treated as a new one.
    fn move_generation(
        &self,
        who: WorkspacePerson,
        event: Option<EventReceipt>,
    ) -> BoxFut<'_, Result<AttributesChange, WorkspaceStoreError>>;

    /// Moves everyone's generation up by one. `event` is as for
    /// [`WorkspaceStore::move_generation`], with a receipt for everyone,
    /// which is apart from any person's: one event can move one person's
    /// generation and then everyone's.
    fn move_everyones_generation(
        &self,
        event: Option<EventReceipt>,
    ) -> BoxFut<'_, Result<AttributesChange, WorkspaceStoreError>>;

    /// Raises to `revision` the least revision that will do for each of
    /// `names`, for one person. A floor that is there already or higher
    /// stays, so a second try changes nothing and the call needs no receipt.
    /// No generation moves, so an answer that is new enough goes on being
    /// used.
    fn raise_floors(
        &self,
        who: WorkspacePerson,
        names: BTreeSet<AttributeName>,
        revision: u64,
    ) -> BoxFut<'_, Result<(), WorkspaceStoreError>>;
}
