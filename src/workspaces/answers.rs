//! What each call of a workspace store answers. A refusal is an answer, not
//! an error: it changed nothing, and it left no row in the history.

use std::collections::BTreeMap;

use super::rows::{
    AttributeName, OfferId, Workspace, WorkspaceBlock, WorkspaceInvitation, WorkspaceMember,
    WorkspaceOffer, WorkspaceRule,
};

/// The answer of [`WorkspaceStore::create`](super::WorkspaceStore::create).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceCreate {
    /// The workspace is made, and its manager is in it.
    Created,
    /// A workspace has or had this name.
    NameTaken,
    /// A workspace has or had this id. An id is fresh random text, so this
    /// comes only from a bug.
    IdTaken,
    /// The actor is a person who named someone else as the manager. That
    /// would make them a member without asking (ADR-0030 D133).
    NotTheActor,
}

/// The answer of [`WorkspaceStore::delete`](super::WorkspaceStore::delete).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceDelete {
    /// The workspace is gone, and its name and id are spent.
    Deleted,
    /// No such workspace.
    NoWorkspace,
}

/// The answer of
/// [`WorkspaceStore::add_member`](super::WorkspaceStore::add_member).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberAdd {
    /// They are a member.
    Added,
    /// They were one already, and nothing about them changed.
    AlreadyMember,
    /// They are blocked. Unblock them first.
    Blocked,
    /// No such workspace.
    NoWorkspace,
}

/// The answer of [`WorkspaceStore::set_grant`](super::WorkspaceStore::set_grant).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantSet {
    /// The member has the new roles.
    Changed,
    /// They had exactly these already.
    Unchanged,
    /// No such member.
    NotAMember,
    /// Nobody else could manage the workspace.
    LastManager,
    /// No such workspace.
    NoWorkspace,
}

/// The answer of
/// [`WorkspaceStore::remove_member`](super::WorkspaceStore::remove_member).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberRemove {
    /// They are a member no longer.
    Removed,
    /// No such member.
    NotAMember,
    /// Nobody else could manage the workspace.
    LastManager,
    /// No such workspace.
    NoWorkspace,
}

/// The answer of [`WorkspaceStore::set_rule`](super::WorkspaceStore::set_rule).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleSet {
    /// The rule is in force.
    Set,
    /// It was already, giving exactly this.
    Unchanged,
    /// The rule would give `Manage`, which is given only to a named member
    /// (ADR-0030 D138).
    GivesManage,
    /// No such workspace.
    NoWorkspace,
}

/// The answer of
/// [`WorkspaceStore::remove_rule`](super::WorkspaceStore::remove_rule).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleRemove {
    /// The rule is gone.
    Removed,
    /// The workspace has no rule for this attribute and value.
    NoRule,
    /// No such workspace.
    NoWorkspace,
}

/// The answer of [`WorkspaceStore::block`](super::WorkspaceStore::block).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberBlock {
    /// They are kept out.
    Blocked,
    /// They were already. The block, its label included, is as it was.
    AlreadyBlocked,
    /// Nobody else could manage the workspace.
    LastManager,
    /// No such workspace.
    NoWorkspace,
}

/// The answer of [`WorkspaceStore::unblock`](super::WorkspaceStore::unblock).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberUnblock {
    /// The block is lifted. A membership they had is back as it was.
    Unblocked,
    /// They were not blocked.
    NotBlocked,
    /// No such workspace.
    NoWorkspace,
}

/// The answer of [`WorkspaceStore::invite`](super::WorkspaceStore::invite).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvitationPut {
    /// The invitation waits to be used.
    Invited,
    /// The maker can't manage this workspace.
    MakerCannotManage,
    /// The lifetime is longer than [`crate::INVITATION_LIFETIME`].
    TooLong,
    /// An invitation has this id or digest. Both are fresh random values,
    /// so this comes only from a bug.
    Exists,
    /// No such workspace.
    NoWorkspace,
}

/// The answer of
/// [`WorkspaceStore::make_offer`](super::WorkspaceStore::make_offer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfferPut {
    /// The offer waits for an answer. `replaced` is the one that waited
    /// for the same person in this workspace, and waits no longer.
    Offered {
        /// The offer this one replaced.
        replaced: Option<OfferId>,
    },
    /// The maker can't manage this workspace.
    MakerCannotManage,
    /// The person or agent is blocked.
    Blocked,
    /// They are a member already.
    AlreadyMember,
    /// The lifetime is longer than [`crate::INVITATION_LIFETIME`].
    TooLong,
    /// An offer has this id, which is a fresh random value, so this comes
    /// only from a bug.
    Exists,
    /// No such workspace.
    NoWorkspace,
}

/// The answer of accepting an invitation or an offer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspaceJoin {
    /// They are a member of this workspace, and the invitation or offer is
    /// spent.
    Joined(Workspace),
    /// None waits: it was never made, or it was used, withdrawn, declined
    /// or replaced, or it ran out, or its workspace was deleted, or, for an
    /// offer, its person was removed. An offer made to someone else answers
    /// this too.
    Gone,
    /// Whoever made it can't manage the workspace now. It is not spent.
    MakerCannotManage,
    /// They are blocked. It is not spent.
    Blocked,
    /// They are a member already. Their roles are as they were, and it is
    /// not spent.
    AlreadyMember,
}

/// The answer of withdrawing an invitation or an offer, or of declining an
/// offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Withdraw {
    /// It waits no longer.
    Withdrawn,
    /// None was waiting.
    Gone,
}

/// The answer of
/// [`WorkspaceStore::show_in_searches`](super::WorkspaceStore::show_in_searches).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchShow {
    /// The person's yes is held.
    Shown,
    /// Nothing could let them in: they are blocked, or they are no member
    /// and the workspace has no rule.
    NoWayIn,
    /// No such workspace.
    NoWorkspace,
}

/// The answer of a call that moves one person's generation, or everyone's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttributesChange {
    /// The generation moved, and the event's receipt for this person, or for
    /// everyone, is held if an event was named.
    Applied,
    /// That receipt is held already, so an earlier call made this change. It
    /// changed nothing now. This is a success: the event was dealt with.
    Repeat,
}

/// The numbers that say whether an answer about a person's attributes is
/// still good (ADR-0030 D140), from one read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AttributeFreshness {
    /// The person's generation: 0 until it first moves.
    pub person: u64,
    /// Everyone's generation: 0 until it first moves.
    pub everyone: u64,
    /// The least revision that will do, for each attribute name an event
    /// has named one for. An answer that gives no revision is below any
    /// floor, a floor of 0 included.
    pub floors: BTreeMap<AttributeName, u64>,
}

/// How someone stands with the workspace that has a name.
// One answer per call, moved once: boxing the largest variant would only
// change the public type for a few bytes.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspaceStanding {
    /// No workspace has the name now.
    NoWorkspace,
    /// They are blocked, so nothing here lets them in. A membership or a
    /// rule that would is not in the answer.
    Blocked(Workspace),
    /// They are not blocked. This alone doesn't let them in: `member` or a
    /// rule they match does.
    Open {
        /// The workspace.
        workspace: Workspace,
        /// Their membership, if they are named.
        member: Option<WorkspaceMember>,
        /// Every rule of the workspace. Which ones they match is not the
        /// store's to know.
        rules: Vec<WorkspaceRule>,
        /// Whether they said yes to finding it in searches (ADR-0030
        /// D138). It gives no access.
        in_searches: bool,
    },
}

/// What a request needs to be decided (ADR-0030 D129, D132), from one
/// read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceAccess {
    /// How the person stands with the workspace.
    pub standing: WorkspaceStanding,
    /// What their attributes have to be as fresh as.
    pub freshness: AttributeFreshness,
}

/// Everything a workspace's managers see, from one read. No list is in a
/// particular order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceRoster {
    /// The workspace.
    pub workspace: Workspace,
    /// Its members, blocked ones included.
    pub members: Vec<WorkspaceMember>,
    /// Its rules.
    pub rules: Vec<WorkspaceRule>,
    /// Who is blocked.
    pub blocks: Vec<WorkspaceBlock>,
    /// The invitations not yet used, withdrawn or expired. One whose maker
    /// can't manage now is here too, so that it can be withdrawn.
    pub invitations: Vec<WorkspaceInvitation>,
    /// The offers not yet answered, withdrawn or expired, on the same
    /// terms.
    pub offers: Vec<WorkspaceOffer>,
}
