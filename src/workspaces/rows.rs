//! What a workspace store holds: ids and names, members, rules, blocks,
//! invitations, offers and the history of their changes (ADR-0030 D127).

use std::collections::BTreeSet;
use std::time::{Duration, SystemTime};

use crate::audit::Actor;
use crate::principal::{string_id, IssuerId, Principal, SubjectId};

string_id!(
    /// A workspace, by the id it keeps for good. Janiform makes it from
    /// random bytes; a deleted workspace's id is never given to another
    /// (ADR-0030 D128).
    #[derive(Debug, PartialOrd, Ord)]
    WorkspaceId
);

string_id!(
    /// The name of a role, as the app declares it.
    #[derive(Debug, PartialOrd, Ord)]
    RoleName
);

string_id!(
    /// The name of an attribute of a person, such as `team`, as the app
    /// declares it.
    #[derive(Debug, PartialOrd, Ord)]
    AttributeName
);

string_id!(
    /// An invitation, by the id that records and pages name it with. It is
    /// not the secret, and lets nobody in.
    #[derive(Debug, PartialOrd, Ord)]
    InvitationId
);

string_id!(
    /// An offer of a place, by its id. Only the person or agent it is made
    /// to can accept it, so the id is no secret.
    #[derive(Debug, PartialOrd, Ord)]
    OfferId
);

/// A workspace's address name: the `work` of `/w/work`. It is given to one
/// workspace and never to a second, even after a delete (ADR-0030 D128).
///
/// It is 1 to [`WorkspaceName::MAX_LEN`] lowercase ASCII letters, digits
/// and hyphens, and starts and ends with a letter or a digit, so it is one
/// path segment that needs no escaping, and two names that differ only in
/// case or in look-alike letters can't both exist.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WorkspaceName(String);

/// A text that is not a [`WorkspaceName`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "a workspace name is 1 to {max} lowercase letters, digits and hyphens, and starts and ends \
     with a letter or a digit",
    max = WorkspaceName::MAX_LEN
)]
pub struct WorkspaceNameError;

impl WorkspaceName {
    /// The longest name, in bytes.
    pub const MAX_LEN: usize = 63;

    /// Checks `value` and wraps it.
    ///
    /// # Errors
    ///
    /// [`WorkspaceNameError`] when `value` is not of the form the type
    /// describes. It is never changed to fit: `Work` is refused, not
    /// lowercased.
    pub fn new(value: impl Into<String>) -> Result<Self, WorkspaceNameError> {
        let value = value.into();
        let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        let bytes = value.as_bytes();
        let ends_plain =
            bytes.first().copied().is_some_and(plain) && bytes.last().copied().is_some_and(plain);
        if ends_plain
            && bytes.len() <= Self::MAX_LEN
            && bytes.iter().all(|&b| plain(b) || b == b'-')
        {
            Ok(Self(value))
        } else {
            Err(WorkspaceNameError)
        }
    }

    /// The name as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A person, or an agent that is a member as itself: an issuer and a
/// subject, which name someone only together.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WorkspacePerson {
    /// Who vouches for `subject`.
    pub issuer: IssuerId,
    /// The subject, according to `issuer`.
    pub subject: SubjectId,
}

/// The principal's issuer and subject, and nothing of its session.
impl From<&Principal> for WorkspacePerson {
    fn from(p: &Principal) -> Self {
        Self {
            issuer: p.issuer.clone(),
            subject: p.subject.clone(),
        }
    }
}

/// Who made a change, as a row keeps it: an [`Actor`] with no session, and
/// with an owned label, since a store reads it back from its data.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum WorkspaceActor {
    /// A person, or an agent answering an offer made to it.
    Person(WorkspacePerson),
    /// The host, under the label it chose ([`Actor::Host`]).
    Host(String),
}

impl From<&Actor> for WorkspaceActor {
    fn from(actor: &Actor) -> Self {
        match actor {
            Actor::Person(p) => Self::Person(p.into()),
            Actor::Host(label) => Self::Host((*label).to_owned()),
        }
    }
}

/// A workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Workspace {
    /// Its id.
    pub id: WorkspaceId,
    /// Its address name.
    pub name: WorkspaceName,
    /// Its title, in its maker's words.
    pub title: String,
}

/// The roles a membership, a rule, an invitation or an offer gives, and
/// whether they let their holder manage the workspace.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WorkspaceGrant {
    /// The roles, by name. The store reads none of them.
    pub roles: BTreeSet<RoleName>,
    /// Whether one of the roles has `Manage`, as the app declares them
    /// (ADR-0030 D134). The caller says so, because the store knows no
    /// declaration.
    pub manage: bool,
}

/// Whether a member is a person or an agent. Only a person can manage, so
/// only a person counts as a workspace's last manager (ADR-0030 D134).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MemberKind {
    /// Someone who signs in.
    Person,
    /// An agent that is a member as itself. [`WorkspaceGrant::manage`]
    /// gives it nothing.
    Agent,
}

/// A named member of a workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceMember {
    /// Who it is.
    pub who: WorkspacePerson,
    /// A person or an agent.
    pub kind: MemberKind,
    /// What the membership gives.
    pub grant: WorkspaceGrant,
    /// What whoever let them in typed, such as "Bob". It is for reading,
    /// and nothing decides on it.
    pub label: String,
}

/// The value a rule asks an attribute for.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AttributeValue {
    /// A text: the attribute is this text, or is a set that holds it.
    Text(String),
    /// True or false.
    Bool(bool),
}

/// A rule: everyone whose `attribute` is `value`, or is a set that holds
/// it, has `grant` (ADR-0030 D138). A workspace has one rule for each
/// attribute and value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceRule {
    /// The attribute.
    pub attribute: AttributeName,
    /// The value it has to have.
    pub value: AttributeValue,
    /// What the rule gives. It never gives [`WorkspaceGrant::manage`].
    pub grant: WorkspaceGrant,
}

/// Someone kept out of a workspace, whatever else would let them in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceBlock {
    /// Who is kept out. They need not be a member.
    pub who: WorkspacePerson,
    /// What whoever blocked them typed, for reading.
    pub label: String,
}

/// The SHA-256 of an invitation's secret. The store is handed this and
/// never the secret, so a copy of the store lets nobody in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InvitationDigest([u8; 32]);

impl InvitationDigest {
    /// The digest of `secret`, the text the link carries.
    pub fn of(secret: &str) -> Self {
        use sha2::Digest as _;
        Self(sha2::Sha256::digest(secret.as_bytes()).into())
    }

    /// Wraps a digest computed elsewhere, as a store reads it back.
    pub fn from_bytes(digest: [u8; 32]) -> Self {
        Self(digest)
    }

    /// The digest's bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// An invitation that waits to be used (ADR-0030 D133).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceInvitation {
    /// Its id.
    pub id: InvitationId,
    /// The workspace it opens.
    pub workspace: WorkspaceId,
    /// What whoever uses it is given.
    pub grant: WorkspaceGrant,
    /// The label the new member gets.
    pub label: String,
    /// Who made it. It is worth no more than they are.
    pub made_by: WorkspaceActor,
    /// When it was made, on the store's clock.
    pub made_at: SystemTime,
    /// When it stops working, on the store's clock.
    pub expires_at: SystemTime,
}

/// An offer of a place to one named person or agent, waiting for an answer
/// (ADR-0030 D133).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceOffer {
    /// Its id.
    pub id: OfferId,
    /// The workspace it opens.
    pub workspace: WorkspaceId,
    /// Who it is made to. Nobody else can accept or decline it.
    pub to: WorkspacePerson,
    /// What they are given if they accept.
    pub grant: WorkspaceGrant,
    /// The label the new member gets.
    pub label: String,
    /// What its maker wrote to them. It is the maker's own words, and
    /// nothing janiform vouches for.
    pub message: Option<String>,
    /// Who made it. It is worth no more than they are.
    pub made_by: WorkspaceActor,
    /// When it was made, on the store's clock.
    pub made_at: SystemTime,
    /// When it stops working, on the store's clock.
    pub expires_at: SystemTime,
}

/// A workspace to make, with its first manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewWorkspace {
    /// The workspace.
    pub workspace: Workspace,
    /// Who manages it first. They are a [`MemberKind::Person`].
    pub manager: WorkspacePerson,
    /// The roles the manager has beside `Manage`, which they are given
    /// whatever these are.
    pub roles: BTreeSet<RoleName>,
    /// The manager's label.
    pub label: String,
}

/// An invitation to make.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewInvitation {
    /// Its id: fresh random text.
    pub id: InvitationId,
    /// The digest of its secret.
    pub digest: InvitationDigest,
    /// The workspace it opens.
    pub workspace: WorkspaceId,
    /// What whoever uses it is given.
    pub grant: WorkspaceGrant,
    /// The label the new member gets.
    pub label: String,
    /// How long it works, from the store's `now`: at most
    /// [`crate::INVITATION_LIFETIME`], which is what janiform passes.
    pub lifetime: Duration,
}

/// An offer to make.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewOffer {
    /// Its id: fresh random text.
    pub id: OfferId,
    /// The workspace it opens.
    pub workspace: WorkspaceId,
    /// Who it is made to.
    pub to: WorkspacePerson,
    /// What they are given if they accept.
    pub grant: WorkspaceGrant,
    /// The label the new member gets.
    pub label: String,
    /// What its maker writes to them.
    pub message: Option<String>,
    /// How long it works, from the store's `now`: at most
    /// [`crate::INVITATION_LIFETIME`], which is what janiform passes.
    pub lifetime: Duration,
}

/// How a member came to be one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JoinedThrough {
    /// The host added them.
    Host,
    /// They used this invitation.
    Invitation(InvitationId),
    /// They accepted this offer.
    Offer(OfferId),
}

/// One change to a workspace, as its history keeps it (ADR-0030 D135). An
/// invitation is named by its id, never by its secret or its digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspaceChange {
    /// The workspace was made, with this first manager.
    Made(WorkspaceMember),
    /// The workspace was deleted.
    Deleted,
    /// Someone became a member.
    Joined {
        /// The new member.
        member: WorkspaceMember,
        /// How they came in.
        through: JoinedThrough,
    },
    /// A member's roles changed.
    GrantSet {
        /// The member.
        who: WorkspacePerson,
        /// What they had.
        from: WorkspaceGrant,
        /// What they have now.
        to: WorkspaceGrant,
    },
    /// A member was removed. They left if they are also the actor.
    Removed(WorkspacePerson),
    /// A rule was made, or what it gives was changed. The rule as it is
    /// now.
    RuleSet(WorkspaceRule),
    /// A rule was removed. The rule as it was.
    RuleRemoved(WorkspaceRule),
    /// Someone was blocked.
    Blocked(WorkspaceBlock),
    /// A block was lifted.
    Unblocked(WorkspacePerson),
    /// An invitation was made.
    Invited {
        /// The invitation.
        id: InvitationId,
        /// What it gives.
        grant: WorkspaceGrant,
        /// Its label.
        label: String,
    },
    /// An invitation was withdrawn.
    InvitationWithdrawn(InvitationId),
    /// A place was offered.
    Offered {
        /// The offer.
        id: OfferId,
        /// Who it is made to.
        to: WorkspacePerson,
        /// What it gives.
        grant: WorkspaceGrant,
        /// Its label.
        label: String,
        /// The offer that waited for the same person, which this one
        /// replaced.
        replaced: Option<OfferId>,
    },
    /// An offer was withdrawn.
    OfferWithdrawn(OfferId),
    /// The person or agent an offer was made to declined it.
    OfferDeclined(OfferId),
}

/// One row of a workspace's history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceHistoryRow {
    /// The row's place in its workspace's history: 1 for the first, and
    /// one more for each after it, in the order the changes took effect.
    pub seq: u64,
    /// When the change was made, on the store's clock.
    pub at: SystemTime,
    /// Who made it.
    pub by: WorkspaceActor,
    /// The change.
    pub change: WorkspaceChange,
}

/// An event from outside that says attributes changed, by the source that
/// sent it and the source's own id for it (`jti` in a signed event). Two
/// sources can use one id for two events, so only both together name one. One
/// event can be about several people, or everyone: a store holds a receipt
/// for each (ADR-0030 D140).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AttributeEvent {
    /// Who sent it, by a name the app chooses.
    pub source: String,
    /// The source's id for it.
    pub id: String,
}
