//! Texts of any shape, put in every place of a workspace that can hold one, for
//! the tests that compare a SQL store with the memory store.

use std::collections::BTreeSet;

use super::*;
use crate::principal::{IssuerId, Principal, SubjectId};

/// An empty text, two that differ after a NUL, quotes and a backslash, and two
/// characters one of which is outside the basic plane.
pub(crate) const ODD: [&str; 5] = ["", "a\0b", "a\0c", "'\"\\", "\u{1f9b6}\u{feff}"];

/// Puts `odd` in every text a workspace holds, and answers all that is seen of
/// it. `n` makes its name.
pub(crate) async fn walked(store: &dyn WorkspaceStore, n: usize, odd: &str) -> String {
    let who = |issuer: &str| WorkspacePerson {
        issuer: IssuerId::new(issuer),
        subject: SubjectId::new(odd),
    };
    let grant = |manage| WorkspaceGrant {
        roles: BTreeSet::from([RoleName::new(odd)]),
        manage,
    };
    let (w, label) = (|| WorkspaceId::new(odd), || odd.to_owned());
    let name = || WorkspaceName::new(format!("w{n}")).unwrap();
    let alice = || {
        Actor::Person(Principal {
            subject: SubjectId::new(odd),
            issuer: IssuerId::new(odd),
            session: None,
        })
    };
    let mut seen = Vec::new();
    macro_rules! see {
        ($call:expr) => {
            seen.push(format!("{:?}", $call.await.unwrap()))
        };
    }
    let new = NewWorkspace {
        workspace: Workspace {
            id: w(),
            name: name(),
            title: label(),
        },
        manager: who(odd),
        roles: grant(true).roles,
        label: label(),
    };
    see!(store.create(new, alice()));
    let attribute = AttributeName::new(odd);
    let rule = WorkspaceRule {
        attribute: attribute.clone(),
        value: AttributeValue::Text(label()),
        grant: grant(false),
    };
    see!(store.set_rule(w(), rule, alice()));
    let block = WorkspaceBlock {
        who: who("blocked"),
        label: label(),
    };
    see!(store.block(w(), block, alice()));
    let new = NewInvitation {
        id: InvitationId::new(odd),
        digest: InvitationDigest::of(odd),
        workspace: w(),
        grant: grant(false),
        label: label(),
        lifetime: INVITATION_LIFETIME,
    };
    see!(store.invite(new, alice()));
    let new = NewOffer {
        id: OfferId::new(odd),
        workspace: w(),
        to: who("offered"),
        grant: grant(false),
        label: label(),
        message: Some(label()),
        lifetime: INVITATION_LIFETIME,
    };
    see!(store.make_offer(new, alice()));
    see!(store.roster(w()));
    see!(store.offers_to(who("offered")));
    see!(store.accept_invitation(InvitationDigest::of(odd), who("invited")));
    let id = OfferId::new(odd);
    see!(store.accept_offer(id, who("offered"), MemberKind::Agent));
    let sent = EventReceipt {
        event: AttributeEvent {
            source: label(),
            id: label(),
        },
        lifetime: INVITATION_LIFETIME,
    };
    for _ in 0..2 {
        see!(store.move_generation(who(odd), Some(sent.clone())));
        see!(store.move_everyones_generation(Some(sent.clone())));
    }
    see!(store.raise_floors(who(odd), BTreeSet::from([attribute]), 7));
    see!(store.access(name(), who(odd)));
    for (before, most) in [
        (None, usize::MAX),
        (Some(u64::MAX), usize::MAX),
        (Some(3), 1),
        (Some(0), 1),
        (None, 0),
    ] {
        see!(store.history(w(), before, most));
    }
    seen.join("\n")
}
