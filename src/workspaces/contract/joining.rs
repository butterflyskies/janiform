//! The cases about invitations and offers, and what the other files need to
//! make and accept either in the same words.

use super::*;

/// The two ways to be let in. An offer follows the invitation's rules
/// (ADR-0030 D133), so the cases about those run for each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Way {
    Invitation,
    Offer,
}

pub(super) const WAYS: [Way; 2] = [Way::Invitation, Way::Offer];

/// What making either one answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Put {
    Made,
    MakerCannotManage,
    TooLong,
    Exists,
    Blocked,
    AlreadyMember,
    NoWorkspace,
}

/// The role an invitation or an offer of the contract gives.
pub(super) const INVITED_AS: &str = "invited";

pub(super) fn invitation(key: &str, at: &WorkspaceId, lifetime: Duration) -> NewInvitation {
    NewInvitation {
        id: InvitationId::new(key),
        digest: InvitationDigest::of(key),
        workspace: at.clone(),
        grant: role(INVITED_AS),
        label: "ünchecked".into(),
        lifetime,
    }
}

pub(super) fn offer(key: &str, at: &WorkspaceId, to: &str, lifetime: Duration) -> NewOffer {
    NewOffer {
        id: OfferId::new(key),
        workspace: at.clone(),
        to: person(to),
        grant: role(INVITED_AS),
        label: "ünchecked".into(),
        message: Some("Join üs".into()),
        lifetime,
    }
}

/// Makes an invitation or an offer that `key` names. An offer is made to
/// `to`; an invitation is for whoever uses it.
pub(super) async fn make(
    s: &dyn WorkspaceStore,
    way: Way,
    key: &str,
    at: &WorkspaceId,
    to: &str,
    lifetime: Duration,
    by: Actor,
) -> Result<Put, String> {
    Ok(match way {
        Way::Invitation => match call!(s.invite(invitation(key, at, lifetime), by)) {
            InvitationPut::Invited => Put::Made,
            InvitationPut::MakerCannotManage => Put::MakerCannotManage,
            InvitationPut::TooLong => Put::TooLong,
            InvitationPut::Exists => Put::Exists,
            InvitationPut::NoWorkspace => Put::NoWorkspace,
        },
        Way::Offer => match call!(s.make_offer(offer(key, at, to, lifetime), by)) {
            OfferPut::Offered { .. } => Put::Made,
            OfferPut::MakerCannotManage => Put::MakerCannotManage,
            OfferPut::TooLong => Put::TooLong,
            OfferPut::Exists => Put::Exists,
            OfferPut::Blocked => Put::Blocked,
            OfferPut::AlreadyMember => Put::AlreadyMember,
            OfferPut::NoWorkspace => Put::NoWorkspace,
        },
    })
}

/// Makes one that has to be made.
pub(super) async fn made(
    s: &dyn WorkspaceStore,
    way: Way,
    key: &str,
    at: &WorkspaceId,
    to: &str,
    by: Actor,
) -> Outcome {
    let got = make(s, way, key, at, to, LIVE, by).await?;
    ensure_eq!(got, Put::Made, "making {way:?} {key}");
    Ok(())
}

/// Has the person `who` accept the one that `key` names.
pub(super) async fn accept(
    s: &dyn WorkspaceStore,
    way: Way,
    key: &str,
    who: &str,
) -> Result<WorkspaceJoin, String> {
    Ok(match way {
        Way::Invitation => call!(s.accept_invitation(InvitationDigest::of(key), person(who))),
        Way::Offer => call!(s.accept_offer(OfferId::new(key), person(who), MemberKind::Person)),
    })
}

/// Has Alice withdraw the one that `key` names.
pub(super) async fn withdraw(
    s: &dyn WorkspaceStore,
    way: Way,
    key: &str,
    at: &WorkspaceId,
) -> Result<Withdraw, String> {
    Ok(match way {
        Way::Invitation => {
            call!(s.withdraw_invitation(at.clone(), InvitationId::new(key), by("alice")))
        }
        Way::Offer => call!(s.withdraw_offer(at.clone(), OfferId::new(key), by("alice"))),
    })
}

/// Fails the case unless `who` accepts and is then a member with what was
/// offered.
async fn joins(s: &dyn WorkspaceStore, way: Way, key: &str, at: &str, who: &str) -> Outcome {
    let got = accept(s, way, key, who).await?;
    ensure_eq!(
        got,
        WorkspaceJoin::Joined(workspace(at)),
        "{who} accepts {way:?} {key}"
    );
    ensure_eq!(
        membership(s, at, who).await?,
        Some(joined(who, MemberKind::Person)),
        "{who} after accepting {way:?} {key}"
    );
    ensure!(
        in_searches(s, at, who).await?,
        "{who} accepted {way:?} {key} and has not said yes to the workspace"
    );
    Ok(())
}

/// The member that accepting makes of `who`.
fn joined(who: &str, kind: MemberKind) -> WorkspaceMember {
    WorkspaceMember {
        label: "ünchecked".into(),
        ..member(who, kind, role(INVITED_AS))
    }
}

pub(super) async fn workspace_invitation_used_once([a, b]: Handles) -> Outcome {
    let work = alices(&*a, "work").await?;
    let other = alices(&*a, "other").await?;
    made(&*a, Way::Invitation, "one", &work, "", by("alice")).await?;

    let digest = InvitationDigest::of("one");
    for again in ["", " again"] {
        let Some((at, shown)) = call!(b.invitation(digest)) else {
            return Err(format!("an invitation that waits, shown{again}: None"));
        };
        ensure_eq!(at, workspace("work"), "its workspace");
        ensure_eq!(
            shown.expires_at.duration_since(shown.made_at).ok(),
            Some(LIVE),
            "how long it lasts"
        );
        let want = WorkspaceInvitation {
            id: InvitationId::new("one"),
            workspace: work.clone(),
            grant: role(INVITED_AS),
            label: "ünchecked".into(),
            made_by: row_by("alice"),
            made_at: shown.made_at,
            expires_at: shown.expires_at,
        };
        ensure_eq!(&shown, &want, "an invitation as it is shown{again}");
        ensure_eq!(
            roster(&*a, &work).await?.invitations,
            vec![want],
            "the invitations its managers see"
        );
    }
    ensure_eq!(
        membership(&*a, "work", "bob").await?,
        None,
        "Bob after the invitation was only shown"
    );
    let unknown = InvitationDigest::of("ones");
    ensure_eq!(call!(b.invitation(unknown)), None, "a secret never made");
    let got = call!(b.accept_invitation(unknown, person("bob")));
    ensure_eq!(got, WorkspaceJoin::Gone, "accepting a secret never made");

    let new = invitation("two", &work, LIVE);
    let same_id = NewInvitation {
        id: InvitationId::new("one"),
        ..new.clone()
    };
    let same_digest = NewInvitation { digest, ..new };
    for (what, new) in [("id", same_id), ("digest", same_digest)] {
        let got = call!(b.invite(new, by("alice")));
        ensure_eq!(
            got,
            InvitationPut::Exists,
            "a second invitation with one {what}"
        );
    }

    joins(&*b, Way::Invitation, "one", "work", "bob").await?;
    ensure_eq!(
        call!(a.invitation(digest)),
        None,
        "a used invitation, shown"
    );
    for who in ["bob", "carol"] {
        let got = accept(&*a, Way::Invitation, "one", who).await?;
        ensure_eq!(got, WorkspaceJoin::Gone, "{who} accepts a used invitation");
    }
    ensure_eq!(
        membership(&*b, "work", "carol").await?,
        None,
        "Carol after a used invitation"
    );
    let got = withdraw(&*a, Way::Invitation, "one", &work).await?;
    ensure_eq!(got, Withdraw::Gone, "withdrawing a used invitation");

    made(&*a, Way::Invitation, "three", &work, "", by("alice")).await?;
    let got = withdraw(&*b, Way::Invitation, "three", &other).await?;
    ensure_eq!(got, Withdraw::Gone, "withdrawing another workspace's");
    let got = withdraw(&*b, Way::Invitation, "three", &work).await?;
    ensure_eq!(got, Withdraw::Withdrawn, "withdrawing an invitation");
    let got = accept(&*a, Way::Invitation, "three", "carol").await?;
    ensure_eq!(got, WorkspaceJoin::Gone, "accepting a withdrawn invitation");
    Ok(())
}

pub(super) async fn workspace_offer_answered_by_its_recipient([a, b]: Handles) -> Outcome {
    let work = alices(&*a, "work").await?;
    let choir = alices(&*a, "choir").await?;
    made(&*a, Way::Offer, "to-work", &work, "bob", by("alice")).await?;
    made(&*a, Way::Offer, "to-choir", &choir, "bob", by("alice")).await?;
    let got = make(
        &*b,
        Way::Offer,
        "to-work",
        &choir,
        "carol",
        LIVE,
        by("alice"),
    )
    .await?;
    ensure_eq!(got, Put::Exists, "a second offer with one id");

    let mut seen = call!(b.offers_to(person("bob")));
    seen.sort_by(|(_, x), (_, y)| y.id.cmp(&x.id));
    let ids: Vec<_> = seen
        .iter()
        .map(|(w, o)| (w.id.clone(), o.id.clone()))
        .collect();
    ensure_eq!(
        ids,
        vec![
            (work.clone(), OfferId::new("to-work")),
            (choir.clone(), OfferId::new("to-choir"))
        ],
        "the offers to Bob"
    );
    let (at, shown) = &seen[0];
    ensure_eq!(at, &workspace("work"), "an offer's workspace");
    ensure_eq!(
        shown.expires_at.duration_since(shown.made_at).ok(),
        Some(LIVE),
        "how long an offer lasts"
    );
    let want = WorkspaceOffer {
        id: OfferId::new("to-work"),
        workspace: work.clone(),
        to: person("bob"),
        grant: role(INVITED_AS),
        label: "ünchecked".into(),
        message: Some("Join üs".into()),
        made_by: row_by("alice"),
        made_at: shown.made_at,
        expires_at: shown.expires_at,
    };
    ensure_eq!(shown, &want, "an offer as it is shown");
    ensure_eq!(
        roster(&*a, &work).await?.offers,
        vec![want],
        "the offers its managers see"
    );
    ensure_eq!(
        membership(&*a, "work", "bob").await?,
        None,
        "Bob before he accepts"
    );
    ensure!(
        !in_searches(&*a, "work", "bob").await?,
        "an offer nobody accepted is in a search"
    );

    for other in [person("mallory"), namesake("bob")] {
        let id = OfferId::new("to-work");
        ensure_eq!(call!(b.offers_to(other.clone())), vec![], "their offers");
        let got = call!(b.accept_offer(id.clone(), other.clone(), MemberKind::Person));
        ensure_eq!(got, WorkspaceJoin::Gone, "{other:?} accepts Bob's offer");
        let got = call!(b.decline_offer(id, other.clone()));
        ensure_eq!(got, Withdraw::Gone, "{other:?} declines Bob's offer");
    }
    joins(&*b, Way::Offer, "to-work", "work", "bob").await?;
    let got = accept(&*a, Way::Offer, "to-work", "bob").await?;
    ensure_eq!(got, WorkspaceJoin::Gone, "accepting an offer again");

    let id = OfferId::new("to-choir");
    let got = call!(b.decline_offer(id.clone(), person("bob")));
    ensure_eq!(got, Withdraw::Withdrawn, "declining an offer");
    let got = call!(a.decline_offer(id, person("bob")));
    ensure_eq!(got, Withdraw::Gone, "declining it again");
    let got = accept(&*a, Way::Offer, "to-choir", "bob").await?;
    ensure_eq!(got, WorkspaceJoin::Gone, "accepting a declined offer");
    ensure_eq!(
        membership(&*b, "choir", "bob").await?,
        None,
        "Bob where he declined"
    );

    made(&*a, Way::Offer, "to-bot", &choir, "bot", by("alice")).await?;
    let got = call!(b.accept_offer(OfferId::new("to-bot"), person("bot"), MemberKind::Agent));
    ensure_eq!(
        got,
        WorkspaceJoin::Joined(workspace("choir")),
        "an agent accepts"
    );
    ensure_eq!(
        membership(&*a, "choir", "bot").await?,
        Some(joined("bot", MemberKind::Agent)),
        "an agent that accepted"
    );

    made(&*a, Way::Offer, "again", &choir, "bob", by("alice")).await?;
    let got = withdraw(&*b, Way::Offer, "again", &work).await?;
    ensure_eq!(got, Withdraw::Gone, "withdrawing another workspace's offer");
    let got = withdraw(&*b, Way::Offer, "again", &choir).await?;
    ensure_eq!(got, Withdraw::Withdrawn, "withdrawing an offer");
    let got = accept(&*a, Way::Offer, "again", "bob").await?;
    ensure_eq!(got, WorkspaceJoin::Gone, "accepting a withdrawn offer");
    Ok(())
}

pub(super) async fn workspace_offer_replaces_the_one_waiting([a, b]: Handles) -> Outcome {
    let work = alices(&*a, "work").await?;
    let choir = alices(&*a, "choir").await?;
    let put = async |key: &str, at: &WorkspaceId, to: &str| {
        Ok::<_, String>(call!(b.make_offer(offer(key, at, to, LIVE), by("alice"))))
    };
    let fresh = OfferPut::Offered { replaced: None };
    ensure_eq!(put("first", &work, "bob").await?, fresh.clone(), "an offer");
    ensure_eq!(
        put("carols", &work, "carol").await?,
        fresh.clone(),
        "another's"
    );
    ensure_eq!(
        put("choirs", &choir, "bob").await?,
        fresh.clone(),
        "elsewhere"
    );
    let over = INVITATION_LIFETIME + Duration::from_nanos(1);
    let got = call!(b.make_offer(offer("over", &work, "bob", over), by("alice")));
    ensure_eq!(got, OfferPut::TooLong, "an offer for more than seven days");
    ensure_eq!(
        put("second", &work, "bob").await?,
        OfferPut::Offered {
            replaced: Some(OfferId::new("first"))
        },
        "a second offer to the same person from one workspace, after one was refused as too long"
    );
    let mut waiting: Vec<_> = roster(&*a, &work)
        .await?
        .offers
        .into_iter()
        .map(|o| o.id)
        .collect();
    waiting.sort();
    ensure_eq!(
        waiting,
        vec![OfferId::new("carols"), OfferId::new("second")],
        "the offers waiting in that workspace"
    );
    let got = accept(&*a, Way::Offer, "first", "bob").await?;
    ensure_eq!(got, WorkspaceJoin::Gone, "accepting a replaced offer");
    joins(&*a, Way::Offer, "second", "work", "bob").await?;
    joins(&*a, Way::Offer, "choirs", "choir", "bob").await?;
    joins(&*a, Way::Offer, "carols", "work", "carol").await
}

pub(super) async fn workspace_join_runs_out([a, b]: Handles) -> Outcome {
    let work = alices(&*a, "work").await?;
    for way in WAYS {
        let over = INVITATION_LIFETIME + Duration::from_nanos(1);
        let got = make(&*a, way, "over", &work, "bob", over, by("alice")).await?;
        ensure_eq!(got, Put::TooLong, "{way:?} for more than seven days");
        let got = accept(&*b, way, "over", "bob").await?;
        ensure_eq!(got, WorkspaceJoin::Gone, "{way:?} refused for its lifetime");
        let whole = INVITATION_LIFETIME;
        let got = make(&*a, way, "whole", &work, "dana", whole, by("alice")).await?;
        ensure_eq!(got, Put::Made, "{way:?} for seven days");
        for (key, lifetime) in [("short", SHORT), ("none", Duration::ZERO)] {
            let got = make(&*a, way, key, &work, key, lifetime, by("alice")).await?;
            ensure_eq!(got, Put::Made, "{way:?} for {lifetime:?}");
        }
    }
    let_run_out().await;
    for key in ["short", "none"] {
        let shown = call!(b.invitation(InvitationDigest::of(key)));
        ensure_eq!(shown, None, "an invitation that ran out, shown");
        ensure_eq!(
            call!(b.offers_to(person(key))),
            vec![],
            "the offers to someone whose only one ran out"
        );
        for way in WAYS {
            let got = accept(&*b, way, key, key).await?;
            ensure_eq!(got, WorkspaceJoin::Gone, "accepting {way:?} that ran out");
            let got = withdraw(&*a, way, key, &work).await?;
            ensure_eq!(got, Withdraw::Gone, "withdrawing {way:?} that ran out");
        }
        let got = call!(b.decline_offer(OfferId::new(key), person(key)));
        ensure_eq!(got, Withdraw::Gone, "declining an offer that ran out");
        ensure_eq!(membership(&*a, "work", key).await?, None, "who was late");
    }
    let seen = roster(&*a, &work).await?;
    ensure!(
        seen.invitations.len() == 1 && seen.offers.len() == 1,
        "what waits once the rest ran out: {seen:?}"
    );
    let got = call!(b.make_offer(offer("late", &work, "short", LIVE), by("alice")));
    ensure_eq!(
        got,
        OfferPut::Offered { replaced: None },
        "an offer to someone whose last one ran out"
    );
    Ok(())
}

/// The ways someone stops being able to manage.
#[derive(Debug, Clone, Copy)]
pub(super) enum Loss {
    Removed,
    Demoted,
    Blocked,
}

pub(super) const LOSSES: [Loss; 3] = [Loss::Removed, Loss::Demoted, Loss::Blocked];

/// Has `actor` take `Manage` from `subject`: whether they lost it, or were
/// the last to have it.
pub(super) async fn lose(
    s: &dyn WorkspaceStore,
    loss: Loss,
    at: &WorkspaceId,
    subject: &str,
    actor: &str,
) -> Result<bool, String> {
    let (at, who, actor) = (at.clone(), person(subject), by(actor));
    match loss {
        Loss::Removed => match call!(s.remove_member(at, who, actor)) {
            MemberRemove::Removed => Ok(true),
            MemberRemove::LastManager => Ok(false),
            other => Err(format!("removing {subject}: {other:?}")),
        },
        Loss::Demoted => match call!(s.set_grant(at, who, role("reader"), actor)) {
            GrantSet::Changed => Ok(true),
            GrantSet::LastManager => Ok(false),
            other => Err(format!("demoting {subject}: {other:?}")),
        },
        Loss::Blocked => match call!(s.block(at, a_block(subject), actor)) {
            MemberBlock::Blocked => Ok(true),
            MemberBlock::LastManager => Ok(false),
            other => Err(format!("blocking {subject}: {other:?}")),
        },
    }
}

/// Gives `subject` back what `loss` took.
async fn restore(s: &dyn WorkspaceStore, loss: Loss, at: &WorkspaceId, subject: &str) -> Outcome {
    match loss {
        Loss::Removed => {
            add(
                s,
                at,
                member(subject, MemberKind::Person, managing("admin")),
            )
            .await
        }
        Loss::Demoted => {
            let (who, grant) = (person(subject), managing("admin"));
            let got = call!(s.set_grant(at.clone(), who, grant, by("alice")));
            ensure_eq!(got, GrantSet::Changed, "promoting {subject} again");
            Ok(())
        }
        Loss::Blocked => {
            let got = call!(s.unblock(at.clone(), person(subject), by("alice")));
            ensure_eq!(got, MemberUnblock::Unblocked, "unblocking {subject}");
            Ok(())
        }
    }
}

pub(super) async fn workspace_join_needs_its_maker([a, b]: Handles) -> Outcome {
    let work = alices(&*a, "work").await?;
    add(
        &*a,
        &work,
        member("bob", MemberKind::Person, managing("admin")),
    )
    .await?;
    add(
        &*a,
        &work,
        member("reader", MemberKind::Person, role("reader")),
    )
    .await?;
    add(
        &*a,
        &work,
        member("bot", MemberKind::Agent, managing("admin")),
    )
    .await?;
    add(
        &*a,
        &work,
        member("kept-out", MemberKind::Person, managing("admin")),
    )
    .await?;
    block(&*a, &work, "kept-out").await?;
    for way in WAYS {
        for maker in ["stranger", "reader", "bot", "kept-out"] {
            let got = make(&*b, way, "no", &work, "carol", LIVE, by(maker)).await?;
            ensure_eq!(got, Put::MakerCannotManage, "{maker} makes {way:?}");
        }
        for loss in LOSSES {
            let key = format!("{way:?}-{loss:?}");
            let guest = format!("guest-{key}");
            made(&*b, way, &key, &work, &guest, by("bob")).await?;
            let lost = lose(&*a, loss, &work, "bob", "alice").await?;
            ensure!(lost, "Bob is not the last manager, and stays one");
            let got = accept(&*b, way, &key, &guest).await?;
            ensure_eq!(
                got,
                WorkspaceJoin::MakerCannotManage,
                "accepting {way:?} once its maker was {loss:?}"
            );
            ensure_eq!(
                membership(&*a, "work", &guest).await?,
                None,
                "who accepted {way:?} once its maker was {loss:?}"
            );
            let shown = match way {
                Way::Invitation => call!(a.invitation(InvitationDigest::of(&key))).is_some(),
                Way::Offer => !call!(a.offers_to(person(&guest))).is_empty(),
            };
            ensure!(!shown, "{way:?} is shown once its maker was {loss:?}");
            restore(&*a, loss, &work, "bob").await?;
            joins(&*b, way, &key, "work", &guest).await?;
        }
        let key = format!("{way:?}-host");
        made(&*a, way, &key, &work, &key, Actor::Host(HOST)).await?;
        joins(&*b, way, &key, "work", &key).await?;
    }
    Ok(())
}

pub(super) async fn workspace_join_never_changes_a_member([a, b]: Handles) -> Outcome {
    let work = alices(&*a, "work").await?;
    for way in WAYS {
        let key = format!("{way:?}");
        made(&*a, way, &key, &work, "bob", by("alice")).await?;
        let bob = member("bob", MemberKind::Person, role("editor"));
        add(&*a, &work, bob.clone()).await?;
        let got = accept(&*b, way, &key, "bob").await?;
        ensure_eq!(
            got,
            WorkspaceJoin::AlreadyMember,
            "a member accepts {way:?}"
        );
        ensure_eq!(
            membership(&*a, "work", "bob").await?,
            Some(bob),
            "a member who accepted {way:?}"
        );
        // Removing Bob ends his offer, so whether it was spent is read first.
        let seen = roster(&*b, &work).await?;
        let waiting = match way {
            Way::Invitation => seen.invitations.len(),
            Way::Offer => seen.offers.len(),
        };
        ensure_eq!(waiting, 1, "{way:?} that waits once a member accepted it");
        ensure!(
            lose(&*a, Loss::Removed, &work, "bob", "alice").await?,
            "Bob is no manager, and can't be removed"
        );
        if way == Way::Invitation {
            joins(&*b, way, &key, "work", "bob").await?;
            ensure!(
                lose(&*a, Loss::Removed, &work, "bob", "alice").await?,
                "Bob is no manager, and can't be removed"
            );
        }
    }
    let got = make(&*b, Way::Offer, "to-her", &work, "alice", LIVE, by("alice")).await?;
    ensure_eq!(got, Put::AlreadyMember, "an offer to a member");
    Ok(())
}

pub(super) async fn workspace_removal_ends_their_offer([a, b]: Handles) -> Outcome {
    for remover in ["alice", "bob"] {
        let [choir, work] = ["choir", "work"].map(|at| format!("{at}-{remover}"));
        for at in [&choir, &work] {
            alices(&*a, at).await?;
        }
        let key = |what: &str| format!("{what}-{remover}");
        let ended = key("bobs");
        let kept = [
            (key("elsewhere"), &work, person("bob")),
            (key("namesakes"), &choir, namesake("bob")),
            (key("carols"), &choir, person("carol")),
        ];
        made(&*a, Way::Offer, &ended, &id(&choir), "bob", by("alice")).await?;
        for (key, at, to) in &kept {
            let new = NewOffer {
                to: to.clone(),
                ..offer(key, &id(at), "", LIVE)
            };
            let got = call!(a.make_offer(new, by("alice")));
            ensure_eq!(got, OfferPut::Offered { replaced: None }, "offering {key}");
        }

        let link = key("link");
        made(&*a, Way::Invitation, &link, &id(&choir), "", by("alice")).await?;
        joins(&*b, Way::Invitation, &link, &choir, "bob").await?;
        ensure!(
            lose(&*b, Loss::Removed, &id(&choir), "bob", remover).await?,
            "Bob is no manager, and can't be removed"
        );
        let got = accept(&*a, Way::Offer, &ended, "bob").await?;
        ensure_eq!(
            got,
            WorkspaceJoin::Gone,
            "Bob, removed by {remover}, accepts an offer made before that"
        );
        ensure_eq!(membership(&*b, &choir, "bob").await?, None, "Bob, removed");
        for (key, at, to) in kept {
            let got = call!(a.accept_offer(OfferId::new(&key), to.clone(), MemberKind::Person));
            ensure_eq!(
                got,
                WorkspaceJoin::Joined(workspace(at)),
                "accepting {key} once Bob is removed from the choir"
            );
            let members = roster(&*b, &id(at)).await?.members;
            ensure!(
                members.iter().any(|m| m.who == to),
                "the members after {key} was accepted: {members:?}"
            );
        }
        ensure_eq!(
            roster(&*b, &id(&choir)).await?.offers,
            vec![],
            "the offers that wait once the others are accepted"
        );

        made(
            &*a,
            Way::Offer,
            &key("new"),
            &id(&choir),
            "bob",
            by("alice"),
        )
        .await?;
        joins(&*b, Way::Offer, &key("new"), &choir, "bob").await?;
    }
    // Removed while blocked: the block stays, and lifting it brings back
    // no offer.
    let work = alices(&*a, "work").await?;
    made(&*a, Way::Offer, "to-dave", &work, "dave", by("alice")).await?;
    let dave = member("dave", MemberKind::Person, role("reader"));
    add(&*a, &work, dave).await?;
    block(&*a, &work, "dave").await?;
    ensure!(
        lose(&*b, Loss::Removed, &work, "dave", "alice").await?,
        "Dave is no manager, and can't be removed"
    );
    let got = call!(a.unblock(work.clone(), person("dave"), by("alice")));
    ensure_eq!(got, MemberUnblock::Unblocked, "unblocking them");
    ensure_eq!(
        accept(&*b, Way::Offer, "to-dave", "dave").await?,
        WorkspaceJoin::Gone,
        "an offer made before they were blocked, removed and unblocked"
    );
    Ok(())
}

pub(super) async fn workspace_join_keeps_a_blocked_person_out([a, b]: Handles) -> Outcome {
    let work = alices(&*a, "work").await?;
    for way in WAYS {
        let key = format!("{way:?}");
        made(&*a, way, &key, &work, &key, by("alice")).await?;
        block(&*a, &work, &key).await?;
        let got = accept(&*b, way, &key, &key).await?;
        ensure_eq!(
            got,
            WorkspaceJoin::Blocked,
            "someone blocked accepts {way:?}"
        );
        ensure_eq!(
            standing(&*a, "work", &key).await?,
            WorkspaceStanding::Blocked(workspace("work")),
            "someone blocked who accepted {way:?}"
        );
        ensure_eq!(call!(a.offers_to(person(&key))), vec![], "their offers");
        let got = call!(a.unblock(work.clone(), person(&key), by("alice")));
        ensure_eq!(got, MemberUnblock::Unblocked, "unblocking them");
        ensure_eq!(
            membership(&*a, "work", &key).await?,
            None,
            "someone unblocked who had accepted {way:?} while blocked"
        );
        joins(&*b, way, &key, "work", &key).await?;
    }
    block(&*a, &work, "eve").await?;
    let got = make(&*b, Way::Offer, "to-eve", &work, "eve", LIVE, by("alice")).await?;
    ensure_eq!(got, Put::Blocked, "an offer to someone blocked");
    Ok(())
}

pub(super) async fn workspace_first_refusal_is_answered([a, b]: Handles) -> Outcome {
    let work = alices(&*a, "work").await?;
    let got = call!(b.create(new_workspace("work", "bob"), by("bob")));
    ensure_eq!(got, WorkspaceCreate::IdTaken, "an id and a name both taken");
    let got = call!(b.create(new_workspace("work", "alice"), by("mallory")));
    ensure_eq!(
        got,
        WorkspaceCreate::NotTheActor,
        "Mallory makes one for Alice under an id that is taken"
    );

    let over = INVITATION_LIFETIME + Duration::from_nanos(1);
    for (at, want) in [
        (&id("never-made"), Put::NoWorkspace),
        (&work, Put::MakerCannotManage),
    ] {
        for way in WAYS {
            let got = make(&*b, way, "over", at, "dave", over, by("mallory")).await?;
            ensure_eq!(
                got,
                want.clone(),
                "a stranger's {way:?} to {at:?} for more than seven days"
            );
        }
    }

    let carol = member("carol", MemberKind::Person, managing("admin"));
    add(&*a, &work, carol).await?;
    for way in WAYS {
        made(&*a, way, "carols", &work, "bob", by("carol")).await?;
        let got = make(&*b, way, "carols", &work, "dave", over, by("alice")).await?;
        ensure_eq!(
            got,
            Put::TooLong,
            "{way:?} for more than seven days, under an id that is held"
        );
    }
    let bob = member("bob", MemberKind::Person, role("reader"));
    add(&*a, &work, bob.clone()).await?;
    block(&*a, &work, "bob").await?;
    let got = call!(b.add_member(work.clone(), bob, HOST));
    ensure_eq!(got, MemberAdd::Blocked, "the host adds a blocked member");
    let got = make(&*b, Way::Offer, "carols", &work, "bob", LIVE, by("alice")).await?;
    ensure_eq!(
        got,
        Put::Exists,
        "an offer to someone blocked, under an id that is held"
    );
    let got = make(&*b, Way::Offer, "new", &work, "bob", LIVE, by("alice")).await?;
    ensure_eq!(got, Put::Blocked, "an offer to a blocked member");
    for way in WAYS {
        let got = accept(&*b, way, "carols", "bob").await?;
        ensure_eq!(
            got,
            WorkspaceJoin::Blocked,
            "a blocked member accepts {way:?}"
        );
    }
    ensure!(
        lose(&*a, Loss::Demoted, &work, "carol", "alice").await?,
        "Carol is not the last manager, and stays one"
    );
    for way in WAYS {
        let got = accept(&*b, way, "carols", "bob").await?;
        ensure_eq!(
            got,
            WorkspaceJoin::MakerCannotManage,
            "a blocked member accepts {way:?} whose maker was demoted"
        );
    }
    Ok(())
}
