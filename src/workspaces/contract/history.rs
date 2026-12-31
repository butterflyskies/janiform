//! The cases about a workspace's history (ADR-0030 D135).

use super::joining::{invitation, offer, INVITED_AS};
use super::*;

pub(super) async fn workspace_history_of_every_change([a, b]: Handles) -> Outcome {
    let work = alices(&*a, "work").await?;
    let other = alices(&*a, "other").await?;
    let at = || work.clone();
    let mut want: Vec<(WorkspaceActor, WorkspaceChange)> = vec![(
        row_by("alice"),
        WorkspaceChange::Made(member("alice", MemberKind::Person, managing("admin"))),
    )];
    let mut expect = |by: WorkspaceActor, change| want.push((by, change));
    let label = || "ünchecked".to_owned();
    let invited = |who: &str| WorkspaceMember {
        label: label(),
        ..member(who, MemberKind::Person, role(INVITED_AS))
    };

    let bob = member("bob", MemberKind::Person, role("reader"));
    add(&*a, &work, bob.clone()).await?;
    expect(
        WorkspaceActor::Host(HOST.into()),
        WorkspaceChange::Joined {
            member: bob.clone(),
            through: JoinedThrough::Host,
        },
    );
    call!(b.set_grant(at(), bob.who.clone(), role("editor"), by("alice")));
    expect(
        row_by("alice"),
        WorkspaceChange::GrantSet {
            who: bob.who.clone(),
            from: role("reader"),
            to: role("editor"),
        },
    );
    call!(a.remove_member(at(), bob.who.clone(), by("bob")));
    expect(row_by("bob"), WorkspaceChange::Removed(bob.who.clone()));

    let rule = team("Engineering", role("editor"));
    set_rule(&*a, &work, rule.clone()).await?;
    expect(row_by("alice"), WorkspaceChange::RuleSet(rule.clone()));
    call!(b.remove_rule(
        at(),
        rule.attribute.clone(),
        rule.value.clone(),
        by("alice")
    ));
    expect(row_by("alice"), WorkspaceChange::RuleRemoved(rule));

    block(&*a, &work, "bob").await?;
    expect(row_by("alice"), WorkspaceChange::Blocked(a_block("bob")));
    call!(b.unblock(at(), bob.who.clone(), Actor::Host(HOST)));
    expect(
        WorkspaceActor::Host(HOST.into()),
        WorkspaceChange::Unblocked(bob.who.clone()),
    );

    for key in ["used", "withdrawn"] {
        call!(a.invite(invitation(key, &work, LIVE), by("alice")));
        expect(
            row_by("alice"),
            WorkspaceChange::Invited {
                id: InvitationId::new(key),
                grant: role(INVITED_AS),
                label: label(),
            },
        );
    }
    call!(b.accept_invitation(InvitationDigest::of("used"), person("carol")));
    expect(
        row_by("carol"),
        WorkspaceChange::Joined {
            member: invited("carol"),
            through: JoinedThrough::Invitation(InvitationId::new("used")),
        },
    );
    let id = InvitationId::new("withdrawn");
    call!(b.withdraw_invitation(at(), id.clone(), by("alice")));
    expect(row_by("alice"), WorkspaceChange::InvitationWithdrawn(id));

    for (key, replaced) in [
        ("first", None),
        ("used", Some("first")),
        ("declined", None),
        ("withdrawn", None),
    ] {
        let to = if key == "first" || key == "used" {
            "dana"
        } else {
            key
        };
        call!(a.make_offer(offer(key, &work, to, LIVE), by("alice")));
        expect(
            row_by("alice"),
            WorkspaceChange::Offered {
                id: OfferId::new(key),
                to: person(to),
                grant: role(INVITED_AS),
                label: label(),
                replaced: replaced.map(OfferId::new),
            },
        );
    }
    call!(b.accept_offer(OfferId::new("used"), person("dana"), MemberKind::Person));
    expect(
        row_by("dana"),
        WorkspaceChange::Joined {
            member: invited("dana"),
            through: JoinedThrough::Offer(OfferId::new("used")),
        },
    );
    let id = OfferId::new("declined");
    call!(b.decline_offer(id.clone(), person("declined")));
    expect(row_by("declined"), WorkspaceChange::OfferDeclined(id));
    let id = OfferId::new("withdrawn");
    call!(b.withdraw_offer(at(), id.clone(), by("alice")));
    expect(row_by("alice"), WorkspaceChange::OfferWithdrawn(id));
    call!(a.delete(at(), by("alice")));
    expect(row_by("alice"), WorkspaceChange::Deleted);

    let rows = history_of(&*b, &work).await?;
    let got: Vec<_> = rows
        .iter()
        .map(|r| (r.by.clone(), r.change.clone()))
        .collect();
    for (i, (got, want)) in got.iter().zip(&want).enumerate() {
        ensure_eq!(got, want, "the change in row {}", i + 1);
    }
    ensure_eq!(got.len(), want.len(), "the number of rows");
    let seqs: Vec<u64> = rows.iter().map(|r| r.seq).collect();
    let in_order: Vec<u64> = (1..=want.len() as u64).collect();
    ensure_eq!(seqs, in_order, "the rows' numbers");
    ensure!(
        rows.is_sorted_by_key(|r| r.at),
        "the rows' times go backwards: {rows:?}"
    );

    let mut paged = Vec::new();
    loop {
        let before = paged.last().map(|r: &WorkspaceHistoryRow| r.seq);
        let page = call!(a.history(at(), before, 4));
        ensure!(page.len() <= 4, "a page of 4 has {} rows", page.len());
        if page.is_empty() {
            break;
        }
        ensure!(paged.len() < rows.len(), "the pages have no end");
        paged.extend(page);
    }
    paged.reverse();
    ensure_eq!(paged, rows, "the history read in pages");
    ensure_eq!(call!(a.history(at(), None, 0)), vec![], "no rows asked for");
    ensure_eq!(
        history_of(&*a, &other).await?.len(),
        1,
        "another workspace's rows"
    );
    ensure_eq!(
        history_of(&*a, &super::id("never-made")).await?,
        vec![],
        "the history of an id no workspace has had"
    );
    Ok(())
}

pub(super) async fn workspace_history_leaves_out_refusals([a, b]: Handles) -> Outcome {
    let work = alices(&*a, "work").await?;
    let at = || work.clone();
    let bob = member("bob", MemberKind::Person, role("reader"));
    add(&*a, &work, bob.clone()).await?;
    let rule = team("Engineering", role("editor"));
    set_rule(&*a, &work, rule.clone()).await?;
    block(&*a, &work, "eve").await?;
    joining::made(
        &*a,
        joining::Way::Invitation,
        "live",
        &work,
        "",
        by("alice"),
    )
    .await?;
    joining::made(
        &*a,
        joining::Way::Offer,
        "live",
        &work,
        "carol",
        by("alice"),
    )
    .await?;
    let before = history_of(&*a, &work).await?;

    let (alice, eve, nobody) = (person("alice"), person("eve"), person("nobody"));
    call!(b.create(new_workspace("work", "bob"), by("bob")));
    call!(b.add_member(at(), bob.clone(), HOST));
    call!(b.add_member(
        at(),
        member("eve", MemberKind::Person, role("reader")),
        HOST
    ));
    call!(b.set_grant(at(), alice.clone(), role("reader"), by("alice")));
    call!(b.set_grant(at(), bob.who.clone(), bob.grant.clone(), by("alice")));
    call!(b.set_grant(at(), nobody.clone(), role("reader"), by("alice")));
    call!(b.remove_member(at(), alice.clone(), by("alice")));
    call!(b.remove_member(at(), nobody.clone(), by("alice")));
    call!(b.set_rule(at(), rule.clone(), by("alice")));
    call!(b.set_rule(at(), team("Engineering", managing("editor")), by("alice")));
    let sales = AttributeValue::Text("Sales".into());
    call!(b.remove_rule(at(), rule.attribute.clone(), sales, by("alice")));
    call!(b.block(at(), a_block("alice"), by("bob")));
    call!(b.block(at(), a_block("eve"), by("alice")));
    call!(b.unblock(at(), nobody.clone(), by("alice")));

    let over = INVITATION_LIFETIME + Duration::from_nanos(1);
    call!(b.invite(invitation("new", &work, LIVE), by("bob")));
    call!(b.invite(invitation("new", &work, over), by("alice")));
    call!(b.invite(invitation("live", &work, LIVE), by("alice")));
    let live = InvitationDigest::of("live");
    call!(b.invitation(live));
    call!(b.accept_invitation(live, eve.clone()));
    call!(b.accept_invitation(live, bob.who.clone()));
    call!(b.accept_invitation(InvitationDigest::of("new"), nobody.clone()));
    call!(b.withdraw_invitation(at(), InvitationId::new("new"), by("alice")));

    call!(b.make_offer(offer("new", &work, "nobody", LIVE), by("bob")));
    call!(b.make_offer(offer("new", &work, "nobody", over), by("alice")));
    call!(b.make_offer(offer("live", &work, "nobody", LIVE), by("alice")));
    call!(b.make_offer(offer("new", &work, "eve", LIVE), by("alice")));
    call!(b.make_offer(offer("new", &work, "bob", LIVE), by("alice")));
    let live = OfferId::new("live");
    call!(b.offers_to(person("carol")));
    call!(b.accept_offer(live.clone(), nobody.clone(), MemberKind::Person));
    call!(b.decline_offer(live, nobody));
    call!(b.withdraw_offer(at(), OfferId::new("new"), by("alice")));

    ensure_eq!(
        history_of(&*a, &work).await?,
        before,
        "the history after calls that changed nothing"
    );
    Ok(())
}
