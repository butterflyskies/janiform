//! The cases about a workspace, its members, rules and blocks, and a
//! person's yes to it.

use super::*;

pub(super) async fn workspace_made_with_its_manager([a, b]: Handles) -> Outcome {
    let got = call!(a.create(new_workspace("work", "alice"), by("alice")));
    ensure_eq!(got, WorkspaceCreate::Created, "Alice makes a workspace");
    let alice = member("alice", MemberKind::Person, managing("admin"));
    ensure_eq!(
        standing(&*b, "work", "alice").await?,
        WorkspaceStanding::Open {
            workspace: workspace("work"),
            member: Some(alice.clone()),
            rules: vec![],
            in_searches: true,
        },
        "Alice at the workspace she made"
    );
    ensure_eq!(
        standing(&*b, "work", "bob").await?,
        WorkspaceStanding::Open {
            workspace: workspace("work"),
            member: None,
            rules: vec![],
            in_searches: false,
        },
        "a stranger at Alice's workspace"
    );
    ensure_eq!(
        roster(&*b, &id("work")).await?,
        WorkspaceRoster {
            workspace: workspace("work"),
            members: vec![alice],
            rules: vec![],
            blocks: vec![],
            invitations: vec![],
            offers: vec![],
        },
        "the roster of a new workspace"
    );

    let got = call!(a.create(new_workspace("choir", "bob"), Actor::Host(HOST)));
    ensure_eq!(got, WorkspaceCreate::Created, "the host makes one for Bob");
    ensure_eq!(
        membership(&*b, "choir", "bob").await?,
        Some(member("bob", MemberKind::Person, managing("admin"))),
        "Bob at the workspace the host made for him"
    );
    ensure!(
        !in_searches(&*b, "choir", "bob").await?,
        "Bob has said yes to a workspace the host made for him"
    );

    let got = call!(a.create(new_workspace("trap", "alice"), by("mallory")));
    ensure_eq!(
        got,
        WorkspaceCreate::NotTheActor,
        "Mallory makes a workspace with Alice as its manager"
    );
    ensure_eq!(
        standing(&*b, "trap", "alice").await?,
        WorkspaceStanding::NoWorkspace,
        "Alice at the workspace Mallory could not make"
    );
    alices(&*a, "trap").await?;
    Ok(())
}

pub(super) async fn workspace_name_and_id_given_once([a, b]: Handles) -> Outcome {
    let work = alices(&*a, "work").await?;
    let other_name = |at: &str| NewWorkspace {
        workspace: Workspace {
            name: name(at),
            ..workspace("work")
        },
        ..new_workspace("work", "bob")
    };
    let other_id = |new_id: &str| NewWorkspace {
        workspace: Workspace {
            id: id(new_id),
            ..workspace("work")
        },
        ..new_workspace("work", "bob")
    };
    for when in ["while it is live", "after its delete"] {
        let got = call!(b.create(other_id("second"), by("bob")));
        ensure_eq!(got, WorkspaceCreate::NameTaken, "a name given again {when}");
        let got = call!(b.create(other_name("free"), by("bob")));
        ensure_eq!(got, WorkspaceCreate::IdTaken, "an id given again {when}");
        ensure_eq!(
            standing(&*a, "free", "bob").await?,
            WorkspaceStanding::NoWorkspace,
            "the name of a workspace refused for its id {when}"
        );
        if when == "while it is live" {
            let got = call!(a.delete(work.clone(), by("alice")));
            ensure_eq!(got, WorkspaceDelete::Deleted, "a delete");
        }
        // The name and the id that came with a refusal are not spent, or
        // the second round would be refused for the other reason.
    }
    ensure_eq!(
        standing(&*b, "work", "alice").await?,
        WorkspaceStanding::NoWorkspace,
        "Alice at the address of the workspace she deleted"
    );
    Ok(())
}

pub(super) async fn workspace_delete_ends_everything([a, b]: Handles) -> Outcome {
    let work = alices(&*a, "work").await?;
    let kept = alices(&*a, "kept").await?;
    add(
        &*a,
        &work,
        member("bob", MemberKind::Person, role("reader")),
    )
    .await?;
    set_rule(&*a, &work, team("Engineering", role("editor"))).await?;
    block(&*a, &work, "eve").await?;
    for at in [&work, &kept] {
        let key = at.as_str();
        for way in joining::WAYS {
            let got = joining::make(&*a, way, key, at, "carol", LIVE, by("alice")).await?;
            ensure_eq!(got, joining::Put::Made, "{way:?} to {key}");
        }
    }

    let got = call!(b.delete(work.clone(), by("alice")));
    ensure_eq!(got, WorkspaceDelete::Deleted, "a delete");
    let got = call!(a.delete(work.clone(), by("alice")));
    ensure_eq!(got, WorkspaceDelete::NoWorkspace, "a second delete");

    for subject in ["alice", "bob", "eve", "stranger"] {
        ensure_eq!(
            standing(&*a, "work", subject).await?,
            WorkspaceStanding::NoWorkspace,
            "{subject} at a deleted workspace"
        );
    }
    ensure_eq!(call!(a.roster(work.clone())), None, "its roster");
    gone_everywhere(&*b, &work).await?;
    gone_everywhere(&*b, &id("never-made")).await?;

    let key = work.as_str();
    let digest = InvitationDigest::of(key);
    ensure_eq!(call!(a.invitation(digest)), None, "its invitation, shown");
    for way in joining::WAYS {
        let got = joining::accept(&*a, way, key, "carol").await?;
        ensure_eq!(
            got,
            WorkspaceJoin::Gone,
            "{way:?} to a deleted workspace, accepted"
        );
        let got = joining::withdraw(&*a, way, key, &work).await?;
        ensure_eq!(got, Withdraw::Gone, "{way:?} to a deleted workspace");
    }
    let offers = call!(b.offers_to(person("carol")));
    let from: Vec<_> = offers.iter().map(|(w, _)| w.id.clone()).collect();
    ensure_eq!(from, vec![kept], "the offers left to Carol");
    let got = joining::accept(&*a, joining::Way::Invitation, "id-kept", "dana").await?;
    ensure_eq!(
        got,
        WorkspaceJoin::Joined(workspace("kept")),
        "an invitation to a workspace that was not deleted"
    );
    Ok(())
}

/// Every call that names a workspace answers that there is none.
async fn gone_everywhere(s: &dyn WorkspaceStore, at: &WorkspaceId) -> Outcome {
    let bob = member("bob", MemberKind::Person, role("reader"));
    let got = call!(s.add_member(at.clone(), bob.clone(), HOST));
    ensure_eq!(got, MemberAdd::NoWorkspace, "adding a member");
    let got = call!(s.set_grant(at.clone(), bob.who.clone(), role("editor"), by("alice")));
    ensure_eq!(got, GrantSet::NoWorkspace, "changing a member");
    let got = call!(s.remove_member(at.clone(), bob.who.clone(), by("alice")));
    ensure_eq!(got, MemberRemove::NoWorkspace, "removing a member");
    let rule = team("Engineering", managing("editor"));
    let got = call!(s.set_rule(at.clone(), rule.clone(), by("alice")));
    ensure_eq!(got, RuleSet::NoWorkspace, "setting a rule");
    let got = call!(s.remove_rule(at.clone(), rule.attribute, rule.value, by("alice")));
    ensure_eq!(got, RuleRemove::NoWorkspace, "removing a rule");
    let got = call!(s.block(at.clone(), a_block("bob"), by("alice")));
    ensure_eq!(got, MemberBlock::NoWorkspace, "a block");
    let got = call!(s.unblock(at.clone(), person("eve"), by("alice")));
    ensure_eq!(got, MemberUnblock::NoWorkspace, "lifting a block");
    for way in joining::WAYS {
        let got = joining::make(s, way, "late", at, "dana", LIVE, Actor::Host(HOST)).await?;
        ensure_eq!(got, joining::Put::NoWorkspace, "making {way:?}");
    }
    let got = call!(s.show_in_searches(at.clone(), person("alice")));
    ensure_eq!(got, SearchShow::NoWorkspace, "a yes to it");
    call!(s.hide_from_searches(at.clone(), person("alice")));
    Ok(())
}

pub(super) async fn workspace_member_answers([a, b]: Handles) -> Outcome {
    let work = alices(&*a, "work").await?;
    let bob = member("bob", MemberKind::Person, role("reader"));
    add(&*a, &work, bob.clone()).await?;
    ensure_eq!(
        membership(&*b, "work", "bob").await?,
        Some(bob.clone()),
        "a member the host added"
    );
    let again = member("bob", MemberKind::Agent, role("editor"));
    let got = call!(b.add_member(work.clone(), again, HOST));
    ensure_eq!(got, MemberAdd::AlreadyMember, "adding a member again");
    ensure_eq!(
        membership(&*a, "work", "bob").await?,
        Some(bob.clone()),
        "a member after they were added again"
    );

    let other = namesake("bob");
    let access = call!(a.access(name("work"), other.clone()));
    ensure!(
        matches!(
            access.standing,
            WorkspaceStanding::Open { member: None, .. }
        ),
        "Bob's subject at another issuer: {:?}",
        access.standing
    );
    let got = call!(a.set_grant(work.clone(), other.clone(), role("editor"), by("alice")));
    ensure_eq!(got, GrantSet::NotAMember, "changing that other person");
    let got = call!(a.remove_member(work.clone(), other.clone(), by("alice")));
    ensure_eq!(got, MemberRemove::NotAMember, "removing that other person");
    let agent = WorkspaceMember {
        who: other,
        ..member("bob", MemberKind::Agent, WorkspaceGrant::default())
    };
    add(&*a, &work, agent.clone()).await?;

    let grant = managing("editor");
    let got = call!(b.set_grant(work.clone(), bob.who.clone(), grant.clone(), by("alice")));
    ensure_eq!(got, GrantSet::Changed, "changing a member");
    let got = call!(a.set_grant(work.clone(), bob.who.clone(), grant.clone(), by("alice")));
    ensure_eq!(got, GrantSet::Unchanged, "the same change again");
    let members = roster(&*a, &work).await?.members;
    let bob = WorkspaceMember { grant, ..bob };
    ensure!(
        members.len() == 3 && members.contains(&bob) && members.contains(&agent),
        "the members after one of two Bobs was changed: {members:?}"
    );

    let got = call!(b.remove_member(work.clone(), bob.who.clone(), by("alice")));
    ensure_eq!(got, MemberRemove::Removed, "removing a member");
    let got = call!(a.remove_member(work.clone(), bob.who.clone(), by("alice")));
    ensure_eq!(got, MemberRemove::NotAMember, "removing them again");
    let got = call!(a.set_grant(work.clone(), bob.who, role("reader"), by("alice")));
    ensure_eq!(got, GrantSet::NotAMember, "changing someone removed");
    ensure_eq!(
        membership(&*b, "work", "bob").await?,
        None,
        "a member who was removed"
    );
    let members = roster(&*b, &work).await?.members;
    ensure!(
        members.len() == 2 && members.contains(&agent),
        "the members after one of two Bobs was removed: {members:?}"
    );
    Ok(())
}

/// Tries to take the last manager, `subject`, away in every way there is.
async fn last_manager(
    s: &dyn WorkspaceStore,
    at: &WorkspaceId,
    subject: &str,
    when: &str,
) -> Outcome {
    let who = person(subject);
    for (what, actor) in [
        ("is removed", by("bob")),
        ("leaves", by(subject)),
        ("is removed by the host", Actor::Host(HOST)),
    ] {
        let got = call!(s.remove_member(at.clone(), who.clone(), actor));
        ensure_eq!(got, MemberRemove::LastManager, "{subject}, {when}, {what}");
    }
    let got = call!(s.set_grant(at.clone(), who.clone(), role("admin"), by(subject)));
    ensure_eq!(got, GrantSet::LastManager, "{subject}, {when}, steps down");
    let got = call!(s.block(at.clone(), a_block(subject), by("bob")));
    ensure_eq!(
        got,
        MemberBlock::LastManager,
        "{subject}, {when}, is blocked"
    );
    Ok(())
}

pub(super) async fn workspace_last_manager_stays([a, b]: Handles) -> Outcome {
    let work = alices(&*a, "work").await?;
    add(
        &*a,
        &work,
        member("reader", MemberKind::Person, role("reader")),
    )
    .await?;
    last_manager(&*b, &work, "alice", "beside a reader").await?;
    add(
        &*a,
        &work,
        member("bot", MemberKind::Agent, managing("admin")),
    )
    .await?;
    last_manager(&*b, &work, "alice", "beside an agent").await?;
    add(
        &*a,
        &work,
        member("bob", MemberKind::Person, managing("admin")),
    )
    .await?;
    block(&*a, &work, "bob").await?;
    last_manager(&*b, &work, "alice", "beside a blocked manager").await?;

    let got = call!(a.set_grant(
        work.clone(),
        person("alice"),
        managing("owner"),
        by("alice")
    ));
    ensure_eq!(got, GrantSet::Changed, "the last manager's other roles");
    for subject in ["bot", "bob"] {
        let got = call!(b.set_grant(work.clone(), person(subject), role("reader"), by("alice")));
        ensure_eq!(
            got,
            GrantSet::Changed,
            "taking a Manage that counts for nothing"
        );
    }
    let got = call!(b.set_grant(work.clone(), person("bob"), managing("admin"), by("alice")));
    ensure_eq!(got, GrantSet::Changed, "giving it back to someone blocked");
    let got = call!(b.unblock(work.clone(), person("bob"), by("alice")));
    ensure_eq!(
        got,
        MemberUnblock::Unblocked,
        "unblocking the other manager"
    );
    let got = call!(a.remove_member(work.clone(), person("alice"), by("alice")));
    ensure_eq!(got, MemberRemove::Removed, "one of two managers leaves");
    last_manager(&*b, &work, "bob", "the only one left").await
}

pub(super) async fn workspace_rule_answers([a, b]: Handles) -> Outcome {
    let work = alices(&*a, "work").await?;
    let text = WorkspaceRule {
        attribute: AttributeName::new("suspended"),
        value: AttributeValue::Text("true".into()),
        grant: role("reader"),
    };
    let flag = WorkspaceRule {
        value: AttributeValue::Bool(true),
        grant: role("frozen"),
        ..text.clone()
    };
    set_rule(&*a, &work, text.clone()).await?;
    set_rule(&*a, &work, flag.clone()).await?;
    let got = call!(b.set_rule(work.clone(), flag.clone(), by("alice")));
    ensure_eq!(got, RuleSet::Unchanged, "the same rule again");
    let changed = WorkspaceRule {
        grant: role("editor"),
        ..text.clone()
    };
    set_rule(&*b, &work, changed.clone()).await?;
    for rules in [
        roster(&*a, &work).await?.rules,
        match standing(&*a, "work", "stranger").await? {
            WorkspaceStanding::Open { rules, .. } => rules,
            other => return Err(format!("a stranger where there are rules: {other:?}")),
        },
    ] {
        ensure!(
            rules.len() == 2 && rules.contains(&changed) && rules.contains(&flag),
            "two rules, one of them changed: {rules:?}"
        );
    }

    let (attribute, value) = (text.attribute, text.value);
    let got = call!(b.remove_rule(work.clone(), attribute.clone(), value.clone(), by("alice")));
    ensure_eq!(got, RuleRemove::Removed, "removing a rule");
    let got = call!(a.remove_rule(work.clone(), attribute, value, by("alice")));
    ensure_eq!(got, RuleRemove::NoRule, "removing it again");
    ensure_eq!(roster(&*a, &work).await?.rules, vec![flag], "the rule left");
    Ok(())
}

pub(super) async fn workspace_rule_never_gives_manage([a, b]: Handles) -> Outcome {
    let work = alices(&*a, "work").await?;
    for held in [None, Some(team("Engineering", role("editor")))] {
        if let Some(rule) = &held {
            set_rule(&*a, &work, rule.clone()).await?;
        }
        let got = call!(b.set_rule(
            work.clone(),
            team("Engineering", managing("editor")),
            by("alice")
        ));
        ensure_eq!(got, RuleSet::GivesManage, "a rule that gives Manage");
        ensure_eq!(
            roster(&*a, &work).await?.rules,
            Vec::from_iter(held),
            "the rules after it was refused"
        );
    }
    Ok(())
}

pub(super) async fn workspace_block_beats_everything([a, b]: Handles) -> Outcome {
    let work = alices(&*a, "work").await?;
    let bob = member("bob", MemberKind::Person, role("editor"));
    add(&*a, &work, bob.clone()).await?;
    set_rule(&*a, &work, team("Engineering", role("editor"))).await?;
    let blocked = WorkspaceStanding::Blocked(workspace("work"));
    for subject in ["bob", "carol"] {
        block(&*a, &work, subject).await?;
        ensure_eq!(
            standing(&*b, "work", subject).await?,
            blocked.clone(),
            "{subject}, blocked, where a rule could let them in"
        );
    }
    let relabelled = WorkspaceBlock {
        label: "again".into(),
        ..a_block("bob")
    };
    let got = call!(b.block(work.clone(), relabelled, by("alice")));
    ensure_eq!(got, MemberBlock::AlreadyBlocked, "a second block");

    let got = call!(b.add_member(
        work.clone(),
        member("carol", MemberKind::Person, role("reader")),
        HOST
    ));
    ensure_eq!(got, MemberAdd::Blocked, "the host adds someone blocked");
    let got = call!(b.set_grant(work.clone(), bob.who.clone(), role("reader"), by("alice")));
    ensure_eq!(got, GrantSet::Changed, "changing a blocked member");
    set_rule(&*a, &work, team("Sales", role("reader"))).await?;
    let seen = roster(&*a, &work).await?;
    ensure!(
        seen.members.len() == 2
            && seen.blocks.len() == 2
            && seen.blocks.contains(&a_block("bob"))
            && seen.blocks.contains(&a_block("carol")),
        "the roster with a blocked member and a blocked stranger: {seen:?}"
    );
    for subject in ["bob", "carol"] {
        ensure_eq!(
            standing(&*b, "work", subject).await?,
            blocked.clone(),
            "{subject}, still blocked after other changes"
        );
    }

    let got = call!(b.unblock(work.clone(), bob.who.clone(), by("alice")));
    ensure_eq!(got, MemberUnblock::Unblocked, "lifting a block");
    let got = call!(a.unblock(work.clone(), bob.who.clone(), by("alice")));
    ensure_eq!(got, MemberUnblock::NotBlocked, "lifting it again");
    ensure_eq!(
        membership(&*a, "work", "bob").await?,
        Some(WorkspaceMember {
            grant: role("reader"),
            ..bob
        }),
        "a member whose block was lifted"
    );
    ensure_eq!(
        standing(&*a, "work", "carol").await?,
        blocked.clone(),
        "someone else's block, after one was lifted"
    );

    let say_yes = async || Ok::<_, String>(call!(a.show_in_searches(work.clone(), person("bob"))));
    ensure_eq!(say_yes().await?, SearchShow::Shown, "a member's yes");
    block(&*a, &work, "bob").await?;
    ensure_eq!(
        say_yes().await?,
        SearchShow::NoWayIn,
        "a blocked member's yes"
    );
    let got = call!(b.unblock(work.clone(), person("bob"), by("alice")));
    ensure_eq!(got, MemberUnblock::Unblocked, "lifting the second block");
    ensure!(
        !in_searches(&*b, "work", "bob").await?,
        "a member's yes outlived a block"
    );

    block(&*a, &work, "bob").await?;
    let got = call!(b.remove_member(work.clone(), person("bob"), by("alice")));
    ensure_eq!(got, MemberRemove::Removed, "removing a blocked member");
    ensure_eq!(
        standing(&*a, "work", "bob").await?,
        blocked,
        "someone removed while blocked"
    );
    Ok(())
}

pub(super) async fn workspace_yes_is_apart_from_access([a, b]: Handles) -> Outcome {
    let work = alices(&*a, "work").await?;
    let got = call!(a.show_in_searches(work.clone(), person("bob")));
    ensure_eq!(got, SearchShow::NoWayIn, "a stranger's yes, with no rules");
    let rule = team("Engineering", role("editor"));
    set_rule(&*a, &work, rule.clone()).await?;
    let carol = member("carol", MemberKind::Person, role("reader"));
    add(&*a, &work, carol.clone()).await?;
    block(&*a, &work, "eve").await?;
    let rows = history_of(&*a, &work).await?.len();

    for (subject, member) in [("bob", None), ("carol", Some(carol))] {
        let open = |in_searches| WorkspaceStanding::Open {
            workspace: workspace("work"),
            member: member.clone(),
            rules: vec![rule.clone()],
            in_searches,
        };
        ensure_eq!(
            standing(&*b, "work", subject).await?,
            open(false),
            "{subject} before a yes"
        );
        for again in ["", " again"] {
            let got = call!(a.show_in_searches(work.clone(), person(subject)));
            ensure_eq!(got, SearchShow::Shown, "{subject} says yes{again}");
            ensure_eq!(
                standing(&*b, "work", subject).await?,
                open(true),
                "{subject} after a yes{again}"
            );
        }
        for again in ["", " again"] {
            call!(b.hide_from_searches(work.clone(), person(subject)));
            ensure_eq!(
                standing(&*a, "work", subject).await?,
                open(false),
                "{subject} after taking it out{again}"
            );
        }
    }
    let got = call!(a.show_in_searches(work.clone(), person("eve")));
    ensure_eq!(got, SearchShow::NoWayIn, "a blocked person's yes");
    ensure!(
        in_searches(&*a, "work", "alice").await?,
        "Alice's yes went with other people's"
    );
    ensure_eq!(
        history_of(&*b, &work).await?.len(),
        rows,
        "history rows after several yeses"
    );
    Ok(())
}

pub(super) async fn workspace_yes_ends_with_the_last_way_in([a, b]: Handles) -> Outcome {
    let work = alices(&*a, "work").await?;
    let rule = team("Engineering", role("editor"));
    let bob = member("bob", MemberKind::Person, role("reader"));
    let yes = async |subject: &str| -> Outcome {
        let got = call!(a.show_in_searches(work.clone(), person(subject)));
        ensure_eq!(got, SearchShow::Shown, "{subject} says yes");
        Ok(())
    };
    let remove_bob = async || -> Outcome {
        let got = call!(b.remove_member(work.clone(), person("bob"), by("alice")));
        ensure_eq!(got, MemberRemove::Removed, "removing Bob");
        Ok(())
    };
    let remove_rule = async |rule: &WorkspaceRule| -> Outcome {
        let (attribute, value) = (rule.attribute.clone(), rule.value.clone());
        let got = call!(b.remove_rule(work.clone(), attribute, value, by("alice")));
        ensure_eq!(got, RuleRemove::Removed, "removing {rule:?}");
        Ok(())
    };

    add(&*a, &work, bob.clone()).await?;
    yes("bob").await?;
    remove_bob().await?;
    set_rule(&*a, &work, rule.clone()).await?;
    ensure!(
        !in_searches(&*b, "work", "bob").await?,
        "Bob's yes outlived his membership in a workspace with no rules"
    );

    add(&*a, &work, bob.clone()).await?;
    yes("bob").await?;
    remove_bob().await?;
    ensure!(
        in_searches(&*b, "work", "bob").await?,
        "Bob's yes ended with his membership, though a rule could still let him in"
    );

    let sales = team("Sales", role("reader"));
    set_rule(&*a, &work, sales.clone()).await?;
    remove_rule(&sales).await?;
    ensure!(
        in_searches(&*b, "work", "bob").await?,
        "Bob's yes ended with one of two rules"
    );
    remove_rule(&rule).await?;
    set_rule(&*a, &work, rule.clone()).await?;
    ensure!(
        !in_searches(&*b, "work", "bob").await?,
        "the yes of someone who is no member outlived the last rule"
    );
    ensure!(
        in_searches(&*b, "work", "alice").await?,
        "a member's yes ended with the last rule"
    );

    yes("bob").await?;
    block(&*a, &work, "bob").await?;
    let got = call!(b.unblock(work.clone(), person("bob"), by("alice")));
    ensure_eq!(got, MemberUnblock::Unblocked, "unblocking Bob");
    ensure!(
        !in_searches(&*b, "work", "bob").await?,
        "Bob's yes outlived a block"
    );
    Ok(())
}

pub(super) async fn workspace_is_apart_from_another([a, b]: Handles) -> Outcome {
    let work = alices(&*a, "work").await?;
    let choir = alices(&*a, "choir").await?;
    let rule = team("Engineering", role("editor"));
    for (at, bobs) in [(&work, role("reader")), (&choir, managing("admin"))] {
        add(&*a, at, member("bob", MemberKind::Person, bobs)).await?;
        add(&*a, at, member("carol", MemberKind::Person, role("reader"))).await?;
        set_rule(&*a, at, rule.clone()).await?;
        block(&*a, at, "eve").await?;
        let got = call!(a.show_in_searches(at.clone(), person("carol")));
        ensure_eq!(got, SearchShow::Shown, "Carol says yes");
    }
    let mut before = Vec::new();
    for subject in ["alice", "bob", "carol", "eve"] {
        before.push((subject, standing(&*b, "work", subject).await?));
    }
    let work_is_as_it_was = async |change: &str| -> Outcome {
        for (subject, stood) in &before {
            ensure_eq!(
                &standing(&*b, "work", subject).await?,
                stood,
                "{subject} at one workspace, after {change} another"
            );
        }
        Ok(())
    };

    let got = call!(a.show_in_searches(choir.clone(), person("bob")));
    ensure_eq!(got, SearchShow::Shown, "Bob says yes");
    work_is_as_it_was("Bob said yes to").await?;
    call!(a.hide_from_searches(choir.clone(), person("carol")));
    work_is_as_it_was("Carol hid").await?;
    let got = call!(a.remove_member(choir.clone(), person("carol"), by("alice")));
    ensure_eq!(got, MemberRemove::Removed, "removing Carol");
    work_is_as_it_was("Carol was removed from").await?;
    let got = call!(a.remove_rule(choir.clone(), rule.attribute, rule.value, by("alice")));
    ensure_eq!(got, RuleRemove::Removed, "removing a rule");
    work_is_as_it_was("the same rule was removed from").await?;
    let got = call!(a.unblock(choir.clone(), person("eve"), by("alice")));
    ensure_eq!(got, MemberUnblock::Unblocked, "unblocking Eve");
    work_is_as_it_was("Eve was unblocked in").await?;

    for way in joining::WAYS {
        let got = joining::make(&*b, way, "no", &work, "dana", LIVE, by("bob")).await?;
        ensure_eq!(
            got,
            joining::Put::MakerCannotManage,
            "{way:?} by someone who manages only another workspace"
        );
    }
    last_manager(&*b, &work, "alice", "beside another workspace's manager").await
}

pub(super) async fn workspace_namesake_is_someone_else([a, b]: Handles) -> Outcome {
    let work = alices(&*a, "work").await?;
    add(
        &*a,
        &work,
        member("bob", MemberKind::Person, managing("admin")),
    )
    .await?;
    for way in joining::WAYS {
        let by_namesake = acting(namesake("bob"));
        let got = joining::make(&*b, way, "one", &work, "carol", LIVE, by_namesake).await?;
        ensure_eq!(
            got,
            joining::Put::MakerCannotManage,
            "{way:?} by a manager's namesake"
        );
        joining::made(&*b, way, "one", &work, "carol", by("bob")).await?;
    }

    // With a rule, someone who is no member can say yes too.
    let rule = team("Engineering", role("editor"));
    set_rule(&*a, &work, rule.clone()).await?;
    let yes_and_event = async |who: WorkspacePerson| -> Outcome {
        let got = call!(a.show_in_searches(work.clone(), who.clone()));
        ensure_eq!(got, SearchShow::Shown, "{who:?} says yes");
        let got = call!(a.move_generation(who.clone(), None));
        ensure_eq!(got, AttributesChange::Applied, "moving {who:?}");
        Ok(())
    };
    let namesake_is = async |when: &str, in_searches, freshness| -> Outcome {
        ensure_eq!(
            call!(b.access(name("work"), namesake("bob"))),
            WorkspaceAccess {
                standing: WorkspaceStanding::Open {
                    workspace: workspace("work"),
                    member: None,
                    rules: vec![rule.clone()],
                    in_searches,
                },
                freshness,
            },
            "Bob's namesake, {when}"
        );
        Ok(())
    };

    yes_and_event(person("bob")).await?;
    let names = BTreeSet::from([rule.attribute.clone()]);
    let got = call!(a.raise_floors(person("bob"), names, 42, None));
    ensure_eq!(got, AttributesChange::Applied, "a floor for Bob");
    let bobs = call!(b.freshness(person("bob")));
    let untouched = AttributeFreshness::default();
    namesake_is("after Bob's yes and events", false, untouched.clone()).await?;

    yes_and_event(namesake("bob")).await?;
    ensure_eq!(
        call!(b.freshness(person("bob"))),
        bobs,
        "Bob's generation and floor, after his namesake's event"
    );
    call!(a.hide_from_searches(work.clone(), person("bob")));
    let own = AttributeFreshness {
        person: 1,
        ..untouched
    };
    namesake_is("once Bob hid the workspace", true, own.clone()).await?;
    block(&*a, &work, "bob").await?;
    namesake_is("once Bob is blocked", true, own).await
}
