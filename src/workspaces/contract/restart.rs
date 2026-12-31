//! The restart case.

use super::joining::{accept, made, Way, WAYS};
use super::*;

/// After every handle is dropped and the store is opened again, it holds
/// what it held, and what was spent stays spent.
pub(super) async fn workspace_restart(
    [a, b]: Handles,
    reopen: Reopen<dyn WorkspaceStore>,
) -> Outcome {
    let work = alices(&*a, "work").await?;
    let spent = alices(&*a, "spent").await?;
    add(
        &*a,
        &work,
        member("bot", MemberKind::Agent, managing("admin")),
    )
    .await?;
    let suspended = WorkspaceRule {
        attribute: AttributeName::new("suspended"),
        value: AttributeValue::Bool(true),
        grant: role("frozen"),
    };
    set_rule(&*a, &work, suspended).await?;
    set_rule(&*a, &work, team("Engineering", role("editor"))).await?;
    call!(a.show_in_searches(work.clone(), person("bob")));
    block(&*a, &work, "eve").await?;
    for way in WAYS {
        made(&*a, way, "waiting", &work, "carol", by("alice")).await?;
    }
    made(&*a, Way::Invitation, "used", &work, "", by("alice")).await?;
    let got = accept(&*b, Way::Invitation, "used", "dana").await?;
    ensure_eq!(got, WorkspaceJoin::Joined(workspace("work")), "a join");
    call!(b.delete(spent, by("alice")));
    let event = attributes::event("directory", "42", LIVE);
    call!(a.move_generation(person("bob"), event.clone()));
    call!(a.move_everyones_generation(event.clone()));
    let floor = BTreeSet::from([AttributeName::new("team")]);
    call!(a.raise_floors(person("bob"), floor, u64::MAX));

    let people = ["alice", "bob", "bot", "dana", "eve"];
    let mut held = Vec::new();
    for subject in people {
        held.push(call!(b.access(name("work"), person(subject))));
    }
    let seen = roster(&*b, &work).await?;
    let rows = history_of(&*b, &work).await?;

    // A reopen answers new handles: one that handed back these would pass
    // the checks below without a restart.
    let given = [Arc::downgrade(&a), Arc::downgrade(&b)];
    let dropped = |when: &str| -> Outcome {
        ensure!(
            given.iter().all(|w| w.upgrade().is_none()),
            "a handle the restart case was given and dropped is still held {when}: a reopen \
             answers new handles onto the same data, not the ones it was given"
        );
        Ok(())
    };
    drop((a, b));
    dropped("before reopen")?;
    let [c, d] = reopen().await.map_err(|e| format!("reopen failed: {e}"))?;
    dropped("after reopen")?;

    for (subject, before) in people.iter().zip(held) {
        let mut before = before;
        let mut after = call!(c.access(name("work"), person(subject)));
        for access in [&mut before, &mut after] {
            if let WorkspaceStanding::Open { rules, .. } = &mut access.standing {
                rules.sort_by_key(|r| r.attribute.clone());
            }
        }
        ensure_eq!(after, before, "{subject}'s access after a restart");
    }
    let mut again = roster(&*d, &work).await?;
    let mut seen = seen;
    for r in [&mut seen, &mut again] {
        r.members
            .sort_by(|x, y| x.who.subject.as_str().cmp(y.who.subject.as_str()));
        r.rules.sort_by_key(|r| r.attribute.clone());
    }
    ensure_eq!(again, seen, "the roster after a restart");
    ensure_eq!(
        history_of(&*c, &work).await?,
        rows,
        "the history after a restart"
    );

    let got = call!(c.create(new_workspace("spent", "bob"), by("bob")));
    ensure_eq!(got, WorkspaceCreate::IdTaken, "a deleted workspace's id");
    let mut new = new_workspace("spent", "bob");
    new.workspace.id = id("fresh");
    let got = call!(c.create(new, by("bob")));
    ensure_eq!(got, WorkspaceCreate::NameTaken, "a deleted one's name");
    let got = accept(&*d, Way::Invitation, "used", "late").await?;
    ensure_eq!(got, WorkspaceJoin::Gone, "an invitation used before it");
    let got = call!(d.move_generation(person("bob"), event.clone()));
    ensure_eq!(got, AttributesChange::Repeat, "an event acted on before it");
    let got = call!(d.move_everyones_generation(event.clone()));
    ensure_eq!(got, AttributesChange::Repeat, "the same event for everyone");
    let everyone = call!(c.freshness(person("bob"))).everyone;
    ensure_eq!(everyone, 1, "everyone's generation, after that repeat");
    let got = call!(d.move_generation(person("carol"), event));
    ensure_eq!(got, AttributesChange::Applied, "it for someone it missed");
    let got = accept(&*d, Way::Offer, "waiting", "carol").await?;
    ensure_eq!(
        got,
        WorkspaceJoin::Joined(workspace("work")),
        "an offer that waited"
    );
    let got = accept(&*d, Way::Invitation, "waiting", "erin").await?;
    ensure_eq!(
        got,
        WorkspaceJoin::Joined(workspace("work")),
        "an invitation that waited"
    );
    Ok(())
}
