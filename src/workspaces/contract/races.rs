//! The cases with two calls at once.

use super::joining::{accept, lose, made, Loss, Way, LOSSES, WAYS};
use super::*;

/// Polls two calls together, `first` first if `in_order`: what each
/// answered, `first`'s first.
async fn at_once<T: 'static>(
    in_order: bool,
    first: impl Future<Output = Result<T, String>> + Send + 'static,
    second: impl Future<Output = Result<T, String>> + Send + 'static,
) -> Result<[T; 2], String> {
    let mut both: Vec<BoxFut<'static, Result<T, String>>> = vec![Box::pin(first), Box::pin(second)];
    if !in_order {
        both.reverse();
    }
    let mut answers = join_all(both).await;
    if !in_order {
        answers.reverse();
    }
    let second = answers.pop().expect("two calls, two answers")?;
    let first = answers.pop().expect("two calls, two answers")?;
    Ok([first, second])
}

pub(super) async fn workspace_race_last_two_managers([a, b]: Handles) -> Outcome {
    for (i, alices_loss) in LOSSES.into_iter().enumerate() {
        for (j, bobs_loss) in LOSSES.into_iter().enumerate() {
            let at = format!("work-{i}-{j}");
            let work = alices(&*a, &at).await?;
            add(
                &*a,
                &work,
                member("bob", MemberKind::Person, managing("admin")),
            )
            .await?;
            add(
                &*a,
                &work,
                member("bot", MemberKind::Agent, managing("admin")),
            )
            .await?;
            let (s, w) = (a.clone(), work.clone());
            let alice_loses = async move { lose(&*s, alices_loss, &w, "alice", "bob").await };
            let (s, w) = (b.clone(), work.clone());
            let bob_loses = async move { lose(&*s, bobs_loss, &w, "bob", "alice").await };
            let [alice_lost, bob_lost] = at_once(true, alice_loses, bob_loses).await?;
            ensure!(
                alice_lost != bob_lost,
                "Alice {alices_loss:?} and Bob {bobs_loss:?} at once: took Manage from Alice \
                 {alice_lost}, from Bob {bob_lost}"
            );
            let left = if alice_lost { "bob" } else { "alice" };
            let held = membership(&*a, &at, left).await?;
            ensure!(
                held.as_ref().is_some_and(|m| m.grant.manage),
                "{left}, the one who should still manage: {held:?}"
            );
        }
    }
    Ok(())
}

pub(super) async fn workspace_race_one_place_taken_twice([a, b]: Handles) -> Outcome {
    for way in WAYS {
        for guests in [["bob", "bob"], ["bob", "carol"]] {
            let at = format!("{way:?}-{}", guests[1]).to_lowercase();
            if way == joining::Way::Offer && guests[0] != guests[1] {
                continue;
            }
            let work = alices(&*a, &at).await?;
            made(&*a, way, &at, &work, "bob", by("alice")).await?;
            let take = |s: &Arc<dyn WorkspaceStore>, who: &'static str| {
                let (s, key) = (s.clone(), at.clone());
                async move { accept(&*s, way, &key, who).await }
            };
            let answers = at_once(true, take(&a, guests[0]), take(&b, guests[1])).await?;
            let joined = WorkspaceJoin::Joined(workspace(&at));
            ensure!(
                answers == [joined.clone(), WorkspaceJoin::Gone]
                    || answers == [WorkspaceJoin::Gone, joined],
                "{guests:?} accept one {way:?} at once: {answers:?}, not one Joined and one Gone"
            );
            let members = roster(&*a, &work).await?.members;
            ensure_eq!(members.len(), 2, "the members after it: {members:?}");
        }
    }
    Ok(())
}

pub(super) async fn workspace_race_maker_loses_manage([a, b]: Handles) -> Outcome {
    for way in WAYS {
        for loss in LOSSES {
            for accept_first in [true, false] {
                let what = format!("{way:?} accepted while its maker is {loss:?}");
                let at = format!("{way:?}-{loss:?}-{accept_first}").to_lowercase();
                let work = alices(&*a, &at).await?;
                add(
                    &*a,
                    &work,
                    member("bob", MemberKind::Person, managing("admin")),
                )
                .await?;
                made(&*a, way, &at, &work, "carol", by("bob")).await?;
                let (s, key) = (a.clone(), at.clone());
                let accepted = async move { accept(&*s, way, &key, "carol").await.map(Ok) };
                let (s, w) = (b.clone(), work.clone());
                let lost = async move { lose(&*s, loss, &w, "bob", "alice").await.map(Err) };
                let answers = at_once(accept_first, accepted, lost).await?;
                let [Ok(accepted), Err(true)] = answers else {
                    return Err(format!("{what}: {answers:?}, and Bob still manages"));
                };
                let joined = match accepted {
                    WorkspaceJoin::Joined(_) => true,
                    WorkspaceJoin::MakerCannotManage => false,
                    other => return Err(format!("{what}: {other:?}")),
                };
                ensure_eq!(
                    membership(&*b, &at, "carol").await?.is_some(),
                    joined,
                    "{what}: whether the guest is a member"
                );
                // The history says which came first: whoever joined did so
                // while the maker could still manage.
                let last = history_of(&*b, &work).await?.pop().map(|r| r.change);
                ensure!(
                    !matches!(last, Some(WorkspaceChange::Joined { .. })),
                    "{what}: the guest joined after that: {last:?}"
                );
            }
        }
    }
    Ok(())
}

pub(super) async fn workspace_race_removed_while_accepting([a, b]: Handles) -> Outcome {
    for accept_first in [true, false] {
        let at = format!("work-{accept_first}");
        let work = alices(&*a, &at).await?;
        made(&*a, Way::Offer, &at, &work, "bob", by("alice")).await?;
        add(
            &*a,
            &work,
            member("bob", MemberKind::Person, role("reader")),
        )
        .await?;
        let (s, key) = (a.clone(), at.clone());
        let accepted = async move { accept(&*s, Way::Offer, &key, "bob").await.map(Ok) };
        let (s, w) = (b.clone(), work.clone());
        let lost = async move { lose(&*s, Loss::Removed, &w, "bob", "alice").await.map(Err) };
        let answers = at_once(accept_first, accepted, lost).await?;
        ensure!(
            matches!(
                answers,
                [
                    Ok(WorkspaceJoin::AlreadyMember | WorkspaceJoin::Gone),
                    Err(true)
                ]
            ),
            "a member accepts an offer while they are removed: {answers:?}"
        );
        ensure_eq!(
            membership(&*b, &at, "bob").await?,
            None,
            "someone removed while they accepted an offer"
        );
    }
    Ok(())
}

pub(super) async fn workspace_race_name_taken_twice([a, b]: Handles) -> Outcome {
    let make = |s: Arc<dyn WorkspaceStore>, who: &'static str| {
        let mut new = new_workspace("work", who);
        new.workspace.id = id(who);
        async move { Ok::<_, String>(call!(s.create(new, by(who)))) }
    };
    let answers = at_once(true, make(a.clone(), "alice"), make(b, "bob")).await?;
    let winner = match answers {
        [WorkspaceCreate::Created, WorkspaceCreate::NameTaken] => "alice",
        [WorkspaceCreate::NameTaken, WorkspaceCreate::Created] => "bob",
        other => return Err(format!("two workspaces with one name at once: {other:?}")),
    };
    ensure!(
        membership(&*a, "work", winner)
            .await?
            .is_some_and(|m| m.grant.manage),
        "{winner} made the workspace and doesn't manage it"
    );
    let loser = if winner == "alice" { "bob" } else { "alice" };
    ensure_eq!(
        call!(a.roster(id(loser))),
        None,
        "the workspace that did not get its name"
    );
    Ok(())
}

pub(super) async fn workspace_race_history_with_its_change([a, b]: Handles) -> Outcome {
    let work = alices(&*a, "work").await?;
    add(
        &*a,
        &work,
        member("bob", MemberKind::Person, role("reader")),
    )
    .await?;
    let (s, w) = (a, work.clone());
    let change = async move { lose(&*s, joining::Loss::Removed, &w, "bob", "alice").await };
    let read = async move {
        let removed = roster(&*b, &work).await?.members.len() == 1;
        let last = history_of(&*b, &work).await?.pop().map(|r| r.change);
        let recorded = matches!(last, Some(WorkspaceChange::Removed(_)));
        ensure!(
            recorded || !removed,
            "a member is seen to be removed, and the last row is {last:?}"
        );
        Ok(true)
    };
    at_once(true, change, read).await.map(drop)
}
