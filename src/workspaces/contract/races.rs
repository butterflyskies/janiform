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

/// Has Bob come in by `way`, or added by the host for `None`: whether that
/// made him a member, or he was one already.
async fn bob_enters(
    s: &dyn WorkspaceStore,
    way: Option<Way>,
    key: &str,
    at: &WorkspaceId,
) -> Result<bool, String> {
    let Some(way) = way else {
        let bob = member("bob", MemberKind::Person, role("reader"));
        return match call!(s.add_member(at.clone(), bob, HOST)) {
            MemberAdd::Added => Ok(true),
            MemberAdd::AlreadyMember => Ok(false),
            other => Err(format!("the host adds Bob: {other:?}")),
        };
    };
    match accept(s, way, key, "bob").await? {
        WorkspaceJoin::Joined(_) => Ok(true),
        WorkspaceJoin::AlreadyMember => Ok(false),
        other => Err(format!("Bob accepts {way:?}: {other:?}")),
    }
}

pub(super) async fn workspace_race_one_guest_comes_in_twice([a, b]: Handles) -> Outcome {
    let entries = [Some(Way::Invitation), Some(Way::Offer), None];
    for (i, first) in entries.into_iter().enumerate() {
        for (j, second) in entries.into_iter().enumerate() {
            // One offer waits for one person in a workspace, so two can't be
            // accepted at once.
            if first == Some(Way::Offer) && first == second {
                continue;
            }
            let at = format!("work-{i}-{j}");
            let work = alices(&*a, &at).await?;
            let enters = async |s: &Arc<dyn WorkspaceStore>, entry: Option<Way>, nth: &str| {
                let key = format!("{at}-{nth}");
                if let Some(way) = entry {
                    made(&*a, way, &key, &work, "bob", by("alice")).await?;
                }
                let (s, w) = (s.clone(), work.clone());
                Ok::<_, String>(async move { bob_enters(&*s, entry, &key, &w).await })
            };
            let one = enters(&a, first, "first").await?;
            let other = enters(&b, second, "second").await?;
            let [came_in, too] = at_once(true, one, other).await?;
            ensure!(
                came_in != too,
                "Bob comes in by {first:?} and by {second:?} at once, None for the host: \
                 {came_in} and {too}, not one of them"
            );
            let members = roster(&*a, &work).await?.members;
            ensure_eq!(members.len(), 2, "the members after it: {members:?}");
        }
    }
    Ok(())
}

pub(super) async fn workspace_race_yes_while_access_ends([a, b]: Handles) -> Outcome {
    #[derive(Debug, Clone, Copy)]
    enum End {
        Removed,
        Blocked,
        RuleRemoved,
    }
    let rule = || team("Engineering", role("editor"));
    for end in [End::Removed, End::Blocked, End::RuleRemoved] {
        for yes_first in [true, false] {
            let at = format!("{end:?}-{yes_first}").to_lowercase();
            let work = alices(&*a, &at).await?;
            if let End::RuleRemoved = end {
                set_rule(&*a, &work, rule()).await?;
            } else {
                let bob = member("bob", MemberKind::Person, role("reader"));
                add(&*a, &work, bob).await?;
            }
            let (s, w) = (a.clone(), work.clone());
            let yes = async move { Ok(Ok(call!(s.show_in_searches(w, person("bob"))))) };
            let (s, w) = (b.clone(), work.clone());
            let ended = async move {
                Ok(Err(match end {
                    End::Removed => lose(&*s, Loss::Removed, &w, "bob", "alice").await?,
                    End::Blocked => lose(&*s, Loss::Blocked, &w, "bob", "alice").await?,
                    End::RuleRemoved => {
                        let (name, value) = (rule().attribute, rule().value);
                        let got = call!(s.remove_rule(w, name, value, by("alice")));
                        got == RuleRemove::Removed
                    }
                }))
            };
            let what = format!("a yes while the last way in is {end:?}");
            let answers = at_once(yes_first, yes, ended).await?;
            ensure!(
                matches!(
                    answers,
                    [Ok(SearchShow::Shown | SearchShow::NoWayIn), Err(true)]
                ),
                "{what}: {answers:?}"
            );
            // A yes that is still held shows once there is a way in again.
            if let End::Blocked = end {
                let got = call!(a.unblock(work.clone(), person("bob"), by("alice")));
                ensure_eq!(got, MemberUnblock::Unblocked, "unblocking Bob");
            } else {
                set_rule(&*a, &work, rule()).await?;
            }
            ensure!(
                !in_searches(&*b, &at, "bob").await?,
                "{what}, answered {answers:?}, is still held"
            );
        }
    }
    Ok(())
}

pub(super) async fn workspace_race_event_delivered_twice([a, b]: Handles) -> Outcome {
    for to in [Some("bob"), None] {
        let send = |s: &Arc<dyn WorkspaceStore>| {
            let event = attributes::event("directory", to.unwrap_or("everyone"), LIVE);
            let s = s.clone();
            async move {
                Ok(match to {
                    Some(subject) => call!(s.move_generation(person(subject), event)),
                    None => call!(s.move_everyones_generation(event)),
                })
            }
        };
        let what = format!("one event about {to:?}, None for everyone, delivered twice at once");
        let answers = at_once(true, send(&a), send(&b)).await?;
        ensure!(
            answers.contains(&AttributesChange::Applied)
                && answers.contains(&AttributesChange::Repeat),
            "{what}: {answers:?}, not one Applied and one Repeat"
        );
        let held = call!(a.freshness(person("bob")));
        let moved = to.map_or(held.everyone, |_| held.person);
        ensure_eq!(moved, 1, "the generation after {what}");
    }
    Ok(())
}

pub(super) async fn workspace_race_two_changes_to_attributes([a, b]: Handles) -> Outcome {
    let moves = |s: &Arc<dyn WorkspaceStore>, to: Option<WorkspacePerson>, id: &str| {
        let (s, event) = (s.clone(), attributes::event("directory", id, LIVE));
        async move {
            Ok(match to {
                Some(who) => call!(s.move_generation(who, event)),
                None => call!(s.move_everyones_generation(event)),
            })
        }
    };
    let raises = |s: &Arc<dyn WorkspaceStore>, who: &WorkspacePerson, revision| {
        let (s, who) = (s.clone(), who.clone());
        async move {
            let team = BTreeSet::from([AttributeName::new("team")]);
            call!(s.raise_floors(who, team, revision));
            Ok(())
        }
    };
    let team_of = |held: &AttributeFreshness| held.floors.get(&AttributeName::new("team")).copied();

    for (to, [one, two]) in [
        (Some(person("bob")), ["one", "two"]),
        (None, ["three", "four"]),
    ] {
        let what = format!("two events at once about {to:?}, None for everyone");
        let answers = at_once(true, moves(&a, to.clone(), one), moves(&b, to.clone(), two)).await?;
        ensure_eq!(answers, [AttributesChange::Applied; 2], "{what}");
        for again in [one, two] {
            let got = moves(&b, to.clone(), again).await?;
            ensure_eq!(got, AttributesChange::Repeat, "{again} again, after {what}");
        }
        let held = call!(a.freshness(person("bob")));
        let moved = to.map_or(held.everyone, |_| held.person);
        ensure_eq!(moved, 2, "the generation after {what}");
    }

    for before in [None, Some(41)] {
        for higher_first in [true, false] {
            let who = person(&format!("raised-{before:?}-{higher_first}"));
            if let Some(floor) = before {
                raises(&a, &who, floor).await?;
            }
            at_once(higher_first, raises(&a, &who, 43), raises(&b, &who, 42)).await?;
            ensure_eq!(
                team_of(&call!(a.freshness(who))),
                Some(43),
                "a floor of {before:?} raised to 43 and to 42 at once"
            );
        }
    }

    for move_first in [true, false] {
        let key = format!("both-{move_first}");
        let who = person(&key);
        let (m, w) = (moves(&a, Some(who.clone()), &key), who.clone());
        let moved = async move { m.await.map(drop) };
        at_once(move_first, moved, raises(&b, &w, 42)).await?;
        let held = call!(a.freshness(who));
        ensure_eq!(
            (held.person, team_of(&held)),
            (1, Some(42)),
            "a generation and a floor, after a move and a raise at once"
        );
    }
    Ok(())
}

pub(super) async fn workspace_race_two_offers_to_one_person([a, b]: Handles) -> Outcome {
    let work = alices(&*a, "work").await?;
    let offers = |s: &Arc<dyn WorkspaceStore>, key: &str| {
        let (s, new) = (s.clone(), joining::offer(key, &work, "bob", LIVE));
        async move { Ok(call!(s.make_offer(new, by("alice")))) }
    };
    let answers = at_once(true, offers(&a, "one"), offers(&b, "two")).await?;
    let offered = |replaced: Option<&str>| OfferPut::Offered {
        replaced: replaced.map(OfferId::new),
    };
    let left = if answers == [offered(None), offered(Some("one"))] {
        "two"
    } else if answers == [offered(Some("two")), offered(None)] {
        "one"
    } else {
        return Err(format!(
            "two offers to Bob at once: {answers:?}, and neither replaced the other"
        ));
    };
    let waiting: Vec<_> = roster(&*b, &work).await?.offers;
    let waiting: Vec<_> = waiting.into_iter().map(|o| o.id).collect();
    ensure_eq!(waiting, [OfferId::new(left)], "the offers that wait");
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
