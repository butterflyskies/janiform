//! The cases about generations, floors and the events that move them
//! (ADR-0030 D140).

use std::collections::BTreeMap;
use std::task::Poll;

use super::*;

pub(super) fn event(source: &str, id: &str, lifetime: Duration) -> Option<EventReceipt> {
    Some(EventReceipt {
        event: AttributeEvent {
            source: source.into(),
            id: id.into(),
        },
        lifetime,
    })
}

fn floors<const N: usize>(at: [(&str, u64); N]) -> BTreeMap<AttributeName, u64> {
    at.map(|(name, revision)| (AttributeName::new(name), revision))
        .into()
}

fn names<const N: usize>(at: [&str; N]) -> BTreeSet<AttributeName> {
    at.map(AttributeName::new).into()
}

async fn fresh(s: &dyn WorkspaceStore, subject: &str) -> Result<AttributeFreshness, String> {
    let alone = call!(s.freshness(person(subject)));
    let with_access = call!(s.access(name("no-such"), person(subject))).freshness;
    ensure_eq!(
        &with_access,
        &alone,
        "{subject}'s freshness in a request's read, against a read of its own"
    );
    Ok(alone)
}

pub(super) async fn workspace_generations_move_apart([a, b]: Handles) -> Outcome {
    let want = |person, everyone| AttributeFreshness {
        person,
        everyone,
        floors: BTreeMap::new(),
    };
    ensure_eq!(fresh(&*a, "bob").await?, want(0, 0), "before any event");
    for n in 1..=2 {
        let got = call!(a.move_generation(person("bob"), None));
        ensure_eq!(got, AttributesChange::Applied, "moving Bob's");
        ensure_eq!(fresh(&*b, "bob").await?, want(n, 0), "Bob, moved");
        ensure_eq!(fresh(&*b, "carol").await?, want(0, 0), "Carol, not moved");
    }
    for n in 1..=2 {
        let got = call!(b.move_everyones_generation(None));
        ensure_eq!(got, AttributesChange::Applied, "moving everyone's");
        ensure_eq!(fresh(&*a, "bob").await?, want(2, n), "Bob, with everyone");
        ensure_eq!(fresh(&*a, "new").await?, want(0, n), "someone never seen");
    }
    Ok(())
}

pub(super) async fn workspace_floors_only_rise([a, b]: Handles) -> Outcome {
    let raise = async |at: BTreeSet<AttributeName>, revision| -> Outcome {
        call!(a.raise_floors(person("bob"), at, revision));
        Ok(())
    };
    let bobs = |floors| AttributeFreshness {
        floors,
        ..AttributeFreshness::default()
    };
    raise(names(["team"]), 42).await?;
    let want = bobs(floors([("team", 42)]));
    ensure_eq!(fresh(&*b, "bob").await?, want.clone(), "a first floor");
    for revision in [42, 41, 0] {
        raise(names(["team"]), revision).await?;
        ensure_eq!(
            fresh(&*b, "bob").await?,
            want.clone(),
            "a floor of 42, raised to {revision}"
        );
    }
    raise(names(["team"]), 43).await?;
    for again in ["", " again"] {
        raise(names(["team", "suspended"]), 42).await?;
        let want = bobs(floors([("team", 43), ("suspended", 42)]));
        ensure_eq!(
            fresh(&*b, "bob").await?,
            want,
            "a floor of 43 and a new one, both raised to 42{again}"
        );
    }
    raise(names(["team", "suspended"]), 44).await?;
    let want = bobs(floors([("team", 44), ("suspended", 44)]));
    ensure_eq!(fresh(&*b, "bob").await?, want, "two raised at once");
    raise(names(["new"]), 0).await?;
    raise(names(["top"]), u64::MAX).await?;
    let want = bobs(floors([
        ("team", 44),
        ("suspended", 44),
        ("new", 0),
        ("top", u64::MAX),
    ]));
    ensure_eq!(
        fresh(&*b, "bob").await?,
        want,
        "a floor of 0, and the highest there is"
    );
    ensure_eq!(
        fresh(&*b, "carol").await?,
        AttributeFreshness::default(),
        "someone else's floors"
    );
    Ok(())
}

pub(super) async fn workspace_event_acted_on_once([a, b]: Handles) -> Outcome {
    use AttributesChange::{Applied, Repeat};
    let bob = || person("bob");
    for (id, want) in [("a", Applied), ("b", Applied), ("a", Repeat), ("b", Repeat)] {
        let got = call!(a.move_generation(bob(), event("directory", id, LIVE)));
        ensure_eq!(got, want, "the event {id}");
    }
    let mut want = AttributeFreshness {
        person: 2,
        ..AttributeFreshness::default()
    };
    ensure_eq!(fresh(&*b, "bob").await?, want.clone(), "A, B, A, B");
    let got = call!(b.move_generation(bob(), event("payroll", "a", LIVE)));
    ensure_eq!(got, Applied, "the same id from another source");
    want.person = 3;
    ensure_eq!(
        fresh(&*a, "bob").await?,
        want.clone(),
        "one id, two sources"
    );

    for again in [Applied, Repeat] {
        let got = call!(a.move_everyones_generation(event("directory", "c", LIVE)));
        ensure_eq!(got, again, "an event that moves everyone's");
    }
    want.everyone = 1;
    ensure_eq!(fresh(&*b, "bob").await?, want, "after everyone's moved");
    Ok(())
}

pub(super) async fn workspace_event_acted_on_for_each_target([a, b]: Handles) -> Outcome {
    use AttributesChange::{Applied, Repeat};
    // Both ids may be empty, and this is still one person and not everyone.
    let nameless = WorkspacePerson {
        issuer: IssuerId::new(""),
        subject: SubjectId::new(""),
    };
    let (alice, bob) = (person("alice"), person("bob"));
    let steps = [
        // An app that failed after the first of two people tries both again.
        ("two", Some(&alice), Applied),
        ("two", Some(&alice), Repeat),
        ("two", Some(&bob), Applied),
        ("two", Some(&bob), Repeat),
        ("two", Some(&alice), Repeat),
        ("person-first", Some(&bob), Applied),
        ("person-first", None, Applied),
        ("everyone-first", None, Applied),
        ("everyone-first", Some(&bob), Applied),
        ("everyone-first", None, Repeat),
        ("nameless-first", Some(&nameless), Applied),
        ("nameless-first", None, Applied),
        ("nameless-first", Some(&nameless), Repeat),
        ("nameless-first", None, Repeat),
        ("nameless-last", None, Applied),
        ("nameless-last", Some(&nameless), Applied),
    ];
    for (id, to, want) in steps {
        let event = event("directory", id, LIVE);
        let got = match to {
            Some(who) => call!(a.move_generation(who.clone(), event)),
            None => call!(a.move_everyones_generation(event)),
        };
        ensure_eq!(got, want, "the event {id} about {to:?}, None for everyone");
    }
    for (who, moved) in [(alice, 1), (bob, 3), (nameless, 2), (person("carol"), 0)] {
        let want = AttributeFreshness {
            person: moved,
            everyone: 4,
            floors: BTreeMap::new(),
        };
        let got = call!(b.freshness(who.clone()));
        ensure_eq!(got, want, "{who:?} after them all");
    }
    Ok(())
}

pub(super) async fn workspace_event_receipt_runs_out([a, b]: Handles) -> Outcome {
    use AttributesChange::{Applied, Repeat};
    let bob = || person("bob");
    for (id, lifetime) in [("long", LIVE), ("short", SHORT)] {
        let got = call!(a.move_generation(bob(), event("directory", id, lifetime)));
        ensure_eq!(got, Applied, "a first {id} event");
    }
    let_run_out().await;
    for (id, want) in [("short", Applied), ("short", Repeat), ("long", Repeat)] {
        let got = call!(b.move_generation(bob(), event("directory", id, LIVE)));
        ensure_eq!(
            got,
            want,
            "the {id} event, once the short one's receipt ran out"
        );
    }
    let got = fresh(&*a, "bob").await?.person;
    ensure_eq!(got, 3, "Bob's generation");
    a_repeat_lengthens_no_receipt(&*a, &*b).await
}

/// An event sent again, with a longer lifetime than before, is new once the
/// first receipt's own time is over. The second call has to come before
/// that, so a store too slow for one lifetime is given a longer one.
async fn a_repeat_lengthens_no_receipt(a: &dyn WorkspaceStore, b: &dyn WorkspaceStore) -> Outcome {
    use AttributesChange::{Applied, Repeat};
    let bob = || person("bob");
    for lifetime in [SHORT, SHORT * 8, SHORT * 64] {
        let id = format!("repeated-within-{lifetime:?}");
        let got = call!(a.move_generation(bob(), event("directory", &id, lifetime)));
        ensure_eq!(got, Applied, "the first {id}");
        if call!(b.move_generation(bob(), event("directory", &id, LIVE))) != Repeat {
            continue;
        }
        tokio::time::sleep(lifetime * 3).await;
        let got = call!(a.move_generation(bob(), event("directory", &id, LIVE)));
        ensure_eq!(got, Applied, "{id}, once its first receipt ran out");
        return Ok(());
    }
    Err("an event sent twice in a row was never a repeat, whatever its receipt's lifetime".into())
}

/// Starts a call and gives it up at its first wait, as when its caller goes
/// away in the middle of it.
async fn abandon<T>(mut call: BoxFut<'_, T>) {
    std::future::poll_fn(|cx| {
        let _ = call.as_mut().poll(cx);
        Poll::Ready(())
    })
    .await;
}

pub(super) async fn workspace_event_receipt_with_its_change([a, b]: Handles) -> Outcome {
    let bob = || person("bob");
    let on = |id| event("directory", id, LIVE);
    abandon(a.move_generation(bob(), on("one"))).await;
    call!(b.move_generation(bob(), on("one")));
    ensure_eq!(
        fresh(&*b, "bob").await?.person,
        1,
        "Bob's generation, after a move given up in the middle and tried again"
    );
    abandon(a.move_everyones_generation(on("everyone"))).await;
    call!(b.move_everyones_generation(on("everyone")));
    ensure_eq!(
        fresh(&*b, "bob").await?.everyone,
        1,
        "everyone's generation, after the same"
    );
    Ok(())
}
