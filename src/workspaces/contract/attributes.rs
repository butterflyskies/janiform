//! The cases about generations, floors and the events that move them
//! (ADR-0030 D140).

use std::collections::BTreeMap;
use std::task::Poll;

use super::*;

fn event(source: &str, id: &str, lifetime: Duration) -> Option<EventReceipt> {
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
        let got = call!(a.raise_floors(person("bob"), at, revision, None));
        ensure_eq!(got, AttributesChange::Applied, "raising to {revision}");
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
    raise(names(["team", "suspended"]), 43).await?;
    let want = bobs(floors([("team", 43), ("suspended", 43)]));
    ensure_eq!(fresh(&*b, "bob").await?, want, "two raised at once");
    raise(names(["new"]), 0).await?;
    raise(names(["top"]), u64::MAX).await?;
    let want = bobs(floors([
        ("team", 43),
        ("suspended", 43),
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

    let got = call!(b.move_everyones_generation(event("directory", "a", LIVE)));
    ensure_eq!(got, Repeat, "a held event that moves everyone's");
    let got = call!(b.raise_floors(bob(), names(["team"]), 9, event("directory", "a", LIVE)));
    ensure_eq!(got, Repeat, "a held event that raises a floor");
    let got = call!(b.move_generation(person("carol"), event("directory", "a", LIVE)));
    ensure_eq!(got, Repeat, "a held event about someone else");
    ensure_eq!(fresh(&*a, "bob").await?, want.clone(), "Bob after repeats");
    ensure_eq!(
        fresh(&*a, "carol").await?,
        AttributeFreshness::default(),
        "Carol after a repeat"
    );

    for again in [Applied, Repeat] {
        let got = call!(a.move_everyones_generation(event("directory", "c", LIVE)));
        ensure_eq!(got, again, "an event that moves everyone's");
        let got = call!(a.raise_floors(bob(), names(["team"]), 42, event("directory", "d", LIVE)));
        ensure_eq!(got, again, "an event that raises a floor");
    }
    want.everyone = 1;
    want.floors = floors([("team", 42)]);
    ensure_eq!(fresh(&*b, "bob").await?, want, "after one of each");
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
    Ok(())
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
    abandon(a.raise_floors(bob(), names(["team"]), 42, on("floor"))).await;
    call!(b.raise_floors(bob(), names(["team"]), 42, on("floor")));
    ensure_eq!(
        fresh(&*b, "bob").await?.floors,
        floors([("team", 42)]),
        "a floor, after the same"
    );
    Ok(())
}
