//! The pending store (ADR-0024, Q1, Q2 and Q4), against
//! `MemoryPendingStore` on a `ManualClock`: a row is taken once, as it was
//! put; a key is a kind and the SHA-256 of the bearer value, never the
//! value; each kind is capped, and a put at the cap is refused, never made
//! room for by removing a live row; a row is live while the store's clock
//! is before its `expires_at` and dead at that instant; every call removes
//! every dead row of either kind before it answers, so a dead row never
//! holds a slot; a bind binds, keeps or discards; and the stale mark is
//! set once until it is cleared.
//!
//! Whether a call removed a dead row is read through the trait alone: a
//! take finds a dead row it holds and answers `Expired`, and answers
//! `Unknown` for one an earlier call removed (Q2).
//!
//! Mutants (ADR-0003), each applied to `src/pending.rs`, seen to fail
//! here, and reverted:
//! - the sweep made only by `put`, not by every call;
//! - the sweep keeping a row dead at exactly `expires_at` (`<` for `<=`);
//! - `put` counting before it sweeps;
//! - the cap compared with `>` instead of `>=`;
//! - a take handing out a row at its `expires_at`;
//! - the oldest live row of the kind removed to make room at the cap.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use janiform::{
    AuthorizationRequest, ClientDocument, ClientId, IssuerId, ManualClock, MemoryPendingStore,
    PendingAuthorization, PendingBind, PendingKey, PendingKind, PendingLogin, PendingMark,
    PendingPrincipal, PendingPut, PendingRow, PendingSecret, PendingStore, PendingTake, SubjectId,
    MAX_PENDING_AUTHORIZATIONS, MAX_PENDING_LOGINS,
};

/// A row's lifetime in these tests.
const LIFE: Duration = Duration::from_secs(600);

fn t0() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000)
}

fn store(clock: &Arc<ManualClock>) -> MemoryPendingStore {
    MemoryPendingStore::new(clock.clone())
}

fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(t0()))
}

fn login_key(state: &str) -> PendingKey {
    PendingKey::of(PendingKind::Login, state)
}

fn authorization_key(id: &str) -> PendingKey {
    PendingKey::of(PendingKind::Authorization, id)
}

fn login(nonce: &str) -> PendingRow {
    PendingRow::Login(PendingLogin {
        nonce: PendingSecret::new(nonce),
        verifier: PendingSecret::new(format!("verifier-of-{nonce}")),
        authorization: None,
    })
}

fn authorization(client: &str) -> PendingAuthorization {
    PendingAuthorization {
        request: AuthorizationRequest {
            client_id: ClientId::new(client),
            redirect_uri: "https://client.test/cb".into(),
            client_state: Some("client-state".into()),
            code_challenge: "c".repeat(43),
            resource: "https://app.test/mcp".into(),
            scope: vec!["notes:read".into()],
        },
        principal: None,
        stale: false,
        document: None,
    }
}

fn person(subject: &str) -> PendingPrincipal {
    PendingPrincipal {
        issuer: IssuerId::new("https://idp.test"),
        subject: SubjectId::new(subject),
    }
}

async fn put(store: &MemoryPendingStore, key: PendingKey, row: PendingRow) -> PendingPut {
    store.put(key, row, LIFE).await.unwrap()
}

async fn take(store: &MemoryPendingStore, key: PendingKey) -> PendingTake {
    store.take(key).await.unwrap()
}

/// A row comes back from its take as it was put, every field, and a
/// second take finds nothing: taking is single use (Q4).
#[tokio::test]
async fn a_row_is_taken_once_as_it_was_put() {
    let clock = clock();
    let store = store(&clock);
    let mut started = authorization("https://client.test/meta");
    started.principal = Some(person("subject-a"));
    started.document = Some(ClientDocument {
        client_name: "Notes Client".into(),
        redirect_uris: vec!["https://client.test/cb".into()],
        refresh_token: true,
    });
    let linked = PendingRow::Login(PendingLogin {
        nonce: PendingSecret::new("nonce-1"),
        verifier: PendingSecret::new("verifier-1"),
        authorization: Some(authorization_key("authorization-1")),
    });
    let rows = [
        (login_key("state-1"), linked),
        (
            authorization_key("authorization-1"),
            PendingRow::Authorization(started),
        ),
    ];
    for (key, row) in &rows {
        assert_eq!(put(&store, *key, row.clone()).await, PendingPut::Created);
    }
    for (key, row) in rows {
        assert_eq!(take(&store, key).await, PendingTake::Taken(row));
        assert_eq!(take(&store, key).await, PendingTake::Unknown, "single use");
    }
}

/// A key names its row by kind and by the SHA-256 of the bearer value,
/// computed here with `ring`, not the code under test; the value itself
/// is in neither the key nor its `Debug` (Q4).
#[test]
fn a_key_is_a_kind_and_the_sha_256_of_the_bearer_value() {
    let want = ring::digest::digest(&ring::digest::SHA256, b"a-login-state");
    let key = login_key("a-login-state");
    assert_eq!(key.kind(), PendingKind::Login);
    assert_eq!(key.digest().as_slice(), want.as_ref());
    assert_eq!(
        PendingKey::from_digest(PendingKind::Login, *key.digest()),
        key
    );
    assert_ne!(
        authorization_key("a-login-state"),
        key,
        "the same value under the other kind is another key"
    );
    let shown = format!("{key:?}");
    assert!(!shown.contains("a-login-state"), "{shown}");
}

/// The nonce and the verifier are secrets: a row's `Debug` shows neither.
#[test]
fn a_rows_debug_shows_neither_its_nonce_nor_its_verifier() {
    let row = login("nonce-to-hide");
    let shown = format!("{row:?}");
    assert!(!shown.contains("nonce-to-hide"), "{shown}");
    assert!(!shown.contains("verifier-of-nonce-to-hide"), "{shown}");
    assert_eq!(PendingSecret::new("x").as_str(), "x");
}

/// A row is live while the store's clock is before its put plus its
/// lifetime, and dead at that instant: a take answers `Expired` and the
/// row is gone (Q2).
#[tokio::test]
async fn a_row_is_dead_at_its_expires_at_and_a_take_answers_expired() {
    let clock = clock();
    let store = store(&clock);
    let early = login_key("early");
    let late = login_key("late");
    put(&store, early, login("1")).await;
    put(&store, late, login("2")).await;
    clock.advance(LIFE - Duration::from_nanos(1));
    assert!(matches!(take(&store, early).await, PendingTake::Taken(_)));
    clock.advance(Duration::from_nanos(1));
    assert_eq!(take(&store, late).await, PendingTake::Expired);
    assert_eq!(take(&store, late).await, PendingTake::Unknown);
}

/// The caps default to `MAX_PENDING_LOGINS` and
/// `MAX_PENDING_AUTHORIZATIONS` (Q1).
#[tokio::test]
async fn the_caps_default_to_the_pending_constants() {
    let clock = clock();
    let store = store(&clock);
    for (kind, cap) in [
        (PendingKind::Login, MAX_PENDING_LOGINS),
        (PendingKind::Authorization, MAX_PENDING_AUTHORIZATIONS),
    ] {
        let row = |n: usize| match kind {
            PendingKind::Login => login(&n.to_string()),
            PendingKind::Authorization => PendingRow::Authorization(authorization(&n.to_string())),
        };
        for n in 0..cap {
            let key = PendingKey::of(kind, &format!("{kind:?}-{n}"));
            assert_eq!(put(&store, key, row(n)).await, PendingPut::Created);
        }
        let over = PendingKey::of(kind, &format!("{kind:?}-over"));
        assert_eq!(put(&store, over, row(cap)).await, PendingPut::AtCapacity);
    }
}

/// At its cap a kind refuses a new row with `AtCapacity` and removes no
/// live row to make room; each kind has its own cap (Q1).
#[tokio::test]
async fn a_put_at_the_cap_is_refused_and_no_live_row_is_removed() {
    let clock = clock();
    let store = store(&clock).with_caps(2, 1);
    let held = [login_key("one"), login_key("two")];
    for key in held {
        assert_eq!(put(&store, key, login("n")).await, PendingPut::Created);
    }
    clock.advance(LIFE - Duration::from_nanos(1));
    assert_eq!(
        put(&store, login_key("three"), login("n")).await,
        PendingPut::AtCapacity
    );
    let first = authorization_key("first");
    let row = PendingRow::Authorization(authorization("client"));
    assert_eq!(
        put(&store, first, row.clone()).await,
        PendingPut::Created,
        "the logins' cap does not count authorizations"
    );
    assert_eq!(
        put(&store, authorization_key("second"), row).await,
        PendingPut::AtCapacity
    );
    for key in held.into_iter().chain([first]) {
        assert!(
            matches!(take(&store, key).await, PendingTake::Taken(_)),
            "a live row stays at the cap"
        );
    }
    assert_eq!(take(&store, login_key("three")).await, PendingTake::Unknown);
}

/// A put under a key already live answers `Exists` and leaves the held row
/// as it was, its principal and stale mark included, at the cap too; a
/// put under a key whose row is dead is `Created` (Q4, Q2).
#[tokio::test]
async fn a_put_under_a_held_key_answers_exists_and_changes_nothing() {
    let clock = clock();
    let store = store(&clock).with_caps(4, 1);
    let key = authorization_key("pending");
    let fresh = authorization("client");
    put(&store, key, PendingRow::Authorization(fresh.clone())).await;
    store.bind(key, person("subject-a")).await.unwrap();
    store.mark_stale(key).await.unwrap();
    assert_eq!(
        put(&store, key, PendingRow::Authorization(fresh.clone())).await,
        PendingPut::Exists,
        "at the cap, a held key is still Exists"
    );
    let mut held = fresh.clone();
    held.principal = Some(person("subject-a"));
    held.stale = true;
    assert_eq!(
        take(&store, key).await,
        PendingTake::Taken(PendingRow::Authorization(held))
    );
    let login = login_key("state");
    put(&store, login, login_row_once()).await;
    assert_eq!(
        put(&store, login, login_row_once()).await,
        PendingPut::Exists
    );
    clock.advance(LIFE);
    assert_eq!(
        put(&store, login, login_row_once()).await,
        PendingPut::Created,
        "a dead row's key is free again"
    );
}

fn login_row_once() -> PendingRow {
    login("n")
}

/// A dead row never holds a slot: a put at the cap with only dead rows
/// held, dead at exactly this instant, is `Created` (Q1, Q2).
#[tokio::test]
async fn a_put_at_the_cap_with_a_dead_row_held_is_created() {
    let clock = clock();
    let store = store(&clock).with_caps(1, 1);
    put(&store, login_key("dead"), login("1")).await;
    let started = PendingRow::Authorization(authorization("client"));
    put(&store, authorization_key("dead"), started.clone()).await;
    clock.advance(LIFE);
    assert_eq!(
        put(&store, login_key("new"), login("2")).await,
        PendingPut::Created
    );
    assert_eq!(
        put(&store, authorization_key("new"), started).await,
        PendingPut::Created
    );
}

/// One of the trait's calls, made on a key that is not the dead row's.
#[derive(Debug, Clone, Copy)]
enum Call {
    PutLogin,
    PutAuthorization,
    Take,
    Bind,
    MarkStale,
    UnmarkStale,
    Remove,
}

const CALLS: [Call; 7] = [
    Call::PutLogin,
    Call::PutAuthorization,
    Call::Take,
    Call::Bind,
    Call::MarkStale,
    Call::UnmarkStale,
    Call::Remove,
];

/// Makes `call` on a live authorization row (or, for a put, a new key),
/// never on a dead row.
async fn make(store: &MemoryPendingStore, call: Call, live: PendingKey) {
    match call {
        Call::PutLogin => {
            put(store, login_key("fresh"), login("fresh")).await;
        }
        Call::PutAuthorization => {
            let row = PendingRow::Authorization(authorization("fresh"));
            put(store, authorization_key("fresh"), row).await;
        }
        Call::Take => {
            take(store, live).await;
        }
        Call::Bind => {
            store.bind(live, person("subject-a")).await.unwrap();
        }
        Call::MarkStale => {
            store.mark_stale(live).await.unwrap();
        }
        Call::UnmarkStale => store.unmark_stale(live).await.unwrap(),
        Call::Remove => store.remove(live).await.unwrap(),
    }
}

/// Every call removes every row of either kind dead on the store's clock,
/// at exactly its `expires_at` too, before it answers, whatever key the
/// call names: after it, a take of each dead row finds nothing to judge
/// and answers `Unknown`, where a dead row still held answers `Expired`
/// (Q2).
#[tokio::test]
async fn every_call_removes_every_dead_row_of_either_kind() {
    for call in CALLS {
        let clock = clock();
        let store = store(&clock);
        let dead_login = login_key("dead");
        let dead_authorization = authorization_key("dead");
        put(&store, dead_login, login("dead")).await;
        let row = PendingRow::Authorization(authorization("client"));
        put(&store, dead_authorization, row.clone()).await;
        clock.advance(Duration::from_secs(1));
        let live = authorization_key("live");
        put(&store, live, row).await;
        clock.advance(LIFE - Duration::from_secs(1));
        make(&store, call, live).await;
        for dead in [dead_login, dead_authorization] {
            assert_eq!(
                take(&store, dead).await,
                PendingTake::Unknown,
                "{call:?} left the dead {:?} row",
                dead.kind()
            );
        }
    }
}

/// A put the store refuses with an error still removes every dead row
/// before it answers (Q2).
#[tokio::test]
async fn a_refused_put_still_removes_the_dead() {
    let clock = clock();
    let store = store(&clock);
    let dead = login_key("dead");
    put(&store, dead, login("dead")).await;
    clock.advance(LIFE);
    let refused = store
        .put(authorization_key("other"), login("other"), LIFE)
        .await;
    assert!(
        refused.is_err(),
        "a row under the other kind's key is refused"
    );
    assert_eq!(take(&store, dead).await, PendingTake::Unknown);
}

/// A take that finds its own row dead answers `Expired`, and still
/// removes every other dead row in the same step (Q2).
#[tokio::test]
async fn a_take_of_a_dead_row_answers_expired_and_removes_the_other_dead_rows() {
    let clock = clock();
    let store = store(&clock);
    let (first, second) = (login_key("first"), authorization_key("second"));
    put(&store, first, login("1")).await;
    put(
        &store,
        second,
        PendingRow::Authorization(authorization("client")),
    )
    .await;
    clock.advance(LIFE);
    assert_eq!(take(&store, first).await, PendingTake::Expired);
    assert_eq!(take(&store, second).await, PendingTake::Unknown);
}

/// A bind binds a row bound to no one, keeps one bound to the same
/// person, and discards one bound to another (D18a, D44); a bind of a
/// row that is not held, is dead, or is a login answers `Gone`. `Bound`
/// carries the row as the bind left it, for the consent page to show.
#[tokio::test]
async fn a_bind_binds_keeps_or_discards() {
    let clock = clock();
    let store = store(&clock);
    let key = authorization_key("pending");
    let row = authorization("client");
    put(&store, key, PendingRow::Authorization(row.clone())).await;
    let mut bound = row.clone();
    bound.principal = Some(person("subject-a"));
    for _ in 0..2 {
        assert_eq!(
            store.bind(key, person("subject-a")).await.unwrap(),
            PendingBind::Bound(bound.clone())
        );
    }
    assert_eq!(
        store.bind(key, person("subject-b")).await.unwrap(),
        PendingBind::Discarded
    );
    assert_eq!(take(&store, key).await, PendingTake::Unknown, "discarded");
    assert_eq!(
        store.bind(key, person("subject-a")).await.unwrap(),
        PendingBind::Gone
    );

    let started = authorization_key("started-under-a");
    let mut under_a = row.clone();
    under_a.principal = Some(person("subject-a"));
    put(&store, started, PendingRow::Authorization(under_a)).await;
    assert_eq!(
        store.bind(started, person("subject-b")).await.unwrap(),
        PendingBind::Discarded,
        "started under another person"
    );

    let a_login = login_key("a-login");
    put(&store, a_login, login("n")).await;
    assert_eq!(
        store.bind(a_login, person("subject-a")).await.unwrap(),
        PendingBind::Gone,
        "a login has no person to bind"
    );
    assert!(matches!(take(&store, a_login).await, PendingTake::Taken(_)));

    let dying = authorization_key("dying");
    put(&store, dying, PendingRow::Authorization(row)).await;
    clock.advance(LIFE);
    assert_eq!(
        store.bind(dying, person("subject-a")).await.unwrap(),
        PendingBind::Gone
    );
    assert_eq!(take(&store, dying).await, PendingTake::Unknown);
}

/// The stale mark is set once: `First`, then `Already` until it is
/// cleared, then `First` again (D53); a row not held, dead, or a login
/// answers `Gone`; and the take hands out the mark with the row.
#[tokio::test]
async fn the_stale_mark_is_set_once_until_it_is_cleared() {
    let clock = clock();
    let store = store(&clock);
    let key = authorization_key("pending");
    let row = authorization("client");
    put(&store, key, PendingRow::Authorization(row.clone())).await;
    assert_eq!(store.mark_stale(key).await.unwrap(), PendingMark::First);
    assert_eq!(store.mark_stale(key).await.unwrap(), PendingMark::Already);
    store.unmark_stale(key).await.unwrap();
    assert_eq!(store.mark_stale(key).await.unwrap(), PendingMark::First);
    let mut marked = row.clone();
    marked.stale = true;
    assert_eq!(
        take(&store, key).await,
        PendingTake::Taken(PendingRow::Authorization(marked))
    );
    assert_eq!(store.mark_stale(key).await.unwrap(), PendingMark::Gone);
    store.unmark_stale(key).await.unwrap();

    let a_login = login_key("a-login");
    put(&store, a_login, login("n")).await;
    assert_eq!(store.mark_stale(a_login).await.unwrap(), PendingMark::Gone);

    let dying = authorization_key("dying");
    put(&store, dying, PendingRow::Authorization(row)).await;
    clock.advance(LIFE);
    assert_eq!(store.mark_stale(dying).await.unwrap(), PendingMark::Gone);
}

/// `remove` removes a row of either kind, and removing one not held
/// changes nothing.
#[tokio::test]
async fn remove_removes_a_row() {
    let clock = clock();
    let store = store(&clock);
    let (a_login, pending) = (login_key("a-login"), authorization_key("pending"));
    put(&store, a_login, login("n")).await;
    let row = PendingRow::Authorization(authorization("client"));
    put(&store, pending, row).await;
    for key in [a_login, pending] {
        store.remove(key).await.unwrap();
        store.remove(key).await.unwrap();
        assert_eq!(take(&store, key).await, PendingTake::Unknown);
    }
}

/// A row is put only under a key of its own kind; the memory store
/// refuses another with an error and holds nothing.
#[tokio::test]
async fn a_row_under_a_key_of_the_other_kind_is_refused() {
    let clock = clock();
    let store = store(&clock);
    let key = authorization_key("pending");
    assert!(store.put(key, login("n"), LIFE).await.is_err());
    assert_eq!(take(&store, key).await, PendingTake::Unknown);
}

/// A lifetime past what the clock can hold is an error, not a panic, and
/// holds nothing.
#[tokio::test]
async fn a_lifetime_past_the_clocks_range_is_an_error() {
    let clock = clock();
    let store = store(&clock);
    let key = login_key("forever");
    assert!(store.put(key, login("n"), Duration::MAX).await.is_err());
    assert_eq!(take(&store, key).await, PendingTake::Unknown);
}

/// A row with no lifetime is dead at its put: the put creates it, and the
/// same step removes it, so no dead row is held after the call (Q2).
#[tokio::test]
async fn a_row_with_no_lifetime_is_created_and_never_held() {
    let clock = clock();
    let store = store(&clock).with_caps(1, 1);
    let key = login_key("brief");
    assert_eq!(
        store.put(key, login("n"), Duration::ZERO).await.unwrap(),
        PendingPut::Created
    );
    assert_eq!(take(&store, key).await, PendingTake::Unknown);
    assert_eq!(
        put(&store, login_key("next"), login("n")).await,
        PendingPut::Created,
        "it holds no slot"
    );
}
