//! Model-based test of the principal layer: random sequences of clock moves,
//! revocations and requests, checked step by step against a plain model of
//! what the layer must do. A request carries its sender's session cookie,
//! another caller's, one that was never stored, none, or two.
//!
//! Invariants, each with a mutant this test was seen to fail under:
//! - a session is live exactly while `now < expires_at`, and dead at that
//!   instant. Mutants: `<` -> `<=` in `SessionRecord::is_live_at`; the layer
//!   reading `SystemTime::now()` instead of the host clock.
//! - a request sees exactly the principal of the one session its cookie
//!   names: its subject, issuer and session id. Mutants: `principal()`
//!   returning a fixed subject; the store returning another caller's session.
//! - an unknown session id, no cookie, or two session cookies authenticate
//!   nobody. Mutants: two cookies resolved to the last one; an unknown id
//!   falling back to some stored session.
//! - a revoked session never authenticates again. Mutant: `revoke` as a
//!   no-op.
//!
//! Revocation is checked against an id that is never saved again. Saving the
//! same id after revoking it would bring it back: `save` inserts or replaces.
//! Janiform does not reuse session ids, so the layer model does not try.
//!
//! `export_matches_the_store_model` drives `MemorySessionStore` alone: after
//! every save, revoke, clock move or import into a fresh store, its export is
//! exactly the live records, once each, sorted by digest bytes (ADR-0023 D100,
//! D102, D103, D105). The model keys a `BTreeMap` by those bytes and never
//! asks the store or `is_live_at`. Both tests caught a stray
//! `.take(8)` after `.cloned()` in `live_sorted`: nine live sessions export
//! only eight. The fixed trace needs no seed. With PROPTEST_RNG_SEED=7122026
//! the generated trace shrank to nine saves.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use axum::body::Body;
use axum::extract::State;
use axum::routing::get;
use axum::Router;
use http::{header, Request, StatusCode};
use janiform::{
    AuditMode, Config, IssuerId, Janiform, ManualClock, MemorySessionStore, Principal,
    ProviderConfig, SessionDigest, SessionId, SessionRecord, SessionStore, StoreImport, SubjectId,
    VerifiedPrincipal, SESSION_COOKIE,
};
use proptest::prelude::*;
use tower::ServiceExt;

const CALLERS: usize = 3;

/// Layer model offsets use nanoseconds; store model TTLs use microseconds.
/// A short span keeps random clock moves close to expiry.
const SPAN: u64 = 12;

fn t0() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000)
}

fn at(offset: u64) -> SystemTime {
    t0() + Duration::from_nanos(offset)
}

/// A session id a request can carry: one stored for a caller, or one that
/// was never stored.
#[derive(Debug, Clone, Copy)]
enum Id {
    Caller(usize),
    Unknown,
}

/// The session cookies on one request.
#[derive(Debug, Clone, Copy)]
enum Cookies {
    None,
    One(Id),
    /// Two session cookies, which is ambiguous whatever they hold.
    Two(Id, Id),
}

#[derive(Debug, Clone)]
enum Step {
    SetClock(u64),
    Revoke(usize),
    /// Caller `from` sends `cookies`, which may be its own session's,
    /// another caller's, an unknown one, none, or two.
    Request {
        from: usize,
        cookies: Cookies,
    },
}

fn id() -> impl Strategy<Value = Id> {
    prop_oneof![
        4 => (0..CALLERS).prop_map(Id::Caller),
        1 => Just(Id::Unknown),
    ]
}

fn cookies() -> impl Strategy<Value = Cookies> {
    prop_oneof![
        1 => Just(Cookies::None),
        4 => id().prop_map(Cookies::One),
        1 => (id(), id()).prop_map(|(a, b)| Cookies::Two(a, b)),
    ]
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        1 => (0..=SPAN).prop_map(Step::SetClock),
        1 => (0..CALLERS).prop_map(Step::Revoke),
        3 => (0..CALLERS, cookies()).prop_map(|(from, cookies)| Step::Request { from, cookies }),
    ]
}

fn cookie_value(id: Id) -> String {
    match id {
        Id::Caller(i) => format!("{SESSION_COOKIE}=s-{i}"),
        Id::Unknown => format!("{SESSION_COOKIE}=s-never-stored"),
    }
}

/// What the model says one caller's request yields.
fn expected(now: u64, expires: u64, revoked: bool) -> StatusCode {
    if !revoked && now < expires {
        StatusCode::OK
    } else {
        StatusCode::UNAUTHORIZED
    }
}

const ISSUER: &str = "https://idp.test";

/// The session the test stores for caller `i`.
fn record(i: usize, expires: u64) -> SessionRecord {
    SessionRecord {
        digest: SessionDigest::of(&SessionId::new(format!("s-{i}"))),
        subject: SubjectId::new(format!("user-{i}")),
        issuer: IssuerId::new(ISSUER),
        expires_at: at(expires),
        auth_time: None,
    }
}

/// The principal the model expects for caller `i`. It is written out field
/// by field so that it does not go through `SessionRecord::principal`, the
/// code under test.
fn expected_principal(i: usize) -> Principal {
    Principal {
        subject: SubjectId::new(format!("user-{i}")),
        issuer: IssuerId::new(ISSUER),
        session: Some(SessionId::new(format!("s-{i}"))),
    }
}

type Seen = Arc<Mutex<Option<Principal>>>;

async fn protected(State(seen): State<Seen>, who: VerifiedPrincipal) -> StatusCode {
    *seen.lock().unwrap() = Some(who.into_principal());
    StatusCode::OK
}

async fn run(expiries: Vec<u64>, steps: Vec<Step>) -> Result<(), TestCaseError> {
    let clock = Arc::new(ManualClock::new(t0()));
    let store = Arc::new(MemorySessionStore::default());
    let jf = Janiform::new(
        Config {
            provider: ProviderConfig::new("https://idp.test", "app", "https://app.test/callback"),
            session_ttl: Duration::from_secs(3600),
        },
        store.clone(),
        AuditMode::DiagnosticOnly,
    )
    .unwrap()
    .with_clock(clock.clone());
    let seen = Seen::default();
    let app = Router::new()
        .route("/protected", get(protected))
        .layer(jf.layer())
        .with_state(seen.clone());

    for (i, &e) in expiries.iter().enumerate() {
        store.save(record(i, e), at(0)).await.unwrap();
    }

    // The model.
    let mut now = 0;
    let mut revoked = [false; CALLERS];

    for step in steps {
        match step {
            Step::SetClock(t) => {
                now = t;
                clock.set(at(t));
            }
            Step::Revoke(i) => {
                revoked[i] = true;
                store
                    .revoke(SessionDigest::of(&SessionId::new(format!("s-{i}"))))
                    .await
                    .unwrap();
            }
            Step::Request { from, cookies } => {
                *seen.lock().unwrap() = None;
                let mut req = Request::get("/protected");
                match cookies {
                    Cookies::None => {}
                    Cookies::One(id) => req = req.header(header::COOKIE, cookie_value(id)),
                    Cookies::Two(a, b) => {
                        let both = format!("{}; {}", cookie_value(a), cookie_value(b));
                        req = req.header(header::COOKIE, both);
                    }
                }
                let status = app
                    .clone()
                    .oneshot(req.body(Body::empty()).unwrap())
                    .await
                    .unwrap()
                    .status();
                // Identity follows the cookie alone: the layer cannot tell
                // senders apart, so caller `from` presenting caller j's
                // cookie is j, and anything but exactly one stored, live
                // session is nobody.
                let (want, want_seen) = match cookies {
                    Cookies::One(Id::Caller(j)) => {
                        let want = expected(now, expiries[j], revoked[j]);
                        (
                            want,
                            (want == StatusCode::OK).then(|| expected_principal(j)),
                        )
                    }
                    _ => (StatusCode::UNAUTHORIZED, None),
                };
                prop_assert_eq!(
                    status,
                    want,
                    "caller {} sent {:?} at t+{}ns",
                    from,
                    cookies,
                    now
                );
                let got = seen.lock().unwrap().take();
                prop_assert_eq!(got, want_seen, "caller {} sent {:?}", from, cookies);
            }
        }
    }
    Ok(())
}

proptest! {
    #[test]
    fn layer_matches_the_session_model(
        expiries in proptest::collection::vec(1..=SPAN, CALLERS),
        steps in proptest::collection::vec(step(), 1..40),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        rt.block_on(run(expiries, steps))?;
    }
}

/// Digests the store model uses, more than any contract case exports.
const SLOTS: usize = 12;

/// Microsecond ticks remain distinct on clocks with 100 ns resolution.
fn store_time(tick: u64) -> SystemTime {
    t0() + Duration::from_micros(tick)
}

/// One step on the store alone.
#[derive(Debug, Clone, Copy)]
enum StoreStep {
    /// Saves under `slot`'s digest, replacing what it held; a `ttl` of 0
    /// is already expired.
    Save {
        slot: usize,
        user: usize,
        ttl: u64,
    },
    Revoke(usize),
    /// Moves the clock forward by this many microseconds.
    Advance(u64),
    /// Exports, imports into a fresh store and goes on with that one.
    Move,
}

fn store_step() -> impl Strategy<Value = StoreStep> {
    prop_oneof![
        6 => (0..SLOTS, 0..CALLERS, 0..=SPAN)
            .prop_map(|(slot, user, ttl)| StoreStep::Save { slot, user, ttl }),
        1 => (0..SLOTS).prop_map(StoreStep::Revoke),
        1 => (0..=3u64).prop_map(StoreStep::Advance),
        1 => Just(StoreStep::Move),
    ]
}

/// The digest bytes of `slot`: even slots differ in the first byte, odd
/// ones only in the last, so the order rests on both ends.
fn slot_digest(slot: usize) -> [u8; 32] {
    let mut bytes = [0x5a; 32];
    bytes[if slot.is_multiple_of(2) { 0 } else { 31 }] = slot as u8;
    bytes
}

fn stored(digest: [u8; 32], user: usize, expires: u64) -> SessionRecord {
    SessionRecord {
        digest: SessionDigest::from_bytes(digest),
        subject: SubjectId::new(format!("user-{user}")),
        issuer: IssuerId::new(ISSUER),
        expires_at: store_time(expires),
        auth_time: (user % 2 == 1).then(t0),
    }
}

async fn run_store(steps: Vec<StoreStep>) -> Result<(), TestCaseError> {
    let mut store = MemorySessionStore::default();
    // The model: digest bytes to user and expiry, in the export's order.
    let mut held: BTreeMap<[u8; 32], (usize, u64)> = BTreeMap::new();
    let mut now = 0;

    for (i, step) in steps.into_iter().enumerate() {
        match step {
            StoreStep::Save { slot, user, ttl } => {
                let digest = slot_digest(slot);
                held.insert(digest, (user, now + ttl));
                store
                    .save(stored(digest, user, now + ttl), store_time(now))
                    .await
                    .unwrap();
            }
            StoreStep::Revoke(slot) => {
                let digest = slot_digest(slot);
                held.remove(&digest);
                store
                    .revoke(SessionDigest::from_bytes(digest))
                    .await
                    .unwrap();
            }
            StoreStep::Advance(by) => now += by,
            StoreStep::Move => {
                let sessions = store.export(store_time(now)).await.unwrap();
                let moved = MemorySessionStore::default();
                let got = moved.import(sessions, store_time(now)).await.unwrap();
                prop_assert_eq!(got, StoreImport::Imported);
                store = moved;
            }
        }
        // The clock never goes back. Expired records cannot reappear in
        // an export, regardless of when save physically forgets them.
        held.retain(|_, (_, expires)| now < *expires);
        let want: Vec<SessionRecord> = held
            .iter()
            .map(|(&digest, &(user, expires))| stored(digest, user, expires))
            .collect();
        let got = store.export(store_time(now)).await.unwrap();
        prop_assert_eq!(
            got.len(),
            want.len(),
            "export count at step {} ({:?}) at t+{}µs",
            i,
            step,
            now
        );
        prop_assert_eq!(got, want, "step {} ({:?}) at t+{}µs", i, step, now);
    }
    Ok(())
}

/// Twelve sessions live at once are each exported, survive a move in their
/// last microsecond, and are all gone at their expiry.
#[test]
fn export_holds_every_one_of_twelve_live_sessions() {
    let mut steps: Vec<StoreStep> = (0..SLOTS)
        .rev()
        .map(|slot| StoreStep::Save {
            slot,
            user: slot % CALLERS,
            ttl: SPAN,
        })
        .collect();
    steps.extend([
        StoreStep::Advance(SPAN - 1),
        StoreStep::Move,
        StoreStep::Advance(1),
        // At 60 s past expiry the next save can clean up all twelve.
        // Only the new session should be exported.
        StoreStep::Advance(60_000_000),
        StoreStep::Save {
            slot: 0,
            user: 1,
            ttl: SPAN,
        },
    ]);
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    rt.block_on(run_store(steps)).unwrap();
}

proptest! {
    #[test]
    fn export_matches_the_store_model(
        steps in proptest::collection::vec(store_step(), 1..40),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        rt.block_on(run_store(steps))?;
    }
}
