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
//! Janiform does not reuse session ids, so the model does not try.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use axum::body::Body;
use axum::extract::State;
use axum::routing::get;
use axum::Router;
use http::{header, Request, StatusCode};
use janiform::{
    AuditMode, Config, IssuerId, Janiform, ManualClock, MemorySessionStore, Principal,
    ProviderConfig, SessionDigest, SessionId, SessionRecord, SessionStore, SubjectId,
    SESSION_COOKIE,
};
use proptest::prelude::*;
use tower::ServiceExt;

const CALLERS: usize = 3;

/// Offsets are nanoseconds after `T0`, kept small so random clock moves land
/// on, just before and just after the expiry instants often.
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

async fn protected(State(seen): State<Seen>, who: Principal) -> StatusCode {
    *seen.lock().unwrap() = Some(who);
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
