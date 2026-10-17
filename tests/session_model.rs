//! Model-based test of the principal layer: random sequences of clock moves,
//! revocations and requests from several callers, checked step by step against
//! a plain model of what the layer must do.
//!
//! Invariants checked:
//! - a session is live exactly while `now < expires_at` (dead at the instant);
//! - a request only ever sees the principal of its own session cookie;
//! - a revoked session never authenticates again.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use axum::body::Body;
use axum::extract::State;
use axum::routing::get;
use axum::Router;
use http::{header, Request, StatusCode};
use janiform::{
    AuditMode, Config, IssuerId, Janiform, ManualClock, MemorySessionStore, Principal,
    ProviderConfig, SessionId, SessionRecord, SessionStore, SubjectId, SESSION_COOKIE,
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

#[derive(Debug, Clone)]
enum Step {
    SetClock(u64),
    Revoke(usize),
    Request(usize),
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        1 => (0..=SPAN).prop_map(Step::SetClock),
        1 => (0..CALLERS).prop_map(Step::Revoke),
        3 => (0..CALLERS).prop_map(Step::Request),
    ]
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
        id: SessionId::new(format!("s-{i}")),
        subject: SubjectId::new(format!("user-{i}")),
        issuer: IssuerId::new(ISSUER),
        expires_at: at(expires),
    }
}

/// The principal the model expects for caller `i`. It is written out field
/// by field so that it does not go through `SessionRecord::principal`, the
/// code under test.
fn expected_principal(i: usize) -> Principal {
    Principal {
        subject: SubjectId::new(format!("user-{i}")),
        issuer: IssuerId::new(ISSUER),
        session: SessionId::new(format!("s-{i}")),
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
            provider: ProviderConfig::default(),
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
        store.save(record(i, e)).await.unwrap();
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
                    .revoke(SessionId::new(format!("s-{i}")))
                    .await
                    .unwrap();
            }
            Step::Request(i) => {
                *seen.lock().unwrap() = None;
                let req = Request::get("/protected")
                    .header(header::COOKIE, format!("{SESSION_COOKIE}=s-{i}"))
                    .body(Body::empty())
                    .unwrap();
                let status = app.clone().oneshot(req).await.unwrap().status();
                let want = expected(now, expiries[i], revoked[i]);
                prop_assert_eq!(status, want, "caller {} at t+{}ns", i, now);
                let got = seen.lock().unwrap().take();
                let want_seen = (want == StatusCode::OK).then(|| expected_principal(i));
                prop_assert_eq!(got, want_seen, "caller {} saw another principal", i);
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
