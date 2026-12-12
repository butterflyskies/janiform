//! The routes against the pending model (ADR-0024, "The model"): three
//! handles of one deployment share one `MemoryPendingStore`, and random
//! sequences of the model's own actions (`PendingModel::actions`) are
//! applied to `PendingModel::step` and to the handles, comparing every
//! answer and, after every step, the rows the store holds.
//!
//! # The world
//!
//! - Three handles (`Config::small`'s instances), each composed by
//!   `common::authorize::host` on one in-process provider double
//!   (`FakeIdp`), over one session store, one grant store, one key store and
//!   one `ManualClock`.
//! - One `MemoryPendingStore` with the model's caps, one row of each kind,
//!   reached by each handle through its own wrapper. The wrappers share the
//!   store's health, which the test sets: up, down (a call fails and the
//!   store is not called) or committing then failing (the store is called,
//!   then the call fails).
//! - A `Required` audit sink per handle whose outcome the test chooses at
//!   the two writes that change the store: the login's record, after which
//!   a rejected login removes its row, and the consent page's `auth_stale`
//!   record, after which a failed write clears the stale mark. Every other
//!   write is acknowledged. The host rejects a failed login record with 403
//!   and lets a failed `auth_stale` record proceed, so the page answers 400
//!   either way, as the model's `Stale` does.
//!
//! # The mapping
//!
//! The model never calls janiform (ADR-0003); this file maps one onto the
//! other.
//! - A model step is one store call of one request, with what the route
//!   does around it. A request runs on its own task; it waits before every
//!   store call but the first of its step, and at the two audit writes
//!   above, and the test sends it on at the model's `Continue`, giving the
//!   audit write's outcome there. The consent page's stale mark does not
//!   wait: the model makes the page's bind and mark in one step ("What the
//!   model cannot say"). Where a request waits is compared with the model's
//!   request in flight: `LoginSaved` at the login's record, `StaleMarked`
//!   at the `auth_stale` record, `AuthorizationSaved` at the login's put,
//!   `Unwind` at the pending authorization's removal, `Bind` at the
//!   callback's bind. `Drop` aborts the request's task.
//! - A `Tick` is `LOGIN_TTL` over the model's `ttl` on the clock, five
//!   minutes, so a row dies at the model's tick.
//! - A model `Person` is a subject at the provider, `Person(0)` alice and
//!   `Person(1)` bob. `/callback` signs in the action's person: the
//!   provider names them in its ID token. `/authorize` under a person sends
//!   a session of theirs authenticated longer ago than the host's
//!   `max_auth_age`; signed out, none. The consent page sends a session of
//!   the person the callback signed in, fresh or too old as the action
//!   says; the consent answer, a fresh one.
//! - Each leg's request and its replays carry what the browser was given
//!   when the leg began: the login cookie and a callback made by the
//!   provider for that login, or the pending authorization's cookie.
//! - Answers: `ToProvider` is 303 to the provider with the login cookie
//!   (and from `/authorize`, its cookie); `ToConsent` 303 to the consent
//!   route; `Page` 200; `Finished` 303, to `/` from the callback, to the
//!   client with a code from the consent answer; `AtBound` 503 tagged
//!   `too_many_pending`; `Unavailable` 503 tagged `pending_store`;
//!   `Unknown` 400, tagged `unknown_state` at the callback, `pending_unknown`
//!   at the consent answer and untagged at the page; `Expired` 400 tagged
//!   `login_expired` or `pending_expired`; `Discarded` 400, tagged
//!   `principal_mismatch` at the consent answer and untagged at the page;
//!   `Stale` 400, tagged `auth_stale` when its record was written in this
//!   request; `Rejected` the status the host's `OnAuditFailure` gives,
//!   which the model does not hold, 403 here. Only `ToProvider`, `ToConsent`
//!   and `Finished` send the browser anywhere; a refused `/login` or
//!   `/authorize` sets no cookie. An untagged answer writes no record that
//!   is not `Ok`.
//! - Rows: after every step the number of rows of each kind the store
//!   holds, dead or alive, is the model's, read from the store's `Debug`,
//!   which lists them without a store call. The trait has no read that
//!   leaves the store as it was: every call removes the dead (ADR-0024
//!   Q2), so a count through it would change what the next step answers.
//!   When the model holds no dead row, every key a request put is taken
//!   and put back with the rest of its lifetime: a row is held exactly
//!   where the model holds one, a pending authorization bound to the
//!   model's person with the model's stale mark. With a dead row held the
//!   takes are skipped for that step: the first take's sweep would remove
//!   the dead row, which the model holds until the next call, and a dead
//!   row cannot be put back (a put with no lifetime left holds nothing).
//!   The counts are still compared, and the contents again at the next
//!   step whose model holds no dead row: a ticked row dies within the
//!   model's `ttl` and goes at the next call.
//!
//! # Replaying a failure
//!
//! Runs keep no failure file (`failure_persistence: None`), and a run's
//! seed comes from entropy. A failure prints its shrunk sequence as the
//! model's actions, each with the model's answer, and the "minimal failing
//! input", the choices that picked them. The choices pick by [`weight`]
//! among the actions enabled in the order `PendingModel::actions` lists
//! them, so they replay only while both are unchanged; the actions
//! replay regardless. To pin a failure, copy its actions into a test that
//! calls `replay`, as the three below do.
//! - The `auth_stale` records the sinks acknowledged are, after every
//!   step, as many as the model's `stale_records`.
//!
//! # Mutants
//!
//! Each was applied to the code, seen to fail here, and reverted
//! (`scripts/mutants-authorize.sh`, `pm-*`, whose target is this file:
//! every test in it). The property test finds each from a random seed, so
//! on its own a run can miss one. Each shrunk sequence below is also a
//! named test that replays it with no seed, passes on the code as it is,
//! and fails on its mutant whatever the seed. The sequences are in the
//! model's actions (`at` the handle), from runner job
//! `20261212T015554Z-taliesin-janiform-157-mutant-seqs-1de962b4`:
//! - `pm-login-ignores-failed-write`, `/login` redirects when its write
//!   failed (the model's `IgnoreFailedWrite`): `Health(Down)`,
//!   `Login { at: 0, flow: 0 }`; the model answers `Unavailable`, the
//!   route waits at its login record. Replayed by
//!   `replay_a_login_on_a_down_store_answers_503_and_sends_nobody_on`.
//! - `pm-callback-ignores-failed-bind`, the callback continues to the
//!   consent route when its bind failed: `Authorize { at: 0, flow: 1 }`,
//!   `Continue { at: 0 }` twice, `Callback { at: 2, flow: 1 }`,
//!   `Callback { at: 0, flow: 1 }`, `Health(Down)`, `Continue { at: 2 }`;
//!   the model answers `Unavailable`, the route a 303 to the consent page.
//!   Replayed by `replay_a_callback_whose_bind_fails_answers_503`.
//! - `pm-page-reads-then-marks`, the consent page reads the stale mark from
//!   its bind and sets it only after the record's write (the model's
//!   `SplitStaleMark`): `Authorize { at: 2, flow: 1 }`, `Continue { at: 2 }`
//!   twice, `Login { at: 0, flow: 0 }`, `Callback { flow: 1 }` at 1, 0 and
//!   2, `Continue { at: 1 }`, `ConsentPage { at: 0, flow: 1, fresh: true }`,
//!   `ConsentPage { at: 1, flow: 1, fresh: false }`; at the last step the
//!   row's stale mark is not the model's. Replayed by
//!   `replay_a_stale_page_holds_the_mark_while_its_record_is_written`.

mod common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::authorize::{
    host, is_consent_route, location, session, verifier, AsHost, Browser, Opts, Req, Sessions,
    Upstream, ALICE, BOB, CONSENT_PATH, LOGIN_PATH, ORIGIN, WEB,
};
use common::fake_idp::FakeIdp;
use common::sentinel::audit_error;
use common::token::Answer as Reply;
use http::{header, StatusCode};
use janiform::{
    AuditError, AuditMode, AuditOutcome, AuditPoint, AuditRecord, AuditSink, BoxFut, Clock,
    GrantStore, IssuerId, ManualClock, MemoryGrantStore, MemoryPendingStore, MemorySigningKeyStore,
    OnAuditFailure, OnFail, PendingBind, PendingKey, PendingKind, PendingMark, PendingPrincipal,
    PendingPut, PendingRow, PendingStore, PendingStoreError, PendingTake, SigningKeyStore,
    SubjectId, AUTHORIZE_COOKIE, LOGIN_COOKIE, LOGIN_TTL, SESSION_COOKIE,
};
use janiform_pending_model::{
    Action, Answer, Config, Flow, Health, Instance, Key, Kind, Leg, PendingModel, Person, Request,
    State,
};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, TestCaseError, TestRunner};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

/// Sequences per run.
const CASES: u32 = 64;

/// The longest sequence, in actions.
const STEPS: usize = 40;

/// Shrinking stops after this many tries: each try starts three handles.
const SHRINK_ITERS: u32 = 1024;

/// The host's freshness requirement (D18a).
const MAX_AUTH_AGE: Duration = Duration::from_secs(60);

/// How long ago a session too old for a request authenticated.
const STALE_AGE: Duration = Duration::from_secs(100_000);

/// The status the host answers a rejected login record with.
const HOST_STATUS: StatusCode = StatusCode::FORBIDDEN;

/// The model's bounds.
fn model() -> PendingModel {
    PendingModel::new(Config::small())
}

/// One model tick on the clock: `LOGIN_TTL` is the model's `ttl` ticks.
fn tick(m: &PendingModel) -> Duration {
    LOGIN_TTL / u32::from(m.config.ttl)
}

fn name(p: Person) -> &'static str {
    match p.0 {
        0 => ALICE,
        1 => BOB,
        n => panic!("the model has two people, not person {n}"),
    }
}

fn unix(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

/// A store call, as the wrappers name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Put,
    Take,
    Bind,
    MarkStale,
    UnmarkStale,
    Remove,
}

/// Where a request in flight waits for the test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Point {
    /// Before a store call that is not the first of its step.
    Store(Op, PendingKind),
    /// At the login's audit write.
    LoginRecord,
    /// At the consent page's `auth_stale` write.
    StaleRecord,
}

/// Where the model's request in flight waits, as a [`Point`].
fn waits_at(r: &Request) -> Option<Point> {
    Some(match r {
        Request::LoginSaved { .. } => Point::LoginRecord,
        Request::StaleMarked { .. } => Point::StaleRecord,
        Request::AuthorizationSaved { .. } => Point::Store(Op::Put, PendingKind::Login),
        Request::Unwind { .. } => Point::Store(Op::Remove, PendingKind::Authorization),
        Request::Bind { .. } => Point::Store(Op::Bind, PendingKind::Authorization),
        // The model's faults' requests: never reached with none.
        _ => return None,
    })
}

/// A request waiting at a point, and what sends it on: `true` for an
/// audit write that succeeds.
type Waiting = (Point, oneshot::Sender<bool>);

/// One handle's request in flight: how many store calls it has made in
/// this step, which flow it belongs to, and where it tells the test it
/// waits.
struct Ctl {
    calls: AtomicUsize,
    flow: Mutex<Flow>,
    waiting: mpsc::UnboundedSender<Waiting>,
}

impl Ctl {
    /// Waits at `at` until the test sends the request on.
    async fn wait(&self, at: Point) -> bool {
        let (tx, rx) = oneshot::channel();
        if self.waiting.send((at, tx)).is_err() {
            return false;
        }
        rx.await.unwrap_or(false)
    }
}

/// What the three handles share: the store, its health, and the model key
/// of every key a request put.
struct Shared {
    memory: MemoryPendingStore,
    health: Mutex<Health>,
    keys: Mutex<HashMap<PendingKey, Key>>,
}

fn failed() -> PendingStoreError {
    PendingStoreError::Backend(Box::new(std::io::Error::other("injected pending failure")))
}

fn model_kind(kind: PendingKind) -> Kind {
    match kind {
        PendingKind::Login => Kind::Login,
        PendingKind::Authorization => Kind::Authorization,
    }
}

/// One handle's pending store: the shared store at the shared health, each
/// call but the first of a step waiting for the test.
struct Wrapper {
    shared: Arc<Shared>,
    ctl: Arc<Ctl>,
}

impl Wrapper {
    async fn gate(&self, op: Op, kind: PendingKind) {
        // The page's mark follows its bind in the same model step.
        if op == Op::MarkStale {
            return;
        }
        if self.ctl.calls.fetch_add(1, Ordering::SeqCst) > 0 {
            self.ctl.wait(Point::Store(op, kind)).await;
            self.ctl.calls.store(1, Ordering::SeqCst);
        }
    }

    /// Runs `call` at the store's health. The memory store does its work
    /// when a method is called, so a call that fails first never reaches
    /// it.
    async fn call<'a, T>(
        &'a self,
        call: impl FnOnce() -> BoxFut<'a, Result<T, PendingStoreError>>,
    ) -> Result<T, PendingStoreError> {
        let health = *self.shared.health.lock().unwrap();
        match health {
            Health::Up => call().await,
            Health::Down => Err(failed()),
            Health::CommitsThenFails => {
                call().await?;
                Err(failed())
            }
        }
    }
}

impl PendingStore for Wrapper {
    fn put(
        &self,
        key: PendingKey,
        row: PendingRow,
        lifetime: Duration,
    ) -> BoxFut<'_, Result<PendingPut, PendingStoreError>> {
        Box::pin(async move {
            self.gate(Op::Put, key.kind()).await;
            let flow = *self.ctl.flow.lock().unwrap();
            self.shared
                .keys
                .lock()
                .unwrap()
                .insert(key, (model_kind(key.kind()), flow));
            self.call(|| self.shared.memory.put(key, row, lifetime))
                .await
        })
    }

    fn take(&self, key: PendingKey) -> BoxFut<'_, Result<PendingTake, PendingStoreError>> {
        Box::pin(async move {
            self.gate(Op::Take, key.kind()).await;
            self.call(|| self.shared.memory.take(key)).await
        })
    }

    fn bind(
        &self,
        key: PendingKey,
        who: PendingPrincipal,
    ) -> BoxFut<'_, Result<PendingBind, PendingStoreError>> {
        Box::pin(async move {
            self.gate(Op::Bind, key.kind()).await;
            self.call(|| self.shared.memory.bind(key, who)).await
        })
    }

    fn mark_stale(&self, key: PendingKey) -> BoxFut<'_, Result<PendingMark, PendingStoreError>> {
        Box::pin(async move {
            self.gate(Op::MarkStale, key.kind()).await;
            self.call(|| self.shared.memory.mark_stale(key)).await
        })
    }

    fn unmark_stale(&self, key: PendingKey) -> BoxFut<'_, Result<(), PendingStoreError>> {
        Box::pin(async move {
            self.gate(Op::UnmarkStale, key.kind()).await;
            self.call(|| self.shared.memory.unmark_stale(key)).await
        })
    }

    fn remove(&self, key: PendingKey) -> BoxFut<'_, Result<(), PendingStoreError>> {
        Box::pin(async move {
            self.gate(Op::Remove, key.kind()).await;
            self.call(|| self.shared.memory.remove(key)).await
        })
    }
}

/// One handle's audit sink: keeps every record with whether it was
/// acknowledged, and waits for the test, which chooses the outcome, at
/// the two writes that change the store.
struct Sink {
    ctl: Arc<Ctl>,
    records: Mutex<Vec<(AuditRecord, bool)>>,
}

impl Sink {
    fn len(&self) -> usize {
        self.records.lock().unwrap().len()
    }

    fn since(&self, from: usize) -> Vec<(AuditRecord, bool)> {
        self.records.lock().unwrap()[from..].to_vec()
    }

    /// The `auth_stale` records acknowledged.
    fn stale_acked(&self) -> usize {
        self.records
            .lock()
            .unwrap()
            .iter()
            .filter(|(r, ok)| *ok && is_stale_record(r))
            .count()
    }
}

/// The consent page's `auth_stale` record. The consent answer writes one
/// too, but this test answers only with a fresh session.
fn is_stale_record(r: &AuditRecord) -> bool {
    r.point == AuditPoint::Authorize && r.reason == Some("auth_stale")
}

impl AuditSink for Sink {
    fn write(&self, rec: AuditRecord) -> BoxFut<'_, Result<(), AuditError>> {
        Box::pin(async move {
            let at = if rec.point == AuditPoint::Login && rec.outcome == AuditOutcome::Ok {
                Some(Point::LoginRecord)
            } else if is_stale_record(&rec) {
                Some(Point::StaleRecord)
            } else {
                None
            };
            let ok = match at {
                Some(at) => {
                    let ok = self.ctl.wait(at).await;
                    self.ctl.calls.store(0, Ordering::SeqCst);
                    ok
                }
                None => true,
            };
            self.records.lock().unwrap().push((rec, ok));
            if ok {
                Ok(())
            } else {
                Err(audit_error())
            }
        })
    }
}

/// The host's answer to a failed write: a rejected login, a stale refusal
/// that stands.
struct Host;

impl OnAuditFailure for Host {
    fn decide(&self, at: AuditPoint, _err: &AuditError) -> OnFail {
        match at {
            AuditPoint::Login => OnFail::Reject(HOST_STATUS),
            _ => OnFail::Proceed,
        }
    }
}

/// The route a request is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Route {
    Login,
    Authorize,
    Callback,
    Page,
    Answer,
}

/// A request in flight on one handle.
struct Inflight {
    route: Route,
    flow: Flow,
    task: JoinHandle<Reply>,
    /// Where it waits, and what sends it on.
    waiting: Option<Waiting>,
    /// Where it waited before this step.
    resumed_from: Option<Point>,
    /// The handle's first audit record of this request.
    records_from: usize,
}

/// What the handles did in one step.
enum Real {
    /// No request: a tick, a health change, a request dropped.
    Nothing,
    /// The request waits at a point.
    Waits(Point),
    /// The request answered.
    Answered {
        route: Route,
        flow: Flow,
        resumed_from: Option<Point>,
        reply: Reply,
        records: Vec<(AuditRecord, bool)>,
    },
}

impl std::fmt::Debug for Real {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Real::Nothing => write!(f, "nothing"),
            Real::Waits(p) => write!(f, "a request waiting at {p:?}"),
            Real::Answered { route, reply, .. } => write!(
                f,
                "{route:?} answering {} to {:?}",
                reply.status,
                location(reply)
            ),
        }
    }
}

/// What a browser was given at the start of a flow.
#[derive(Default, Clone)]
struct Given {
    /// The provider's authorization URL.
    provider: Option<String>,
    /// The login cookie, the login's `state`.
    login: Option<String>,
    /// The pending authorization's cookie.
    authorization: Option<String>,
}

/// The cookies an answer sets, by name; a cleared one is left out.
fn set_cookies(reply: &Reply) -> HashMap<String, String> {
    reply
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter(|v| !v.contains("Max-Age=0"))
        .filter_map(|v| {
            let pair = v.split(';').next()?;
            let (k, v) = pair.split_once('=')?;
            Some((k.to_string(), v.to_string()))
        })
        .collect()
}

/// How many rows of each kind the memory store holds, dead or alive, read
/// from its `Debug`, which lists them without a store call.
fn held(memory: &MemoryPendingStore) -> (usize, usize) {
    let d = format!("{memory:?}");
    let count = |field: &str| -> usize {
        let at = d
            .find(&format!("{field}: "))
            .unwrap_or_else(|| panic!("{field} in {d}"))
            + field.len()
            + 2;
        d[at..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
            .parse()
            .unwrap()
    };
    (count("logins"), count("authorizations"))
}

/// The three handles, the provider, the store and the clock.
struct World {
    idp: FakeIdp,
    hosts: Vec<AsHost>,
    shared: Arc<Shared>,
    ctls: Vec<Arc<Ctl>>,
    waiting: Vec<mpsc::UnboundedReceiver<Waiting>>,
    sinks: Vec<Arc<Sink>>,
    clock: Arc<ManualClock>,
    tick: Duration,
    inflight: Vec<Option<Inflight>>,
    given: Vec<Given>,
}

impl Drop for World {
    fn drop(&mut self) {
        for inf in self.inflight.iter().flatten() {
            inf.task.abort();
        }
    }
}

impl World {
    async fn new(m: &PendingModel) -> Self {
        let c = &m.config;
        let idp = FakeIdp::start().await;
        let clock = Arc::new(ManualClock::new(SystemTime::now()));
        let shared = Arc::new(Shared {
            memory: MemoryPendingStore::new(clock.clone())
                .with_caps(c.login_bound, c.authorization_bound),
            health: Mutex::new(Health::Up),
            keys: Mutex::default(),
        });
        let sessions = Arc::new(Sessions::default());
        let grants: Arc<dyn GrantStore> = Arc::new(MemoryGrantStore::default());
        let keys: Arc<dyn SigningKeyStore> = Arc::new(MemorySigningKeyStore::default());
        let mut w = World {
            idp,
            hosts: Vec::new(),
            shared,
            ctls: Vec::new(),
            waiting: Vec::new(),
            sinks: Vec::new(),
            clock,
            tick: tick(m),
            inflight: Vec::new(),
            given: vec![Given::default(); c.logins + c.authorizations],
        };
        for _ in 0..c.instances {
            let (tx, rx) = mpsc::unbounded_channel();
            let ctl = Arc::new(Ctl {
                calls: AtomicUsize::new(0),
                flow: Mutex::new(0),
                waiting: tx,
            });
            let sink = Arc::new(Sink {
                ctl: ctl.clone(),
                records: Mutex::default(),
            });
            let pending = Arc::new(Wrapper {
                shared: w.shared.clone(),
                ctl: ctl.clone(),
            });
            let h = host(
                Upstream::Fake(&w.idp),
                Opts {
                    audit: AuditMode::Required {
                        sink: sink.clone(),
                        on_fail: Arc::new(Host),
                    },
                    grants: Some(grants.clone()),
                    max_auth_age: Some(MAX_AUTH_AGE),
                    keys: Some(keys.clone()),
                    pending: Some(pending),
                    sessions: Some(sessions.clone()),
                    clock: Some(w.clock.clone()),
                    ..Opts::default()
                },
            )
            .await;
            w.hosts.push(h);
            w.ctls.push(ctl);
            w.waiting.push(rx);
            w.sinks.push(sink);
            w.inflight.push(None);
        }
        w
    }

    /// The principal the model's person is, as the store holds it.
    fn principal(&self, p: Person) -> PendingPrincipal {
        PendingPrincipal {
            issuer: IssuerId::new(&self.idp.issuer),
            subject: SubjectId::new(name(p)),
        }
    }

    /// A session of `who` in the shared session store, authenticated now
    /// or, if not `fresh`, longer ago than the host allows.
    async fn session(&self, who: Person, fresh: bool) -> String {
        let now = self.clock.now();
        let auth_time = if fresh { now } else { now - STALE_AGE };
        session(&self.hosts[0], name(who), Some(auth_time)).await
    }

    /// Starts a request for `route` on handle `at` for `flow`, with
    /// `cookies`: a `GET` of `path`, or with `consent_token` the consent
    /// answer's `POST`.
    fn start(
        &mut self,
        at: Instance,
        flow: Flow,
        route: Route,
        cookies: &[(&str, String)],
        consent_token: Option<String>,
        path: String,
    ) {
        self.ctls[at].calls.store(0, Ordering::SeqCst);
        *self.ctls[at].flow.lock().unwrap() = flow;
        let mut b = Browser::default();
        for (k, v) in cookies {
            b.cookies.insert(k.to_string(), v.clone());
        }
        let router = self.hosts[at].router.clone();
        let task = tokio::spawn(async move {
            match consent_token {
                Some(token) => b.consent_with(&router, "allow", &token, Some(ORIGIN)).await,
                None => b.get(&router, &path).await,
            }
        });
        self.inflight[at] = Some(Inflight {
            route,
            flow,
            task,
            waiting: None,
            resumed_from: None,
            records_from: self.sinks[at].len(),
        });
    }

    /// Starts the consent page or answer of `flow` on `at`, with a session
    /// of the person the callback signed in, `fresh` enough or not, and the
    /// pending authorization's cookie (and, for the answer, its form
    /// token).
    async fn consent(
        &mut self,
        s: &State,
        at: Instance,
        flow: Flow,
        route: Route,
        fresh: bool,
    ) -> Result<(), TestCaseError> {
        let Leg::AtConsent { who } = s.browsers[flow].leg else {
            return Err(TestCaseError::fail(format!(
                "flow {flow} is not at consent"
            )));
        };
        let Some(id) = self.given[flow].authorization.clone() else {
            return Err(TestCaseError::fail(format!(
                "flow {flow} is at consent with no pending authorization"
            )));
        };
        let cookies = [
            (SESSION_COOKIE, self.session(who, fresh).await),
            (AUTHORIZE_COOKIE, id.clone()),
        ];
        let token = (route == Route::Answer).then_some(id);
        self.start(at, flow, route, &cookies, token, CONSENT_PATH.to_string());
        Ok(())
    }

    /// Runs the request on `at` until it waits or answers.
    async fn settle(&mut self, at: Instance) -> Real {
        enum Got {
            Reply(Reply),
            Waits(Waiting),
        }
        let got = {
            let inf = self.inflight[at].as_mut().expect("a request in flight");
            let rx = &mut self.waiting[at];
            tokio::select! {
                biased;
                reply = &mut inf.task => Got::Reply(reply.expect("the request's task")),
                Some(w) = rx.recv() => Got::Waits(w),
            }
        };
        match got {
            Got::Waits(w) => {
                let point = w.0;
                self.inflight[at].as_mut().unwrap().waiting = Some(w);
                Real::Waits(point)
            }
            Got::Reply(reply) => {
                let inf = self.inflight[at].take().unwrap();
                Real::Answered {
                    route: inf.route,
                    flow: inf.flow,
                    resumed_from: inf.resumed_from,
                    records: self.sinks[at].since(inf.records_from),
                    reply,
                }
            }
        }
    }

    /// Applies `a`, enabled in the model's `s`, to the handles.
    async fn apply(&mut self, s: &State, a: Action) -> Result<Real, TestCaseError> {
        match a {
            Action::Tick => {
                self.clock.advance(self.tick);
                return Ok(Real::Nothing);
            }
            Action::Health(h) => {
                *self.shared.health.lock().unwrap() = h;
                return Ok(Real::Nothing);
            }
            Action::Drop { at } => {
                let inf = self.inflight[at]
                    .take()
                    .ok_or_else(|| TestCaseError::fail(format!("no request on {at} to drop")))?;
                inf.task.abort();
                let _ = inf.task.await;
                return Ok(Real::Nothing);
            }
            Action::Continue { at, ok } => {
                let inf = self.inflight[at].as_mut().ok_or_else(|| {
                    TestCaseError::fail(format!("no request in flight on {at} to continue"))
                })?;
                let (point, tx) = inf
                    .waiting
                    .take()
                    .expect("a request in flight waits at a point");
                inf.resumed_from = Some(point);
                let _ = tx.send(ok);
            }
            Action::Login { at, flow } => {
                self.start(at, flow, Route::Login, &[], None, LOGIN_PATH.to_string());
            }
            Action::Authorize { at, flow, under } => {
                let mut cookies = Vec::new();
                if let Some(p) = under {
                    cookies.push((SESSION_COOKIE, self.session(p, false).await));
                }
                let path = Req::new(WEB.id, "https://client.test/cb", &verifier(1))
                    .scope("notes:read")
                    .path();
                self.start(at, flow, Route::Authorize, &cookies, None, path);
            }
            Action::Callback { at, flow, who } => {
                let g = self.given[flow].clone();
                let (Some(provider), Some(state)) = (g.provider, g.login) else {
                    return Err(TestCaseError::fail(format!(
                        "flow {flow} is at the provider with no redirect to it"
                    )));
                };
                let now = self.clock.now();
                self.idp.set_subject(name(who));
                self.idp.set_token_time(now);
                self.idp.set_auth_time(Some(unix(now)));
                let path = self.idp.sign_in(&provider).await;
                self.start(
                    at,
                    flow,
                    Route::Callback,
                    &[(LOGIN_COOKIE, state)],
                    None,
                    path,
                );
            }
            Action::ConsentPage { at, flow, fresh } => {
                self.consent(s, at, flow, Route::Page, fresh).await?;
            }
            Action::ConsentAnswer { at, flow } => {
                self.consent(s, at, flow, Route::Answer, true).await?;
            }
        }
        let at = instance(a).expect("a request's action names its handle");
        Ok(self.settle(at).await)
    }

    /// Whether the handles' step `real` is the model's step to `after`,
    /// which answered `answer`.
    fn agrees(
        &mut self,
        after: &State,
        a: Action,
        answer: Option<Answer>,
        real: Real,
    ) -> Result<(), String> {
        match (answer, real) {
            (None, Real::Nothing) if instance(a).is_none() || matches!(a, Action::Drop { .. }) => {
                Ok(())
            }
            (None, Real::Waits(point)) => {
                let at = instance(a).expect("a request's action names its handle");
                let want = after.requests[at].as_ref().and_then(waits_at);
                if want == Some(point) {
                    Ok(())
                } else {
                    Err(format!(
                        "the request on {at} waits at {point:?}; the model's waits at {want:?} \
                         ({:?})",
                        after.requests[at]
                    ))
                }
            }
            (
                Some(want),
                Real::Answered {
                    route,
                    flow,
                    resumed_from,
                    reply,
                    records,
                },
            ) => self.answer_agrees(want, route, flow, resumed_from, &reply, &records),
            (want, real) => Err(format!("the model answered {want:?}, the routes {real:?}")),
        }
    }

    /// Whether `reply`, with the `records` its request wrote, is the
    /// model's `want` at `route`.
    fn answer_agrees(
        &mut self,
        want: Answer,
        route: Route,
        flow: Flow,
        resumed_from: Option<Point>,
        reply: &Reply,
        records: &[(AuditRecord, bool)],
    ) -> Result<(), String> {
        let bad = |why: &str| {
            Err(format!(
                "{route:?} answered {} to {:?} with records {:?}, where the model answered \
                 {want:?}: {why}",
                reply.status,
                location(reply),
                records
                    .iter()
                    .map(|(r, ok)| (r.point, r.outcome, r.reason, *ok))
                    .collect::<Vec<_>>()
            ))
        };
        let (status, tag, sent_on): (StatusCode, Option<&str>, bool) = match want {
            Answer::ToProvider | Answer::ToConsent | Answer::Finished => {
                (StatusCode::SEE_OTHER, None, true)
            }
            Answer::Page => (StatusCode::OK, None, false),
            Answer::AtBound => (
                StatusCode::SERVICE_UNAVAILABLE,
                Some("too_many_pending"),
                false,
            ),
            Answer::Unavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                Some("pending_store"),
                false,
            ),
            Answer::Unknown => (
                StatusCode::BAD_REQUEST,
                match route {
                    Route::Callback => Some("unknown_state"),
                    Route::Answer => Some("pending_unknown"),
                    _ => None,
                },
                false,
            ),
            Answer::Expired => (
                StatusCode::BAD_REQUEST,
                match route {
                    Route::Callback => Some("login_expired"),
                    _ => Some("pending_expired"),
                },
                false,
            ),
            Answer::Discarded => (
                StatusCode::BAD_REQUEST,
                (route == Route::Answer).then_some("principal_mismatch"),
                false,
            ),
            Answer::Stale => (
                StatusCode::BAD_REQUEST,
                (resumed_from == Some(Point::StaleRecord)).then_some("auth_stale"),
                false,
            ),
            Answer::Rejected => (HOST_STATUS, None, false),
        };
        if reply.status != status {
            return bad(&format!("the status is not {status}"));
        }
        let to = location(reply);
        if to.is_some() != sent_on {
            return bad(if sent_on {
                "nobody was sent on"
            } else {
                "the browser was sent on"
            });
        }
        let tags: Vec<&str> = records
            .iter()
            .filter(|(r, _)| r.outcome != AuditOutcome::Ok)
            .filter_map(|(r, _)| r.reason)
            .collect();
        match tag {
            Some(t) if !tags.contains(&t) => return bad(&format!("no record tagged {t}")),
            None if !tags.is_empty() => return bad("a refusal or error was recorded"),
            _ => {}
        }
        let cookies = set_cookies(reply);
        let starts = matches!(route, Route::Login | Route::Authorize);
        if starts && !sent_on && !cookies.is_empty() {
            return bad("a refused start set a cookie");
        }
        let to = to.unwrap_or_default();
        match want {
            Answer::ToProvider => {
                if !to.starts_with(&format!("{}/authorize", self.idp.issuer)) {
                    return bad("not sent to the provider");
                }
                let Some(state) = cookies.get(LOGIN_COOKIE) else {
                    return bad("no login cookie");
                };
                let authorization = cookies.get(AUTHORIZE_COOKIE).cloned();
                if (route == Route::Authorize) != authorization.is_some() {
                    return bad(
                        "the pending authorization's cookie is not set as its route sets it",
                    );
                }
                self.given[flow] = Given {
                    provider: Some(to),
                    login: Some(state.clone()),
                    authorization,
                };
            }
            Answer::ToConsent if !is_consent_route(&to) => return bad("not sent to consent"),
            Answer::ToConsent if !cookies.contains_key(SESSION_COOKIE) => {
                return bad("no session cookie")
            }
            Answer::Finished if route == Route::Callback && to != "/" => {
                return bad("a plain login is not sent to /")
            }
            Answer::Finished if route == Route::Answer && !to.contains("code=") => {
                return bad("no code")
            }
            _ => {}
        }
        Ok(())
    }

    /// Whether the store holds the model's rows in `s`, and the sinks its
    /// count of `auth_stale` records.
    async fn rows_agree(&self, s: &State) -> Result<(), String> {
        let got = held(&self.shared.memory);
        let want = (
            s.store.count(Kind::Login),
            s.store.count(Kind::Authorization),
        );
        if got != want {
            return Err(format!(
                "the store holds {got:?} rows (logins, authorizations), dead or alive; the \
                 model {want:?}: {:?}",
                s.store.rows
            ));
        }
        let stale: usize = self.sinks.iter().map(|k| k.stale_acked()).sum();
        let want_stale: usize = s
            .history
            .stale_records
            .values()
            .map(|&n| usize::from(n))
            .sum();
        if stale != want_stale {
            return Err(format!(
                "{stale} auth_stale records acknowledged; the model {want_stale}"
            ));
        }
        // A take sweeps: with a dead row held, the read would remove it.
        if s.store.rows.values().any(|r| r.dead_at(s.now)) {
            return Ok(());
        }
        let keys: Vec<(PendingKey, Key)> = self
            .shared
            .keys
            .lock()
            .unwrap()
            .iter()
            .map(|(k, v)| (*k, *v))
            .collect();
        let mut back = Vec::new();
        let mut wrong = None;
        for (pk, key) in keys {
            let got = self.shared.memory.take(pk).await.unwrap();
            let row = s.store.rows.get(&key);
            let fits = match (&got, row) {
                (PendingTake::Unknown, None) => true,
                (PendingTake::Taken(PendingRow::Login(_)), Some(_)) => key.0 == Kind::Login,
                (PendingTake::Taken(PendingRow::Authorization(p)), Some(r)) => {
                    key.0 == Kind::Authorization
                        && p.principal == r.principal.map(|w| self.principal(w))
                        && p.stale == r.stale_recorded
                }
                _ => false,
            };
            if !fits && wrong.is_none() {
                wrong = Some(format!(
                    "under {key:?} the store holds {got:?}; the model {row:?}"
                ));
            }
            if let (PendingTake::Taken(taken), Some(r)) = (got, row) {
                back.push((pk, taken, r.expires - s.now));
            }
        }
        for (pk, row, left) in back {
            let put = self
                .shared
                .memory
                .put(pk, row, self.tick * u32::from(left))
                .await
                .unwrap();
            assert_eq!(put, PendingPut::Created, "a row read is put back");
        }
        match wrong {
            Some(w) => Err(w),
            None => Ok(()),
        }
    }
}

/// The handle an action reaches, if any.
fn instance(a: Action) -> Option<Instance> {
    match a {
        Action::Tick | Action::Health(_) => None,
        Action::Login { at, .. }
        | Action::Authorize { at, .. }
        | Action::Callback { at, .. }
        | Action::ConsentPage { at, .. }
        | Action::ConsentAnswer { at, .. }
        | Action::Continue { at, .. }
        | Action::Drop { at } => Some(at),
    }
}

/// How often an action is picked among those enabled: a request in flight
/// is sent on much more often than the world changes, so that flows reach
/// their later legs.
fn weight(a: &Action) -> usize {
    match a {
        Action::Continue { ok: true, .. } => 8,
        Action::Continue { ok: false, .. } => 2,
        Action::Login { .. }
        | Action::Authorize { .. }
        | Action::Callback { .. }
        | Action::ConsentPage { .. }
        | Action::ConsentAnswer { .. } => 3,
        Action::Health(_) => 2,
        Action::Tick | Action::Drop { .. } => 1,
    }
}

/// The action `choice` picks among `actions`, by [`weight`].
fn pick(actions: &[Action], choice: u16) -> Action {
    let total: usize = actions.iter().map(weight).sum();
    let mut at = usize::from(choice) % total;
    for a in actions {
        let w = weight(a);
        if at < w {
            return *a;
        }
        at -= w;
    }
    unreachable!("a choice under the total weight picks an action")
}

/// A sequence: the choices the property test draws, each picking an action
/// by [`weight`] among those enabled, or the actions a replay names.
enum Steps {
    Choices(Vec<u16>),
    Actions(Vec<Action>),
}

/// Runs `steps` against the model and the handles, from the model's
/// initial state and a new world. A replay's action that the model does
/// not enable at its step fails the run.
async fn run(m: &PendingModel, steps: Steps) -> Result<(), TestCaseError> {
    let mut w = World::new(m).await;
    let mut s = m.init_state();
    let mut done: Vec<String> = Vec::new();
    let len = match &steps {
        Steps::Choices(c) => c.len(),
        Steps::Actions(a) => a.len(),
    };
    for i in 0..len {
        let mut actions = Vec::new();
        m.actions(&s, &mut actions);
        let a = match &steps {
            Steps::Choices(_) if actions.is_empty() => break,
            Steps::Choices(c) => pick(&actions, c[i]),
            Steps::Actions(want) if !actions.contains(&want[i]) => {
                return Err(TestCaseError::fail(format!(
                    "at step {i}: {:?} is not enabled; after:\n  {}",
                    want[i],
                    done.join("\n  ")
                )));
            }
            Steps::Actions(want) => want[i],
        };
        let (next, answer) = m.step(&s, a).expect("an enabled action steps");
        done.push(format!("{a:?} -> {answer:?}"));
        let real = w.apply(&s, a).await?;
        let fail = |why: String| {
            TestCaseError::fail(format!(
                "at step {}: {why}\nthe sequence, with the model's answers:\n  {}",
                done.len() - 1,
                done.join("\n  ")
            ))
        };
        w.agrees(&next, a, answer, real).map_err(fail)?;
        w.rows_agree(&next).await.map_err(fail)?;
        s = next;
    }
    Ok(())
}

fn choices() -> impl Strategy<Value = Vec<u16>> {
    prop::collection::vec(any::<u16>(), 1..=STEPS)
}

#[test]
fn the_routes_on_three_handles_agree_with_the_pending_model() {
    let m = model();
    let mut runner = TestRunner::new(ProptestConfig {
        cases: CASES,
        max_shrink_iters: SHRINK_ITERS,
        failure_persistence: None,
        ..ProptestConfig::default()
    });
    let result = runner.run(&choices(), |choices| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(run(&m, Steps::Choices(choices)))
    });
    if let Err(e) = result {
        panic!("{e}");
    }
}

/// Runs `actions` once, on a runtime of its own: a recorded sequence,
/// replayed with no seed involved.
fn replay(actions: Vec<Action>) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    if let Err(e) = rt.block_on(run(&model(), Steps::Actions(actions))) {
        panic!("{e}");
    }
}

/// `pm-login-ignores-failed-write`'s shrunk sequence: with the store down,
/// `/login` answers 503 and sends nobody to the provider (ADR-0024 Q3).
#[test]
fn replay_a_login_on_a_down_store_answers_503_and_sends_nobody_on() {
    replay(vec![
        Action::Health(Health::Down),
        Action::Login { at: 0, flow: 0 },
    ]);
}

/// `pm-callback-ignores-failed-bind`'s shrunk sequence: a callback whose
/// bind fails answers 503 and signs nobody in (ADR-0024 Q3).
#[test]
fn replay_a_callback_whose_bind_fails_answers_503() {
    let p0 = Person(0);
    replay(vec![
        Action::Authorize {
            at: 0,
            flow: 1,
            under: None,
        },
        Action::Continue { at: 0, ok: true },
        Action::Continue { at: 0, ok: true },
        Action::Callback {
            at: 2,
            flow: 1,
            who: p0,
        },
        Action::Callback {
            at: 0,
            flow: 1,
            who: p0,
        },
        Action::Health(Health::Down),
        Action::Continue { at: 2, ok: true },
    ]);
}

/// `pm-page-reads-then-marks`'s shrunk sequence: a stale consent page sets
/// the stale mark before it writes the `auth_stale` record (D53), so the
/// row holds the mark while the write is in flight.
#[test]
fn replay_a_stale_page_holds_the_mark_while_its_record_is_written() {
    let p0 = Person(0);
    replay(vec![
        Action::Authorize {
            at: 2,
            flow: 1,
            under: None,
        },
        Action::Continue { at: 2, ok: true },
        Action::Continue { at: 2, ok: true },
        Action::Login { at: 0, flow: 0 },
        Action::Callback {
            at: 1,
            flow: 1,
            who: p0,
        },
        Action::Callback {
            at: 0,
            flow: 1,
            who: p0,
        },
        Action::Callback {
            at: 2,
            flow: 1,
            who: p0,
        },
        Action::Continue { at: 1, ok: true },
        Action::ConsentPage {
            at: 0,
            flow: 1,
            fresh: true,
        },
        Action::ConsentPage {
            at: 1,
            flow: 1,
            fresh: false,
        },
    ]);
}
