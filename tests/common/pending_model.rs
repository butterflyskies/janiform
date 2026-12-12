//! The pending store's model test (ADR-0024, "The model" and
//! Consequences: "the model as that suite's oracle"), for any
//! `PendingStore`: [`agrees_with_the_model`] drives the store and the
//! model's `Store` (`janiform-pending-model`) with the same random
//! sequences of `put`, `take`, `bind`, `mark_stale`, `unmark_stale`,
//! `remove` and clock ticks, over three keys of each kind, and compares
//! every answer and, after every step, the rows the store holds. A step is
//! one call, two calls polled together on one task (a race, which the
//! store answers as one order or the other, since each call is
//! linearizable), or a tick. `tokio::join!` on the current-thread runtime
//! polls the first call first, so for a store that does not yield inside a
//! call a race is the first call then the second; only a store that yields
//! (the split broken stores, at `yield_once`; SQLite, on its I/O) is
//! raced, which is why the split faults fail here.
//!
//! The file is written against janiform's public API, and is included by
//! `tests/pending_store_model.rs` and by any unit test of the crate that
//! has a store to check (`#[path]` from `src/`; the crate names itself
//! `janiform` in its own tests), so a store whose test clock is reachable
//! only inside the crate is checked by the same code.
//!
//! # The mapping
//!
//! The model never calls janiform (ADR-0003); this file maps one onto the
//! other.
//! - A model `Key`, `(Kind, Flow)`, is the `PendingKey` of the same
//!   `PendingKind` whose bearer value is `flow-<n>`.
//! - A `Tick` is one second on the store's `ManualClock`, from wherever it
//!   is when a sequence starts; the model's `now` and the clock move
//!   together, and only at a tick step. A lifetime of `n` ticks is `n`
//!   seconds, from 1 to 3: the model's rows are never put dead.
//! - A model `Row` is the `PendingRow` of its key's kind: `principal` is
//!   `PendingAuthorization::principal` (`Person(n)` is the subject
//!   `person-<n>` at `https://idp.test`), `stale_recorded` is `stale`, and
//!   `expires` is the store's `expires_at`, seen only through when the row
//!   dies. `first_bound` is the model's own record and is not compared.
//!   Every other field (the nonce, the verifier, the login's
//!   authorization key, the request, the document) the model does not
//!   hold: each `put` gives them from a small payload, and the oracle
//!   expects them back as put, since a store hands back every field it
//!   does not read (ADR-0024 Q4).
//! - The model's caps (`bound`) are the store's: [`LOGIN_CAP`] and
//!   [`AUTHORIZATION_CAP`], 2 each, so racing puts meet the cap.
//! - Answers: `Put::Created` is `PendingPut::Created`, `Put::AtBound` is
//!   `PendingPut::AtCapacity`; `Take` is `PendingTake`, its row mapped as
//!   above; `Bind::Bound` is `PendingBind::Bound` with the model's row as
//!   the bind left it, `Discarded` and `Gone` are the same; `Mark` is
//!   `PendingMark`, variant for variant. `unmark_stale` and `remove`
//!   answer nothing in either.
//! - `PendingPut::Exists` is not in the model, whose routes never put under
//!   a held key (a key is a fresh flow's). Its `Store::put` replaces the
//!   row; the trait refuses, and the oracle answers `Exists` when the
//!   model holds a live row under the key, after the same step as any
//!   other call: the model's `remove` of a key no step names, which
//!   removes the dead and nothing else.
//! - `bind`, `mark_stale` and `unmark_stale` are made only on pending
//!   authorizations, as the model's routes make them; the model does not
//!   tell the kinds apart there, and the contract suite holds what the
//!   trait answers for a login (`Gone`).
//! - The model's `Fault`s are `None` throughout, and its store's health
//!   stays `Up`: a store's failure is not an answer here, and fails the
//!   test.
//!
//! Every sequence starts by removing every key, so one store serves every
//! sequence, and its rows are read through the trait alone: after each
//! step every key is taken, and each row taken is put back with the rest
//! of its lifetime, so its `expires_at` is as it was. A take answers
//! `Taken` for a live row, `Expired` for a dead one still held, and
//! `Unknown` for none, and the oracle expects the model's take of each
//! key in turn, at the same tick. The read starts at the first key under
//! which the model held a dead row before the step: the read's first take
//! is a call too, and its sweep would hide a dead row the step left.
//! The rows-held comparison names the step where the state went wrong, and
//! it alone catches a dead row a step leaves without an answer showing it
//! (a refused put that skips its sweep), and would catch a row changed and
//! never taken again.
//!
#![allow(dead_code)] // each test binary uses a different part of this

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use janiform::{
    AuthorizationRequest, ClientDocument, ClientId, IssuerId, ManualClock, PendingAuthorization,
    PendingBind, PendingKey, PendingKind, PendingLogin, PendingMark, PendingPrincipal, PendingPut,
    PendingRow, PendingSecret, PendingStore, PendingStoreError, PendingTake, SubjectId,
};
use janiform_pending_model::{
    Bind, Flow, Health, Key, Kind, Mark, Person, Put, Row, Store, Take, Tick,
};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, TestCaseError, TestError, TestRunner};

/// The cap of live pending logins of every store under test, and the
/// model's bound.
pub const LOGIN_CAP: usize = 2;

/// The cap of live pending authorizations of every store under test, and
/// the model's bound.
pub const AUTHORIZATION_CAP: usize = 2;

/// Keys of each kind: one more than a cap, so a put meets it.
const FLOWS: Flow = 3;

/// People a pending authorization can be bound to.
const PEOPLE: u8 = 2;

/// One model tick on the clock.
const TICK: Duration = Duration::from_secs(1);

/// A key no step names: the model's `remove` of it only removes the dead.
const OUTSIDE: Key = (Kind::Login, Flow::MAX);

/// Sequences per run.
const CASES: u32 = 256;

/// The longest sequence.
const STEPS: usize = 32;

/// One store call.
#[derive(Debug, Clone, Copy)]
pub enum Call {
    /// A row of `key`'s kind, bound to `principal` (a pending
    /// authorization's; `None` for a login), live for `life` ticks, its
    /// other fields made from `payload`.
    Put {
        key: Key,
        principal: Option<Person>,
        life: Tick,
        payload: u8,
    },
    Take(Key),
    Bind(Key, Person),
    MarkStale(Key),
    UnmarkStale(Key),
    Remove(Key),
}

/// One step of a sequence.
#[derive(Debug, Clone, Copy)]
pub enum Step {
    /// The clock moves one tick.
    Tick,
    /// One call.
    One(Call),
    /// Two calls polled together on one task.
    Both(Call, Call),
}

/// What a call answered, in the trait's terms.
#[derive(Debug, Clone, PartialEq)]
enum Said {
    Put(PendingPut),
    Take(PendingTake),
    Bind(PendingBind),
    Mark(PendingMark),
    Done,
}

/// The calls a step can make.
#[derive(Debug, Clone, Copy)]
enum Op {
    Put,
    Take,
    Bind,
    MarkStale,
    UnmarkStale,
    Remove,
}

fn kind() -> impl Strategy<Value = Kind> {
    prop_oneof![Just(Kind::Login), Just(Kind::Authorization)]
}

fn person() -> impl Strategy<Value = Person> {
    (0..PEOPLE).prop_map(Person)
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        3 => Just(Op::Put),
        2 => Just(Op::Take),
        2 => Just(Op::Bind),
        2 => Just(Op::MarkStale),
        1 => Just(Op::UnmarkStale),
        1 => Just(Op::Remove),
    ]
}

/// What a call is made with, beyond its operation and key: the person a
/// bind names, the principal, lifetime and payload of a put.
type Args = (Person, Option<Person>, Tick, u8);

fn args() -> impl Strategy<Value = Args> {
    (person(), proptest::option::of(person()), 1..=3u8, 0..4u8)
}

/// The call of `op` on `key`. `bind` and the stale mark are made only on
/// a pending authorization, as the model's routes make them: on a login,
/// a bind is a put, a mark a take and an unmark a remove. A login is put
/// bound to no one.
fn call(op: Op, key: Key, (who, principal, life, payload): Args) -> Call {
    let login = key.0 == Kind::Login;
    match op {
        Op::Put | Op::Bind if login => Call::Put {
            key,
            principal: None,
            life,
            payload,
        },
        Op::MarkStale if login => Call::Take(key),
        Op::UnmarkStale if login => Call::Remove(key),
        Op::Put => Call::Put {
            key,
            principal,
            life,
            payload,
        },
        Op::Take => Call::Take(key),
        Op::Bind => Call::Bind(key, who),
        Op::MarkStale => Call::MarkStale(key),
        Op::UnmarkStale => Call::UnmarkStale(key),
        Op::Remove => Call::Remove(key),
    }
}

/// Any call on any key.
fn any_call() -> impl Strategy<Value = Call> {
    (kind(), 0..FLOWS, op(), args()).prop_map(|(k, f, o, a)| call(o, (k, f), a))
}

/// Two calls on keys of one kind, most often the same operation on the
/// same key: the races a split step loses. `None` is the first call's key
/// or operation.
fn race() -> impl Strategy<Value = Step> {
    let other_flow = prop_oneof![3 => Just(None), 1 => (0..FLOWS).prop_map(Some)];
    let other_op = prop_oneof![3 => Just(None), 1 => op().prop_map(Some)];
    (kind(), 0..FLOWS, other_flow, op(), other_op, args(), args()).prop_map(
        |(k, f, g, o, p, a, b)| {
            Step::Both(
                call(o, (k, f), a),
                call(p.unwrap_or(o), (k, g.unwrap_or(f)), b),
            )
        },
    )
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        1 => Just(Step::Tick),
        4 => any_call().prop_map(Step::One),
        2 => race(),
    ]
}

fn steps() -> impl Strategy<Value = Vec<Step>> {
    prop::collection::vec(step(), 1..=STEPS)
}

fn pending_kind(kind: Kind) -> PendingKind {
    match kind {
        Kind::Login => PendingKind::Login,
        Kind::Authorization => PendingKind::Authorization,
    }
}

fn pending_key((kind, flow): Key) -> PendingKey {
    PendingKey::of(pending_kind(kind), &format!("flow-{flow}"))
}

fn principal(p: Person) -> PendingPrincipal {
    PendingPrincipal {
        issuer: IssuerId::new("https://idp.test"),
        subject: SubjectId::new(format!("person-{}", p.0)),
    }
}

/// Every key a step names, logins first.
fn keys() -> impl Iterator<Item = Key> {
    [Kind::Login, Kind::Authorization]
        .into_iter()
        .flat_map(|k| (0..FLOWS).map(move |f| (k, f)))
}

/// Every key a step names, in the order of [`keys`] from its `start`th,
/// round to the one before it.
fn keys_from(start: usize) -> impl Iterator<Item = Key> {
    keys().skip(start).chain(keys().take(start))
}

/// Where the read after a step starts: at the first key under which
/// `oracle`, the model before the step, holds a dead row, which the step's
/// sweep must have removed (`Unknown`, not `Expired`), else the first key.
/// The read's first take is itself a call, whose sweep would remove every
/// dead row the step left before the read reached its key.
fn read_start(oracle: &Oracle) -> usize {
    keys()
        .position(|k| {
            oracle
                .store
                .rows
                .get(&k)
                .is_some_and(|r| r.dead_at(oracle.now))
        })
        .unwrap_or(0)
}

/// The pending authorization under `key`, `row` as the model holds it, the
/// rest made from `payload`.
fn authorization(key: Key, row: &Row, payload: u8) -> PendingAuthorization {
    PendingAuthorization {
        request: AuthorizationRequest {
            client_id: ClientId::new(format!("client-{payload}")),
            redirect_uri: "https://client.test/cb".into(),
            client_state: payload
                .is_multiple_of(2)
                .then(|| format!("state-{}", key.1)),
            code_challenge: "c".repeat(43),
            resource: "https://app.test/mcp".into(),
            scope: vec!["notes:read".into()],
        },
        server_issuer: "https://app.test/oauth".into(),
        created: SystemTime::UNIX_EPOCH + Duration::new(1_900_000_000 + u64::from(payload), 7),
        principal: row.principal.map(principal),
        stale: row.stale_recorded,
        document: (payload >= 2).then(|| ClientDocument {
            client_name: format!("client {payload}"),
            redirect_uris: vec!["https://client.test/cb".into()],
            refresh_token: payload == 3,
        }),
    }
}

/// The `PendingRow` under `key` that the model holds as `row`, the fields
/// the model does not hold made from `payload`.
fn pending_row(key: Key, row: &Row, payload: u8) -> PendingRow {
    match key.0 {
        Kind::Login => PendingRow::Login(PendingLogin {
            nonce: PendingSecret::new(format!("nonce-{}-{payload}", key.1)),
            verifier: PendingSecret::new(format!("verifier-{}-{payload}", key.1)),
            authorization: (!payload.is_multiple_of(2))
                .then(|| pending_key((Kind::Authorization, key.1))),
        }),
        Kind::Authorization => PendingRow::Authorization(authorization(key, row, payload)),
    }
}

/// The model's store at the model's `now`, and the payload each row was
/// put with.
#[derive(Debug, Clone)]
struct Oracle {
    now: Tick,
    store: Store,
    payloads: BTreeMap<Key, u8>,
}

impl Oracle {
    fn new() -> Self {
        Self {
            now: 0,
            store: Store {
                rows: BTreeMap::new(),
                health: Health::Up,
            },
            payloads: BTreeMap::new(),
        }
    }

    fn cap(kind: Kind) -> usize {
        match kind {
            Kind::Login => LOGIN_CAP,
            Kind::Authorization => AUTHORIZATION_CAP,
        }
    }

    /// The row under `key` as the trait hands it out.
    fn render(&self, key: Key, row: &Row) -> PendingRow {
        let payload = self.payloads.get(&key).copied().unwrap_or_default();
        pending_row(key, row, payload)
    }

    /// Applies `call` to the model's store: the trait's answer for it.
    fn apply(&mut self, call: Call) -> Said {
        let now = self.now;
        match call {
            Call::Put {
                key,
                principal,
                life,
                payload,
            } => {
                if self.store.rows.get(&key).is_some_and(|r| !r.dead_at(now)) {
                    self.store.remove(OUTSIDE, now, None);
                    return Said::Put(PendingPut::Exists);
                }
                let row = Row {
                    expires: now + life,
                    principal,
                    stale_recorded: false,
                    first_bound: principal,
                };
                match self.store.put(key, row, Self::cap(key.0), now, None) {
                    Put::Created => {
                        self.payloads.insert(key, payload);
                        Said::Put(PendingPut::Created)
                    }
                    Put::AtBound => Said::Put(PendingPut::AtCapacity),
                }
            }
            Call::Take(key) => Said::Take(match self.store.take(key, now, None) {
                Take::Taken(row) => PendingTake::Taken(self.render(key, &row)),
                Take::Expired => PendingTake::Expired,
                Take::Unknown => PendingTake::Unknown,
            }),
            Call::Bind(key, who) => Said::Bind(match self.store.bind(key, who, now, None) {
                Bind::Bound => {
                    let payload = self.payloads.get(&key).copied().unwrap_or_default();
                    PendingBind::Bound(authorization(key, &self.store.rows[&key], payload))
                }
                Bind::Discarded => PendingBind::Discarded,
                Bind::Gone => PendingBind::Gone,
            }),
            Call::MarkStale(key) => Said::Mark(match self.store.mark_stale(key, now, None) {
                Mark::First => PendingMark::First,
                Mark::Already => PendingMark::Already,
                Mark::Gone => PendingMark::Gone,
            }),
            Call::UnmarkStale(key) => {
                self.store.unmark_stale(key, now, None);
                Said::Done
            }
            Call::Remove(key) => {
                self.store.remove(key, now, None);
                Said::Done
            }
        }
    }

    /// What a take of every key, one after another from the `start`th of
    /// [`keys`], answers now.
    fn held(&self, start: usize) -> Vec<PendingTake> {
        let mut after = self.clone();
        keys_from(start)
            .map(|key| match after.apply(Call::Take(key)) {
                Said::Take(t) => t,
                other => unreachable!("a take answers a take: {other:?}"),
            })
            .collect()
    }
}

fn failed(what: &str, e: PendingStoreError) -> TestCaseError {
    TestCaseError::fail(format!("{what}: the store failed: {e}"))
}

/// Makes `call` on `store`.
async fn on_store(store: &dyn PendingStore, call: Call) -> Result<Said, TestCaseError> {
    Ok(match call {
        Call::Put {
            key,
            principal,
            life,
            payload,
        } => {
            let row = Row {
                expires: 0,
                principal,
                stale_recorded: false,
                first_bound: None,
            };
            let lifetime = TICK * u32::from(life);
            let got = store
                .put(pending_key(key), pending_row(key, &row, payload), lifetime)
                .await;
            Said::Put(got.map_err(|e| failed("put", e))?)
        }
        Call::Take(key) => Said::Take(
            store
                .take(pending_key(key))
                .await
                .map_err(|e| failed("take", e))?,
        ),
        Call::Bind(key, who) => Said::Bind(
            store
                .bind(pending_key(key), principal(who))
                .await
                .map_err(|e| failed("bind", e))?,
        ),
        Call::MarkStale(key) => Said::Mark(
            store
                .mark_stale(pending_key(key))
                .await
                .map_err(|e| failed("mark_stale", e))?,
        ),
        Call::UnmarkStale(key) => {
            store
                .unmark_stale(pending_key(key))
                .await
                .map_err(|e| failed("unmark_stale", e))?;
            Said::Done
        }
        Call::Remove(key) => {
            store
                .remove(pending_key(key))
                .await
                .map_err(|e| failed("remove", e))?;
            Said::Done
        }
    })
}

/// Takes every key from `store`, in the order of [`keys_from`] `start`.
async fn take_all(
    store: &dyn PendingStore,
    start: usize,
) -> Result<Vec<PendingTake>, TestCaseError> {
    let mut got = Vec::new();
    for key in keys_from(start) {
        let t = store
            .take(pending_key(key))
            .await
            .map_err(|e| failed("a take reading the rows", e))?;
        got.push(t);
    }
    Ok(got)
}

/// Puts back every row `take_all` took, live for the rest of its lifetime
/// in `oracle`, so the store holds what it held before the read.
async fn put_back(
    store: &dyn PendingStore,
    oracle: &Oracle,
    start: usize,
    taken: Vec<PendingTake>,
) -> Result<(), TestCaseError> {
    for (key, t) in keys_from(start).zip(taken) {
        let PendingTake::Taken(row) = t else {
            continue;
        };
        let left = oracle.store.rows[&key].expires - oracle.now;
        let got = store
            .put(pending_key(key), row, TICK * u32::from(left))
            .await
            .map_err(|e| failed("a put restoring a row read", e))?;
        prop_assert_eq!(got, PendingPut::Created, "restoring {:?}", key);
    }
    Ok(())
}

/// Runs `steps` against `store`, whose clock is `clock`, and the model,
/// from an empty store, comparing each answer, and after each step, the
/// rows held.
async fn run(
    store: Arc<dyn PendingStore>,
    clock: Arc<ManualClock>,
    steps: Vec<Step>,
) -> Result<(), TestCaseError> {
    for key in keys() {
        store
            .remove(pending_key(key))
            .await
            .map_err(|e| failed("a remove emptying the store", e))?;
    }
    let mut oracle = Oracle::new();
    for (i, step) in steps.into_iter().enumerate() {
        let start = read_start(&oracle);
        let fits = match step {
            Step::Tick => {
                clock.advance(TICK);
                oracle.now += 1;
                continue;
            }
            Step::One(c) => {
                let got = on_store(&*store, c).await?;
                let want = oracle.apply(c);
                prop_assert_eq!(&got, &want, "step {}, {:?}", i, c);
                vec![oracle]
            }
            Step::Both(x, y) => {
                let (a, b) = tokio::join!(on_store(&*store, x), on_store(&*store, y));
                let got = (a?, b?);
                // Either order of the two, as each call is one step.
                let mut fits = Vec::new();
                for x_first in [true, false] {
                    let mut o = oracle.clone();
                    let want = if x_first {
                        let a = o.apply(x);
                        (a, o.apply(y))
                    } else {
                        let b = o.apply(y);
                        (o.apply(x), b)
                    };
                    if want == got {
                        fits.push(o);
                    }
                }
                prop_assert!(
                    !fits.is_empty(),
                    "step {}, {:?} and {:?} at once answered {:?}, which neither order gives",
                    i,
                    x,
                    y,
                    got
                );
                fits
            }
        };
        let held = take_all(&*store, start).await?;
        let Some(next) = fits.iter().find(|o| o.held(start) == held).cloned() else {
            return Err(TestCaseError::fail(format!(
                "after step {i}, {step:?}, the store holds {held:?}, read from {:?}; the model {:?}",
                keys_from(start).next(),
                fits[0].held(start)
            )));
        };
        put_back(&*store, &next, start, held).await?;
        oracle = next;
    }
    Ok(())
}

/// Runs the model test against `store`, on `rt`: every generated
/// sequence, from an empty store, and every answer and the rows held after
/// every step compared with the model's. `Err` holds the shrunk sequence
/// the store failed on, and why.
///
/// `store` reads `clock`, and nothing else, for its time (ADR-0024 Q2: a
/// SQL store is given it in place of its database's); the test only
/// advances it. It holds no row but under the keys the test names, and its
/// caps are [`LOGIN_CAP`] and [`AUTHORIZATION_CAP`]. `rt` is the runtime the
/// store was opened on, if it needs one; call this from a plain `#[test]`,
/// not from inside a runtime.
pub fn agrees_with_the_model(
    rt: &tokio::runtime::Runtime,
    store: Arc<dyn PendingStore>,
    clock: Arc<ManualClock>,
) -> Result<(), TestError<Vec<Step>>> {
    agrees_with_the_model_in(rt, store, clock, CASES)
}

/// [`agrees_with_the_model`] over `cases` sequences in place of its 256:
/// for a store whose every call is a transaction on a file, which the
/// read after each step makes a dozen times over.
pub fn agrees_with_the_model_in(
    rt: &tokio::runtime::Runtime,
    store: Arc<dyn PendingStore>,
    clock: Arc<ManualClock>,
    cases: u32,
) -> Result<(), TestError<Vec<Step>>> {
    let mut runner = TestRunner::new(ProptestConfig {
        cases,
        failure_persistence: None,
        ..ProptestConfig::default()
    });
    runner
        .run(&steps(), |steps| {
            rt.block_on(run(store.clone(), clock.clone(), steps))
        })
        .map(|_| ())
}
