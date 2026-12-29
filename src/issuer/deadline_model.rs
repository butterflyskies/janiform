//! Model-based test of janiform's own validator's copy of the key ring
//! (D28, ADR-0014, ADR-0008). Two instances share one key store and one
//! clock: A issues and rotates, and both validate through the real layer
//! of `resource_server`. Random steps issue a token, send any issued token
//! to either instance, move the clock forward (the wall time and the
//! monotonic reading together), step the wall clock back alone, rotate
//! through A (with and without `compromised`), and make the store fail.
//! After every request the answer is compared with a model written from
//! D28 and ADR-0008:
//!
//! - each instance's copy has an age on the monotonic reading, from its
//!   last successful load; a copy never loaded counts as past its deadline;
//! - a request finding the copy half its deadline old or more reloads it,
//!   if the interval has passed on the host clock since the last periodic
//!   attempt (or the wall clock has stepped back before it); the attempt is
//!   stamped whether or not the load succeeds, and a failed load leaves
//!   the copy and its age as they were;
//! - then, if the copy is at its deadline or past it, the token is refused;
//! - a token whose key id the copy lacks, and whose claims could pass,
//!   reloads the copy under the same interval but its own stamp: a
//!   periodic attempt never spends the unknown-`kid` interval, nor the
//!   reverse;
//! - a token is accepted when its key is in the copy, the wall clock is
//!   before its `exp`, and `exp` is at most the access token lifetime plus
//!   60 s after the wall clock (D28: a wall clock stepped back far enough
//!   refuses a token issued before the step);
//! - a rotation through A replaces A's copy with the ring it wrote, at once;
//!   B learns of it only by a reload.
//!
//! Lazy rotation is kept out of the way (a period far longer than any
//! run), so the key ring changes only by the host's rotation; the ring
//! model (`ring_model.rs`) covers lazy rotation.
//!
//! Mutants this test is meant to catch (ADR-0003). NOT YET RECORDED: none
//! has been applied and seen to fail; to be confirmed by the mutant run:
//! - the age measured on the wall clock instead of the monotonic reading;
//! - a failed reload resetting the age;
//! - no deadline (a stale copy kept for ever);
//! - the deadline compared with `>` instead of `>=`;
//! - a reload on every request (no interval);
//! - one stamp shared by the periodic and the unknown-`kid` reload.

use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use http::StatusCode;
use proptest::prelude::*;
use proptest::test_runner::TestRunner;

use super::harness::{client, current_key, host, t0, Host, Settings, RESOURCES};
use super::issue_model::inner_ring;
use super::ring_model::{Stall, TestStore};
use super::Issued;
use crate::bearer::Refusal;
use crate::clock::{Clock, ManualClock};
use crate::keys::{KeyRing, KeyState, SigningKey, SigningKeyStore};
use crate::Actor;

/// Who rotates in these tests: the host, as a job (ADR-0020 D86).
const ROTATOR: Actor = Actor::Host("key-rotation-job");

const D: i64 = 300;
const INTERVAL: i64 = 60;
const TTL: i64 = 3600;

fn settings() -> Settings {
    Settings {
        ttl: TTL as u64,
        rotation: 100_000_000,
        lead: 3600,
        deadline: D as u64,
        interval: INTERVAL as u64,
    }
}

#[derive(Debug, Clone)]
enum Step {
    Issue,
    /// Sends the issued token at this index (modulo their number) to
    /// instance 0 (A) or 1 (B).
    Send(usize, usize),
    Advance(i64),
    WallBack(i64),
    Rotate(bool),
    Fail(bool),
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        2 => Just(Step::Issue),
        6 => (any::<usize>(), 0..2usize).prop_map(|(t, h)| Step::Send(t, h)),
        3 => prop::sample::select(vec![1i64, INTERVAL - 1, INTERVAL, INTERVAL + 1, D / 2 - 1, D / 2, D / 2 + 1, D - 1, D, D + 1])
            .prop_map(Step::Advance),
        1 => prop::sample::select(vec![30i64, INTERVAL, 4 * INTERVAL]).prop_map(Step::WallBack),
        1 => any::<bool>().prop_map(Step::Rotate),
        1 => prop::bool::weighted(0.4).prop_map(Step::Fail),
    ]
}

/// One instance's copy, in the model.
#[derive(Debug, Clone, Default)]
struct Copy {
    /// The key ids it holds; `None` before its first successful load.
    keys: Option<HashSet<String>>,
    /// The monotonic reading of its last successful load.
    loaded: i64,
    /// The wall time of the last periodic attempt to load it.
    last_due: Option<i64>,
    /// The wall time of the last unknown-`kid` attempt to load it.
    last_kid: Option<i64>,
}

#[derive(Debug, Default)]
struct Model {
    wall: i64,
    mono: i64,
    fail: bool,
    copies: [Copy; 2],
}

impl Model {
    fn interval_passed(&self, last: Option<i64>) -> bool {
        last.is_none_or(|l| self.wall < l || self.wall - l >= INTERVAL)
    }

    fn age(&self, c: &Copy) -> Option<i64> {
        c.keys.as_ref().map(|_| self.mono - c.loaded)
    }

    /// One attempt to load copy `h` from `published`. The caller stamps it.
    fn attempt(&mut self, h: usize, published: &HashSet<String>) {
        if !self.fail {
            self.copies[h].keys = Some(published.clone());
            self.copies[h].loaded = self.mono;
        }
    }

    /// Whether instance `h` accepts a token signed by `kid` with `exp`.
    fn send(&mut self, h: usize, kid: &str, exp: i64, published: &HashSet<String>) -> bool {
        let due = self.age(&self.copies[h]).is_none_or(|a| a >= D / 2);
        if due && self.interval_passed(self.copies[h].last_due) {
            self.copies[h].last_due = Some(self.wall);
            self.attempt(h, published);
        }
        if self.age(&self.copies[h]).is_none_or(|a| a >= D) {
            return false;
        }
        let live = self.wall < exp && exp - self.wall <= TTL + 60;
        if self.copies[h].keys.as_ref().unwrap().contains(kid) {
            return live;
        }
        if !live || !self.interval_passed(self.copies[h].last_kid) {
            return false;
        }
        self.copies[h].last_kid = Some(self.wall);
        self.attempt(h, published);
        live && self.copies[h].keys.as_ref().unwrap().contains(kid)
    }
}

/// The wall time `offset` seconds after `t0`, or before it when negative.
fn wall_at(offset: i64) -> std::time::SystemTime {
    if offset >= 0 {
        t0() + Duration::from_secs(offset as u64)
    } else {
        t0() - Duration::from_secs(offset.unsigned_abs())
    }
}

struct Token {
    token: String,
    kid: String,
    exp: i64,
}

async fn published(store: &TestStore) -> HashSet<String> {
    store
        .inner
        .load()
        .await
        .unwrap()
        .keys()
        .iter()
        .map(|k| k.kid().to_string())
        .collect()
}

async fn run(steps: Vec<Step>) -> Result<(), TestCaseError> {
    let store = Arc::new(TestStore::default());
    let clock = Arc::new(ManualClock::new(t0()));
    let a: Host = host(store.clone(), clock.clone(), settings()).await;
    let b: Host = host(store.clone(), clock.clone(), settings()).await;
    let hosts = [&a, &b];
    let mut model = Model::default();
    // Both copies were loaded, empty, when their resource servers were
    // built.
    for c in &mut model.copies {
        c.keys = Some(HashSet::new());
    }
    let mut tokens: Vec<Token> = Vec::new();
    for s in steps {
        match &s {
            Step::Issue => {
                let got = a
                    .server()
                    .issue(
                        &client("nightly-indexer", RESOURCES[1], &[]),
                        &a.clock,
                        a.clock.now(),
                    )
                    .await;
                prop_assert_eq!(got.is_ok(), !model.fail, "{:?}", s);
                if let Ok(Issued { token, .. }) = got {
                    let kid = current_key(&store.inner).await.kid().to_string();
                    tokens.push(Token {
                        token,
                        kid,
                        exp: model.wall + TTL,
                    });
                }
            }
            Step::Send(t, h) => {
                if tokens.is_empty() {
                    continue;
                }
                let t = &tokens[t % tokens.len()];
                let set = published(&store).await;
                let want = model.send(*h, &t.kid, t.exp, &set);
                let got = hosts[*h].send(1, &t.token).await;
                match want {
                    true => prop_assert!(got.is_ok(), "{:?}: {:?} {:?}", s, got, model),
                    false => {
                        prop_assert_eq!(got, Err(StatusCode::UNAUTHORIZED), "{:?} {:?}", s, model)
                    }
                }
            }
            Step::Advance(d) => {
                clock.advance(Duration::from_secs(*d as u64));
                model.wall += d;
                model.mono += d;
            }
            Step::WallBack(d) => {
                model.wall -= d;
                clock.set(wall_at(model.wall));
            }
            Step::Rotate(compromised) => {
                let got = a.jf.rotate_signing_key(&ROTATOR, *compromised).await;
                prop_assert_eq!(got.is_ok(), !model.fail, "{:?}", s);
                if got.is_ok() && model.copies[0].keys.is_some() {
                    let set = published(&store).await;
                    // A ring with no key is not rotated, and A's copy is
                    // left as it was.
                    if !set.is_empty() {
                        model.copies[0].keys = Some(set);
                        model.copies[0].loaded = model.mono;
                    }
                }
            }
            Step::Fail(fail) => {
                store.fail.store(*fail, Ordering::SeqCst);
                model.fail = *fail;
            }
        }
    }
    Ok(())
}

#[test]
fn the_validators_copy_of_the_ring_matches_the_deadline_model() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut runner = TestRunner::new(ProptestConfig::with_cases(128));
    let result = runner.run(&prop::collection::vec(step(), 1..40), |steps| {
        rt.block_on(run(steps))
    });
    if let Err(err) = result {
        panic!("{err}");
    }
}

/// D28's first test: the wall clock rolls partly back while the monotonic
/// reading advances, and the copy still expires after 5 minutes on the
/// monotonic reading.
#[tokio::test]
async fn the_copy_expires_on_the_monotonic_reading_whatever_the_wall_clock_does() {
    let store = Arc::new(TestStore::default());
    let clock = Arc::new(ManualClock::new(t0()));
    let a = host(store.clone(), clock.clone(), settings()).await;
    let b = host(store.clone(), clock.clone(), settings()).await;
    let token = a.issue(&client("nightly-indexer", RESOURCES[1], &[])).await;
    assert!(b.send(1, &token).await.is_ok());
    store.fail.store(true, Ordering::SeqCst);
    clock.advance(Duration::from_secs(200));
    // Due for a reload, which fails; within the deadline the copy serves.
    assert!(b.send(1, &token).await.is_ok());
    // The wall clock rolls back 150 s; 100 more real seconds pass. The
    // wall clock is 150 s past the load, the monotonic reading 300 s.
    clock.set(t0() + Duration::from_secs(50));
    clock.advance(Duration::from_secs(100));
    assert_eq!(b.refusal(1, &token).await, Some(Refusal::StaleKeys));
    assert_eq!(b.send(1, &token).await, Err(StatusCode::UNAUTHORIZED));
    // A reload that succeeds again opens it.
    store.fail.store(false, Ordering::SeqCst);
    clock.advance(Duration::from_secs(INTERVAL as u64));
    assert!(b.send(1, &token).await.is_ok());
}

/// D28's second test: a key is removed (rotated as compromised), the
/// deadline passes with the store unavailable, and the token is refused at
/// the instance that had not reloaded.
#[tokio::test]
async fn a_dropped_key_is_refused_by_another_instance_by_its_deadline() {
    let store = Arc::new(TestStore::default());
    let clock = Arc::new(ManualClock::new(t0()));
    let a = host(store.clone(), clock.clone(), settings()).await;
    let b = host(store.clone(), clock.clone(), settings()).await;
    let old = a.issue(&client("nightly-indexer", RESOURCES[1], &[])).await;
    assert!(b.send(1, &old).await.is_ok());
    let _ = a.jf.rotate_signing_key(&ROTATOR, true).await.unwrap();
    // A's copy took the new ring at once; B still holds the dropped key.
    assert_eq!(a.refusal(1, &old).await, Some(Refusal::NoKey));
    assert!(b.send(1, &old).await.is_ok(), "the window D28 bounds");
    store.fail.store(true, Ordering::SeqCst);
    clock.advance(Duration::from_secs(D as u64));
    assert_eq!(b.refusal(1, &old).await, Some(Refusal::StaleKeys));
}

/// The next load of `store` takes `by`, and a compromise rotation drops
/// every key of the ring it read before it returns: the read answers with
/// a ring whose keys are no longer in the store.
fn hang_across_a_compromise(store: &TestStore, clock: &Arc<ManualClock>, by: Duration) {
    *store.stall.lock().unwrap() = Some(Stall {
        clock: clock.clone(),
        by,
        times: 1,
    });
    let since = clock.now();
    *store.after_load.lock().unwrap() = Some(Box::new(move |inner| {
        let read = inner_ring(inner);
        let new_key = SigningKey::new([92; 32], since, KeyState::Current { since });
        inner.set(KeyRing::checked(read.generation() + 1, vec![new_key]).unwrap());
    }));
}

/// #304: a periodic reload that hangs across a compromise rotation returns
/// the ring from before it. The copy counts its age from before the read,
/// so a read as long as the deadline leaves nothing to trust: the dropped
/// key's token is refused. One second shorter, it is still accepted, which
/// is the window D28 bounds.
#[tokio::test]
async fn a_reload_hung_across_a_compromise_never_extends_the_dropped_keys_window() {
    for (hung, refused) in [(D, Some(Refusal::StaleKeys)), (D - 1, None)] {
        let store = Arc::new(TestStore::default());
        let clock = Arc::new(ManualClock::new(t0()));
        let a = host(store.clone(), clock.clone(), settings()).await;
        let b = host(store.clone(), clock.clone(), settings()).await;
        let old = a.issue(&client("nightly-indexer", RESOURCES[1], &[])).await;
        assert!(b.send(1, &old).await.is_ok());
        clock.advance(Duration::from_secs(D as u64 / 2));

        hang_across_a_compromise(&store, &clock, Duration::from_secs(hung as u64));
        assert_eq!(b.refusal(1, &old).await, refused, "hung for {hung} s");
        assert!(
            store.after_load.lock().unwrap().is_none(),
            "no reload ran, so none hung"
        );
        // The next reload brings in the ring without the key.
        clock.advance(Duration::from_secs(D as u64));
        assert_eq!(b.refusal(1, &old).await, Some(Refusal::NoKey));
    }
}

/// #304: the same for the reload an unknown `kid` causes, which runs after
/// the copy's age was checked: it is checked again once the read returns.
#[tokio::test]
async fn an_unknown_kid_reload_hung_across_a_compromise_is_held_to_the_deadline() {
    for (hung, refused) in [(D, Some(Refusal::StaleKeys)), (D - 1, None)] {
        let store = Arc::new(TestStore::default());
        let clock = Arc::new(ManualClock::new(t0()));
        let a = host(store.clone(), clock.clone(), settings()).await;
        let b = host(store.clone(), clock.clone(), settings()).await;
        // B's copy is the empty ring it was built with, well within its
        // deadline, so only the unknown `kid` reloads it.
        let old = a.issue(&client("nightly-indexer", RESOURCES[1], &[])).await;

        hang_across_a_compromise(&store, &clock, Duration::from_secs(hung as u64));
        assert_eq!(b.refusal(1, &old).await, refused, "hung for {hung} s");
        assert!(
            store.after_load.lock().unwrap().is_none(),
            "no reload ran, so none hung"
        );
    }
}

/// #304: a host rotation hands this handle's validators the ring it wrote,
/// aged from before the read it was planned from.
#[tokio::test]
async fn a_slow_host_rotation_ages_the_validators_copy_from_before_its_read() {
    for compromised in [false, true] {
        let store = Arc::new(TestStore::default());
        let clock = Arc::new(ManualClock::new(t0()));
        let a = host(store.clone(), clock.clone(), settings()).await;
        a.issue(&client("nightly-indexer", RESOURCES[1], &[])).await;
        clock.advance(Duration::from_secs(20));
        *store.stall.lock().unwrap() = Some(Stall {
            clock: clock.clone(),
            by: Duration::from_secs(10),
            times: 1,
        });
        let _ =
            a.jf.rotate_signing_key(&ROTATOR, compromised)
                .await
                .unwrap();
        assert_eq!(
            a.server().own_keys.age(&a.clock),
            Some(Duration::from_secs(10)),
            "compromised: {compromised}"
        );
    }
}

/// An idle validator's first token signed by a new key triggers the
/// unknown-`kid` reload and is accepted; when that reload fails, the token
/// is refused.
#[tokio::test]
async fn a_new_keys_first_token_reloads_an_idle_copy_and_a_failed_reload_refuses() {
    let store = Arc::new(TestStore::default());
    let clock = Arc::new(ManualClock::new(t0()));
    let a = host(store.clone(), clock.clone(), settings()).await;
    let b = host(store.clone(), clock.clone(), settings()).await;
    let first = a.issue(&client("nightly-indexer", RESOURCES[1], &[])).await;
    assert!(b.send(1, &first).await.is_ok());
    clock.advance(Duration::from_secs(INTERVAL as u64));
    let _ = a.jf.rotate_signing_key(&ROTATOR, false).await.unwrap();
    let second = a.issue(&client("nightly-indexer", RESOURCES[1], &[])).await;
    assert!(b.send(1, &second).await.is_ok(), "reloaded for the new kid");
    clock.advance(Duration::from_secs(INTERVAL as u64));
    let _ = a.jf.rotate_signing_key(&ROTATOR, false).await.unwrap();
    let third = a.issue(&client("nightly-indexer", RESOURCES[1], &[])).await;
    store.fail.store(true, Ordering::SeqCst);
    assert_eq!(b.refusal(1, &third).await, Some(Refusal::NoKey));
    assert!(b.send(1, &first).await.is_ok(), "the copy is unchanged");
}

/// A routine reload does not spend the unknown-`kid` interval (ADR-0014), so
/// it does not keep an instance that lacks a new key from fetching it for
/// that key's first token. B reloads from half its
/// deadline at 150 s; A rotates, with no Next key, at 160 s; B accepts the
/// new key's first token at 170 s, inside the interval since its routine
/// reload.
#[tokio::test]
async fn a_routine_reload_does_not_spend_the_unknown_kid_interval() {
    let store = Arc::new(TestStore::default());
    let clock = Arc::new(ManualClock::new(t0()));
    let a = host(store.clone(), clock.clone(), settings()).await;
    let b = host(store.clone(), clock.clone(), settings()).await;
    let first = a.issue(&client("nightly-indexer", RESOURCES[1], &[])).await;
    // B's copy, loaded empty when it was built, learns the first key by
    // the unknown-`kid` reload; its age then counts from now.
    assert!(b.send(1, &first).await.is_ok());
    clock.advance(Duration::from_secs(D as u64 / 2));
    // A routine reload, from half the deadline: the copy's age is reset.
    assert!(b.send(1, &first).await.is_ok());
    assert_eq!(
        b.server().own_keys.age(&b.clock),
        Some(Duration::ZERO),
        "no routine reload ran"
    );
    clock.advance(Duration::from_secs(10));
    let _ = a.jf.rotate_signing_key(&ROTATOR, false).await.unwrap();
    clock.advance(Duration::from_secs(10));
    let second = a.issue(&client("nightly-indexer", RESOURCES[1], &[])).await;
    assert!(
        b.send(1, &second).await.is_ok(),
        "the new key's first token is refused: the routine reload spent the interval"
    );
}
