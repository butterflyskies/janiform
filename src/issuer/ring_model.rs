//! Model-based test of the signing key ring (ADR-0014; design invariants
//! 7 to 10). Two handles share one key store and one clock, standing for
//! two instances. Random steps read the ring for signing through either
//! handle, rotate through either (with and without `compromised`), move
//! the clock forward, step the wall clock back, make the store fail, and
//! start an instance again with another signing algorithm selected, or
//! none.
//! After every step the stored ring, key by key (algorithm, state and
//! times), its generation, and the key the signer would sign with are
//! compared with a three-state model written from ADR-0014's rules:
//!
//! - an empty ring gains a Current key, with no publish lead;
//! - a Retired key is dropped once the access token lifetime has passed
//!   since its retirement, and not before, however many Retired keys the
//!   ring holds (a host rotation inside an earlier one's window keeps
//!   both);
//! - when the Current key has been Current for the rotation period and the
//!   Next key published for the lead, Next becomes Current and Current
//!   Retired; otherwise, from the period less the lead, a Next key is made
//!   if there is none;
//! - the host's routine rotation makes the Next key, or a new key,
//!   Current, and retires the old Current key; a compromised rotation drops
//!   every key in the ring, Retired ones too, whose seeds leaked together,
//!   and makes a new key Current;
//! - a clock that has stepped back makes a key younger, never negative;
//! - a store that fails changes nothing and signs nothing;
//! - a new key has the algorithm its instance selects, with none the
//!   Current key's, and ML-DSA-65 in an empty ring; no key's algorithm ever
//!   changes, so a Next key is promoted with its own (ADR-0027 D115, D116).
//!
//! The model reads only the step list and its own state; it never calls
//! janiform's rotation functions. Keys are matched to the model's by their
//! key id the first time each appears.
//!
//! Mutants this test is meant to catch (ADR-0003). NOT YET RECORDED: none
//! has been applied and seen to fail; the list is to be confirmed by the
//! mutant run before merge:
//! - the period compared with `>` instead of `>=` in `plan`;
//! - the publish lead ignored when promoting Next;
//! - a Retired key dropped at retirement instead of after its window;
//! - every Retired key but the newest dropped at a host rotation;
//! - a compromised rotation that retires the key instead of dropping it;
//! - a compromised rotation that promotes the Next key;
//! - a compromised rotation that keeps the Retired keys;
//! - `age` measured with the wall clock allowed to go negative (a panic or
//!   a wrapped age on a step back).
//!
//! After every rotation the test also asserts directly that no later
//! signing, through either handle, uses the key it retired or dropped.
//!
//! Beside the model, three cases hold the age of the key set the signer
//! and the host rotation publish (#45): it counts from before the read
//! the ring came from. Their mutants, applied and seen to fail at
//! `d13da85` in runner job
//! `20261110T204508Z-gwydion-jf52-mutants-d141aaec`:
//! - T1, the signer's reading taken after its load (the signing budget's
//!   cases fail on it too);
//! - T2 and T3, the ring the signer read, and the ring it wrote, stamped
//!   after the load;
//! - T4, a rotation's reading taken after its first load;
//! - T5, the ring a rotation wrote stamped after the load;
//! - T6, no new reading after a rotation's write conflicts;
//! - T7, the ring that overtook a rotation stamped after the load.
//!
//! Five more hold which keys a compromise rotation drops when others write
//! while it runs (ADR-0027 D125). Their mutants, in
//! `scripts/mutants-authorize.sh`: a key of this handle kept once its maker
//! no longer holds the id (`rs256-compromise-evicted-id`), and a key already
//! Retired at the first read kept (`rs256-compromise-keeps-retired`).

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use proptest::prelude::*;
use proptest::test_runner::TestRunner;
use tokio::sync::oneshot;

use super::{AuthorizationServer, SigningKeyError};
use crate::clock::{Clock, ManualClock};
use crate::config::{AuthorizationServerConfig, ProviderConfig};
use crate::key_maker::{KeyMaker, REMEMBERED};
use crate::keys::{
    CompareAndSet, KeyRing, KeyState, KeyStoreError, MemorySigningKeyStore, PrivateKey,
    SigningAlgorithm, SigningKey, SigningKeyStore,
};
use crate::scopes::{DefaultScopes, Scope, Scopes};
use crate::BoxFut;

/// The rotation period, publish lead and access token lifetime, in
/// seconds: small, so random clock steps cross every boundary.
const P: i64 = 600;
const L: i64 = 100;
const A: i64 = 60;

fn t0() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000)
}

fn at(offset: i64) -> SystemTime {
    if offset >= 0 {
        t0() + Duration::from_secs(offset as u64)
    } else {
        t0() - Duration::from_secs(offset.unsigned_abs())
    }
}

fn offset(t: SystemTime) -> i64 {
    match t.duration_since(t0()) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    }
}

/// What runs once, inside the next `load`, after the snapshot is read and
/// before it is returned: a signer paused there while others write.
pub(crate) type AfterLoad = Box<dyn FnOnce(&MemorySigningKeyStore) + Send>;

/// Loads that each move a clock forward, as a store that answers slowly:
/// the next `times` loads advance `clock` by `by`.
pub(crate) struct Stall {
    pub(crate) clock: Arc<ManualClock>,
    pub(crate) by: Duration,
    pub(crate) times: usize,
}

/// A memory store that can be made to fail (both methods, or `replace`
/// alone), to yield once inside `load` after reading the snapshot and
/// before returning it, so that two concurrent signers both read before
/// either writes, to run a hook between reading a snapshot and returning
/// it, to stall its loads, and to hold a write until a test lets it land
/// ([`TestStore::hold_replace`]). It counts its loads and the
/// compare-and-sets that conflicted.
#[derive(Default)]
pub(crate) struct TestStore {
    pub(crate) inner: MemorySigningKeyStore,
    pub(crate) fail: AtomicBool,
    pub(crate) fail_replace: AtomicBool,
    pub(crate) yield_in_load: AtomicBool,
    pub(crate) after_load: std::sync::Mutex<Option<AfterLoad>>,
    pub(crate) stall: std::sync::Mutex<Option<Stall>>,
    pub(crate) held: std::sync::Mutex<Option<oneshot::Receiver<()>>>,
    pub(crate) loads: AtomicUsize,
    pub(crate) conflicts: AtomicUsize,
}

impl TestStore {
    /// Holds the next `replace` until the sender is used.
    pub(crate) fn hold_replace(&self) -> oneshot::Sender<()> {
        let (lands, held) = oneshot::channel();
        *self.held.lock().unwrap() = Some(held);
        lands
    }
}

impl SigningKeyStore for TestStore {
    fn load(&self) -> BoxFut<'_, Result<KeyRing, KeyStoreError>> {
        Box::pin(async move {
            if self.fail.load(Ordering::SeqCst) {
                return Err(KeyStoreError::Backend("store down".into()));
            }
            self.loads.fetch_add(1, Ordering::SeqCst);
            if let Some(stall) = self.stall.lock().unwrap().as_mut() {
                if stall.times > 0 {
                    stall.times -= 1;
                    stall.clock.advance(stall.by);
                }
            }
            let snapshot = self.inner.load().await;
            // After the read: the other signer reads the same snapshot
            // before this one can write.
            if self.yield_in_load.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
            let hook = self.after_load.lock().unwrap().take();
            if let Some(hook) = hook {
                hook(&self.inner);
            }
            snapshot
        })
    }

    fn replace(
        &self,
        expected_generation: u64,
        ring: KeyRing,
    ) -> BoxFut<'_, Result<CompareAndSet, KeyStoreError>> {
        Box::pin(async move {
            let held = self.held.lock().unwrap().take();
            if let Some(held) = held {
                held.await.expect("the test lets the write land");
            }
            if self.fail.load(Ordering::SeqCst) || self.fail_replace.load(Ordering::SeqCst) {
                return Err(KeyStoreError::Backend("store down".into()));
            }
            let outcome = self.inner.replace(expected_generation, ring).await;
            if matches!(outcome, Ok(CompareAndSet::Conflict)) {
                self.conflicts.fetch_add(1, Ordering::SeqCst);
            }
            outcome
        })
    }
}

pub(crate) fn server(store: Arc<TestStore>) -> AuthorizationServer {
    server_selecting(None, store)
}

/// An instance whose host selects `algorithm`, or none, and whose RSA keys
/// are fixed ones.
pub(crate) fn server_selecting(
    algorithm: Option<SigningAlgorithm>,
    store: Arc<TestStore>,
) -> AuthorizationServer {
    let mut config =
        AuthorizationServerConfig::new("https://app.test/oauth", ["https://app.test/mcp"])
            .with_access_token_ttl(Duration::from_secs(A as u64))
            .with_key_rotation_period(Duration::from_secs(P as u64))
            .with_key_publish_lead(Duration::from_secs(L as u64));
    if let Some(algorithm) = algorithm {
        config = config.with_signing_algorithm(algorithm);
    }
    let mut server = AuthorizationServer::new(
        config,
        // The scopes `issue_model` treats as declared; the ring model
        // issues with none and does not read them.
        Scopes::new(
            ["notes:read", "notes:write", "admin"].map(|n| Scope::new(n, n)),
            DefaultScopes::None,
        )
        .unwrap(),
        store,
        &ProviderConfig::new("https://idp.test", "app", "https://app.test/auth/callback"),
    )
    .unwrap();
    server.maker = KeyMaker::fixed();
    server
}

/// A generator that yields the key `seed` makes, for a rotation another
/// instance runs.
pub(crate) fn seeded(
    seed: [u8; 32],
) -> impl FnOnce(SigningAlgorithm) -> Result<PrivateKey, std::convert::Infallible> {
    move |algorithm| Ok(PrivateKey::fixed(algorithm, seed))
}

#[derive(Debug, Clone)]
enum Step {
    Sign(usize),
    Advance(i64),
    WallBack(i64),
    Rotate { handle: usize, compromised: bool },
    Fail(bool),
    Select(usize, Option<SigningAlgorithm>),
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        5 => (0..2usize).prop_map(Step::Sign),
        4 => prop::sample::select(vec![1i64, A - 1, A, A + 1, L - 1, L, L + 1, P - L - 1, P - L, P - L + 1, P])
            .prop_map(Step::Advance),
        1 => prop::sample::select(vec![1i64, 30, A, 2 * A, P]).prop_map(Step::WallBack),
        1 => (0..2usize, any::<bool>()).prop_map(|(handle, compromised)| Step::Rotate { handle, compromised }),
        1 => prop::bool::weighted(0.3).prop_map(Step::Fail),
        1 => (0..2usize, prop::sample::select(vec![
            None,
            Some(SigningAlgorithm::Ed25519),
            Some(SigningAlgorithm::MlDsa65),
            Some(SigningAlgorithm::MlDsa87),
            Some(SigningAlgorithm::Rs256),
        ]))
        .prop_map(|(handle, algorithm)| Step::Select(handle, algorithm)),
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum M {
    Next,
    Current(i64),
    Retired(i64),
}

#[derive(Debug, Clone, Copy)]
struct MKey {
    id: usize,
    algorithm: SigningAlgorithm,
    created: i64,
    state: M,
}

#[derive(Debug, Default)]
struct Model {
    keys: Vec<MKey>,
    made: usize,
    wall: i64,
    generation: u64,
    fail: bool,
    /// What each instance selects.
    selected: [Option<SigningAlgorithm>; 2],
}

impl Model {
    fn age(&self, t: i64) -> i64 {
        (self.wall - t).max(0)
    }

    /// The algorithm of a key `handle` makes for the ring as it is.
    fn algorithm(&self, handle: usize) -> SigningAlgorithm {
        let current = || {
            self.keys
                .iter()
                .find(|k| matches!(k.state, M::Current(_)))
                .map(|k| k.algorithm)
        };
        self.selected[handle]
            .or_else(current)
            .unwrap_or(SigningAlgorithm::MlDsa65)
    }

    fn make(&mut self, algorithm: SigningAlgorithm, state: M) -> usize {
        let id = self.made;
        self.made += 1;
        self.keys.push(MKey {
            id,
            algorithm,
            created: self.wall,
            state,
        });
        id
    }

    fn current(&self) -> usize {
        self.keys
            .iter()
            .find(|k| matches!(k.state, M::Current(_)))
            .unwrap()
            .id
    }

    fn drop_expired(&mut self) -> bool {
        let before = self.keys.len();
        let wall = self.wall;
        self.keys
            .retain(|k| !matches!(k.state, M::Retired(r) if (wall - r).max(0) >= A));
        self.keys.len() != before
    }

    /// The key a signing through `handle` uses, or `None` when the store
    /// fails.
    fn sign(&mut self, handle: usize) -> Option<usize> {
        if self.fail {
            return None;
        }
        let algorithm = self.algorithm(handle);
        if self.keys.is_empty() {
            let wall = self.wall;
            let id = self.make(algorithm, M::Current(wall));
            self.generation += 1;
            return Some(id);
        }
        let mut changed = self.drop_expired();
        let since = self
            .keys
            .iter()
            .find_map(|k| match k.state {
                M::Current(s) => Some(s),
                _ => None,
            })
            .unwrap();
        let next = self.keys.iter().position(|k| k.state == M::Next);
        let wall = self.wall;
        match next {
            Some(n) if self.age(since) >= P && self.age(self.keys[n].created) >= L => {
                for k in &mut self.keys {
                    if matches!(k.state, M::Current(_)) {
                        k.state = M::Retired(wall);
                    }
                }
                self.keys[n].state = M::Current(wall);
                changed = true;
            }
            None if self.age(since) >= P - L => {
                self.make(algorithm, M::Next);
                changed = true;
            }
            _ => {}
        }
        if changed {
            self.generation += 1;
        }
        Some(self.current())
    }

    /// The host's rotation through `handle`; `None` when the store fails,
    /// otherwise the keys it moved off, none when the ring had no key. A
    /// routine rotation moves off the Current key and promotes the Next
    /// one; a compromised one moves off every key, since the compromise
    /// yielded every seed, and makes a new Current key.
    fn rotate(&mut self, handle: usize, compromised: bool) -> Option<Vec<usize>> {
        if self.fail {
            return None;
        }
        if self.keys.is_empty() {
            return Some(Vec::new());
        }
        let from = self.current();
        let algorithm = self.algorithm(handle);
        self.drop_expired();
        let wall = self.wall;
        let moved_off = if compromised {
            let leaked: Vec<usize> = self.keys.drain(..).map(|k| k.id).collect();
            self.make(algorithm, M::Current(wall));
            leaked
        } else {
            for k in &mut self.keys {
                if k.id == from {
                    k.state = M::Retired(wall);
                }
            }
            match self.keys.iter_mut().find(|k| k.state == M::Next) {
                Some(n) => n.state = M::Current(wall),
                None => {
                    self.make(algorithm, M::Current(wall));
                }
            }
            vec![from]
        };
        self.generation += 1;
        Some(moved_off)
    }
}

/// Matches the stored ring with the model's, key by key, learning the key
/// id of each model key the first time it appears.
fn compare(
    ring: &KeyRing,
    model: &Model,
    kids: &mut HashMap<usize, String>,
) -> Result<(), TestCaseError> {
    prop_assert_eq!(ring.generation(), model.generation, "generation");
    prop_assert_eq!(
        ring.keys().len(),
        model.keys.len(),
        "{:?} vs {:?}",
        ring,
        model.keys
    );
    let known: HashSet<&String> = kids.values().collect();
    let new_real: Vec<_> = ring
        .keys()
        .iter()
        .filter(|k| !known.contains(&k.kid().to_string()))
        .collect();
    let new_model: Vec<_> = model
        .keys
        .iter()
        .filter(|k| !kids.contains_key(&k.id))
        .collect();
    prop_assert_eq!(new_real.len(), new_model.len(), "new keys");
    prop_assert!(new_real.len() <= 1, "more than one new key in one step");
    if let (Some(r), Some(m)) = (new_real.first(), new_model.first()) {
        kids.insert(m.id, r.kid().to_string());
    }
    for m in &model.keys {
        let kid = &kids[&m.id];
        let r = ring.keys().iter().find(|k| k.kid() == kid);
        prop_assert!(r.is_some(), "model key {} missing", m.id);
        let r = r.unwrap();
        prop_assert_eq!(r.algorithm(), m.algorithm, "algorithm of {}", m.id);
        prop_assert_eq!(offset(r.created_at()), m.created, "created_at of {}", m.id);
        let state = match r.state() {
            KeyState::Next => M::Next,
            KeyState::Current { since } => M::Current(offset(since)),
            KeyState::Retired { at } => M::Retired(offset(at)),
        };
        prop_assert_eq!(state, m.state, "state of {}", m.id);
    }
    Ok(())
}

async fn run(steps: Vec<Step>) -> Result<(), TestCaseError> {
    let store = Arc::new(TestStore::default());
    let clock = Arc::new(ManualClock::new(t0()));
    let dyn_clock: Arc<dyn Clock> = clock.clone();
    let mut handles = [server(store.clone()), server(store.clone())];
    let mut model = Model::default();
    let mut kids = HashMap::new();
    // Key ids that a rotation moved off: no later signing may use them.
    let mut moved_off: HashSet<String> = HashSet::new();
    for s in steps {
        match &s {
            Step::Sign(h) => {
                let want = model.sign(*h);
                let got = handles[*h].signing_ring(&dyn_clock).await;
                prop_assert_eq!(got.is_ok(), want.is_some(), "{:?}", s);
                compare(&store.inner.load().await.unwrap(), &model, &mut kids)?;
                if let (Ok((ring, now)), Some(id)) = (got, want) {
                    let kid = ring.current().unwrap().kid().to_string();
                    prop_assert_eq!(&kid, &kids[&id], "signer after {:?}", s);
                    prop_assert!(!moved_off.contains(&kid), "signed with a rotated key");
                    prop_assert_eq!(now, at(model.wall));
                }
            }
            Step::Advance(d) => {
                clock.advance(Duration::from_secs(*d as u64));
                model.wall += d;
            }
            Step::WallBack(d) => {
                model.wall -= d;
                clock.set(at(model.wall));
            }
            Step::Rotate {
                handle,
                compromised,
            } => {
                let want = model.rotate(*handle, *compromised);
                let got = handles[*handle].rotate(*compromised, &dyn_clock).await;
                prop_assert_eq!(got.is_ok(), want.is_some(), "{:?}", s);
                for id in want.iter().flatten() {
                    moved_off.insert(kids[id].clone());
                }
                compare(&store.inner.load().await.unwrap(), &model, &mut kids)?;
            }
            Step::Fail(fail) => {
                store.fail.store(*fail, Ordering::SeqCst);
                model.fail = *fail;
            }
            Step::Select(handle, algorithm) => {
                handles[*handle] = server_selecting(*algorithm, store.clone());
                model.selected[*handle] = *algorithm;
            }
        }
    }
    Ok(())
}

#[test]
fn the_key_ring_matches_the_three_state_model() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut runner = TestRunner::new(ProptestConfig::with_cases(256));
    let result = runner.run(&prop::collection::vec(step(), 1..48), |steps| {
        rt.block_on(run(steps))
    });
    if let Err(err) = result {
        panic!("{err}");
    }
}

/// With RS256 selected each handle generates a key of its own, outside the
/// thread both run on, and one of the two is written.
#[tokio::test]
async fn two_handles_signing_first_on_an_empty_store_make_exactly_one_key() {
    for algorithm in [None, Some(SigningAlgorithm::Rs256)] {
        let store = Arc::new(TestStore::default());
        store.yield_in_load.store(true, Ordering::SeqCst);
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(t0()));
        let (a, b) = (
            server_selecting(algorithm, store.clone()),
            server_selecting(algorithm, store.clone()),
        );
        let (ra, rb) = tokio::join!(a.signing_ring(&clock), b.signing_ring(&clock));
        let (ra, rb) = (ra.unwrap().0, rb.unwrap().0);
        // Both read the empty ring before either wrote, so one write lost.
        assert_eq!(store.conflicts.load(Ordering::SeqCst), 1);
        let stored = store.inner.load().await.unwrap();
        assert_eq!(stored.keys().len(), 1, "{stored:?}");
        assert_eq!(stored.generation(), 1);
        let kid = stored.keys()[0].kid();
        assert_eq!(ra.current().unwrap().kid(), kid);
        assert_eq!(rb.current().unwrap().kid(), kid);
    }
}

/// Two signers read the same ring, due for a Next key, before either
/// writes: one write wins, the other's compare-and-set conflicts
/// (`CompareAndSet::Conflict => continue` in `signing_ring`), and the loser
/// reads the ring again and signs with the winner's ring, not its own.
#[tokio::test]
async fn a_signer_whose_write_conflicts_reads_again_and_signs_with_the_winners_ring() {
    let store = Arc::new(TestStore::default());
    let clock = Arc::new(ManualClock::new(t0()));
    let dyn_clock: Arc<dyn Clock> = clock.clone();
    let (a, b) = (server(store.clone()), server(store.clone()));
    let (first, _) = a.signing_ring(&dyn_clock).await.unwrap();
    // Due for a Next key: each signer plans one of its own.
    clock.advance(Duration::from_secs((P - L) as u64));
    store.yield_in_load.store(true, Ordering::SeqCst);
    let (ra, rb) = tokio::join!(a.signing_ring(&dyn_clock), b.signing_ring(&dyn_clock));
    let (ra, rb) = (ra.unwrap().0, rb.unwrap().0);
    assert_eq!(store.conflicts.load(Ordering::SeqCst), 1, "no write lost");
    let stored = store.inner.load().await.unwrap();
    assert_eq!(stored.generation(), first.generation() + 1);
    assert_eq!(stored.keys().len(), 2, "one Next key, not two: {stored:?}");
    assert_eq!(ra, stored, "signer a");
    assert_eq!(rb, stored, "signer b");
    let kid = first.current().unwrap().kid();
    assert_eq!(ra.current().unwrap().kid(), kid);
    assert_eq!(rb.current().unwrap().kid(), kid);
}

/// Two host rotations read the same ring before either writes: one wins,
/// the other's compare-and-set conflicts, it reads the ring again (the
/// reload in `rotate`), finds the key it meant to move off already moved
/// off, and returns the winner's ring without a second rotation.
#[tokio::test]
async fn a_rotation_whose_write_conflicts_reads_again_and_keeps_the_winners_ring() {
    let store = Arc::new(TestStore::default());
    let clock = Arc::new(ManualClock::new(t0()));
    let dyn_clock: Arc<dyn Clock> = clock.clone();
    let (a, b) = (server(store.clone()), server(store.clone()));
    let (first, _) = a.signing_ring(&dyn_clock).await.unwrap();
    store.yield_in_load.store(true, Ordering::SeqCst);
    let (ra, rb) = tokio::join!(a.rotate(true, &dyn_clock), b.rotate(true, &dyn_clock));
    let (ra, rb) = (ra.unwrap().unwrap(), rb.unwrap().unwrap());
    assert_eq!(store.conflicts.load(Ordering::SeqCst), 1, "no write lost");
    let stored = store.inner.load().await.unwrap();
    assert_eq!(stored.generation(), first.generation() + 1, "rotated twice");
    assert_eq!(ra, stored);
    assert_eq!(rb, stored);
    let old = first.current().unwrap().kid();
    assert!(stored.keys().iter().all(|k| k.kid() != old), "{stored:?}");
}

#[tokio::test]
async fn a_rotation_inside_an_earlier_ones_window_keeps_both_retired_keys() {
    let store = Arc::new(TestStore::default());
    let clock = Arc::new(ManualClock::new(t0()));
    let dyn_clock: Arc<dyn Clock> = clock.clone();
    let s = server(store.clone());
    let (first, _) = s.signing_ring(&dyn_clock).await.unwrap();
    let k1 = first.current().unwrap().kid().to_string();
    s.rotate(false, &dyn_clock).await.unwrap();
    clock.advance(Duration::from_secs(10));
    let second = s.rotate(false, &dyn_clock).await.unwrap().unwrap();
    let k2 = second
        .keys()
        .iter()
        .find(|k| {
            matches!(k.state(), KeyState::Retired { at } if at == at_secs(10)) && k.kid() != k1
        })
        .map(|k| k.kid().to_string());
    assert!(k2.is_some(), "{second:?}");
    let retired = |ring: &KeyRing| {
        ring.keys()
            .iter()
            .filter(|k| matches!(k.state(), KeyState::Retired { .. }))
            .count()
    };
    assert_eq!(retired(&second), 2, "{second:?}");
    // One second before the first key's window ends both are published;
    // at its end only the second is.
    clock.advance(Duration::from_secs(A as u64 - 11));
    let (ring, _) = s.signing_ring(&dyn_clock).await.unwrap();
    assert_eq!(retired(&ring), 2, "{ring:?}");
    clock.advance(Duration::from_secs(1));
    let (ring, _) = s.signing_ring(&dyn_clock).await.unwrap();
    assert_eq!(retired(&ring), 1, "{ring:?}");
    assert!(ring.keys().iter().all(|k| k.kid() != k1));
}

fn at_secs(s: u64) -> SystemTime {
    t0() + Duration::from_secs(s)
}

/// A ring that has a Next key: signed once at `t0`, then again a period
/// less the lead later. Returns the ring.
async fn ring_with_next(s: &AuthorizationServer, clock: &Arc<ManualClock>) -> KeyRing {
    let dyn_clock: Arc<dyn Clock> = clock.clone();
    s.signing_ring(&dyn_clock).await.unwrap();
    clock.advance(Duration::from_secs((P - L) as u64));
    let (ring, _) = s.signing_ring(&dyn_clock).await.unwrap();
    assert!(
        ring.keys().iter().any(|k| k.state() == KeyState::Next),
        "{ring:?}"
    );
    ring
}

/// A `replace` that fails fails the signing and the rotation, and the
/// stored ring is unchanged: no key signs that was never persisted. The
/// store's `load` keeps working, so the error is `replace`'s alone: a
/// `signing_ring` that took `replace`'s `Err` as `Replaced` fails here,
/// which `TestStore::fail` cannot show, since it fails `load` first.
#[tokio::test]
async fn a_failed_replace_fails_the_signing_and_the_rotation_and_writes_nothing() {
    let store = Arc::new(TestStore::default());
    let clock = Arc::new(ManualClock::new(t0()));
    let dyn_clock: Arc<dyn Clock> = clock.clone();
    let s = server(store.clone());
    // The first key cannot be written, so nothing signs.
    store.fail_replace.store(true, Ordering::SeqCst);
    assert!(matches!(
        s.signing_ring(&dyn_clock).await,
        Err(SigningKeyError::Store(_))
    ));
    assert_eq!(store.inner.load().await.unwrap(), KeyRing::default());
    store.fail_replace.store(false, Ordering::SeqCst);
    let (first, _) = s.signing_ring(&dyn_clock).await.unwrap();
    // Due a Next key: its write fails, and so does the signing.
    clock.advance(Duration::from_secs((P - L) as u64));
    store.fail_replace.store(true, Ordering::SeqCst);
    assert!(matches!(
        s.signing_ring(&dyn_clock).await,
        Err(SigningKeyError::Store(_))
    ));
    assert_eq!(store.inner.load().await.unwrap(), first);
    for compromised in [false, true] {
        assert!(matches!(
            s.rotate(compromised, &dyn_clock).await,
            Err(SigningKeyError::Store(_))
        ));
        assert_eq!(store.inner.load().await.unwrap(), first);
    }
}

/// A signer whose read took exactly the signing budget signs from it; one
/// a nanosecond over reads the ring again and signs on the later clock
/// reading, so the budget's `>` read as `>=` fails here.
#[tokio::test]
async fn a_signer_signs_at_exactly_the_budget_and_reads_again_past_it() {
    let budget = super::SIGNING_BUDGET;
    for (pause, rereads) in [(budget, false), (budget + Duration::from_nanos(1), true)] {
        let store = Arc::new(TestStore::default());
        let clock = Arc::new(ManualClock::new(t0()));
        let dyn_clock: Arc<dyn Clock> = clock.clone();
        let s = server(store.clone());
        s.signing_ring(&dyn_clock).await.unwrap();
        let paused = clock.clone();
        *store.after_load.lock().unwrap() = Some(Box::new(move |_| paused.advance(pause)));
        let before = store.loads.load(Ordering::SeqCst);
        let (_, now) = s.signing_ring(&dyn_clock).await.unwrap();
        let loads = store.loads.load(Ordering::SeqCst) - before;
        if rereads {
            assert_eq!((loads, now), (2, t0() + pause), "{pause:?}");
        } else {
            assert_eq!((loads, now), (1, t0()), "{pause:?}");
        }
    }
}

/// Every read over the budget is retried, eight attempts in all: a signer
/// whose first seven reads overran signs from the eighth, and one whose
/// eight reads all overran gives up as `Contended` without a ninth read,
/// so fewer attempts fail here. The count
/// is written out, not read from `MAX_ATTEMPTS`, so that changing the
/// constant fails here.
#[tokio::test]
async fn a_signer_gives_up_as_contended_after_eight_over_budget_reads() {
    let over = super::SIGNING_BUDGET + Duration::from_secs(1);
    for (stalls, signs) in [(7usize, true), (8, false)] {
        let store = Arc::new(TestStore::default());
        let clock = Arc::new(ManualClock::new(t0()));
        let dyn_clock: Arc<dyn Clock> = clock.clone();
        let s = server(store.clone());
        s.signing_ring(&dyn_clock).await.unwrap();
        *store.stall.lock().unwrap() = Some(Stall {
            clock: clock.clone(),
            by: over,
            times: stalls,
        });
        let before = store.loads.load(Ordering::SeqCst);
        let got = s.signing_ring(&dyn_clock).await;
        assert_eq!(store.loads.load(Ordering::SeqCst) - before, 8, "{stalls}");
        if signs {
            assert!(got.is_ok(), "{stalls}: {got:?}");
        } else {
            assert!(matches!(got, Err(SigningKeyError::Contended)), "{got:?}");
        }
    }
}

/// A routine host rotation whose read is overtaken by another instance's
/// rotation off the same key conflicts, reads again, finds the key no
/// longer Current, and keeps the other's ring without rotating twice. A
/// compromise rotation overtaken the same way drops the key the other
/// promoted, which was the Next key when the compromise rotation read the
/// ring, and makes a new Current key. This is the path on which a
/// rotation finds the key it set out from no longer Current.
#[tokio::test]
async fn a_rotation_overtaken_by_another_moves_off_what_it_first_read() {
    for compromised in [false, true] {
        let store = Arc::new(TestStore::default());
        let clock = Arc::new(ManualClock::new(t0()));
        let dyn_clock: Arc<dyn Clock> = clock.clone();
        let s = server(store.clone());
        let first = ring_with_next(&s, &clock).await;
        let old = first.current().unwrap().kid().to_string();
        let next = first
            .keys()
            .iter()
            .find(|k| k.state() == KeyState::Next)
            .unwrap()
            .kid()
            .to_string();
        let r = s.rotation();
        let now = clock.now();
        let from = old.clone();
        // Another instance rotates routinely off the same key while this
        // rotation's first read is in flight.
        *store.after_load.lock().unwrap() = Some(Box::new(move |inner| {
            let ring = super::issue_model::inner_ring(inner);
            let theirs = crate::keys::rotate_away(&ring, &from, now, &r, seeded([90; 32]))
                .unwrap()
                .unwrap();
            inner.set(theirs);
        }));
        let theirs_gen = first.generation() + 1;
        let got = s.rotate(compromised, &dyn_clock).await.unwrap().unwrap();
        assert_eq!(store.conflicts.load(Ordering::SeqCst), 1);
        let stored = store.inner.load().await.unwrap();
        assert_eq!(got, stored);
        let state = |kid: &str| {
            stored
                .keys()
                .iter()
                .find(|k| k.kid() == kid)
                .map(|k| k.state())
        };
        if compromised {
            assert_eq!(stored.generation(), theirs_gen + 1, "{stored:?}");
            assert_eq!(state(&old), None, "the compromised key survives");
            assert_eq!(state(&next), None, "the leaked Next key survives");
            let current = stored.current().unwrap().kid();
            assert!(current != old && current != next, "{stored:?}");
        } else {
            assert_eq!(stored.generation(), theirs_gen, "rotated twice");
            assert!(matches!(state(&old), Some(KeyState::Retired { .. })));
            assert!(matches!(state(&next), Some(KeyState::Current { .. })));
        }
    }
}

/// Two compromise rotations at once, as when two people answer one
/// incident: the one overtaken conflicts, reads again, finds none of the
/// keys it first read, and keeps the other's ring. The key the other made
/// did not leak, so it is not dropped, and tokens it has signed go on
/// verifying.
#[tokio::test]
async fn a_compromise_rotation_overtaken_by_another_keeps_the_key_it_made() {
    let store = Arc::new(TestStore::default());
    let clock = Arc::new(ManualClock::new(t0()));
    let dyn_clock: Arc<dyn Clock> = clock.clone();
    let s = server(store.clone());
    let first = ring_with_next(&s, &clock).await;
    let r = s.rotation();
    let now = clock.now();
    *store.after_load.lock().unwrap() = Some(Box::new(move |inner| {
        let ring = super::issue_model::inner_ring(inner);
        let leaked: Vec<String> = ring.keys().iter().map(|k| k.kid().to_string()).collect();
        let theirs = crate::keys::drop_compromised(&ring, &leaked, now, &r, seeded([90; 32]))
            .unwrap()
            .unwrap();
        inner.set(theirs);
    }));
    let got = s.rotate(true, &dyn_clock).await.unwrap().unwrap();
    assert_eq!(store.conflicts.load(Ordering::SeqCst), 1);
    assert_eq!(got, store.inner.load().await.unwrap());
    assert_eq!(got.generation(), first.generation() + 1, "rotated twice");
    let theirs = SigningKey::with_algorithm(
        first.current().unwrap().algorithm(),
        [90; 32],
        now,
        KeyState::Current { since: now },
    );
    assert_eq!(got.keys(), [theirs], "the key the other made is dropped");
}

/// An instance that makes Ed25519 keys, its store and its clock, whose ring
/// holds the one key it made at [`t0`].
async fn with_a_first_key() -> (
    AuthorizationServer,
    Arc<TestStore>,
    Arc<ManualClock>,
    String,
) {
    let store = Arc::new(TestStore::default());
    let clock = Arc::new(ManualClock::new(t0()));
    let dyn_clock: Arc<dyn Clock> = clock.clone();
    let s = server_selecting(Some(SigningAlgorithm::Ed25519), store.clone());
    let (ring, _) = s.signing_ring(&dyn_clock).await.unwrap();
    let kid = current_kid(&ring);
    (s, store, clock, kid)
}

fn current_kid(ring: &KeyRing) -> String {
    ring.current().unwrap().kid().to_string()
}

fn state_of(ring: &KeyRing, kid: &str) -> Option<KeyState> {
    let key = ring.keys().iter().find(|k| k.kid() == kid);
    key.map(|k| k.state())
}

/// Runs `call` until it waits, for a write the store holds.
async fn until_held<T>(mut call: std::pin::Pin<&mut impl Future<Output = T>>) {
    tokio::select! {
        biased;
        _ = &mut call => panic!("its write is held"),
        _ = std::future::ready(()) => {}
    }
}

/// Makes as many keys as the maker remembers, none of them written, so that
/// it no longer holds the id of any key it made before.
async fn evict_all(s: &AuthorizationServer, store: &TestStore, clock: &Arc<dyn Clock>) {
    store.fail_replace.store(true, Ordering::SeqCst);
    for _ in 0..REMEMBERED {
        let failed = s.rotate(false, clock).await;
        assert!(matches!(failed, Err(SigningKeyError::Store(_))));
    }
    store.fail_replace.store(false, Ordering::SeqCst);
}

/// Another instance rotates routinely off the Current key, to the key
/// `seed` makes. Returns that key's id.
async fn another_rotates(s: &AuthorizationServer, store: &TestStore, seed: u8) -> String {
    let ring = store.inner.load().await.unwrap();
    let (from, r) = (current_kid(&ring), s.rotation());
    let theirs = crate::keys::rotate_away(&ring, &from, t0(), &r, seeded([seed; 32]))
        .unwrap()
        .unwrap();
    let kid = current_kid(&theirs);
    store.inner.set(theirs);
    kid
}

/// A write can stay outstanding while any number of keys are made. A
/// routine rotation begins its key before a compromise rotation does and
/// writes it after that one's first read, and the replacements that fail
/// meanwhile, before the compromise rotation begins or after, push the
/// key's id out of the maker. The key is dropped all the same.
#[tokio::test]
async fn a_compromise_rotation_drops_an_earlier_key_after_many_failed_replacements() {
    for evicted_first in [true, false] {
        let (s, store, clock, first) = with_a_first_key().await;
        let clock: Arc<dyn Clock> = clock;
        let earlier_lands = store.hold_replace();
        let mut earlier = std::pin::pin!(s.rotate(false, &clock));
        until_held(earlier.as_mut()).await;
        if evicted_first {
            evict_all(&s, &store, &clock).await;
        }
        let rotation_lands = store.hold_replace();
        let mut rotation = std::pin::pin!(s.rotate(true, &clock));
        until_held(rotation.as_mut()).await;
        if !evicted_first {
            evict_all(&s, &store, &clock).await;
        }

        earlier_lands.send(()).unwrap();
        let old = current_kid(&earlier.await.unwrap().unwrap());
        rotation_lands.send(()).unwrap();
        let rotated = rotation.await.unwrap().unwrap();
        assert_eq!(store.conflicts.load(Ordering::SeqCst), 1);
        assert_eq!(rotated, store.inner.load().await.unwrap());
        assert_eq!(state_of(&rotated, &old), None, "{evicted_first}");
        assert_eq!(state_of(&rotated, &first), None, "{evicted_first}");
    }
}

/// The same on a store that never fails, where signers that found a Next
/// key due each made one and wait to write it.
#[tokio::test]
async fn a_compromise_rotation_drops_an_earlier_key_after_many_concurrent_signers() {
    let (s, store, clock, first) = with_a_first_key().await;
    clock.advance(Duration::from_secs((P - L) as u64));
    let clock: Arc<dyn Clock> = clock;
    let earlier_lands = store.hold_replace();
    let mut earlier = std::pin::pin!(s.rotate(false, &clock));
    until_held(earlier.as_mut()).await;
    let mut signers = Vec::new();
    for _ in 0..REMEMBERED {
        let lands = store.hold_replace();
        let mut signer = Box::pin(s.signing_ring(&clock));
        until_held(signer.as_mut()).await;
        signers.push((lands, signer));
    }
    let rotation_lands = store.hold_replace();
    let mut rotation = std::pin::pin!(s.rotate(true, &clock));
    until_held(rotation.as_mut()).await;

    earlier_lands.send(()).unwrap();
    let old = current_kid(&earlier.await.unwrap().unwrap());
    rotation_lands.send(()).unwrap();
    let rotated = rotation.await.unwrap().unwrap();
    assert_eq!(state_of(&rotated, &old), None);
    assert_eq!(state_of(&rotated, &first), None);
    for (lands, signer) in signers {
        lands.send(()).unwrap();
        assert_eq!(signer.await.unwrap().0, rotated);
    }
    assert_eq!(rotated, store.inner.load().await.unwrap());
}

/// A key already Retired when a compromise rotation first reads the ring
/// is dropped with the rest, whether this handle made it or another
/// instance did (ADR-0014): whether or not the rotation has to read again,
/// and whether or not the maker still holds the ids of the keys it made.
#[tokio::test]
async fn a_compromise_rotation_drops_a_key_retired_at_its_first_read() {
    for (evicted, conflicts) in [(false, false), (false, true), (true, false), (true, true)] {
        let what = format!("evicted: {evicted}, conflicts: {conflicts}");
        let (s, store, clock, ours) = with_a_first_key().await;
        let clock: Arc<dyn Clock> = clock;
        let theirs = another_rotates(&s, &store, 91).await;
        let ring = s.rotate(false, &clock).await.unwrap().unwrap();
        let retired = Some(KeyState::Retired { at: t0() });
        assert_eq!(state_of(&ring, &ours), retired, "{what}");
        assert_eq!(state_of(&ring, &theirs), retired, "{what}");
        let leaked = current_kid(&ring);
        if evicted {
            evict_all(&s, &store, &clock).await;
        }
        let lands = store.hold_replace();
        let mut rotation = std::pin::pin!(s.rotate(true, &clock));
        until_held(rotation.as_mut()).await;
        if conflicts {
            another_rotates(&s, &store, 92).await;
        }
        lands.send(()).unwrap();
        let rotated = rotation.await.unwrap().unwrap();
        let conflicted = store.conflicts.load(Ordering::SeqCst);
        assert_eq!(conflicted, usize::from(conflicts), "{what}");
        for kid in [&ours, &theirs, &leaked] {
            assert_eq!(state_of(&rotated, kid), None, "{what}");
        }
    }
}

/// While the maker holds the id of every key it made, a key it does not
/// know is another instance's: one written after a compromise rotation's
/// first read is kept, and stays Current.
#[tokio::test]
async fn a_compromise_rotation_keeps_another_instances_new_key() {
    let (s, store, clock, first) = with_a_first_key().await;
    let clock: Arc<dyn Clock> = clock;
    let lands = store.hold_replace();
    let mut rotation = std::pin::pin!(s.rotate(true, &clock));
    until_held(rotation.as_mut()).await;
    let theirs = another_rotates(&s, &store, 93).await;
    lands.send(()).unwrap();
    let rotated = rotation.await.unwrap().unwrap();
    assert_eq!(store.conflicts.load(Ordering::SeqCst), 1);
    assert_eq!(current_kid(&rotated), theirs);
    assert_eq!(state_of(&rotated, &first), None);
}

/// Once the maker has let go of an id, a compromise rotation cannot tell
/// another instance's new key from an earlier one of its own, and drops
/// both. It still makes eight attempts in all: overtaken seven times it
/// leaves its own key alone in the ring, and overtaken eight times it gives
/// up as `Contended`. The count is written out, not read from
/// `MAX_ATTEMPTS`, so that changing the constant fails here.
#[tokio::test]
async fn a_compromise_rotation_that_drops_unknown_keys_gives_up_after_eight_attempts() {
    for overtaken in [7, 8] {
        let (s, store, clock, _) = with_a_first_key().await;
        let clock: Arc<dyn Clock> = clock;
        evict_all(&s, &store, &clock).await;
        let mut lands = store.hold_replace();
        let mut rotation = std::pin::pin!(s.rotate(true, &clock));
        let mut theirs = Vec::new();
        for i in 1..=overtaken {
            until_held(rotation.as_mut()).await;
            theirs.push(another_rotates(&s, &store, 100 + i).await);
            let next = store.hold_replace();
            lands.send(()).unwrap();
            lands = next;
        }
        if overtaken == 7 {
            until_held(rotation.as_mut()).await;
            lands.send(()).unwrap();
            let rotated = rotation.await.unwrap().unwrap();
            assert_eq!(rotated.keys().len(), 1, "{rotated:?}");
            assert!(!theirs.contains(&current_kid(&rotated)));
        } else {
            // A ninth write fails the test, and does not wait.
            drop(lands);
            let got = rotation.await;
            assert!(matches!(got, Err(SigningKeyError::Contended)), "{got:?}");
        }
        let conflicts = store.conflicts.load(Ordering::SeqCst);
        assert_eq!(conflicts, usize::from(overtaken));
    }
}

/// The `max-age` `/jwks` would answer with now, which is how a client
/// sees the published snapshot's age. With the lead `L` the refresh
/// period is 50 s, half of it, so a set `age` seconds old is answered
/// with `49 - age`. The store is not read: the snapshot is younger than
/// a period wherever this is called, and each caller checks that.
async fn published_max_age(
    s: &AuthorizationServer,
    store: &TestStore,
    clock: &Arc<dyn Clock>,
) -> u64 {
    let before = store.loads.load(Ordering::SeqCst);
    let served = s.published.current(clock).await;
    assert_eq!(
        store.loads.load(Ordering::SeqCst),
        before,
        "the request refreshed the snapshot, so its age is not the signer's"
    );
    served.expect("a snapshot young enough to serve").max_age
}

/// The next load takes 10 s, well inside the signing budget.
fn slow_once(store: &TestStore, clock: &Arc<ManualClock>) {
    *store.stall.lock().unwrap() = Some(Stall {
        clock: clock.clone(),
        by: Duration::from_secs(10),
        times: 1,
    });
}

/// The set a signer publishes is as old as the read it came from: a read
/// that takes 10 s publishes a set 10 s old, so a slow store cannot make
/// the set look younger than the ring it holds (#45). Both of the
/// signer's hand-overs are held to it: the ring it wrote (the first key),
/// and, 20 s later, a ring it only read. A stamp taken after the read, in
/// either place, answers 49 here.
#[tokio::test]
async fn a_slow_signers_read_publishes_a_set_aged_from_before_the_read() {
    let store = Arc::new(TestStore::default());
    let clock = Arc::new(ManualClock::new(t0()));
    let dyn_clock: Arc<dyn Clock> = clock.clone();
    let s = server(store.clone());

    slow_once(&store, &clock);
    let (first, _) = s.signing_ring(&dyn_clock).await.unwrap();
    assert_eq!(first.generation(), 1, "the signer wrote the first key");
    assert_eq!(published_max_age(&s, &store, &dyn_clock).await, 39);

    clock.advance(Duration::from_secs(20));
    slow_once(&store, &clock);
    let (again, _) = s.signing_ring(&dyn_clock).await.unwrap();
    assert_eq!(again, first, "the signer only read the ring");
    assert_eq!(published_max_age(&s, &store, &dyn_clock).await, 39);
}

/// The set a host rotation publishes is as old as the read the rotation
/// was planned from: a read that takes 10 s publishes a set 10 s old,
/// routine or compromised. A stamp taken after the read answers 49 here.
#[tokio::test]
async fn a_slow_host_rotation_publishes_a_set_aged_from_before_its_read() {
    for compromised in [false, true] {
        let store = Arc::new(TestStore::default());
        let clock = Arc::new(ManualClock::new(t0()));
        let dyn_clock: Arc<dyn Clock> = clock.clone();
        let s = server(store.clone());
        let (first, _) = s.signing_ring(&dyn_clock).await.unwrap();
        clock.advance(Duration::from_secs(20));

        slow_once(&store, &clock);
        let rotated = s.rotate(compromised, &dyn_clock).await.unwrap().unwrap();
        assert_eq!(rotated.generation(), first.generation() + 1);
        assert_eq!(
            published_max_age(&s, &store, &dyn_clock).await,
            39,
            "compromised: {compromised}"
        );
    }
}

/// A host rotation whose write conflicts reads the ring again, and the
/// set it publishes is as old as that second read: each read takes 10 s,
/// so the set is 10 s old. A rotation that kept its first reading would
/// publish it as 20 s old and answer 29 here; a stamp taken after the
/// second read answers 49. Routine, the rotation publishes the ring that
/// overtook it; compromised, the ring it then writes.
#[tokio::test]
async fn a_host_rotation_that_conflicts_ages_its_set_from_the_second_read() {
    for compromised in [false, true] {
        let store = Arc::new(TestStore::default());
        let clock = Arc::new(ManualClock::new(t0()));
        let dyn_clock: Arc<dyn Clock> = clock.clone();
        let s = server(store.clone());
        let first = ring_with_next(&s, &clock).await;
        let from = first.current().unwrap().kid().to_string();
        let r = s.rotation();
        let now = clock.now();
        // Both of this rotation's reads are slow, and another instance
        // rotates off the same key while the first is in flight.
        *store.stall.lock().unwrap() = Some(Stall {
            clock: clock.clone(),
            by: Duration::from_secs(10),
            times: 2,
        });
        *store.after_load.lock().unwrap() = Some(Box::new(move |inner| {
            let ring = super::issue_model::inner_ring(inner);
            let theirs = crate::keys::rotate_away(&ring, &from, now, &r, seeded([91; 32]))
                .unwrap()
                .unwrap();
            inner.set(theirs);
        }));

        s.rotate(compromised, &dyn_clock).await.unwrap().unwrap();
        assert_eq!(store.conflicts.load(Ordering::SeqCst), 1);
        assert_eq!(
            published_max_age(&s, &store, &dyn_clock).await,
            39,
            "compromised: {compromised}"
        );
        // This handle's validators take the same ring, of the same age (#304).
        assert_eq!(
            s.own_keys.age(&dyn_clock),
            Some(Duration::from_secs(10)),
            "compromised: {compromised}"
        );
    }
}
