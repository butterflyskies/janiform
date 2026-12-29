//! The `SigningKeyStore` contract a host runs against its own store (#25
//! increment 6; ADR-0003, "Storage contracts run against every backend";
//! ADR-0012, ADR-0014). Janiform's own tests run it against
//! [`super::MemorySigningKeyStore`]; a host with another backend calls
//! [`signing_key_store_contract`] from a test of its own.
//!
//! The cases: a store never written loads the empty ring, generation 0;
//! `replace` at the stored generation stores the ring, read back exactly
//! through the other handle, seeds and nanoseconds included (invariant
//! 55's round trip); at any other generation it is `Conflict` and the
//! ring is unchanged (D5); a handle that has loaded the ring loads the
//! one the other handle replaced it with (invariant 10); of concurrent
//! replaces at one generation through both handles, exactly one is
//! `Replaced`, and the ring loaded after is that one's, at generation 0
//! on a store never written as at a later one (invariant 10); the
//! generation kept, and compared on next, is the ring's own (D5); and, for a
//! store that can be opened again, the ring and its generation survive a
//! restart (invariant 52).
//!
//! Mutants these cases are to fail under (ADR-0003), by name in
//! `scripts/mutants-contract.sh`, with the cases that failed in its first
//! full run, on 2026-11-08, recorded on #73:
//! - D5, `replace` ignoring the generation (`key-cas-ignored`):
//!   `key_ring_conflict_at_another_generation`, `key_ring_replace_race`;
//! - `load` answering the empty ring (`key-load-empty`):
//!   `key_ring_replaced_at_its_generation`, and the conflict and race
//!   cases, which read the ring back;
//! - invariant 10, `replace` comparing under the lock and storing after an
//!   await (`key-split`, a patch): only `key_ring_replace_race`.
//!
//! Added for the first round of review of #73 (review 2970), not yet
//! confirmed by a run of the script:
//! - invariant 10, the first write of a store never written compared
//!   under the lock and stored after an await (`key-first-write-split`, a
//!   patch): `key_ring_first_write_race`; `key-split` is to fail it too.
//!
//! Added for review 3129, not yet confirmed by a run of the script:
//! - D5, `replace` storing the generation one past the one expected, not
//!   the ring's own (`key-generation-expected`):
//!   `key_ring_generation_is_the_ring_s` alone; it survived every case
//!   before it, which all write `ring(expected + 1)` (the review's run:
//!   9 and 27 tests pass). `StoresExpectedPlusOne`, a store in
//!   `tests/signing_key_store_contract.rs`, fails it and no other case.
//!
//! Two stores in `tests/signing_key_store_contract.rs` stand for what
//! the memory store cannot be made to do: one whose handle keeps the first
//! ring it loaded fails `key_ring_reloaded_after_another_handle_replaces`,
//! and one whose first write is split as above fails
//! `key_ring_first_write_race`, each and no other case.
//!
//! Those runs also failed `key_ring_restart`, because
//! `tests/signing_key_store_contract.rs` reopens a mutated memory store
//! there. The restart case's own mutant is the store in that file whose
//! reopen loses the ring: it fails `key_ring_restart` and no other case.

use std::future::Future;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime};

use super::{
    CompareAndSet, KeyRing, KeyState, KeyStoreError, PrivateKey, SigningAlgorithm, SigningKey,
    SigningKeyStore,
};
use crate::grants::contract::{
    join_all, ContractFailure, ContractRun, ContractStores, Reopen, Restart, RESTART_UNSAID,
};
use crate::BoxFut;

/// Runs every case of the `SigningKeyStore` contract against a host's
/// store (ADR-0003). The cases: a store never written loads the empty
/// ring; `replace` at the stored generation stores the ring, read back
/// exactly through the other handle, and at any other is `Conflict`
/// (D5); a handle loads the ring again after the other replaces it, and
/// of racing replaces at one generation, the first write of an empty
/// store included, exactly one is `Replaced` (invariant 10); the ring
/// survives a restart (52); the generation kept is the ring's own (D5).
/// As for [`crate::grant_store_contract`], the
/// races overlap only at await points, and invariants 53, 54 and 56 are
/// the adapter's own, for its own tests.
///
/// `open` makes a
/// fresh store, never written, and answers two handles onto it
/// ([`ContractStores`]); each case awaits it once, and needs a store of
/// its own, as fresh as the first (for a SQL backend, a fresh schema or
/// database): the cases write rings at fixed generations. An `open` that
/// fails fails that case with its error, displayed. The restart case runs
/// for a store opened with [`ContractStores::with_reopen`], is named in
/// [`ContractRun::not_run`] for one opened
/// [`ContractStores::without_restart`], and fails one that says neither.
///
/// # Errors
///
/// Every case the store failed, in the order run.
pub async fn signing_key_store_contract<F, Fut, E>(
    open: F,
) -> Result<ContractRun, Vec<ContractFailure>>
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<ContractStores<dyn SigningKeyStore>, E>>,
    E: std::fmt::Display,
{
    let mut failures = Vec::new();
    let mut run_ = ContractRun::default();
    for (case, run) in cases() {
        let stores = match open().await {
            Ok(stores) => stores.handles,
            Err(e) => {
                failures.push(ContractFailure {
                    case,
                    detail: format!("open failed: {e}"),
                });
                continue;
            }
        };
        if let Err(detail) = run(stores).await {
            failures.push(ContractFailure { case, detail });
        }
    }
    match open().await {
        Err(e) => failures.push(ContractFailure {
            case: "key_ring_restart",
            detail: format!("open failed: {e}"),
        }),
        Ok(stores) => match stores.restart {
            Restart::Reopen(reopen) => {
                if let Err(detail) = restart(stores.handles, reopen).await {
                    failures.push(ContractFailure {
                        case: "key_ring_restart",
                        detail,
                    });
                }
            }
            Restart::Without => run_.not_run.push("key_ring_restart"),
            Restart::Unsaid => failures.push(ContractFailure {
                case: "key_ring_restart",
                detail: RESTART_UNSAID.into(),
            }),
        },
    }
    if failures.is_empty() {
        Ok(run_)
    } else {
        Err(failures)
    }
}

/// What one case answers: `Err` with what the store did.
type Outcome = Result<(), String>;

/// One case: it is given two handles onto a fresh store.
type Case = fn([Arc<dyn SigningKeyStore>; 2]) -> BoxFut<'static, Outcome>;

fn cases() -> Vec<(&'static str, Case)> {
    vec![
        ("key_ring_empty_at_first", |s| {
            Box::pin(key_ring_empty_at_first(s))
        }),
        ("key_ring_replaced_at_its_generation", |s| {
            Box::pin(key_ring_replaced_at_its_generation(s))
        }),
        ("key_ring_reloaded_after_another_handle_replaces", |s| {
            Box::pin(key_ring_reloaded_after_another_handle_replaces(s))
        }),
        ("key_ring_conflict_at_another_generation", |s| {
            Box::pin(key_ring_conflict_at_another_generation(s))
        }),
        ("key_ring_first_write_race", |s| {
            Box::pin(key_ring_first_write_race(s))
        }),
        ("key_ring_replace_race", |s| {
            Box::pin(key_ring_replace_race(s))
        }),
        ("key_ring_generation_is_the_ring_s", |s| {
            Box::pin(key_ring_generation_is_the_ring_s(s))
        }),
    ]
}

/// Fails the case with the message unless `cond` holds.
macro_rules! ensure {
    ($cond:expr, $($arg:tt)*) => {
        if !$cond {
            return Err(format!($($arg)*));
        }
    };
}

fn ok<T>(what: &str, got: Result<T, KeyStoreError>) -> Result<T, String> {
    got.map_err(|e| format!("{what}: the store failed: {e}"))
}

async fn load(store: &dyn SigningKeyStore) -> Result<KeyRing, String> {
    ok("load", store.load().await)
}

async fn replace(
    store: &dyn SigningKeyStore,
    expected: u64,
    ring: KeyRing,
) -> Result<CompareAndSet, String> {
    ok("replace", store.replace(expected, ring).await)
}

/// An instant with nanoseconds, `secs` past 2033-05-18.
fn at(secs: u64, nanos: u32) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::new(2_000_000_000 + secs, nanos)
}

/// A ring at `generation` whose Current key's seed is all `seed`: with a
/// Next key and two Retired ones when `full`. Every instant has
/// nanoseconds, so a store that keeps less than a `SystemTime` holds
/// answers another ring. The Retired keys are an ML-DSA and an RS256 one,
/// whose stored forms have other members than an Ed25519 key's (ADR-0027
/// D117, D124), the last about 2.4 KB long, so a store that keeps only the
/// members it knows, or less of one than it is given, does too, or answers
/// none.
fn ring(generation: u64, seed: u8, full: bool) -> KeyRing {
    let mut keys = vec![SigningKey::new(
        [seed; 32],
        at(1, 123_456_789),
        KeyState::Current {
            since: at(2, 987_654_321),
        },
    )];
    if full {
        keys.push(SigningKey::new(
            [seed.wrapping_add(1); 32],
            at(3, 1),
            KeyState::Next,
        ));
        keys.push(SigningKey::from_private(
            PrivateKey::MlDsa65([seed.wrapping_add(2); 32]),
            at(0, 999_999_999),
            KeyState::Retired { at: at(4, 5) },
        ));
        keys.push(SigningKey::from_private(
            rs256_key(),
            at(0, 1),
            KeyState::Retired { at: at(4, 6) },
        ));
    }
    KeyRing::checked(generation, keys).expect("one Current, at most one Next, distinct keys")
}

/// The contract's one RS256 key, the same in every ring: generated at its
/// first use, since janiform's source holds no private key.
fn rs256_key() -> PrivateKey {
    static KEY: OnceLock<PrivateKey> = OnceLock::new();
    KEY.get_or_init(|| {
        PrivateKey::generate(SigningAlgorithm::Rs256).expect("aws-lc-rs generates an RSA key")
    })
    .clone()
}

/// A store never written loads the empty ring, generation 0, through
/// either handle (ADR-0012).
async fn key_ring_empty_at_first([a, b]: [Arc<dyn SigningKeyStore>; 2]) -> Outcome {
    for (h, s) in [("first", &a), ("second", &b)] {
        let got = load(&**s).await?;
        ensure!(
            got == KeyRing::default(),
            "a store never written, through the {h} handle: {got:?}"
        );
    }
    Ok(())
}

/// `replace` at the stored generation stores the ring, and the other
/// handle loads exactly it: every key, state, instant to the nanosecond
/// and seed (D5; invariant 55).
async fn key_ring_replaced_at_its_generation([a, b]: [Arc<dyn SigningKeyStore>; 2]) -> Outcome {
    let first = ring(1, 7, false);
    let got = replace(&*a, 0, first.clone()).await?;
    ensure!(
        got == CompareAndSet::Replaced,
        "the first write, at generation 0: {got:?}"
    );
    let read = load(&*b).await?;
    ensure!(
        read == first,
        "the ring written, loaded through the other handle: {read:?}, not {first:?}"
    );
    let second = ring(2, 9, true);
    let got = replace(&*b, 1, second.clone()).await?;
    ensure!(
        got == CompareAndSet::Replaced,
        "a write at generation 1: {got:?}"
    );
    let read = load(&*a).await?;
    ensure!(
        read == second,
        "a ring of four keys, loaded through the other handle: {read:?}, not {second:?}"
    );
    Ok(())
}

/// A handle that has loaded the ring loads it again after the other
/// handle replaces it: a compromise rotation on one instance is signed
/// with on every other (invariant 10, ADR-0012). A store whose handle kept
/// the first ring it loaded would go on signing with the leaked key.
async fn key_ring_reloaded_after_another_handle_replaces(
    [a, b]: [Arc<dyn SigningKeyStore>; 2],
) -> Outcome {
    let first = ring(1, 7, false);
    replace(&*a, 0, first.clone()).await?;
    for (h, s) in [("first", &a), ("second", &b)] {
        let read = load(&**s).await?;
        ensure!(
            read == first,
            "the first ring, through the {h} handle: {read:?}"
        );
    }
    let rotated = ring(2, 9, true);
    let got = replace(&*b, 1, rotated.clone()).await?;
    ensure!(
        got == CompareAndSet::Replaced,
        "a rotation through the second handle: {got:?}"
    );
    let read = load(&*a).await?;
    ensure!(
        read == rotated,
        "loaded again through the first handle, after the second rotated: {read:?}, not \
         {rotated:?}"
    );
    let again = ring(3, 31, false);
    let got = replace(&*a, 2, again.clone()).await?;
    ensure!(
        got == CompareAndSet::Replaced,
        "a rotation through the first handle: {got:?}"
    );
    let read = load(&*b).await?;
    ensure!(
        read == again,
        "loaded again through the second handle, after the first rotated: {read:?}, not \
         {again:?}"
    );
    Ok(())
}

/// Of eight first writes at generation 0, each with its own ring, sent at
/// once through both handles onto a store never written, exactly one is
/// `Replaced`, and the ring loaded after is the one it wrote (invariant
/// 10: concurrent first issuances make one key). A store that checks the
/// table is empty and then inserts, in two steps, lets every first write
/// through.
async fn key_ring_first_write_race([a, b]: [Arc<dyn SigningKeyStore>; 2]) -> Outcome {
    let racing: Vec<BoxFut<'static, (u8, Result<CompareAndSet, KeyStoreError>)>> = (0..8u8)
        .map(|i| {
            let s = if i % 2 == 0 { a.clone() } else { b.clone() };
            let candidate = ring(1, 50 + i, false);
            Box::pin(async move { (i, s.replace(0, candidate).await) }) as BoxFut<'static, _>
        })
        .collect();
    let mut winners = Vec::new();
    for (i, got) in join_all(racing).await {
        if ok("replace", got)? == CompareAndSet::Replaced {
            winners.push(i);
        }
    }
    ensure!(
        winners.len() == 1,
        "{} of 8 racing first writes at generation 0 replaced the ring: {winners:?}",
        winners.len()
    );
    let read = load(&*b).await?;
    let want = ring(1, 50 + winners[0], false);
    ensure!(
        read == want,
        "after the race, the ring loaded is not the one write {} stored: {read:?}",
        winners[0]
    );
    Ok(())
}

/// `replace` at any generation but the stored one is `Conflict`, and the
/// stored ring is unchanged (D5).
async fn key_ring_conflict_at_another_generation([a, b]: [Arc<dyn SigningKeyStore>; 2]) -> Outcome {
    let stored = ring(1, 7, false);
    replace(&*a, 0, stored.clone()).await?;
    for expected in [0, 2, u64::MAX] {
        let got = replace(&*b, expected, ring(expected.wrapping_add(1), 11, false)).await?;
        ensure!(
            got == CompareAndSet::Conflict,
            "a write at generation {expected}, the store at 1: {got:?}"
        );
        let read = load(&*a).await?;
        ensure!(
            read == stored,
            "after a write at generation {expected} conflicted: {read:?}"
        );
    }
    let got = replace(&*b, 1, ring(2, 13, false)).await?;
    ensure!(
        got == CompareAndSet::Replaced,
        "a write at the stored generation after the conflicts: {got:?}"
    );
    Ok(())
}

/// Of eight replaces at one generation, each with its own ring, sent at
/// once through both handles, exactly one is `Replaced`, and the ring
/// loaded after is the one it wrote (invariant 10: one ring, never two
/// Current keys across instances).
async fn key_ring_replace_race([a, b]: [Arc<dyn SigningKeyStore>; 2]) -> Outcome {
    replace(&*a, 0, ring(1, 1, false)).await?;
    let racing: Vec<BoxFut<'static, (u8, Result<CompareAndSet, KeyStoreError>)>> = (0..8u8)
        .map(|i| {
            let s = if i % 2 == 0 { a.clone() } else { b.clone() };
            let candidate = ring(2, 100 + i, true);
            Box::pin(async move { (i, s.replace(1, candidate).await) }) as BoxFut<'static, _>
        })
        .collect();
    let mut winners = Vec::new();
    for (i, got) in join_all(racing).await {
        if ok("replace", got)? == CompareAndSet::Replaced {
            winners.push(i);
        }
    }
    ensure!(
        winners.len() == 1,
        "{} of 8 racing writes at generation 1 replaced the ring: {winners:?}",
        winners.len()
    );
    let read = load(&*b).await?;
    let want = ring(2, 100 + winners[0], true);
    ensure!(
        read == want,
        "after the race, the ring loaded is not the one write {} stored: {read:?}",
        winners[0]
    );
    Ok(())
}

/// The generation a store keeps, and compares the next `replace` on, is
/// the ring's own, not one past the generation the caller expected: a
/// ring at 7 written over generation 0 loads at 7, a write expecting 1 is
/// `Conflict`, and one expecting 7 is `Replaced` (D5; review 3129, P2-9).
/// Every other case writes `ring(expected + 1)`, which a store that kept
/// `expected + 1` passes.
async fn key_ring_generation_is_the_ring_s([a, b]: [Arc<dyn SigningKeyStore>; 2]) -> Outcome {
    let seven = ring(7, 41, false);
    let got = replace(&*a, 0, seven.clone()).await?;
    ensure!(
        got == CompareAndSet::Replaced,
        "a ring at generation 7 written at generation 0: {got:?}"
    );
    let read = load(&*a).await?;
    ensure!(
        read == seven && read.generation() == 7,
        "the ring at 7, loaded: generation {}, {read:?}",
        read.generation()
    );
    let got = replace(&*b, 1, ring(2, 43, false)).await?;
    ensure!(
        got == CompareAndSet::Conflict,
        "a write expecting generation 1, one past the 0 the first write expected, the \
         store at 7: {got:?}"
    );
    let nine = ring(9, 47, true);
    let got = replace(&*b, 7, nine.clone()).await?;
    ensure!(
        got == CompareAndSet::Replaced,
        "a write expecting generation 7, the ring's own: {got:?}"
    );
    let read = load(&*b).await?;
    ensure!(
        read == nine && read.generation() == 9,
        "the ring at 9, loaded: generation {}, {read:?}",
        read.generation()
    );
    Ok(())
}

/// After every handle is dropped and the store opened again, on new
/// handles, it loads the ring it held, and compares on its generation
/// (invariant 52).
async fn restart(
    [a, b]: [Arc<dyn SigningKeyStore>; 2],
    reopen: Reopen<dyn SigningKeyStore>,
) -> Outcome {
    replace(&*a, 0, ring(1, 7, false)).await?;
    let held = ring(2, 9, true);
    replace(&*b, 1, held.clone()).await?;
    // A reopen answers new handles: one that handed back these would pass
    // the checks below without a restart.
    let given = [Arc::downgrade(&a), Arc::downgrade(&b)];
    let dropped = |when: &str| -> Outcome {
        ensure!(
            given.iter().all(|w| w.upgrade().is_none()),
            "a handle the restart case was given and dropped is still held {when}: a reopen \
             answers new handles onto the same data, not the ones it was given"
        );
        Ok(())
    };
    drop((a, b));
    dropped("before reopen")?;
    let [c, d] = reopen().await.map_err(|e| format!("reopen failed: {e}"))?;
    dropped("after reopen")?;
    let read = load(&*c).await?;
    ensure!(
        read == held,
        "the ring after the restart: {read:?}, not {held:?}"
    );
    let got = replace(&*d, 1, ring(2, 21, false)).await?;
    ensure!(
        got == CompareAndSet::Conflict,
        "a write at the generation before the last, after the restart: {got:?}"
    );
    let got = replace(&*d, 2, ring(3, 23, false)).await?;
    ensure!(
        got == CompareAndSet::Replaced,
        "a write at the stored generation, after the restart: {got:?}"
    );
    Ok(())
}
