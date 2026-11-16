//! The `SigningKeyStore` contract a host runs against its own store (#25
//! increment 6; ADR-0003, "Storage contracts run against every backend"):
//!
//! - `MemorySigningKeyStore` passes it, and names the restart case as not
//!   run, since it cannot be opened again;
//! - a store that can be reopened on its ring, on new handles, passes the
//!   restart case too, and one whose reopen loses the ring, or hands back
//!   the handles it was given, fails it;
//! - a store whose `replace` ignores the generation fails the conflict
//!   case, both races and the case that writes a ring at another
//!   generation (D5, invariant 10);
//! - a store that keeps the generation one past the one expected, not
//!   the ring's own, fails that last case and no other (D5; review 3129,
//!   P2-9);
//! - a store whose handle keeps the first ring it loaded fails the case
//!   that loads again after the other handle replaces, and one whose
//!   first write checks the store is empty and stores after an await
//!   fails the first-write race, each and no other case (invariant 10;
//!   review 2970, P2-5 and P2-6, from Gwydion's review fixtures for #73,
//!   `tests/review_key_store_gaps.rs` at `41cb2ac`).

use std::convert::Infallible;
use std::sync::{Arc, Mutex};

use janiform::{
    signing_key_store_contract, BoxFut, CompareAndSet, ContractRun, ContractStores, KeyRing,
    KeyStoreError, MemorySigningKeyStore, SigningKeyStore,
};

/// Two handles onto `store`, one object, for a store that cannot be
/// opened again. A memory store's `open` cannot fail.
fn both(store: Arc<dyn SigningKeyStore>) -> ContractStores<dyn SigningKeyStore> {
    ContractStores::new([store.clone(), store]).without_restart()
}

fn opened(
    store: Arc<dyn SigningKeyStore>,
) -> Result<ContractStores<dyn SigningKeyStore>, Infallible> {
    Ok(both(store))
}

/// The memory store passes, and says it ran no restart.
#[tokio::test]
async fn the_memory_store_passes_the_key_store_contract() {
    let got =
        signing_key_store_contract(|| async { opened(Arc::new(MemorySigningKeyStore::default())) })
            .await;
    assert_eq!(
        got,
        Ok(ContractRun {
            not_run: vec!["key_ring_restart"]
        })
    );
}

/// A handle onto a memory store's ring: a reopen makes new ones onto the
/// same ring, as a host's instances would after a restart.
struct Handle(Arc<MemorySigningKeyStore>);

impl SigningKeyStore for Handle {
    fn load(&self) -> BoxFut<'_, Result<KeyRing, KeyStoreError>> {
        self.0.load()
    }

    fn replace(
        &self,
        expected_generation: u64,
        ring: KeyRing,
    ) -> BoxFut<'_, Result<CompareAndSet, KeyStoreError>> {
        self.0.replace(expected_generation, ring)
    }
}

/// A new handle onto `data`, twice.
fn handles(data: &Arc<MemorySigningKeyStore>) -> [Arc<dyn SigningKeyStore>; 2] {
    let s: Arc<dyn SigningKeyStore> = Arc::new(Handle(data.clone()));
    [s.clone(), s]
}

/// Opens a memory store that can be reopened, on new handles: on the
/// same ring when `keeps`, on a fresh one otherwise.
async fn reopenable(keeps: bool) -> Result<ContractStores<dyn SigningKeyStore>, Infallible> {
    let data = Arc::new(MemorySigningKeyStore::default());
    let kept = data.clone();
    Ok(
        ContractStores::new(handles(&data)).with_reopen(move || async move {
            let data = if keeps {
                kept
            } else {
                Arc::new(MemorySigningKeyStore::default())
            };
            Ok::<_, Infallible>(handles(&data))
        }),
    )
}

/// A store whose `open` says nothing of a restart fails the restart case.
#[tokio::test]
async fn a_store_that_says_nothing_of_a_restart_fails_the_restart_case() {
    let failures = signing_key_store_contract(|| async {
        let s: Arc<dyn SigningKeyStore> = Arc::new(MemorySigningKeyStore::default());
        Ok::<_, Infallible>(ContractStores::new([s.clone(), s]))
    })
    .await
    .unwrap_err();
    let cases: Vec<_> = failures.iter().map(|f| f.case).collect();
    assert_eq!(cases, ["key_ring_restart"], "{failures:?}");
}

/// A store reopened on its ring passes the restart case; one whose reopen
/// loses the ring fails it, and nothing else.
#[tokio::test]
async fn the_restart_case_passes_a_kept_ring_and_fails_a_lost_one() {
    // Invariant 52, the harness's own check.
    let kept = signing_key_store_contract(|| reopenable(true)).await;
    assert_eq!(kept, Ok(ContractRun { not_run: vec![] }));
    let lost = signing_key_store_contract(|| reopenable(false))
        .await
        .unwrap_err();
    let cases: Vec<_> = lost.iter().map(|f| f.case).collect();
    assert_eq!(cases, ["key_ring_restart"], "{lost:?}");
}

/// A reopen that hands back the handles it was given restarts nothing,
/// and fails the restart case, and only it (review 2970, P2-4).
#[tokio::test]
async fn the_restart_case_fails_a_reopen_that_hands_back_the_same_handles() {
    let failures = signing_key_store_contract(|| async {
        let s: Arc<dyn SigningKeyStore> = Arc::new(MemorySigningKeyStore::default());
        let again = s.clone();
        Ok::<_, Infallible>(
            both(s).with_reopen(move || async move { Ok::<_, Infallible>([again.clone(), again]) }),
        )
    })
    .await
    .unwrap_err();
    let cases: Vec<_> = failures.iter().map(|f| f.case).collect();
    assert_eq!(cases, ["key_ring_restart"], "{failures:?}");
    assert!(
        failures[0].detail.contains("still held before reopen"),
        "{failures:?}"
    );
}

/// A key store whose `replace` stores whatever it is given, at any
/// generation, and answers `Replaced`.
#[derive(Default)]
struct IgnoresTheGeneration(Mutex<KeyRing>);

impl SigningKeyStore for IgnoresTheGeneration {
    fn load(&self) -> BoxFut<'_, Result<KeyRing, KeyStoreError>> {
        let ring = self.0.lock().unwrap().clone();
        Box::pin(async move { Ok(ring) })
    }

    fn replace(
        &self,
        _expected_generation: u64,
        ring: KeyRing,
    ) -> BoxFut<'_, Result<CompareAndSet, KeyStoreError>> {
        *self.0.lock().unwrap() = ring;
        Box::pin(async { Ok(CompareAndSet::Replaced) })
    }
}

/// A store that ignores the generation fails the conflict case and the
/// race: the harness can fail a host's key store.
#[tokio::test]
async fn the_contract_fails_a_store_that_ignores_the_generation() {
    // D5 and invariant 10, the harness's own check.
    let failures =
        signing_key_store_contract(|| async { opened(Arc::new(IgnoresTheGeneration::default())) })
            .await
            .unwrap_err();
    let cases: Vec<_> = failures.iter().map(|f| f.case).collect();
    assert_eq!(
        cases,
        [
            "key_ring_conflict_at_another_generation",
            "key_ring_first_write_race",
            "key_ring_replace_race",
            "key_ring_generation_is_the_ring_s"
        ],
        "{failures:?}"
    );
}

/// A key store that compares on the generation, and on a match keeps
/// the ring with the generation one past the one expected, not the
/// ring's own.
#[derive(Default)]
struct StoresExpectedPlusOne(Mutex<(u64, KeyRing)>);

impl SigningKeyStore for StoresExpectedPlusOne {
    fn load(&self) -> BoxFut<'_, Result<KeyRing, KeyStoreError>> {
        let (generation, ring) = self.0.lock().unwrap().clone();
        // As a SQL store reads its ring back: the stored generation, the
        // stored keys.
        let ring = serde_json::from_value(serde_json::json!({
            "generation": generation,
            "keys": serde_json::to_value(&ring).unwrap()["keys"],
        }))
        .unwrap();
        Box::pin(async move { Ok(ring) })
    }

    fn replace(
        &self,
        expected_generation: u64,
        ring: KeyRing,
    ) -> BoxFut<'_, Result<CompareAndSet, KeyStoreError>> {
        let out = {
            let mut held = self.0.lock().unwrap();
            if held.0 == expected_generation {
                *held = (expected_generation.wrapping_add(1), ring);
                CompareAndSet::Replaced
            } else {
                CompareAndSet::Conflict
            }
        };
        Box::pin(async move { Ok(out) })
    }
}

/// A store that keeps the generation one past the one expected, not the
/// ring's, fails the case that writes a ring at another generation, and
/// no other (review 3129, P2-9).
#[tokio::test]
async fn the_contract_fails_a_store_that_keeps_the_expected_generation_plus_one() {
    let failures =
        signing_key_store_contract(|| async { opened(Arc::new(StoresExpectedPlusOne::default())) })
            .await
            .expect_err("a store keeping the expected generation plus one passed");
    let cases: Vec<_> = failures.iter().map(|f| f.case).collect();
    assert_eq!(cases, ["key_ring_generation_is_the_ring_s"], "{failures:?}");
}

/// One instance's handle over a shared store: its first load is cached
/// and answered from then on; `replace` goes straight to the store.
struct FirstLoadCached(Arc<MemorySigningKeyStore>, Mutex<Option<KeyRing>>);

impl SigningKeyStore for FirstLoadCached {
    fn load(&self) -> BoxFut<'_, Result<KeyRing, KeyStoreError>> {
        Box::pin(async move {
            let cached = self.1.lock().unwrap().clone();
            if let Some(ring) = cached {
                return Ok(ring);
            }
            let ring = self.0.load().await?;
            *self.1.lock().unwrap() = Some(ring.clone());
            Ok(ring)
        })
    }

    fn replace(
        &self,
        expected_generation: u64,
        ring: KeyRing,
    ) -> BoxFut<'_, Result<CompareAndSet, KeyStoreError>> {
        self.0.replace(expected_generation, ring)
    }
}

/// A store whose handle never loads again fails the case that loads after
/// the other handle replaced the ring, and no other: after a compromise
/// rotation on another instance it would sign with the leaked key.
#[tokio::test]
async fn the_contract_fails_a_store_whose_handle_never_reloads() {
    let failures = signing_key_store_contract(|| async {
        let data = Arc::new(MemorySigningKeyStore::default());
        let handle = || -> Arc<dyn SigningKeyStore> {
            Arc::new(FirstLoadCached(data.clone(), Mutex::new(None)))
        };
        Ok::<_, Infallible>(ContractStores::new([handle(), handle()]).without_restart())
    })
    .await
    .expect_err("a handle that keeps the first ring it loaded passed");
    let cases: Vec<_> = failures.iter().map(|f| f.case).collect();
    assert_eq!(
        cases,
        ["key_ring_reloaded_after_another_handle_replaces"],
        "{failures:?}"
    );
}

/// Answers `Pending` once, waking at once.
async fn yield_once() {
    let mut yielded = false;
    std::future::poll_fn(move |cx| {
        if yielded {
            std::task::Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        }
    })
    .await;
}

/// A key store that compares and sets in one step at every generation but
/// 0: the first write of an empty store checks that it is empty, then
/// writes after an await, as `UPDATE ... WHERE generation = $1` with an
/// `INSERT` fallback for an absent row can.
#[derive(Default)]
struct SplitFirstWrite(Mutex<KeyRing>);

impl SigningKeyStore for SplitFirstWrite {
    fn load(&self) -> BoxFut<'_, Result<KeyRing, KeyStoreError>> {
        let ring = self.0.lock().unwrap().clone();
        Box::pin(async move { Ok(ring) })
    }

    fn replace(
        &self,
        expected_generation: u64,
        ring: KeyRing,
    ) -> BoxFut<'_, Result<CompareAndSet, KeyStoreError>> {
        if expected_generation != 0 {
            let out = {
                let mut held = self.0.lock().unwrap();
                if held.generation() == expected_generation {
                    *held = ring;
                    CompareAndSet::Replaced
                } else {
                    CompareAndSet::Conflict
                }
            };
            return Box::pin(async move { Ok(out) });
        }
        let empty = self.0.lock().unwrap().generation() == 0;
        Box::pin(async move {
            if !empty {
                return Ok(CompareAndSet::Conflict);
            }
            yield_once().await;
            *self.0.lock().unwrap() = ring;
            Ok(CompareAndSet::Replaced)
        })
    }
}

/// A store whose racing first writes all answer `Replaced` fails the
/// first-write race, and no other case (invariant 10: concurrent first
/// issuances make one key).
#[tokio::test]
async fn the_contract_fails_a_store_whose_first_write_is_not_atomic() {
    let failures =
        signing_key_store_contract(|| async { opened(Arc::new(SplitFirstWrite::default())) })
            .await
            .expect_err("a store whose racing first writes all answer Replaced passed");
    let cases: Vec<_> = failures.iter().map(|f| f.case).collect();
    assert_eq!(cases, ["key_ring_first_write_race"], "{failures:?}");
}

/// An `open` that fails fails every case by name with its error, the
/// restart case included (review 2969).
#[tokio::test]
async fn an_open_that_fails_fails_each_case_with_its_error() {
    let failures = signing_key_store_contract(|| async {
        Err::<ContractStores<dyn SigningKeyStore>, _>("down")
    })
    .await
    .unwrap_err();
    assert!(failures.len() > 1, "{failures:?}");
    assert!(
        failures.iter().all(|f| f.detail == "open failed: down"),
        "{failures:?}"
    );
    assert_eq!(failures.last().map(|f| f.case), Some("key_ring_restart"));
}

/// An `open` that fails once fails only the case it was opened for: the
/// cases after it open again and pass (review 2969).
#[tokio::test]
async fn an_open_that_fails_once_fails_only_that_case() {
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let failures = signing_key_store_contract(|| {
        let first = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
        async move {
            if first {
                return Err("down once");
            }
            Ok(both(Arc::new(MemorySigningKeyStore::default())))
        }
    })
    .await
    .unwrap_err();
    let cases: Vec<_> = failures.iter().map(|f| f.case).collect();
    assert_eq!(cases, ["key_ring_empty_at_first"], "{failures:?}");
    assert_eq!(failures[0].detail, "open failed: down once");
}
