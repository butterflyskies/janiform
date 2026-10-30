//! The grant store contract for client assertions (ADR-0012, D21; design
//! invariant 23): `GrantStore::use_assertion` is a compare-and-set. Of any
//! number of uses of one client's `jti`, concurrent or not, from one
//! instance or several sharing the store, exactly one is `Fresh` while its
//! `exp` is ahead; the rest are `Replayed`. Once the host clock reaches
//! that `exp`, no live use is held and the `jti` is `Fresh` again. The
//! same `jti` of two clients is two entries.
//!
//! The contract runs against `MemoryGrantStore`, the one backend janiform
//! ships (ADR-0003, "Storage contracts run against every backend"); a host
//! runs `contract` against its own.
//!
//! Mutants this test is to fail under (ADR-0003), each applied as a
//! one-line edit, the tests run, and reverted, by
//! `scripts/mutants-token.sh`, which runs them all: `sh
//! scripts/mutants-token.sh` from the repository root (`DRY=1` shows
//! each edit without running cargo). Every line was KILLED in
//! job 20261030T061829Z-taliesin-janiform-42-r3-mutants-8341490a
//! at `286ca57` (26 mutants: 25 killed, 1 survived), except where a
//! line says otherwise; each names where it was last killed before that
//! (`7928bdf`, `0c7d1dd`, or new in that run):
//! - 23, store: `MemoryGrantStore` keyed by `(String::new(), jti)` in `src/grants.rs`, so one client's `jti` replays another's: KILLED (`7928bdf`);
//! - 23, replay at the endpoint: `Ok(AssertionUse::Replayed) => Err(bad(..))` became `Ok((id, client))` in `src/token.rs` (with `tests/token_model.rs`): KILLED (`7928bdf`);
//! - 23, store expiry: `held.retain(|_, until| *until > now);` became `held.retain(|_, _| true);` in `src/grants.rs`, so a use is held past its `exp`: KILLED (new).

mod common;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use janiform::{
    AssertionUse, AuditMode, ClientId, GrantStore, ManualClock, MemoryGrantStore,
    MemorySigningKeyStore,
};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, TestRunner};

use common::token::{assertion, form, host_on, known, post_token, t0, MCP, T0};

fn id(client: &str) -> ClientId {
    ClientId::new(client)
}

fn at(secs: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
}

/// The contract, against `store`.
async fn contract(store: &dyn GrantStore) {
    let now = T0;
    let exp = now + 60;
    // One use is fresh; every later one before `exp` is a replay.
    assert_eq!(
        store
            .use_assertion(&id("a"), "j1", at(exp), at(now))
            .await
            .unwrap(),
        AssertionUse::Fresh
    );
    for later in [now, now + 1, exp - 1] {
        assert_eq!(
            store
                .use_assertion(&id("a"), "j1", at(exp), at(later))
                .await
                .unwrap(),
            AssertionUse::Replayed,
            "{later}"
        );
    }
    // A replay with a later `exp` changes nothing: the first use holds.
    assert_eq!(
        store
            .use_assertion(&id("a"), "j1", at(exp + 600), at(now + 2))
            .await
            .unwrap(),
        AssertionUse::Replayed
    );
    assert_eq!(
        store
            .use_assertion(&id("a"), "j1", at(exp), at(exp - 1))
            .await
            .unwrap(),
        AssertionUse::Replayed
    );
    // The same `jti` of another client is its own entry.
    assert_eq!(
        store
            .use_assertion(&id("b"), "j1", at(exp), at(now))
            .await
            .unwrap(),
        AssertionUse::Fresh
    );
    // Another `jti` of the same client is its own entry.
    assert_eq!(
        store
            .use_assertion(&id("a"), "j2", at(exp), at(now))
            .await
            .unwrap(),
        AssertionUse::Fresh
    );
    // Client and `jti` are not joined into one string that two pairs share.
    assert_eq!(
        store
            .use_assertion(&id("a:"), "x", at(exp), at(now))
            .await
            .unwrap(),
        AssertionUse::Fresh
    );
    assert_eq!(
        store
            .use_assertion(&id("a"), ":x", at(exp), at(now))
            .await
            .unwrap(),
        AssertionUse::Fresh
    );
    // Once the host clock reaches a use's `exp`, no live use is held: the
    // `jti` is fresh again, at `exp` itself and after it, and that use is
    // recorded in turn.
    assert_eq!(
        store
            .use_assertion(&id("a"), "j1", at(exp + 60), at(exp))
            .await
            .unwrap(),
        AssertionUse::Fresh,
        "at exp"
    );
    assert_eq!(
        store
            .use_assertion(&id("a"), "j1", at(exp + 60), at(exp + 1))
            .await
            .unwrap(),
        AssertionUse::Replayed,
        "the use at exp is held"
    );
    assert_eq!(
        store
            .use_assertion(&id("b"), "j1", at(exp + 61), at(exp + 1))
            .await
            .unwrap(),
        AssertionUse::Fresh,
        "after exp"
    );
}

#[tokio::test]
async fn the_memory_store_meets_the_assertion_contract() {
    contract(&MemoryGrantStore::default()).await;
}

/// A random history of uses against the model: a map from (client, jti)
/// to the `exp` of its accepted use, alive while `exp` is after now. The
/// store may forget a use once its `exp` has passed; the model says only
/// what must hold while it is alive.
#[test]
fn uses_match_the_model() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let step = (0usize..3, 0usize..4, 1u64..120, 0u64..90);
    let mut runner = TestRunner::new(ProptestConfig {
        cases: 128,
        ..ProptestConfig::default()
    });
    runner
        .run(&prop::collection::vec(step, 1..40), |steps| {
            rt.block_on(async {
                let store = MemoryGrantStore::default();
                let mut alive: HashMap<(usize, usize), u64> = HashMap::new();
                let mut now = T0;
                for (client, jti, life, wait) in steps {
                    now += wait;
                    let exp = now + life;
                    let got = store
                        .use_assertion(
                            &id(&format!("c{client}")),
                            &format!("j{jti}"),
                            at(exp),
                            at(now),
                        )
                        .await
                        .unwrap();
                    let held = alive.get(&(client, jti)).is_some_and(|e| *e > now);
                    let want = if held {
                        AssertionUse::Replayed
                    } else {
                        alive.insert((client, jti), exp);
                        AssertionUse::Fresh
                    };
                    prop_assert_eq!(got, want, "c{} j{} at {}", client, jti, now - T0);
                }
                Ok(())
            })
        })
        .unwrap();
}

/// Runs `f` on `n` OS threads at once, each on its own runtime, released
/// together by a barrier, and returns their answers.
fn at_once<T, F, Fut>(n: usize, f: F) -> Vec<T>
where
    T: Send + 'static,
    F: Fn(usize) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = T>,
{
    let barrier = Arc::new(std::sync::Barrier::new(n));
    let f = Arc::new(f);
    let threads: Vec<_> = (0..n)
        .map(|i| {
            let barrier = barrier.clone();
            let f = f.clone();
            std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let fut = f(i);
                barrier.wait();
                rt.block_on(fut)
            })
        })
        .collect();
    threads.into_iter().map(|t| t.join().unwrap()).collect()
}

/// Many uses of one `jti` from parallel threads: exactly one is fresh.
#[test]
fn of_concurrent_uses_of_one_jti_exactly_one_is_fresh() {
    for round in 0..20 {
        let store = Arc::new(MemoryGrantStore::default());
        let jti = format!("j{round}");
        let got = at_once(16, move |_| {
            let store = store.clone();
            let jti = jti.clone();
            async move {
                store
                    .use_assertion(&id("a"), &jti, at(T0 + 60), at(T0))
                    .await
                    .unwrap()
            }
        });
        let fresh = got.iter().filter(|u| **u == AssertionUse::Fresh).count();
        assert_eq!(fresh, 1, "round {round}");
    }
}

/// Two instances sharing one grant store and one key store: one assertion
/// sent to both, from parallel threads, yields exactly one token.
#[test]
fn one_assertion_yields_one_token_across_two_instances() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let k = known();
    let clock = Arc::new(ManualClock::new(t0()));
    let keys = Arc::new(MemorySigningKeyStore::default());
    let grants: Arc<dyn GrantStore> = Arc::new(MemoryGrantStore::default());
    let a = rt.block_on(host_on(
        &k,
        AuditMode::DiagnosticOnly,
        clock.clone(),
        keys.clone(),
        grants.clone(),
    ));
    let b = rt.block_on(host_on(&k, AuditMode::DiagnosticOnly, clock, keys, grants));
    for round in 0..10 {
        let f = form(&assertion(&k[0], &format!("shared-{round}"), T0), MCP, None);
        let routers = [a.router.clone(), b.router.clone()];
        let got = at_once(8, move |i| {
            let router = routers[i % 2].clone();
            let f = f.clone();
            async move { post_token(&router, &f, &[]).await.status }
        });
        let ok = got.iter().filter(|s| **s == http::StatusCode::OK).count();
        assert_eq!(ok, 1, "round {round}: {got:?}");
        assert!(
            got.iter()
                .all(|s| *s == http::StatusCode::OK || *s == http::StatusCode::UNAUTHORIZED),
            "round {round}: {got:?}"
        );
    }
}
