//! The grant store contract for client assertions (ADR-0012, D21; design
//! invariant 23): `GrantStore::use_assertion` is a compare-and-set. Of any
//! number of uses of one client's `jti`, concurrent or not, from one
//! instance or several sharing the store, exactly one is `Fresh` while its
//! `exp` is ahead; the rest are `Replayed`. Once the host clock reaches
//! that `exp`, no live use is held and the `jti` is `Fresh` again. The
//! same `jti` of two clients is two entries. Instances call with their own
//! clocks, up to 60 s apart, so a call from a clock past `exp` but short of
//! `exp` plus 60 s never makes the store forget a use that a clock still
//! before `exp` would find live.
//!
//! The issuance limit (D12a, D35): `GrantStore::charge_issuance` takes one
//! charge from the deployment's bucket and the client's, both or neither,
//! in one step. A bucket of capacity C and interval T holds at most C
//! charges and regains one per T on the callers' clocks; a charge that
//! either bucket cannot cover changes nothing and names the wait until
//! both could, on the caller's own clock. A call from a clock behind is
//! taken at the store's clock, the latest charge's: a bucket holding
//! charges serves it, and one the clock ahead emptied makes it wait up to
//! the skew longer, which the wait it is told includes; a store clock more than 60 s ahead of the caller is not trusted,
//! and a far-ahead charge empties at most the buckets it touched, which
//! refill on the correct clocks. Of concurrent charges, no more succeed than the buckets hold.
//!
//! The contract runs against `MemoryGrantStore`, the one backend janiform
//! ships (ADR-0003, "Storage contracts run against every backend"); a host
//! runs `contract` against its own.
//!
//! Mutants this test is to fail under (ADR-0003), with the invariant each
//! breaks and, in brackets, its name in `scripts/mutants-token.sh`. That
//! script is the one list: it applies each as a one-line edit, runs the
//! test targets that are to kill it, and reverts it. Run `sh
//! scripts/mutants-token.sh` from the repository root (`DRY=1` shows each
//! edit without running cargo):
//! - 23, store (`23-store`): `MemoryGrantStore` keyed by `(String::new(), jti)` in `src/grants.rs`, so one client's `jti` replays another's;
//! - 23, replay at the endpoint (`23-replay`): `Ok(AssertionUse::Replayed) => Err(bad(..))` became `Ok((id, client))` in `src/token.rs` (with `tests/token_model.rs`);
//! - 23, store expiry (`23-store-expiry`): the guard `Occupied(slot) if *slot.get() > now` became `Occupied(slot) if true` in `src/grants.rs`, so a use kept past its `exp` is still a replay;
//! - 23, store skew (`23-store-skew`): `.checked_add(ASSERTION_KEPT_AFTER_EXP)` became `.checked_add(Duration::ZERO)` in `src/grants.rs`, so a use is forgotten at `exp` by the earliest clock to reach it;
//! - D35, the share ignored (`d35-no-share`): the client's bucket fitted against `&limit.deployment` in `src/grants.rs` (with `tests/token_issuance.rs`);
//! - D35, a refusal takes from the deployment (`d35-refusal-takes`): the `Exhausted` arm writes the deployment's `full_at` when the deployment fit (with `tests/token_issuance.rs`);
//! - D35, the last charge refused (`d35-fit-boundary`): `ahead <= window` became `<` in `src/grants.rs`;
//! - D35, the wait counted from the store's clock (`d35-retry-store-clock`): `.saturating_add(t.duration_since(now).unwrap_or_default())` removed in `src/grants.rs`, so a caller behind is told to retry too soon;
//! - D35, the store's clock ignored (`d35-store-clock`): `Some(clock) => clock.max(now)` became `Some(_) => now` in `src/grants.rs`, so a clock behind is refused for the skew (also `a_use_outlives_a_skewed_clock_so_a_replay_is_refused_on_every_instance`);
//! - D35, the store's clock uncapped (`d35-clock-uncapped`): `.is_some_and(|most| clock > most)` became `.is_some_and(|_| false)` in `src/grants.rs`, so one charge from a clock far ahead holds every refill back (also `tests/token_issuance.rs`);
//! - D35, a far-ahead `full_at` kept (`d35-full-at-kept`): `Some(most) => full_at.min(most)` became `Some(_) => full_at` in `src/grants.rs`, so a bucket a far-ahead charge touched stays empty until real time catches up.
//!
//! The store's bound, that a use is forgotten once a call's clock reaches
//! its `exp` plus 60 s, is not visible through `use_assertion`, which may
//! keep a use longer. The unit test
//! `a_use_is_forgotten_at_exp_plus_60_s_and_kept_until_then` in
//! `src/grants.rs` reads the map, and kills `23-store-forget` (`.is_none_or(|end| end > now)` became `.is_none_or(|_| true)`, so nothing is forgotten) and `23-store-forget-at` (`>` became `>=`).

mod common;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use janiform::{
    AssertionUse, AuditMode, ClientId, GrantStore, IssuanceBucket, IssuanceCharge, IssuanceLimit,
    ManualClock, MemoryGrantStore, MemorySigningKeyStore,
};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, TestRunner};

use common::token::{
    assertion, claims, form, header, host_on, known, post_token, sign, t0, MCP, T0,
};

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
    // Instances sharing the store call with their own clocks, up to 60 s
    // apart. A call from a clock past a use's `exp` but short of `exp` plus
    // 60 s, here for another `jti`, must not forget that use: a call from a
    // clock still before `exp` finds it a replay.
    assert_eq!(
        store
            .use_assertion(&id("a"), "s1", at(exp), at(now))
            .await
            .unwrap(),
        AssertionUse::Fresh
    );
    let ahead = at(exp + 60) - Duration::from_nanos(1);
    assert_eq!(
        store
            .use_assertion(&id("a"), "s2", ahead + Duration::from_secs(60), ahead)
            .await
            .unwrap(),
        AssertionUse::Fresh,
        "a call from a clock just short of exp + 60 s"
    );
    assert_eq!(
        store
            .use_assertion(&id("a"), "s1", at(exp), at(exp - 1))
            .await
            .unwrap(),
        AssertionUse::Replayed,
        "the use outlives a clock ahead by less than 60 s"
    );
}

#[tokio::test]
async fn the_memory_store_meets_the_assertion_contract() {
    contract(&MemoryGrantStore::default()).await;
}

/// A random history of uses against the model: a map from (client, jti)
/// to the `exp` of its accepted use, alive while `exp` is after now. The
/// store keeps a use past its `exp` (until `exp` plus 60 s) but treats it
/// as dead once `exp` is at or before now, so a later use of the same
/// `jti` is `Fresh` and replaces it; the model says only what must hold
/// while a use is alive.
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

/// Two instances sharing one store, each on its own clock, A's 40 s ahead
/// of B's (within the 60 s the multi-instance runbook allows). A request
/// at A, whose clock is past an assertion's `exp`, must not let the store
/// forget that assertion's use while B's clock is still before `exp`: B
/// would then accept the same assertion a second time.
#[tokio::test]
async fn a_use_outlives_a_skewed_clock_so_a_replay_is_refused_on_every_instance() {
    let k = known();
    let keys = Arc::new(MemorySigningKeyStore::default());
    let grants: Arc<dyn GrantStore> = Arc::new(MemoryGrantStore::default());
    let clock_b = Arc::new(ManualClock::new(t0()));
    let clock_a = Arc::new(ManualClock::new(t0() + Duration::from_secs(40)));
    let a = host_on(
        &k,
        AuditMode::DiagnosticOnly,
        clock_a,
        keys.clone(),
        grants.clone(),
    )
    .await;
    let b = host_on(&k, AuditMode::DiagnosticOnly, clock_b.clone(), keys, grants).await;

    let mut cl = claims(k[0].id, "skewed", T0);
    cl["exp"] = serde_json::json!(T0 + 30);
    let x = form(&sign(&header(&k[0].key), &cl, &k[0].key), MCP, None);
    let first = post_token(&b.router, &x, &[]).await;
    assert_eq!(first.status, http::StatusCode::OK, "{}", first.text());

    // Any valid request at A, at T0 + 40 on its clock, after X's `exp`.
    let other = form(&assertion(&k[0], "other", T0 + 40), MCP, None);
    let at_a = post_token(&a.router, &other, &[]).await;
    assert_eq!(at_a.status, http::StatusCode::OK, "{}", at_a.text());

    // X again at B, one second on, still before its `exp` there.
    clock_b.set(t0() + Duration::from_secs(1));
    let again = post_token(&b.router, &x, &[]).await;
    assert_eq!(
        again.status,
        http::StatusCode::UNAUTHORIZED,
        "a replay of X at B: {}",
        again.text()
    );
    assert_eq!(again.error().as_deref(), Some("invalid_client"));
}

// ----- The issuance limit (D12a, D35): `charge_issuance` -----

fn bucket(capacity: u32, interval_ms: u64) -> IssuanceBucket {
    IssuanceBucket {
        capacity,
        interval: Duration::from_millis(interval_ms),
    }
}

fn charged() -> IssuanceCharge {
    IssuanceCharge::Charged
}

fn exhausted(retry_after_ms: u64) -> IssuanceCharge {
    IssuanceCharge::Exhausted {
        retry_after: Duration::from_millis(retry_after_ms),
    }
}

/// `at(T0)` plus `ms` milliseconds.
fn ms(ms: u64) -> SystemTime {
    at(T0) + Duration::from_millis(ms)
}

/// The issuance contract, against `store`. Every expected answer is worked
/// out by hand in the comments, from the bucket's level: a bucket of
/// capacity C and interval T holds C charges when full and regains one per
/// T.
async fn issuance_contract(store: &dyn GrantStore) {
    // The deployment holds 4 and regains one a second; each client holds
    // 2 and regains one every 2 s.
    let limit = IssuanceLimit {
        deployment: bucket(4, 1000),
        client: bucket(2, 2000),
    };
    let charge = |client: &'static str, t: u64| async move {
        store
            .charge_issuance(&id(client), &limit, ms(t))
            .await
            .unwrap()
    };
    // `a` spends its share of 2; its third charge waits 2 s for its share
    // to regain one, though the deployment still holds 2.
    assert_eq!(charge("a", 0).await, charged());
    assert_eq!(charge("a", 0).await, charged());
    assert_eq!(charge("a", 0).await, exhausted(2000), "a's share is spent");
    // `b` is not held back by `a`: the deployment still holds 2.
    assert_eq!(charge("b", 0).await, charged());
    assert_eq!(charge("b", 0).await, charged());
    // The deployment is spent (4 of 4), though `c`'s share is full: `c`
    // waits 1 s for the deployment.
    assert_eq!(
        charge("c", 0).await,
        exhausted(1000),
        "the deployment is spent"
    );
    // Those refusals took nothing. At 1 s the deployment has regained one,
    // which `c` takes; had a refusal taken one, it would be short.
    assert_eq!(charge("c", 999).await, exhausted(1), "one ms short");
    assert_eq!(charge("c", 1000).await, charged(), "refilled after 1 s");
    // Deployment empty again at 1 s; `a`'s share regains one at 2 s, and
    // the deployment one at 2 s too.
    assert_eq!(charge("a", 1999).await, exhausted(1));
    assert_eq!(charge("a", 2000).await, charged());
    // A bucket never holds more than its capacity: after a long idle, `b`
    // has 2 again and no more, though the deployment has 4.
    assert_eq!(charge("b", 60_000).await, charged());
    assert_eq!(charge("b", 60_000).await, charged());
    assert_eq!(charge("b", 60_000).await, exhausted(2000), "capped at 2");
    // A refusal by both buckets names the longer wait. The deployment holds
    // 2 more; `d` spends them, then `e`, full, waits on the deployment, 1
    // s, and `b` on both, the longer of 1 s and 2 s.
    assert_eq!(charge("d", 60_000).await, charged());
    assert_eq!(charge("d", 60_000).await, charged());
    assert_eq!(charge("e", 60_000).await, exhausted(1000));
    assert_eq!(
        charge("b", 60_000).await,
        exhausted(2000),
        "the longer wait"
    );
    // A clock behind (another instance, up to 60 s back) is taken at the
    // store's clock, the latest charge's, 60 s, and refills nothing more:
    // the deployment regains one at 61 s, which is 31 s on the caller's
    // own clock, the wait it is told.
    assert_eq!(
        charge("f", 30_000).await,
        exhausted(31_000),
        "a clock behind waits on the clock ahead's time"
    );
    // A clock ahead refills what its own clock says, and a clock behind it
    // then sees the buckets as that charge left them, at 61 s: one more at
    // 62 s, 1.5 s on its own clock.
    assert_eq!(charge("f", 61_000).await, charged(), "a clock ahead");
    assert_eq!(charge("g", 60_500).await, exhausted(1500));

    // Client ids are distinct keys. The deployment here holds 100 s of
    // charges, so only the clients' shares refuse below.
    let one = IssuanceLimit {
        deployment: bucket(100_000, 1),
        client: bucket(1, 10_000),
    };
    let at_z = ms(1_000_000);
    for client in ["x:", "x", ":y", "x:y"] {
        assert_eq!(
            store
                .charge_issuance(&id(client), &one, at_z)
                .await
                .unwrap(),
            charged(),
            "{client}"
        );
    }

    // A clock 40 s behind is not refused for the skew. The deployment
    // holds 2 and regains one a second; a charge from a clock 100 s on
    // leaves it holding 1 at 100 s. A charge from a clock 40 s behind that
    // one is taken at 100 s and fits; taken at its own clock, it would
    // find the deployment full 41 s ahead and be refused.
    let tight = IssuanceLimit {
        deployment: bucket(2, 1000),
        client: bucket(1, 10_000),
    };
    let u = 3_000_000;
    assert_eq!(
        store
            .charge_issuance(&id("p"), &tight, ms(u + 100_000))
            .await
            .unwrap(),
        charged()
    );
    assert_eq!(
        store
            .charge_issuance(&id("q"), &tight, ms(u + 60_000))
            .await
            .unwrap(),
        charged(),
        "a clock 40 s behind"
    );
    // And it sees what it left, at 100 s: `q`'s share waits 10 s from
    // there, the deployment 1 s; on `q`'s own clock, 40 s behind, 50 s.
    assert_eq!(
        store
            .charge_issuance(&id("q"), &tight, ms(u + 60_000))
            .await
            .unwrap(),
        exhausted(50_000)
    );
}

/// The issuance contract for a clock far ahead (an NTP step, a resumed
/// virtual machine), against a fresh `store`. Its charges empty at most
/// the buckets they touch; the correct clocks' charges are then served as
/// those buckets refill on the correct clocks, with no restart. Trusting
/// the far clock instead would hold every charge at its time, an hour on,
/// and nothing would refill until real time caught up.
async fn far_ahead_contract(store: &dyn GrantStore) {
    let limit = IssuanceLimit {
        deployment: bucket(4, 1000),
        client: bucket(2, 2000),
    };
    let charge = |client: &'static str, t: u64| async move {
        store
            .charge_issuance(&id(client), &limit, ms(t))
            .await
            .unwrap()
    };
    // An instance an hour ahead spends the deployment's 4, through two
    // clients' shares of 2.
    let hour = 3_600_000;
    for client in ["z1", "z1", "z2", "z2"] {
        assert_eq!(
            charge(client, hour).await,
            charged(),
            "{client}, an hour on"
        );
    }
    // A correct clock at 0 finds the deployment empty: waits 1 s.
    assert_eq!(
        charge("a", 0).await,
        exhausted(1000),
        "the deployment, emptied"
    );
    // 1 s later, the deployment has regained one, on the correct clock.
    assert_eq!(charge("a", 1000).await, charged(), "refilled 1 s on");
    // It goes on refilling at its rate: one more a second.
    assert_eq!(charge("b", 1000).await, exhausted(1000));
    assert_eq!(charge("b", 2000).await, charged());
    // A client the far clock spent waits for its own share to refill on
    // the correct clock, 2 s a charge, not for the hour: at 2 s its share
    // is empty (2 s), at 4 s it has one again.
    assert_eq!(
        charge("z1", 2000).await,
        exhausted(2000),
        "z1's share, emptied"
    );
    assert_eq!(charge("z1", 4000).await, charged(), "z1 refilled");
    // A clock 60 s ahead of the last charge is still trusted, as any skew
    // the runbook allows: a call from 60 s behind it is taken at its time.
    assert_eq!(charge("c", 64_000).await, charged());
    assert_eq!(
        charge("d", 4_000).await,
        charged(),
        "60 s behind is trusted"
    );
}

#[tokio::test]
async fn the_memory_store_meets_the_issuance_contract() {
    issuance_contract(&MemoryGrantStore::default()).await;
    far_ahead_contract(&MemoryGrantStore::default()).await;
}

/// A random history of charges, with time only moving forward, against a
/// model written as a plain token bucket: each bucket's level, in
/// nanoseconds of refill (one charge is `interval` of them), grows by the
/// time passed up to `capacity × interval`, and a charge that both levels
/// cover takes `interval` from each. The store's contract is written with
/// `full_at` instead; the two agree, and the model does not use it.
#[test]
fn charges_match_the_token_bucket_model() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let limits = (1u32..6, 1u64..2000, 1u32..4, 1u64..5000);
    let step = (0usize..3, 0u64..3000);
    let mut runner = TestRunner::new(ProptestConfig {
        cases: 256,
        ..ProptestConfig::default()
    });
    runner
        .run(
            &(limits, prop::collection::vec(step, 1..60)),
            |((dc, dt, cc, ct), steps)| {
                rt.block_on(async {
                    let limit = IssuanceLimit {
                        deployment: bucket(dc, dt),
                        client: bucket(cc, ct),
                    };
                    let nanos = |ms: u64| u128::from(ms) * 1_000_000;
                    let (d_t, c_t) = (nanos(dt), nanos(ct));
                    let (d_full, c_full) = (u128::from(dc) * d_t, u128::from(cc) * c_t);
                    let store = MemoryGrantStore::default();
                    let mut deployment = d_full;
                    let mut clients = [c_full; 3];
                    let mut now = 0u64;
                    for (client, wait) in steps {
                        now += wait;
                        let passed = nanos(wait);
                        deployment = (deployment + passed).min(d_full);
                        for level in &mut clients {
                            *level = (*level + passed).min(c_full);
                        }
                        let got = store
                            .charge_issuance(&id(&format!("c{client}")), &limit, ms(now))
                            .await
                            .unwrap();
                        let want = if deployment >= d_t && clients[client] >= c_t {
                            deployment -= d_t;
                            clients[client] -= c_t;
                            IssuanceCharge::Charged
                        } else {
                            let short = |level: u128, need: u128| need.saturating_sub(level);
                            let wait = short(deployment, d_t).max(short(clients[client], c_t));
                            IssuanceCharge::Exhausted {
                                retry_after: Duration::from_nanos(u64::try_from(wait).unwrap()),
                            }
                        };
                        prop_assert_eq!(got, want, "c{} at {} ms", client, now);
                    }
                    Ok(())
                })
            },
        )
        .unwrap();
}

/// Many charges of one client at one instant from parallel threads: exactly
/// as many are charged as its share holds.
#[test]
fn of_concurrent_charges_of_one_client_exactly_its_share_is_charged() {
    let limit = IssuanceLimit {
        deployment: bucket(1000, 1000),
        client: bucket(5, 1000),
    };
    for round in 0..20 {
        let store = Arc::new(MemoryGrantStore::default());
        let got = at_once(16, move |_| {
            let store = store.clone();
            async move {
                store
                    .charge_issuance(&id("a"), &limit, at(T0))
                    .await
                    .unwrap()
            }
        });
        let n = got
            .iter()
            .filter(|c| **c == IssuanceCharge::Charged)
            .count();
        assert_eq!(n, 5, "round {round}");
    }
}

/// Many charges of several clients at one instant from parallel threads:
/// exactly as many are charged as the deployment holds, and none of the
/// refused ones took from it.
#[test]
fn of_concurrent_charges_of_several_clients_exactly_the_deployment_is_charged() {
    let limit = IssuanceLimit {
        deployment: bucket(6, 1000),
        client: bucket(4, 1000),
    };
    for round in 0..20 {
        let store = Arc::new(MemoryGrantStore::default());
        let shared = store.clone();
        let got = at_once(16, move |i| {
            let store = shared.clone();
            async move {
                store
                    .charge_issuance(&id(&format!("c{}", i % 4)), &limit, at(T0))
                    .await
                    .unwrap()
            }
        });
        let n = got
            .iter()
            .filter(|c| **c == IssuanceCharge::Charged)
            .count();
        assert_eq!(n, 6, "round {round}");
        // One second on, the deployment has regained exactly one.
        let later = at(T0) + Duration::from_secs(1);
        let next = |c: &'static str| {
            let store = store.clone();
            async move { store.charge_issuance(&id(c), &limit, later).await.unwrap() }
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        // A client with a whole share: c0..c3 each spent at most 4 of 6.
        let fresh = rt.block_on(next("fresh"));
        assert_eq!(fresh, IssuanceCharge::Charged, "round {round}");
        let again = rt.block_on(next("fresh2"));
        assert!(
            matches!(again, IssuanceCharge::Exhausted { .. }),
            "round {round}: {again:?}"
        );
    }
}
