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
//! both could, on the caller's own clock. A call from a clock behind by
//! up to 60 s is taken at the store's clock: a bucket holding charges
//! serves it, and one the clock ahead emptied makes it wait up to the
//! skew longer, which the wait it is told includes. A clock further
//! behind is disputed and moves nothing; the store gives way only after
//! 60 s of one instance's dispute, on that instance's clock, with no
//! trusted call, so clocks far behind, however many and by however much,
//! never move the buckets while correct clocks call, and a clock far
//! ahead holds the others off until 60 s into a dispute begun after its
//! last call. A dispute begins again when its instance's clock jumps more
//! than 120 s past its start. A clock that jumps forward by 60 s to 120 s
//! while disputed still ends its dispute at once, but the store gives way
//! to one instance at most once per 60 s on its clock, a cooldown that no
//! trusted call ends. Of concurrent charges, no more succeed than the
//! buckets hold.
//!
//! The cases that pin those contracts by example are cases of the host's
//! harness, `grant_store_contract` (`src/grants/contract/issuance.rs`),
//! so every backend runs them (ADR-0003, "Storage contracts run against
//! every backend"); `tests/grant_store_contract.rs` runs them against
//! `MemoryGrantStore`. This file keeps what a harness case cannot be: the
//! models, the races on OS threads, and the token endpoint across two
//! instances.
//!
//! Mutants this test and the harness are to fail under (ADR-0003), with
//! the invariant each breaks and, in brackets, its name in
//! `scripts/mutants-token.sh`. That script is the one list: it applies
//! each as a one-line edit, runs the test targets that are to kill it
//! (this one, and `grant_store_contract` for the harness's cases), and
//! reverts it. Run `sh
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
//! - D35, the store's clock ignored (`d35-store-clock`): `let t = held.clock.map_or(now, |clock| clock.max(now));` became `let t = now;` in `src/grants.rs`, so a clock behind is refused for the skew (also `a_use_outlives_a_skewed_clock_so_a_replay_is_refused_on_every_instance`);
//! - D35, no dispute (`d35-dispute-off`): `.filter(|behind| *behind > MAX_CLOCK_SKEW)` became `.filter(|_| false)` in `src/grants.rs`, so a clock far behind is served on its own clock and a clock far ahead freezes the others (also `tests/token_issuance.rs`);
//! - D35, never giving way (`d35-never-give-way`): `if lasted < MAX_CLOCK_SKEW {` became `if true {`, so a clock far ahead holds the others off until real time catches up;
//! - D35, a dispute outliving a trusted call (`d35-dispute-kept`): `held.disputes.clear();` removed in `src/grants.rs`, so a clock far behind gets its way while correct clocks charge;
//! - D35, disputes ended only by a charge (`d35-dispute-kept-refused`): that `clear()` moved into the charged arm, so a trusted refusal leaves a dispute running (harness case `issuance_trusted_refusal_ends_a_dispute`), and giving way leaves another instance's stale `since` to win at once (harness case `issuance_giving_way_ends_every_dispute`; review 2804, additions 1 and 2);
//! - D35, one dispute for every instance (`d35-dispute-shared`): the dispute keyed by `""` instead of the instance id, so two clocks behind by amounts within 120 s of each other make the store give way at once (harness case `issuance_two_clocks_behind_90_s_apart`; review 2803);
//! - D35, no window (`d35-window-off`): `.filter(|lasted| *lasted <= DISPUTE_WINDOW)` became `.filter(|_| true)`, so one clock flapping between two offsets behind ends its dispute at once (harness case `issuance_one_clock_flapping_far_behind`);
//! - D35, no cooldown (`d35-cooldown-off`): `.max(cooling.min(MAX_CLOCK_SKEW))` removed from `let wait = ..` in `src/grants.rs`, so one clock flapping between offsets 60 s to 120 s apart makes the store give way on every flap (harness case `issuance_one_clock_flapping_within_the_window`; review 2806);
//! - D35, one give-way record for every instance (`d35-cooldown-shared`): the give-way keyed by `""` instead of the instance id, so an instance further behind than the last one given way to is refused until its clock passes that give-way (harness case `issuance_give_way_starts_no_cooldown_for_another`; janiform#55);
//! - D35, the cooldown's edge (`d35-cooldown-late`, `d35-cooldown-early`): `at.checked_add(MAX_CLOCK_SKEW)` in the cooldown became `MAX_CLOCK_SKEW + Duration::from_nanos(1)`, or `- Duration::from_nanos(1)`, so the cooldown ends 1 ns after 60 s or 1 ns before (harness case `issuance_cooldown_ends_at_exactly_60_s`; janiform#55);
//! - D35, the cooldown's wait not capped (`d35-cooldown-uncapped`): `cooling.min(MAX_CLOCK_SKEW)` became `cooling`, so a clock stepped a day back after a give-way is told to retry in a day (harness case `issuance_cooldown_wait_is_at_most_60_s`; janiform#55);
//! - D35, the cooldown ended by a trusted call (`d35-cooldown-cleared`): `held.gave_way.clear();` added after `held.disputes.clear();`, the same (also `at_most_64_give_ways_are_kept_and_a_trusted_call_keeps_them`);
//! - D35, giving way without emptying (`d35-full-at-kept`): `Some(most) => full_at.min(most)` became `Some(_) => full_at` in `src/grants.rs`, so after giving way the far clock's buckets stay empty until real time catches up.
//!
//! The store's bound, that a use is forgotten once a call's clock reaches
//! its `exp` plus 60 s, is not visible through `use_assertion`, which may
//! keep a use longer. The unit test
//! `a_use_is_forgotten_at_exp_plus_60_s_and_kept_until_then` in
//! `src/grants.rs` reads the map, and kills `23-store-forget` (`.is_none_or(|end| end > now)` became `.is_none_or(|_| true)`, so nothing is forgotten) and `23-store-forget-at` (`>` became `>=`).
//! Likewise the cap of 64 disputes: the unit test
//! `at_most_64_disputes_are_kept_and_a_trusted_call_ends_them_all` reads
//! the map, and with
//! `at_most_64_give_ways_are_kept_and_a_trusted_call_keeps_them` kills
//! `d35-dispute-cap` (`self.0.len() >= MAX_DISPUTES` became `false`,
//! so neither disputes nor give-ways are capped).

mod common;
#[path = "common/give_way.rs"]
mod give_way;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use janiform::{
    AssertionUse, AuditMode, ClientId, GrantStore, InstanceId, IssuanceBucket, IssuanceCharge,
    IssuanceLimit, IssuanceShare, ManualClock, MemoryGrantStore, MemorySigningKeyStore,
};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, TestRunner};

use common::token::{
    assertion, claims, form, header, host_on, known, post_token, sign, t0, MCP, T0,
};

fn id(client: &str) -> ClientId {
    ClientId::new(client)
}

/// A pre-registered client's share of the issuance limit.
fn share(client: &str) -> IssuanceShare {
    IssuanceShare::Client(id(client))
}

/// The instance a charge comes from: one per host clock.
fn on(instance: &str) -> InstanceId {
    InstanceId::new(instance)
}

fn at(secs: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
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

/// `at(T0)` plus `ms` milliseconds.
fn ms(ms: u64) -> SystemTime {
    at(T0) + Duration::from_millis(ms)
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
                            .charge_issuance(
                                &share(&format!("c{client}")),
                                &limit,
                                &on("i"),
                                ms(now),
                            )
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
                    .charge_issuance(&share("a"), &limit, &on("i"), at(T0))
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
                    .charge_issuance(&share(&format!("c{}", i % 4)), &limit, &on("i"), at(T0))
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
            async move {
                store
                    .charge_issuance(&share(c), &limit, &on("i"), later)
                    .await
                    .unwrap()
            }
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

/// The memory store keeps at most 64 give-ways, the one made longest ago
/// dropped: the reference for the SQLite and Postgres stores'
/// own cases of `give_way`.
#[tokio::test]
async fn the_memory_store_keeps_exactly_64_give_ways() {
    let one = || -> [Arc<dyn GrantStore>; 2] {
        let store: Arc<dyn GrantStore> = Arc::new(MemoryGrantStore::default());
        [store.clone(), store]
    };
    give_way::exactly_64_are_kept_and_the_65th_drops_the_earliest(one()).await;
    give_way::the_callers_give_way_is_never_the_one_dropped(one()).await;
    give_way::the_one_dropped_is_the_first_made_not_the_furthest_behind(one()).await;
}
