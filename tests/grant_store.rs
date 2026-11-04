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
//! - D35, the store's clock ignored (`d35-store-clock`): `let t = held.clock.map_or(now, |clock| clock.max(now));` became `let t = now;` in `src/grants.rs`, so a clock behind is refused for the skew (also `a_use_outlives_a_skewed_clock_so_a_replay_is_refused_on_every_instance`);
//! - D35, no dispute (`d35-dispute-off`): `.filter(|behind| *behind > MAX_CLOCK_SKEW)` became `.filter(|_| false)` in `src/grants.rs`, so a clock far behind is served on its own clock and a clock far ahead freezes the others (also `tests/token_issuance.rs`);
//! - D35, never giving way (`d35-never-give-way`): `if lasted < MAX_CLOCK_SKEW {` became `if true {`, so a clock far ahead holds the others off until real time catches up;
//! - D35, a dispute outliving a trusted call (`d35-dispute-kept`): `held.disputes.clear();` removed in `src/grants.rs`, so a clock far behind gets its way while correct clocks charge;
//! - D35, disputes ended only by a charge (`d35-dispute-kept-refused`): that `clear()` moved into the charged arm, so a trusted refusal leaves a dispute running (`a_trusted_refusal_ends_a_dispute`), and giving way leaves another instance's stale `since` to win at once (`giving_way_ends_every_dispute`; review 2804, additions 1 and 2);
//! - D35, one dispute for every instance (`d35-dispute-shared`): the dispute keyed by `""` instead of the instance id, so two clocks behind by amounts within 120 s of each other make the store give way at once (`two_clocks_behind_90_s_apart_move_nothing`; review 2803);
//! - D35, no window (`d35-window-off`): `.filter(|lasted| *lasted <= DISPUTE_WINDOW)` became `.filter(|_| true)`, so one clock flapping between two offsets behind ends its dispute at once (`one_clock_flapping_between_two_far_behind_offsets_moves_nothing`);
//! - D35, no cooldown (`d35-cooldown-off`): `.max(cooling.min(MAX_CLOCK_SKEW))` removed from `let wait = ..` in `src/grants.rs`, so one clock flapping between offsets 60 s to 120 s apart makes the store give way on every flap (`one_clock_flapping_within_the_window_gives_way_at_most_once_a_minute`; review 2806);
//! - D35, one give-way record for every instance (`d35-cooldown-shared`): the give-way keyed by `""` instead of the instance id, so an instance further behind than the last one given way to is refused until its clock passes that give-way (`a_give_way_to_one_instance_starts_no_cooldown_for_another`; janiform#55);
//! - D35, the cooldown's edge (`d35-cooldown-late`, `d35-cooldown-early`): `at.checked_add(MAX_CLOCK_SKEW)` in the cooldown became `MAX_CLOCK_SKEW + Duration::from_nanos(1)`, or `- Duration::from_nanos(1)`, so the cooldown ends 1 ns after 60 s or 1 ns before (`a_cooldown_ends_at_exactly_60_s_on_the_instance_clock`; janiform#55);
//! - D35, the cooldown's wait not capped (`d35-cooldown-uncapped`): `cooling.min(MAX_CLOCK_SKEW)` became `cooling`, so a clock stepped a day back after a give-way is told to retry in a day (`a_cooldown_counts_at_most_60_s_in_the_wait`; janiform#55);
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
//! `d35-dispute-cap` (`&& map.len() >= MAX_DISPUTES` became `&& false`,
//! so neither disputes nor give-ways are capped).

mod common;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use janiform::{
    AssertionUse, AuditMode, ClientId, GrantStore, InstanceId, IssuanceBucket, IssuanceCharge,
    IssuanceLimit, IssuanceShare, IssuerId, ManualClock, MemoryGrantStore, MemorySigningKeyStore,
    SubjectId,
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
            .charge_issuance(&share(client), &limit, &on("i"), ms(t))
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
                .charge_issuance(&share(client), &one, &on("i"), at_z)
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
            .charge_issuance(&share("p"), &tight, &on("i"), ms(u + 100_000))
            .await
            .unwrap(),
        charged()
    );
    assert_eq!(
        store
            .charge_issuance(&share("q"), &tight, &on("i"), ms(u + 60_000))
            .await
            .unwrap(),
        charged(),
        "a clock 40 s behind"
    );
    // And it sees what it left, at 100 s: `q`'s share waits 10 s from
    // there, the deployment 1 s; on `q`'s own clock, 40 s behind, 50 s.
    assert_eq!(
        store
            .charge_issuance(&share("q"), &tight, &on("i"), ms(u + 60_000))
            .await
            .unwrap(),
        exhausted(50_000)
    );
}

fn disputed(behind_ms: u64, retry_after_ms: u64) -> IssuanceCharge {
    IssuanceCharge::ClockDisputed {
        behind: Duration::from_millis(behind_ms),
        retry_after: Duration::from_millis(retry_after_ms),
    }
}

/// The issuance contract for a clock far ahead (an NTP step, a resumed
/// virtual machine), against a fresh `store`. Its charges are served on
/// its own clock and move the store's clock an hour on, so the correctly
/// clocked callers are disputed and move nothing. They take the buckets
/// back 60 s into a dispute begun after the far clock's last call: no
/// freeze until real time catches up, and no restart.
async fn far_ahead_contract(store: &dyn GrantStore) {
    let limit = IssuanceLimit {
        deployment: bucket(4, 1000),
        client: bucket(2, 2000),
    };
    // The far clock's clients are `z1`, `z2` and `z3`; the correct
    // clock's, `a`.
    let charge = |client: &'static str, t: u64| async move {
        let instance = if client.starts_with('z') {
            "far"
        } else {
            "near"
        };
        store
            .charge_issuance(&share(client), &limit, &on(instance), ms(t))
            .await
            .unwrap()
    };
    let hour = 3_600_000;
    for client in ["z1", "z1", "z2", "z2"] {
        assert_eq!(
            charge(client, hour).await,
            charged(),
            "{client}, an hour on"
        );
    }
    // A correct clock at 0 is an hour behind the store's: disputed, told
    // to come back in 60 s; 30 s on, in 30 s.
    assert_eq!(charge("a", 0).await, disputed(hour, 60_000));
    assert_eq!(charge("a", 30_000).await, disputed(hour - 30_000, 30_000));
    // The far clock charges again, 10 s on its clock: that restarts the
    // dispute, which now dates from the next disputed call.
    assert_eq!(
        charge("z3", hour + 10_000).await,
        charged(),
        "the far clock"
    );
    assert_eq!(
        charge("a", 50_000).await,
        disputed(hour + 10_000 - 50_000, 60_000)
    );
    assert_eq!(
        charge("a", 109_000).await,
        disputed(hour + 10_000 - 109_000, 1000)
    );
    // 60 s of dispute with no trusted call: the store gives way. Its
    // clock goes to 110 s and every bucket is at most empty there, so this
    // call finds the deployment empty, waits 1 s, and the next is served.
    assert_eq!(charge("a", 110_000).await, exhausted(1000), "given way");
    assert_eq!(charge("a", 111_000).await, charged(), "served 1 s on");
    // A client the far clock spent is empty at 110 s and regains one at
    // 112 s, on the correct clock.
    assert_eq!(charge("z1", 112_000).await, charged(), "z1 refilled");
}

/// The issuance contract for a clock far behind, against a fresh
/// `store`. Each second, a correct clock asks three times for client `c`
/// and a clock an hour behind once for client `b`. The clock behind is
/// disputed every time and moves nothing; the correct clock's charges, in
/// both buckets of capacity 4 refilling one a second, are exactly the
/// bound, 4 + 119 = 123 over 120 s. Once the clock behind is fixed, it is
/// served. With no trusted call for 60 s, it gets its way.
async fn far_behind_contract(store: &dyn GrantStore) {
    let limit = IssuanceLimit {
        deployment: bucket(4, 1000),
        client: bucket(4, 1000),
    };
    // `c` asks from the correct clock, `b` from the one behind.
    let charge = |client: &'static str, t: u64| async move {
        let instance = if client == "b" { "behind" } else { "correct" };
        store
            .charge_issuance(&share(client), &limit, &on(instance), ms(t))
            .await
            .unwrap()
    };
    let r = 7_200_000;
    let hour = 3_600_000;
    let mut served = 0;
    for i in 0..120u64 {
        for _ in 0..3 {
            if charge("c", r + i * 1000).await == charged() {
                served += 1;
            }
        }
        let got = charge("b", r - hour + i * 1000).await;
        assert!(
            matches!(got, IssuanceCharge::ClockDisputed { .. }),
            "second {i}: {got:?}"
        );
    }
    // 3 at 0 s, 2 at 1 s, then 1 a second: C + I × 119 s.
    assert_eq!(served, 123, "the correct clock's issuance, at its bound");
    // Fixed, the clock behind is served.
    assert_eq!(charge("b", r + 121_000).await, charged(), "fixed");
    // A clock behind with no trusted call for 60 s gets its way: the
    // store's clock goes to it and the buckets are empty there.
    assert_eq!(
        charge("b", r - hour).await,
        disputed(hour + 121_000, 60_000)
    );
    assert_eq!(charge("b", r - hour + 60_000).await, exhausted(1000));
    assert_eq!(charge("b", r - hour + 61_000).await, charged());
}

/// The charges a correct clock gets over `seconds` s, against a fresh
/// `store`, when each second it asks ten times for client `a` (instance
/// `correct`) and then each `(instance, behind)` of `others` asks once,
/// for a client named after its instance, from a clock `behind` seconds
/// behind. Both buckets hold 4 and regain one a second, so the correct
/// clock's bound is 4 + (`seconds` − 1).
async fn correct_charges(store: &dyn GrantStore, seconds: u64, others: &[(&str, u64)]) -> u32 {
    let b = bucket(4, 1000);
    let limit = IssuanceLimit {
        deployment: b,
        client: b,
    };
    let t0 = at(T0);
    let mut charged = 0;
    for s in 0..seconds {
        let now = t0 + Duration::from_secs(s);
        for _ in 0..10 {
            let got = store
                .charge_issuance(&share("a"), &limit, &on("correct"), now)
                .await
                .unwrap();
            if got == IssuanceCharge::Charged {
                charged += 1;
            }
        }
        for (instance, behind) in others {
            store
                .charge_issuance(
                    &share(instance),
                    &limit,
                    &on(instance),
                    now - Duration::from_secs(*behind),
                )
                .await
                .unwrap();
        }
    }
    charged
}

/// Two instances behind by different amounts, 120 s and 300 s (Lain's
/// repro, review 2803): each dispute is measured on its own clock, so
/// neither makes the store give way, and the correct clock gets exactly
/// its bound over 120 s, 4 + 119 = 123, as with one clock behind. With
/// one `since` shared across instances it got 480, its bucket full every
/// second.
#[tokio::test]
async fn two_clocks_behind_by_different_amounts_move_nothing() {
    let one = correct_charges(&MemoryGrantStore::default(), 120, &[("x", 120)]).await;
    assert_eq!(one, 123, "one clock behind");
    let two = correct_charges(&MemoryGrantStore::default(), 120, &[("y", 300), ("x", 120)]).await;
    assert_eq!(two, 123, "two clocks behind, 120 s and 300 s");
}

/// Two instances two hours and an hour behind, each asking once a second,
/// the further behind first (Vesper's probe, review 2804): the correct
/// clock gets its bound over 10 s, 4 + 9 = 13, where a shared `since` gave
/// it 40. The order matters: with the nearer clock first, the further one
/// only moves a shared `since` back, and the old logic passed.
#[tokio::test]
async fn two_clocks_hours_behind_move_nothing() {
    let got = correct_charges(
        &MemoryGrantStore::default(),
        10,
        &[("h2", 7200), ("h1", 3600)],
    )
    .await;
    assert_eq!(got, 13);
}

/// Two instances behind by amounts only 90 s apart, 210 s and 300 s:
/// within [`janiform::DISPUTE_WINDOW`] of each other, so only keying the
/// dispute by instance, not the window, keeps one clock's `since` from
/// being measured against the other's `now`.
#[tokio::test]
async fn two_clocks_behind_90_s_apart_move_nothing() {
    let got = correct_charges(&MemoryGrantStore::default(), 120, &[("y", 300), ("x", 210)]).await;
    assert_eq!(got, 123);
}

/// One instance whose clock flaps between 300 s and 120 s behind, twice
/// a second: each jump forward, 180 s, is past the window after its
/// dispute's `since`, so the dispute begins again rather than ending at
/// once, and the correct clock gets its bound, 123 over 120 s.
#[tokio::test]
async fn one_clock_flapping_between_two_far_behind_offsets_moves_nothing() {
    let got = correct_charges(
        &MemoryGrantStore::default(),
        120,
        &[("flap", 300), ("flap", 120)],
    )
    .await;
    assert_eq!(got, 123);
}

/// One instance whose clock flaps between 200 s and 110 s behind, twice a
/// second (Vesper's probe, review 2806): each jump forward, 90 s, is
/// within the window, so it ends the dispute begun by the call before,
/// and the store gives way. The cooldown allows that once per 60 s on the
/// flapping clock: at 0 s and at 60 s here. Each give-way leaves the
/// buckets empty 110 s behind the correct clock, so full to it, a burst of
/// 4 it would not have had. Its bound over 120 s is then 4 + 119 + 2 × 4
/// = 131 (129 as charged: 4 more at 1 s and at 61 s, 3 of them extra
/// each). Without the cooldown the store gave way every second, and the
/// correct clock got 480.
#[tokio::test]
async fn one_clock_flapping_within_the_window_gives_way_at_most_once_a_minute() {
    let got = correct_charges(
        &MemoryGrantStore::default(),
        120,
        &[("flap", 200), ("flap", 110)],
    )
    .await;
    assert!(got <= 4 + 119 + 2 * 4, "{got}");
}

/// A trusted call that is refused still ends a dispute (Vesper's addition
/// 2, review 2804): a correct instance whose only client is over its share
/// protects the store as one that charges does.
#[tokio::test]
async fn a_trusted_refusal_ends_a_dispute() {
    let store = MemoryGrantStore::default();
    let limit = IssuanceLimit {
        deployment: bucket(4, 1000),
        client: bucket(1, 1_000_000),
    };
    let t = 10_000;
    let charge = |instance: &'static str, client: &'static str, secs: u64| {
        let store = &store;
        async move {
            store
                .charge_issuance(&share(client), &limit, &on(instance), at(T0 + secs))
                .await
                .unwrap()
        }
    };
    assert_eq!(charge("good", "a", t).await, charged());
    assert_eq!(
        charge("bad", "b", t - 3600).await,
        disputed(3_600_000, 60_000)
    );
    // `a`'s share of 1 is spent for 1000 s: refused, but trusted.
    assert!(matches!(
        charge("good", "a", t + 30).await,
        IssuanceCharge::Exhausted { .. }
    ));
    // 60 s into the clock behind's dispute, it has begun again.
    assert_eq!(
        charge("bad", "b", t - 3600 + 60).await,
        disputed(3_540_000, 60_000),
        "the refusal ended the dispute"
    );
}

/// Giving way ends every dispute, not only the instance's that won: one
/// another instance began before is not left to win at once later (the
/// mutant of review 2804, addition 1). The call that gives way here is
/// refused, as it usually is: the buckets are empty where it lowered them.
#[tokio::test]
async fn giving_way_ends_every_dispute() {
    let store = MemoryGrantStore::default();
    let b = bucket(4, 1000);
    let limit = IssuanceLimit {
        deployment: b,
        client: b,
    };
    let charge = |instance: &'static str, secs: u64| {
        let store = &store;
        async move {
            store
                .charge_issuance(&share(instance), &limit, &on(instance), at(T0 + secs))
                .await
                .unwrap()
        }
    };
    assert_eq!(charge("good", 10_000).await, charged());
    assert_eq!(charge("z", 5_000).await, disputed(5_000_000, 60_000));
    assert_eq!(charge("x", 7_940).await, disputed(2_060_000, 60_000));
    // 60 s on `x`'s clock: the store gives way to it. Its clock goes to
    // 8,000 s, and the deployment, empty there, regains one at 8,001 s.
    assert_eq!(charge("x", 8_000).await, exhausted(1000), "given way");
    // `z`, 70 s on its own clock and 2,930 s behind the store's: its
    // dispute ended with the give-way, so it begins again.
    assert_eq!(
        charge("z", 5_070).await,
        disputed(2_930_000, 60_000),
        "z's dispute began again"
    );
}

/// The give-way records are kept per instance, as the disputes are
/// (janiform#55, item 4): a cooldown is measured on one instance's clock,
/// from that instance's last give-way. `y`, an instance further behind
/// than `x` was, is given way to 60 s into its own dispute though the
/// store gave way to `x` a moment before. With one record shared by every
/// instance, `y`'s clock would be measured against `x`'s give-way, and
/// `y` refused until its clock passed it: 4,060 s here (Vesper saw 7,139
/// s of refusals against 60 s, review 2809).
#[tokio::test]
async fn a_give_way_to_one_instance_starts_no_cooldown_for_another() {
    let store = MemoryGrantStore::default();
    let b = bucket(4, 1000);
    let limit = IssuanceLimit {
        deployment: b,
        client: b,
    };
    let charge = |instance: &'static str, secs: u64| {
        let store = &store;
        async move {
            store
                .charge_issuance(&share(instance), &limit, &on(instance), at(T0 + secs))
                .await
                .unwrap()
        }
    };
    assert_eq!(charge("good", 10_000).await, charged());
    assert_eq!(charge("x", 5_000).await, disputed(5_000_000, 60_000));
    assert_eq!(charge("x", 5_060).await, exhausted(1000), "given way to x");
    assert_eq!(charge("good", 10_001).await, charged());
    assert_eq!(charge("y", 1_000).await, disputed(9_001_000, 60_000));
    // 60 s into `y`'s dispute, on its clock: the store gives way to it.
    // Its clock goes to 1,060 s, and the deployment, empty there, regains
    // one at 1,061 s.
    assert_eq!(charge("y", 1_060).await, exhausted(1000), "given way to y");
}

/// The cooldown ends at exactly 60 s on the instance's clock after its
/// last give-way, and not one nanosecond before (janiform#55, item 3). To
/// see the cooldown alone, the dispute must have lasted 60 s already when
/// it ends: `x`'s second dispute begins 10 s before its first give-way on
/// its clock, a request that read its clock before the one that won
/// reached the store after it.
#[tokio::test]
async fn a_cooldown_ends_at_exactly_60_s_on_the_instance_clock() {
    let store = MemoryGrantStore::default();
    let b = bucket(4, 1000);
    let limit = IssuanceLimit {
        deployment: b,
        client: b,
    };
    let charge = |instance: &'static str, now: SystemTime| {
        let store = &store;
        async move {
            store
                .charge_issuance(&share(instance), &limit, &on(instance), now)
                .await
                .unwrap()
        }
    };
    let s = |secs: u64| at(T0 + secs);
    let ns = Duration::from_nanos(1);
    assert_eq!(charge("good", s(10_000)).await, charged());
    assert_eq!(charge("x", s(5_000)).await, disputed(5_000_000, 60_000));
    assert_eq!(charge("x", s(5_060)).await, exhausted(1000), "given way");
    assert_eq!(charge("good", s(10_001)).await, charged());
    // The late request: a dispute begins at 5,050 s, in the cooldown.
    assert_eq!(charge("x", s(5_050)).await, disputed(4_951_000, 60_000));
    // 70 s into that dispute, 1 ns short of 60 s past the give-way: the
    // cooldown alone refuses it, for 1 ns.
    assert_eq!(
        charge("x", s(5_120) - ns).await,
        IssuanceCharge::ClockDisputed {
            behind: Duration::from_secs(4_881) + ns,
            retry_after: ns,
        },
        "1 ns short of the cooldown's end"
    );
    // At exactly 60 s past it, the store gives way again: its clock goes
    // to 5,120 s, and the deployment, empty there, regains one at 5,121 s.
    assert_eq!(
        charge("x", s(5_120)).await,
        exhausted(1000),
        "the cooldown ends at 60 s"
    );
}

/// The wait a disputed caller is told counts at most 60 s of its cooldown
/// (janiform#55; Vesper saw 3,516 s in review 2809). An instance given way
/// to whose clock is then stepped back a day is still in its cooldown for
/// a day on that clock, but is told to come back in 60 s, not a day: once
/// as its dispute begins, and again 60 s on, when the dispute has lasted
/// 60 s and only the cooldown refuses it.
#[tokio::test]
async fn a_cooldown_counts_at_most_60_s_in_the_wait() {
    let store = MemoryGrantStore::default();
    let b = bucket(4, 1000);
    let limit = IssuanceLimit {
        deployment: b,
        client: b,
    };
    let charge = |instance: &'static str, secs: u64| {
        let store = &store;
        async move {
            store
                .charge_issuance(&share(instance), &limit, &on(instance), at(T0 + secs))
                .await
                .unwrap()
        }
    };
    assert_eq!(charge("good", 100_000).await, charged());
    assert_eq!(charge("x", 95_000).await, disputed(5_000_000, 60_000));
    assert_eq!(charge("x", 95_060).await, exhausted(1000), "given way");
    assert_eq!(charge("good", 100_001).await, charged());
    // `x`'s clock is stepped back a day: its cooldown ends at 95,120 s on
    // it, 86,460 s on, but the wait it is told is 60 s.
    let back = 95_060 - 86_400;
    assert_eq!(
        charge("x", back).await,
        disputed((100_001 - back) * 1000, 60_000)
    );
    // 60 s into that dispute, only the cooldown refuses it: still 60 s.
    assert_eq!(
        charge("x", back + 60).await,
        disputed((100_001 - back - 60) * 1000, 60_000),
        "the cooldown's wait, capped"
    );
}

/// A principal's share (D57).
fn principal(issuer: &str, subject: &str) -> IssuanceShare {
    IssuanceShare::Principal {
        issuer: IssuerId::new(issuer),
        subject: SubjectId::new(subject),
    }
}

/// Shares are one bucket exactly when they are equal (D57): a principal's
/// share holds its own 2 however it is charged; another subject, the same
/// subject at another issuer, and a client whose id is that subject each
/// have their own, all within the deployment's 8. Pairs that one joined
/// string would confuse, for any separator, are distinct shares too (the
/// test tries the common ones: none, `:`, `/`, `|`, NUL and a space).
async fn share_contract(store: &dyn GrantStore) {
    let limit = IssuanceLimit {
        deployment: bucket(8, 1000),
        client: bucket(2, 2000),
    };
    let charge = |share: IssuanceShare| async move {
        store
            .charge_issuance(&share, &limit, &on("i"), ms(0))
            .await
            .unwrap()
    };
    let alice = || principal("https://idp.test", "alice");
    assert_eq!(charge(alice()).await, charged());
    assert_eq!(charge(alice()).await, charged());
    assert_eq!(
        charge(alice()).await,
        exhausted(2000),
        "alice's share is spent"
    );
    for (other, what) in [
        (principal("https://idp.test", "bob"), "another subject"),
        (principal("https://other.test", "alice"), "another issuer"),
        (share("alice"), "a client of that id"),
    ] {
        assert_eq!(charge(other.clone()).await, charged(), "{what}");
        assert_eq!(charge(other.clone()).await, charged(), "{what}");
        assert_eq!(charge(other).await, exhausted(2000), "{what}: its own 2");
    }

    // A principal is the pair, not a string made of it: a store that keys
    // `issuer + separator + subject` would merge two people's shares for
    // some separator. Each share below holds one charge; the deployment
    // here holds 100 s of charges, so only the shares refuse.
    let one = IssuanceLimit {
        deployment: bucket(100_000, 1),
        client: bucket(1, 10_000),
    };
    let at_z = ms(1_000_000);
    let shares = [
        principal("a", "bc"),
        principal("ab", "c"),
        principal("a", "b:c"),
        principal("a:b", "c"),
        principal("a:", "b"),
        principal("a", ":b"),
        principal("a", "b/c"),
        principal("a/b", "c"),
        principal("a", "b|c"),
        principal("a|b", "c"),
        principal("a", "b\0c"),
        principal("a\0b", "c"),
        principal("a", "b c"),
        principal("a b", "c"),
        share("a:b"),
        share("ab"),
    ];
    for s in &shares {
        assert_eq!(
            store
                .charge_issuance(s, &one, &on("i"), at_z)
                .await
                .unwrap(),
            charged(),
            "{s:?}"
        );
    }
    // The control: a second charge of any of them is refused, so each
    // charge above found a share of its own.
    assert_eq!(
        store
            .charge_issuance(&shares[0], &one, &on("i"), at_z)
            .await
            .unwrap(),
        exhausted(10_000),
        "one charge per share"
    );
}

#[tokio::test]
async fn the_memory_store_meets_the_issuance_contract() {
    issuance_contract(&MemoryGrantStore::default()).await;
    far_ahead_contract(&MemoryGrantStore::default()).await;
    far_behind_contract(&MemoryGrantStore::default()).await;
    share_contract(&MemoryGrantStore::default()).await;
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
