//! The bound on give-ways that janiform's own grant stores keep
//! (janiform#106, item 2): at most 64, the one made longest ago, in the
//! store's own order, dropped to make room (janiform#191). The contract
//! holds which give-ways a store must keep; that these stores drop one at
//! all it leaves to them (`GrantStore::charge_issuance`: a store may keep
//! every give-way, the tighter choice), so these cases are run by the
//! memory, SQLite and Postgres store tests, not by `grant_store_contract`.
//!
//! Each instance charges its own client's share through the second handle;
//! `good`, the correctly clocked instance, through the first. A give-way's
//! cooldown is what shows it kept: a late request from the instance given
//! way to, 60 s into a new dispute but under 60 s past its give-way on its
//! clock, is refused for the rest of the cooldown while the give-way is
//! kept, and given way to at once once it is dropped.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use janiform::{
    ClientId, GrantStore, InstanceId, IssuanceBucket, IssuanceCharge, IssuanceLimit, IssuanceShare,
};

const T0: u64 = 2_000_000_000;

fn at(secs: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(T0 + secs)
}

async fn charge(stores: &[Arc<dyn GrantStore>; 2], instance: &str, secs: u64) -> IssuanceCharge {
    let b = IssuanceBucket {
        capacity: 4,
        interval: Duration::from_secs(1),
    };
    let limit = IssuanceLimit {
        deployment: b,
        client: b,
    };
    let store = if instance == "good" {
        &stores[0]
    } else {
        &stores[1]
    };
    store
        .charge_issuance(
            &IssuanceShare::Client(ClientId::new(instance)),
            &limit,
            &InstanceId::new(instance),
            at(secs),
        )
        .await
        .unwrap_or_else(|e| panic!("charge_issuance for {instance} at {secs}: {e}"))
}

fn disputed(behind_s: u64, retry_after_s: u64) -> IssuanceCharge {
    IssuanceCharge::ClockDisputed {
        behind: Duration::from_secs(behind_s),
        retry_after: Duration::from_secs(retry_after_s),
    }
}

/// `instance` is disputed at `start` on its clock and given way to 60 s
/// later, after a trusted call from `good` at `good_at`.
async fn give_way(stores: &[Arc<dyn GrantStore>; 2], instance: &str, start: u64, good_at: u64) {
    assert_eq!(
        charge(stores, "good", good_at).await,
        IssuanceCharge::Charged,
        "the correct clock, before {instance}"
    );
    let first = charge(stores, instance, start).await;
    assert!(
        matches!(first, IssuanceCharge::ClockDisputed { .. }),
        "{instance}, behind: {first:?}"
    );
    let then = charge(stores, instance, start + 60).await;
    assert!(
        !matches!(then, IssuanceCharge::ClockDisputed { .. }),
        "{instance}, given way to: {then:?}"
    );
}

/// Whether `instance`, given way to at `gave_way` on its clock, still has
/// its cooldown: after a trusted call at `good_at`, a new dispute begins
/// 10 s before its give-way, then 60 s into it (50 s past the give-way) it
/// is refused for 10 s more if the give-way is kept, and given way to at
/// once if not.
async fn cooldown_kept(
    stores: &[Arc<dyn GrantStore>; 2],
    instance: &str,
    gave_way: u64,
    good_at: u64,
) -> bool {
    assert_eq!(
        charge(stores, "good", good_at).await,
        IssuanceCharge::Charged,
        "the correct clock, before {instance}'s late request"
    );
    let start = gave_way - 10;
    assert_eq!(
        charge(stores, instance, start).await,
        disputed(good_at - start, 60),
        "a late request of {instance}'s"
    );
    let then = charge(stores, instance, start + 60).await;
    if then == disputed(good_at - start - 60, 10) {
        true
    } else if matches!(then, IssuanceCharge::ClockDisputed { .. }) {
        panic!("{instance}, 60 s into the dispute: {then:?}")
    } else {
        false
    }
}

/// 64 give-ways are all kept; the 65th drops the first made. `x` is given
/// way to at 5,060 s on its clock, then 63 others at 6,060 s on theirs:
/// `x`'s cooldown holds. One more, and it is `x`'s that is dropped, though
/// `x` was the last to ask: a request refused during the cooldown makes no
/// give-way, so it does not renew the one held.
pub async fn exactly_64_are_kept_and_the_65th_drops_the_earliest(stores: [Arc<dyn GrantStore>; 2]) {
    let s = &stores;
    give_way(s, "x", 5_000, 10_000).await;
    for i in 0..63 {
        give_way(s, &format!("y{i}"), 6_000, 10_001 + i).await;
    }
    assert!(
        cooldown_kept(s, "x", 5_060, 20_000).await,
        "x's give-way, one of 64, is kept"
    );
    give_way(s, "y63", 6_000, 20_001).await;
    assert!(
        !cooldown_kept(s, "x", 5_060, 20_002).await,
        "x's give-way, the earliest of 65, is dropped"
    );
}

/// The give-way just made is never the one dropped, even when its clock is
/// the furthest behind: 64 are kept, then `z`, behind them all, is given
/// way to at 1,060 s. `x`'s, the first made, is dropped, and `z` keeps its
/// cooldown.
pub async fn the_callers_give_way_is_never_the_one_dropped(stores: [Arc<dyn GrantStore>; 2]) {
    let s = &stores;
    give_way(s, "x", 5_000, 10_000).await;
    for i in 0..63 {
        give_way(s, &format!("y{i}"), 6_000, 10_001 + i).await;
    }
    give_way(s, "z", 1_000, 20_000).await;
    assert!(
        cooldown_kept(s, "z", 1_060, 20_001).await,
        "z's give-way, the furthest behind of 65 and just made, is kept"
    );
    assert!(
        !cooldown_kept(s, "x", 5_060, 20_002).await,
        "x's, the first made, is dropped"
    );
}

/// The one dropped is the first made, not the one whose clock is furthest
/// behind (janiform#191): 63 are made at 6,060 s on their clocks, then
/// `x`'s at 5,060 s on its own. The 65th drops `y0`'s and keeps `x`'s.
pub async fn the_one_dropped_is_the_first_made_not_the_furthest_behind(
    stores: [Arc<dyn GrantStore>; 2],
) {
    let s = &stores;
    for i in 0..63 {
        give_way(s, &format!("y{i}"), 6_000, 10_000 + i).await;
    }
    give_way(s, "x", 5_000, 10_063).await;
    give_way(s, "z", 6_000, 20_000).await;
    assert!(
        cooldown_kept(s, "x", 5_060, 20_001).await,
        "x's, the furthest behind of the others, is kept"
    );
    assert!(
        !cooldown_kept(s, "y0", 6_060, 20_002).await,
        "y0's, the first made, is dropped"
    );
}

/// A give-way with no number, as a janiform below schema version 7 leaves
/// it, is dropped before any that has one (janiform#191). `unnumber` takes
/// the number from the last of 64, `y62`'s, and answers the stores to go on
/// with; the 65th drops that one, and not `x`'s, the first made.
#[allow(dead_code)] // the memory store numbers nothing
pub async fn one_with_no_number_is_dropped_first(
    stores: [Arc<dyn GrantStore>; 2],
    unnumber: impl std::future::Future<Output = [Arc<dyn GrantStore>; 2]>,
) {
    let s = &stores;
    give_way(s, "x", 5_000, 10_000).await;
    for i in 0..63 {
        give_way(s, &format!("y{i}"), 6_000, 10_001 + i).await;
    }
    let s = &unnumber.await;
    give_way(s, "z", 6_000, 20_000).await;
    assert!(
        cooldown_kept(s, "x", 5_060, 20_001).await,
        "x's, the first made of those with a number, is kept"
    );
    assert!(
        !cooldown_kept(s, "y62", 6_060, 20_002).await,
        "y62's, with no number, is dropped"
    );
}
