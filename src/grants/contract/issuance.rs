//! The contract's cases for client assertions (`use_assertion`, invariant
//! 23) and the issuance limit (`charge_issuance`, D12a, D35, D57),
//! moved here from `tests/grant_store.rs` so every backend runs them
//! (increment 6). Every expected answer is worked out by hand in the
//! comments, from the buckets' levels: a bucket of capacity C and
//! interval T holds C charges when full and regains one per T.
//!
//! An instance is one host process with one clock; each case gives the
//! correctly clocked instance the first handle and every other instance
//! the second, as two processes would hold the store.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use super::{at, ok, Outcome, T0};
use crate::grants::{
    AssertionUse, GrantStore, InstanceId, IssuanceBucket, IssuanceCharge, IssuanceLimit,
    IssuanceShare,
};
use crate::principal::{ClientId, IssuerId, SubjectId};

fn id(client: &str) -> ClientId {
    ClientId::new(client)
}

/// A pre-registered client's share of the issuance limit.
fn share(client: &str) -> IssuanceShare {
    IssuanceShare::Client(id(client))
}

/// A principal's share (D57).
fn principal(issuer: &str, subject: &str) -> IssuanceShare {
    IssuanceShare::Principal {
        issuer: IssuerId::new(issuer),
        subject: SubjectId::new(subject),
    }
}

/// The instance a charge comes from: one per host clock.
fn on(instance: &str) -> InstanceId {
    InstanceId::new(instance)
}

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

fn disputed(behind_ms: u64, retry_after_ms: u64) -> IssuanceCharge {
    IssuanceCharge::ClockDisputed {
        behind: Duration::from_millis(behind_ms),
        retry_after: Duration::from_millis(retry_after_ms),
    }
}

/// `at(T0)` plus `ms` milliseconds.
fn ms(ms: u64) -> SystemTime {
    at(T0) + Duration::from_millis(ms)
}

/// The handle an instance holds: the correctly clocked one's is the
/// first, every other instance's the second.
fn of<'s>(stores: &'s [Arc<dyn GrantStore>; 2], instance: &str) -> &'s dyn GrantStore {
    match instance {
        "i" | "near" | "correct" | "good" => &*stores[0],
        _ => &*stores[1],
    }
}

/// One use of `(client, jti)` at `now` through `store`.
async fn use_once(
    store: &dyn GrantStore,
    client: &str,
    jti: &str,
    exp: SystemTime,
    now: SystemTime,
) -> Result<AssertionUse, String> {
    ok(
        "use_assertion",
        store.use_assertion(&id(client), jti, exp, now).await,
    )
}

/// A client assertion's `jti` is single-use until its `exp`, per client
/// and per `jti`, never confused by a separator; at `exp` it is fresh
/// again; and a call from a clock past a use's `exp`, but short of `exp`
/// plus 60 s, does not make the store forget that use while another
/// instance's clock, up to 60 s behind, is still before `exp` (invariant
/// 23).
pub(super) async fn assertion_until_exp([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let now = T0;
    let exp = now + 60;
    // One use is fresh; every later one before `exp` is a replay.
    ensure_eq!(
        use_once(&*a, "a", "j1", at(exp), at(now)).await?,
        AssertionUse::Fresh,
        "a first use"
    );
    for later in [now, now + 1, exp - 1] {
        ensure_eq!(
            use_once(&*b, "a", "j1", at(exp), at(later)).await?,
            AssertionUse::Replayed,
            "a use at T0 + {}, before exp",
            later - T0
        );
    }
    // A replay with a later `exp` changes nothing: the first use holds.
    ensure_eq!(
        use_once(&*a, "a", "j1", at(exp + 600), at(now + 2)).await?,
        AssertionUse::Replayed,
        "a replay naming a later exp"
    );
    ensure_eq!(
        use_once(&*b, "a", "j1", at(exp), at(exp - 1)).await?,
        AssertionUse::Replayed,
        "the first use still holds after a replay naming a later exp"
    );
    // The same `jti` of another client is its own entry, and so is
    // another `jti` of the same client; client and `jti` are not joined
    // into one string that two pairs share.
    for (client, jti, what) in [
        ("b", "j1", "the same jti of another client"),
        ("a", "j2", "another jti of the same client"),
        ("a:", "x", "client `a:`, jti `x`"),
        ("a", ":x", "client `a`, jti `:x`"),
    ] {
        ensure_eq!(
            use_once(&*a, client, jti, at(exp), at(now)).await?,
            AssertionUse::Fresh,
            "{what}"
        );
    }
    // Once the host clock reaches a use's `exp`, no live use is held: the
    // `jti` is fresh again, at `exp` itself and after it, and that use is
    // recorded in turn.
    ensure_eq!(
        use_once(&*a, "a", "j1", at(exp + 60), at(exp)).await?,
        AssertionUse::Fresh,
        "a use at exp"
    );
    ensure_eq!(
        use_once(&*b, "a", "j1", at(exp + 60), at(exp + 1)).await?,
        AssertionUse::Replayed,
        "the use made at exp is held"
    );
    ensure_eq!(
        use_once(&*a, "b", "j1", at(exp + 61), at(exp + 1)).await?,
        AssertionUse::Fresh,
        "another client's use after exp"
    );
    // Instances sharing the store call with their own clocks, up to 60 s
    // apart. A call from a clock past a use's `exp` but short of `exp` plus
    // 60 s, here for another `jti`, must not forget that use: a call from a
    // clock still before `exp` finds it a replay.
    ensure_eq!(
        use_once(&*a, "a", "s1", at(exp), at(now)).await?,
        AssertionUse::Fresh,
        "a first use of s1"
    );
    let ahead = at(exp + 60) - Duration::from_nanos(1);
    ensure_eq!(
        use_once(&*b, "a", "s2", ahead + Duration::from_secs(60), ahead).await?,
        AssertionUse::Fresh,
        "a call from a clock 1 ns short of exp + 60 s"
    );
    ensure_eq!(
        use_once(&*a, "a", "s1", at(exp), at(exp - 1)).await?,
        AssertionUse::Replayed,
        "the use outlives a clock ahead by less than 60 s"
    );
    Ok(())
}

/// One charge through the handle of `instance`.
async fn charge(
    stores: &[Arc<dyn GrantStore>; 2],
    share: &IssuanceShare,
    limit: &IssuanceLimit,
    instance: &str,
    now: SystemTime,
) -> Result<IssuanceCharge, String> {
    ok(
        "charge_issuance",
        of(stores, instance)
            .charge_issuance(share, limit, &on(instance), now)
            .await,
    )
}

/// Two buckets, the deployment's and each share's, charged both or
/// neither; a refusal names the longer wait on the caller's own clock; a
/// bucket holds at most its capacity; a clock up to 60 s behind is taken
/// at the store's clock (D12a, D35).
pub(super) async fn issuance_buckets(stores: [Arc<dyn GrantStore>; 2]) -> Outcome {
    // The deployment holds 4 and regains one a second; each client holds
    // 2 and regains one every 2 s.
    let limit = IssuanceLimit {
        deployment: bucket(4, 1000),
        client: bucket(2, 2000),
    };
    let s = &stores;
    let c = |client: &'static str, t: u64| async move {
        charge(s, &share(client), &limit, "i", ms(t)).await
    };
    // `a` spends its share of 2; its third charge waits 2 s for its share
    // to regain one, though the deployment still holds 2.
    ensure_eq!(c("a", 0).await?, charged(), "a's first charge");
    ensure_eq!(c("a", 0).await?, charged(), "a's second charge");
    ensure_eq!(c("a", 0).await?, exhausted(2000), "a's share is spent");
    // `b` is not held back by `a`: the deployment still holds 2.
    ensure_eq!(c("b", 0).await?, charged(), "b's first charge");
    ensure_eq!(c("b", 0).await?, charged(), "b's second charge");
    // The deployment is spent (4 of 4), though `c`'s share is full: `c`
    // waits 1 s for the deployment.
    ensure_eq!(c("c", 0).await?, exhausted(1000), "the deployment is spent");
    // Those refusals took nothing. At 1 s the deployment has regained one,
    // which `c` takes; had a refusal taken one, it would be short.
    ensure_eq!(c("c", 999).await?, exhausted(1), "one ms short");
    ensure_eq!(c("c", 1000).await?, charged(), "refilled after 1 s");
    // Deployment empty again at 1 s; `a`'s share regains one at 2 s, and
    // the deployment one at 2 s too.
    ensure_eq!(c("a", 1999).await?, exhausted(1), "a, 1 ms short of 2 s");
    ensure_eq!(c("a", 2000).await?, charged(), "a at 2 s");
    // A bucket never holds more than its capacity: after a long idle, `b`
    // has 2 again and no more, though the deployment has 4.
    ensure_eq!(c("b", 60_000).await?, charged(), "b after an idle minute");
    ensure_eq!(c("b", 60_000).await?, charged(), "b's second");
    ensure_eq!(c("b", 60_000).await?, exhausted(2000), "capped at 2");
    // A refusal by both buckets names the longer wait. The deployment holds
    // 2 more; `d` spends them, then `e`, full, waits on the deployment, 1
    // s, and `b` on both, the longer of 1 s and 2 s.
    ensure_eq!(c("d", 60_000).await?, charged(), "d's first");
    ensure_eq!(c("d", 60_000).await?, charged(), "d's second");
    ensure_eq!(
        c("e", 60_000).await?,
        exhausted(1000),
        "e on the deployment"
    );
    ensure_eq!(c("b", 60_000).await?, exhausted(2000), "the longer wait");
    // A clock behind (another instance, up to 60 s back) is taken at the
    // store's clock, the latest charge's, 60 s, and refills nothing more:
    // the deployment regains one at 61 s, which is 31 s on the caller's
    // own clock, the wait it is told.
    ensure_eq!(
        c("f", 30_000).await?,
        exhausted(31_000),
        "a clock behind waits on the clock ahead's time"
    );
    // A clock ahead refills what its own clock says, and a clock behind it
    // then sees the buckets as that charge left them, at 61 s: one more at
    // 62 s, 1.5 s on its own clock.
    ensure_eq!(c("f", 61_000).await?, charged(), "a clock ahead");
    ensure_eq!(
        c("g", 60_500).await?,
        exhausted(1500),
        "a clock just behind"
    );

    // Client ids are distinct keys. The deployment here holds 100 s of
    // charges, so only the clients' shares refuse below.
    let one = IssuanceLimit {
        deployment: bucket(100_000, 1),
        client: bucket(1, 10_000),
    };
    for client in ["x:", "x", ":y", "x:y"] {
        ensure_eq!(
            charge(s, &share(client), &one, "i", ms(1_000_000)).await?,
            charged(),
            "client {client:?}, its own share"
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
    ensure_eq!(
        charge(s, &share("p"), &tight, "i", ms(u + 100_000)).await?,
        charged(),
        "p at 100 s"
    );
    ensure_eq!(
        charge(s, &share("q"), &tight, "i", ms(u + 60_000)).await?,
        charged(),
        "a clock 40 s behind"
    );
    // And it sees what it left, at 100 s: `q`'s share waits 10 s from
    // there, the deployment 1 s; on `q`'s own clock, 40 s behind, 50 s.
    ensure_eq!(
        charge(s, &share("q"), &tight, "i", ms(u + 60_000)).await?,
        exhausted(50_000),
        "q again, 40 s behind"
    );
    Ok(())
}

/// A clock far ahead (an NTP step, a resumed virtual machine). Its
/// charges are served on its own clock and move the store's clock an hour
/// on, so the correctly clocked callers are disputed and move nothing.
/// They take the buckets back 60 s into a dispute begun after the far
/// clock's last call: no freeze until real time catches up, and no
/// restart (D35).
pub(super) async fn issuance_clock_far_ahead(stores: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let limit = IssuanceLimit {
        deployment: bucket(4, 1000),
        client: bucket(2, 2000),
    };
    // The far clock's clients are `z1`, `z2` and `z3`; the correct
    // clock's, `a`.
    let s = &stores;
    let c = |client: &'static str, t: u64| async move {
        let instance = if client.starts_with('z') {
            "far"
        } else {
            "near"
        };
        charge(s, &share(client), &limit, instance, ms(t)).await
    };
    let hour = 3_600_000;
    for client in ["z1", "z1", "z2", "z2"] {
        ensure_eq!(c(client, hour).await?, charged(), "{client}, an hour on");
    }
    // A correct clock at 0 is an hour behind the store's: disputed, told
    // to come back in 60 s; 30 s on, in 30 s.
    ensure_eq!(c("a", 0).await?, disputed(hour, 60_000), "a correct clock");
    ensure_eq!(
        c("a", 30_000).await?,
        disputed(hour - 30_000, 30_000),
        "30 s into its dispute"
    );
    // The far clock charges again, 10 s on its clock: that restarts the
    // dispute, which now dates from the next disputed call.
    ensure_eq!(c("z3", hour + 10_000).await?, charged(), "the far clock");
    ensure_eq!(
        c("a", 50_000).await?,
        disputed(hour + 10_000 - 50_000, 60_000),
        "a dispute begun again"
    );
    ensure_eq!(
        c("a", 109_000).await?,
        disputed(hour + 10_000 - 109_000, 1000),
        "59 s into it"
    );
    // 60 s of dispute with no trusted call: the store gives way. Its
    // clock goes to 110 s and every bucket is at most empty there, so this
    // call finds the deployment empty, waits 1 s, and the next is served.
    ensure_eq!(c("a", 110_000).await?, exhausted(1000), "given way");
    ensure_eq!(c("a", 111_000).await?, charged(), "served 1 s on");
    // A client the far clock spent is empty at 110 s and regains one at
    // 112 s, on the correct clock.
    ensure_eq!(c("z1", 112_000).await?, charged(), "z1 refilled");
    Ok(())
}

/// A clock far behind. Each second, a correct clock asks three times for
/// client `c` and a clock an hour behind once for client `b`. The clock
/// behind is disputed every time and moves nothing; the correct clock's
/// charges, in both buckets of capacity 4 refilling one a second, are
/// exactly the bound, 4 + 119 = 123 over 120 s. Once the clock behind is
/// fixed, it is served. With no trusted call for 60 s, it gets its way
/// (D35).
pub(super) async fn issuance_clock_far_behind(stores: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let limit = IssuanceLimit {
        deployment: bucket(4, 1000),
        client: bucket(4, 1000),
    };
    // `c` asks from the correct clock, `b` from the one behind.
    let s = &stores;
    let c = |client: &'static str, t: u64| async move {
        let instance = if client == "b" { "behind" } else { "correct" };
        charge(s, &share(client), &limit, instance, ms(t)).await
    };
    let r = 7_200_000;
    let hour = 3_600_000;
    let mut served = 0;
    for i in 0..120u64 {
        for _ in 0..3 {
            if c("c", r + i * 1000).await? == charged() {
                served += 1;
            }
        }
        let got = c("b", r - hour + i * 1000).await?;
        ensure!(
            matches!(got, IssuanceCharge::ClockDisputed { .. }),
            "the clock an hour behind, second {i}: {got:?}"
        );
    }
    // 3 at 0 s, 2 at 1 s, then 1 a second: C + I × 119 s.
    ensure_eq!(served, 123, "the correct clock's issuance, at its bound");
    // Fixed, the clock behind is served.
    ensure_eq!(c("b", r + 121_000).await?, charged(), "fixed");
    // A clock behind with no trusted call for 60 s gets its way: the
    // store's clock goes to it and the buckets are empty there.
    ensure_eq!(
        c("b", r - hour).await?,
        disputed(hour + 121_000, 60_000),
        "behind again"
    );
    ensure_eq!(
        c("b", r - hour + 60_000).await?,
        exhausted(1000),
        "given way after 60 s"
    );
    ensure_eq!(c("b", r - hour + 61_000).await?, charged(), "served 1 s on");
    Ok(())
}

/// The charges a correct clock gets over `seconds` s when each second it
/// asks ten times for client `a` (instance `correct`) and then each
/// `(instance, behind)` of `others` asks once, for a client named after
/// its instance, from a clock `behind` seconds behind. Both buckets hold
/// 4 and regain one a second, so the correct clock's bound is 4 +
/// (`seconds` − 1).
async fn correct_charges(
    stores: &[Arc<dyn GrantStore>; 2],
    seconds: u64,
    others: &[(&str, u64)],
) -> Result<u64, String> {
    let b = bucket(4, 1000);
    let limit = IssuanceLimit {
        deployment: b,
        client: b,
    };
    let mut charged = 0;
    for s in 0..seconds {
        let now = at(T0) + Duration::from_secs(s);
        for _ in 0..10 {
            if charge(stores, &share("a"), &limit, "correct", now).await? == IssuanceCharge::Charged
            {
                charged += 1;
            }
        }
        for (instance, behind) in others {
            charge(
                stores,
                &share(instance),
                &limit,
                instance,
                now - Duration::from_secs(*behind),
            )
            .await?;
        }
    }
    Ok(charged)
}

/// One instance 120 s behind, asking once a second: the correct clock
/// gets exactly its bound over 120 s, 4 + 119 = 123 (D35).
pub(super) async fn issuance_one_clock_behind(stores: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let got = correct_charges(&stores, 120, &[("x", 120)]).await?;
    ensure_eq!(got, 123, "the correct clock's charges, one clock behind");
    Ok(())
}

/// Two instances behind by different amounts, 120 s and 300 s (review
/// 2803): each dispute is measured on its own clock, so neither makes the
/// store give way, and the correct clock gets exactly its bound over 120
/// s, 123, as with one clock behind. With one `since` shared across
/// instances it got 480, its bucket full every second (D35).
pub(super) async fn issuance_two_clocks_behind_by_different_amounts(
    stores: [Arc<dyn GrantStore>; 2],
) -> Outcome {
    let got = correct_charges(&stores, 120, &[("y", 300), ("x", 120)]).await?;
    ensure_eq!(got, 123, "two clocks behind, 120 s and 300 s");
    Ok(())
}

/// Two instances two hours and an hour behind, each asking once a second,
/// the further behind first (review 2804): the correct clock gets its
/// bound over 10 s, 4 + 9 = 13, where a shared `since` gave it 40. The
/// order matters: with the nearer clock first, the further one only
/// moves a shared `since` back (D35).
pub(super) async fn issuance_two_clocks_hours_behind(stores: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let got = correct_charges(&stores, 10, &[("h2", 7200), ("h1", 3600)]).await?;
    ensure_eq!(got, 13, "two clocks hours behind");
    Ok(())
}

/// Two instances behind by amounts only 90 s apart, 210 s and 300 s:
/// within [`crate::DISPUTE_WINDOW`] of each other, so only keying the
/// dispute by instance, not the window, keeps one clock's `since` from
/// being measured against the other's `now` (D35).
pub(super) async fn issuance_two_clocks_behind_90_s_apart(
    stores: [Arc<dyn GrantStore>; 2],
) -> Outcome {
    let got = correct_charges(&stores, 120, &[("y", 300), ("x", 210)]).await?;
    ensure_eq!(got, 123, "two clocks behind, 210 s and 300 s");
    Ok(())
}

/// One instance whose clock flaps between 300 s and 120 s behind, twice
/// a second: each jump forward, 180 s, is past the window after its
/// dispute's `since`, so the dispute begins again rather than ending at
/// once, and the correct clock gets its bound, 123 over 120 s (D35).
pub(super) async fn issuance_one_clock_flapping_far_behind(
    stores: [Arc<dyn GrantStore>; 2],
) -> Outcome {
    let got = correct_charges(&stores, 120, &[("flap", 300), ("flap", 120)]).await?;
    ensure_eq!(got, 123, "one clock flapping 300 s and 120 s behind");
    Ok(())
}

/// One instance whose clock flaps between 200 s and 110 s behind, twice a
/// second (review 2806): each jump forward, 90 s, is within the window,
/// so it ends the dispute begun by the call before, and the store gives
/// way. The cooldown allows that once per 60 s on the flapping clock: at
/// 0 s and at 60 s here. Each give-way leaves the buckets empty 110 s
/// behind the correct clock, so full to it, a burst of 4 it would not
/// have had. Its bound over 120 s is then 4 + 119 + 2 × 4 = 131. Without
/// the cooldown the store gave way every second, and the correct clock
/// got 480 (D35).
pub(super) async fn issuance_one_clock_flapping_within_the_window(
    stores: [Arc<dyn GrantStore>; 2],
) -> Outcome {
    let got = correct_charges(&stores, 120, &[("flap", 200), ("flap", 110)]).await?;
    ensure!(
        got <= 4 + 119 + 2 * 4,
        "one clock flapping 200 s and 110 s behind: the correct clock got {got}, over 131"
    );
    Ok(())
}

/// A trusted call that is refused still ends a dispute (review 2804): a
/// correct instance whose only client is over its share protects the
/// store as one that charges does (D35).
pub(super) async fn issuance_trusted_refusal_ends_a_dispute(
    stores: [Arc<dyn GrantStore>; 2],
) -> Outcome {
    let limit = IssuanceLimit {
        deployment: bucket(4, 1000),
        client: bucket(1, 1_000_000),
    };
    let s = &stores;
    let c = |instance: &'static str, client: &'static str, secs: u64| async move {
        charge(s, &share(client), &limit, instance, at(T0 + secs)).await
    };
    let t = 10_000;
    ensure_eq!(c("good", "a", t).await?, charged(), "the correct clock");
    ensure_eq!(
        c("bad", "b", t - 3600).await?,
        disputed(3_600_000, 60_000),
        "a clock an hour behind"
    );
    // `a`'s share of 1 is spent for 1000 s: refused, but trusted.
    let refused = c("good", "a", t + 30).await?;
    ensure!(
        matches!(refused, IssuanceCharge::Exhausted { .. }),
        "the correct clock over its share: {refused:?}"
    );
    // 60 s into the clock behind's dispute, it has begun again.
    ensure_eq!(
        c("bad", "b", t - 3600 + 60).await?,
        disputed(3_540_000, 60_000),
        "the refusal ended the dispute"
    );
    Ok(())
}

/// Charges through the handle of `instance`, for a client named after it,
/// with both buckets 4 regaining one a second.
async fn charge_as(
    stores: &[Arc<dyn GrantStore>; 2],
    instance: &str,
    now: SystemTime,
) -> Result<IssuanceCharge, String> {
    let b = bucket(4, 1000);
    let limit = IssuanceLimit {
        deployment: b,
        client: b,
    };
    charge(stores, &share(instance), &limit, instance, now).await
}

/// Giving way ends every dispute, not only the instance's that won: one
/// another instance began before is not left to win at once later
/// (review 2804). The call that gives way here is refused, as it usually
/// is: the buckets are empty where it lowered them (D35).
pub(super) async fn issuance_giving_way_ends_every_dispute(
    stores: [Arc<dyn GrantStore>; 2],
) -> Outcome {
    let c = |instance, secs| charge_as(&stores, instance, at(T0 + secs));
    ensure_eq!(c("good", 10_000).await?, charged(), "the correct clock");
    ensure_eq!(
        c("z", 5_000).await?,
        disputed(5_000_000, 60_000),
        "z, behind"
    );
    ensure_eq!(
        c("x", 7_940).await?,
        disputed(2_060_000, 60_000),
        "x, behind"
    );
    // 60 s on `x`'s clock: the store gives way to it. Its clock goes to
    // 8,000 s, and the deployment, empty there, regains one at 8,001 s.
    ensure_eq!(c("x", 8_000).await?, exhausted(1000), "given way to x");
    // `z`, 70 s on its own clock and 2,930 s behind the store's: its
    // dispute ended with the give-way, so it begins again.
    ensure_eq!(
        c("z", 5_070).await?,
        disputed(2_930_000, 60_000),
        "z's dispute began again"
    );
    Ok(())
}

/// The give-way records are kept per instance, as the disputes are
/// (janiform#55): a cooldown is measured on one instance's clock, from
/// that instance's last give-way. `y`, an instance further behind than
/// `x` was, is given way to 60 s into its own dispute though the store
/// gave way to `x` a moment before. With one record shared by every
/// instance, `y` would be refused until its clock passed `x`'s give-way
/// (D35).
pub(super) async fn issuance_give_way_starts_no_cooldown_for_another(
    stores: [Arc<dyn GrantStore>; 2],
) -> Outcome {
    let c = |instance, secs| charge_as(&stores, instance, at(T0 + secs));
    ensure_eq!(c("good", 10_000).await?, charged(), "the correct clock");
    ensure_eq!(
        c("x", 5_000).await?,
        disputed(5_000_000, 60_000),
        "x, behind"
    );
    ensure_eq!(c("x", 5_060).await?, exhausted(1000), "given way to x");
    ensure_eq!(c("good", 10_001).await?, charged(), "the correct clock");
    ensure_eq!(
        c("y", 1_000).await?,
        disputed(9_001_000, 60_000),
        "y, further behind"
    );
    // 60 s into `y`'s dispute, on its clock: the store gives way to it.
    // Its clock goes to 1,060 s, and the deployment, empty there, regains
    // one at 1,061 s.
    ensure_eq!(c("y", 1_060).await?, exhausted(1000), "given way to y");
    Ok(())
}

/// The cooldown ends at exactly 60 s on the instance's clock after its
/// last give-way, and not one nanosecond before (janiform#55). To see the
/// cooldown alone, the dispute must have lasted 60 s already when it
/// ends: `x`'s second dispute begins 10 s before its first give-way on its
/// clock, a request that read its clock before the one that won reached
/// the store after it (D35).
pub(super) async fn issuance_cooldown_ends_at_exactly_60_s(
    stores: [Arc<dyn GrantStore>; 2],
) -> Outcome {
    let c = |instance, now| charge_as(&stores, instance, now);
    let s = |secs: u64| at(T0 + secs);
    let ns = Duration::from_nanos(1);
    ensure_eq!(c("good", s(10_000)).await?, charged(), "the correct clock");
    ensure_eq!(
        c("x", s(5_000)).await?,
        disputed(5_000_000, 60_000),
        "x, behind"
    );
    ensure_eq!(c("x", s(5_060)).await?, exhausted(1000), "given way");
    ensure_eq!(c("good", s(10_001)).await?, charged(), "the correct clock");
    // The late request: a dispute begins at 5,050 s, in the cooldown.
    ensure_eq!(
        c("x", s(5_050)).await?,
        disputed(4_951_000, 60_000),
        "a late request of x"
    );
    // 70 s into that dispute, 1 ns short of 60 s past the give-way: the
    // cooldown alone refuses it, for 1 ns.
    ensure_eq!(
        c("x", s(5_120) - ns).await?,
        IssuanceCharge::ClockDisputed {
            behind: Duration::from_secs(4_881) + ns,
            retry_after: ns,
        },
        "1 ns short of the cooldown's end"
    );
    // At exactly 60 s past it, the store gives way again: its clock goes
    // to 5,120 s, and the deployment, empty there, regains one at 5,121 s.
    ensure_eq!(
        c("x", s(5_120)).await?,
        exhausted(1000),
        "the cooldown ends at 60 s"
    );
    Ok(())
}

/// The store gives way to `instance`, whose clock reads `secs` as its
/// dispute begins, 60 s later on that clock. The correct clock charges
/// first, at `good`, so the store's clock is far ahead of `secs`.
async fn give_way(
    stores: &[Arc<dyn GrantStore>; 2],
    good: u64,
    instance: &str,
    secs: u64,
) -> Outcome {
    let c = |instance, secs| charge_as(stores, instance, at(T0 + secs));
    ensure_eq!(c("good", good).await?, charged(), "the correct clock");
    ensure_eq!(
        c(instance, secs).await?,
        disputed((good - secs) * 1000, 60_000),
        "{instance}, behind"
    );
    ensure_eq!(
        c(instance, secs + 60).await?,
        exhausted(1000),
        "given way to {instance}"
    );
    Ok(())
}

/// `instance`, last given way to when its clock read `gave_way`, is still
/// in its cooldown: 1 s before the cooldown ends, with a dispute that has
/// already lasted 69 s, the cooldown alone refuses it, for 1 s. A store
/// that had forgotten the give-way would give way again.
async fn still_cooling(
    stores: &[Arc<dyn GrantStore>; 2],
    good: u64,
    instance: &str,
    gave_way: u64,
) -> Outcome {
    let c = |instance, secs| charge_as(stores, instance, at(T0 + secs));
    ensure_eq!(c("good", good).await?, charged(), "the correct clock");
    ensure_eq!(
        c(instance, gave_way - 10).await?,
        disputed((good - (gave_way - 10)) * 1000, 60_000),
        "a late request of {instance}"
    );
    ensure_eq!(
        c(instance, gave_way + 59).await?,
        disputed((good - (gave_way + 59)) * 1000, 1000),
        "{instance}, 1 s short of its cooldown's end"
    );
    Ok(())
}

/// The other instances the next two cases give way to, all when their
/// clocks read the same: with two more, one over the 64 a store may keep.
/// Their ids sort against the order they come in, so neither a tie broken
/// by id nor one by the instant passes for the store's order.
const GONE: std::ops::Range<u64> = 0..63;

fn gone(i: u64) -> String {
    format!("gone{:02}", 99 - i)
}

/// A store that keeps 64 give-ways forgets the one it made longest ago, not
/// the one whose instance's clock is furthest behind (janiform#191). 63
/// instances that are gone, as restarted processes leave a persistent
/// store, were given way to when their clocks read one instant; then `x`
/// and `y`, whose clocks are much further behind, are. Both stay in their
/// cooldown, and so do the 62 made last before them, 64 in all. By the
/// clocks, each would be the first forgotten when the other was given way
/// to, and the two would take turns for ever. A clock that then steps
/// further back ends no cooldown either.
pub(super) async fn issuance_cooldown_outlives_give_ways_made_before_it(
    stores: [Arc<dyn GrantStore>; 2],
) -> Outcome {
    for i in GONE {
        give_way(&stores, 100_000 + i, &gone(i), 50_000).await?;
    }
    give_way(&stores, 100_063, "x", 2_000).await?;
    give_way(&stores, 100_064, "y", 1_000).await?;
    still_cooling(&stores, 100_065, "x", 2_060).await?;
    still_cooling(&stores, 100_066, "y", 1_060).await?;
    // `x`'s clock steps back 1,500 s. Its new dispute lasts 60 s, and the
    // cooldown alone refuses it: the wait is the cooldown's, capped.
    let c = |instance, secs| charge_as(&stores, instance, at(T0 + secs));
    ensure_eq!(c("good", 100_067).await?, charged(), "the correct clock");
    ensure_eq!(
        c("x", 500).await?,
        disputed(99_567_000, 60_000),
        "x, stepped back"
    );
    ensure_eq!(
        c("x", 560).await?,
        disputed(99_507_000, 60_000),
        "x, stepped back, 60 s on"
    );
    // With `x`'s and `y`'s, the 62 made last of the others are the 64 a
    // store must keep. Only the first, `gone(0)`'s, may be forgotten, and
    // need not be, so nothing is asked of it.
    for i in GONE.skip(1) {
        still_cooling(&stores, 100_067 + i, &gone(i), 50_060).await?;
    }
    Ok(())
}

/// The order is of each instance's last give-way, not its first
/// (janiform#191). `x` is given way to, then 63 others, then `x` again,
/// once its cooldown has ended; the next, `y`, must not cost `x` its new
/// cooldown.
pub(super) async fn issuance_give_way_again_is_the_latest(
    stores: [Arc<dyn GrantStore>; 2],
) -> Outcome {
    give_way(&stores, 100_000, "x", 2_000).await?;
    for i in GONE {
        give_way(&stores, 100_001 + i, &gone(i), 50_000).await?;
    }
    give_way(&stores, 100_064, "x", 2_120).await?;
    give_way(&stores, 100_065, "y", 1_000).await?;
    still_cooling(&stores, 100_066, "x", 2_180).await
}

/// The wait a disputed caller is told counts at most 60 s of its cooldown
/// (janiform#55). An instance given way to whose clock is then stepped
/// back a day is still in its cooldown for a day on that clock, but is
/// told to come back in 60 s, not a day: once as its dispute begins, and
/// again 60 s on, when the dispute has lasted 60 s and only the cooldown
/// refuses it (D35).
pub(super) async fn issuance_cooldown_wait_is_at_most_60_s(
    stores: [Arc<dyn GrantStore>; 2],
) -> Outcome {
    let c = |instance, secs| charge_as(&stores, instance, at(T0 + secs));
    ensure_eq!(c("good", 100_000).await?, charged(), "the correct clock");
    ensure_eq!(
        c("x", 95_000).await?,
        disputed(5_000_000, 60_000),
        "x, behind"
    );
    ensure_eq!(c("x", 95_060).await?, exhausted(1000), "given way");
    ensure_eq!(c("good", 100_001).await?, charged(), "the correct clock");
    // `x`'s clock is stepped back a day: its cooldown ends at 95,120 s on
    // it, 86,460 s on, but the wait it is told is 60 s.
    let back = 95_060 - 86_400;
    ensure_eq!(
        c("x", back).await?,
        disputed((100_001 - back) * 1000, 60_000),
        "x stepped back a day"
    );
    // 60 s into that dispute, only the cooldown refuses it: still 60 s.
    ensure_eq!(
        c("x", back + 60).await?,
        disputed((100_001 - back - 60) * 1000, 60_000),
        "the cooldown's wait, capped"
    );
    Ok(())
}

/// Shares are one bucket exactly when they are equal (D57): a principal's
/// share holds its own 2 however it is charged; another subject, the same
/// subject at another issuer, and a client whose id is that subject each
/// have their own, all within the deployment's 8. Pairs that one joined
/// string would confuse, for any separator, are distinct shares too (the
/// case tries the common ones: none, `:`, `/`, `|`, NUL and a space).
pub(super) async fn issuance_shares(stores: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let limit = IssuanceLimit {
        deployment: bucket(8, 1000),
        client: bucket(2, 2000),
    };
    let s = &stores;
    let c = |share: IssuanceShare| async move { charge(s, &share, &limit, "i", ms(0)).await };
    let alice = || principal("https://idp.test", "alice");
    ensure_eq!(c(alice()).await?, charged(), "alice's first");
    ensure_eq!(c(alice()).await?, charged(), "alice's second");
    ensure_eq!(c(alice()).await?, exhausted(2000), "alice's share is spent");
    for (other, what) in [
        (principal("https://idp.test", "bob"), "another subject"),
        (principal("https://other.test", "alice"), "another issuer"),
        (share("alice"), "a client of that id"),
    ] {
        ensure_eq!(c(other.clone()).await?, charged(), "{what}");
        ensure_eq!(c(other.clone()).await?, charged(), "{what}");
        ensure_eq!(c(other).await?, exhausted(2000), "{what}: its own 2");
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
    for one_share in &shares {
        ensure_eq!(
            charge(s, one_share, &one, "i", at_z).await?,
            charged(),
            "{one_share:?}, a share of its own"
        );
    }
    // The control: a second charge of any of them is refused, so each
    // charge above found a share of its own.
    ensure_eq!(
        charge(s, &shares[0], &one, "i", at_z).await?,
        exhausted(10_000),
        "one charge per share"
    );
    Ok(())
}
