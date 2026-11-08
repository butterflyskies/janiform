//! The contract's races for the admission caps (invariants 30 and 43)
//! and the issuance limit (D35), through both handles at once
//! (increment 6). Each fills a cap to four short of full one call at a
//! time, then sends eight calls together, alternating handles, and
//! expects exactly as many through as the cap had room for. A store
//! that counts and then writes in two steps, letting another call count
//! between them, lets more through: on a networked backend that is two
//! statements with no lock between them.
//!
//! The grant races put one code per racer, so they send as many racers
//! as the code caps let them put, up to eight, and leave room below the
//! grant cap for half of them. With a code cap of one, a lone racer would
//! have room and the race would go over nothing, so the contract names
//! that race among the cases not run.
//!
//! A take is also raced against `revoke_client` and `revoke_subject`
//! (invariants 45, 49), each order once: a revocation done in two steps,
//! with a take landing between them, leaves a grant that activates.

use std::sync::Arc;
use std::time::Duration;

use super::{at, code, issue, join_all, ok, ContractCaps, Outcome, DAY, T0, UPSTREAM};
use crate::grants::{
    CodePut, CodeRecord, CodeTake, GrantActivation, GrantId, GrantStore, GrantStoreError,
    InstanceId, IssuanceBucket, IssuanceCharge, IssuanceLimit, IssuanceShare,
};
use crate::principal::{ClientId, IssuerId, SubjectId};
use crate::BoxFut;

/// How many calls each race sends at once.
pub(super) const RACERS: usize = 8;

/// The handle racer `i` uses: the two in turn.
fn handle(stores: &[Arc<dyn GrantStore>; 2], i: usize) -> Arc<dyn GrantStore> {
    stores[i % 2].clone()
}

/// Puts `make(i)` for `i` in `0..pre`, one at a time, each `Stored`; then
/// `make(i)` for the next [`RACERS`] together; expects exactly `room`
/// of those `Stored` and the rest `AtCapacity`, then one more refused.
async fn race_puts(
    stores: &[Arc<dyn GrantStore>; 2],
    pre: usize,
    room: usize,
    make: impl Fn(usize) -> CodeRecord,
    cap: &str,
) -> Outcome {
    for i in 0..pre {
        let got = ok("put_code", stores[i % 2].put_code(make(i), at(T0)).await)?;
        ensure!(
            got == CodePut::Stored,
            "code {i} put one at a time, below the {cap}: {got:?}"
        );
    }
    let racing: Vec<BoxFut<'static, Result<CodePut, GrantStoreError>>> = (pre..pre + RACERS)
        .map(|i| {
            let s = handle(stores, i);
            let c = make(i);
            Box::pin(async move { s.put_code(c, at(T0)).await }) as BoxFut<'static, _>
        })
        .collect();
    let mut stored = 0;
    for got in join_all(racing).await {
        match ok("put_code", got)? {
            CodePut::Stored => stored += 1,
            CodePut::AtCapacity => {}
        }
    }
    ensure!(
        stored == room.min(RACERS),
        "{stored} of {RACERS} racing puts were stored with room for {} under the {cap}",
        room.min(RACERS)
    );
    let over = ok(
        "put_code",
        stores[1].put_code(make(pre + RACERS), at(T0)).await,
    )?;
    ensure!(
        over == CodePut::AtCapacity,
        "a put after the race, the {cap} full: {over:?}"
    );
    Ok(())
}

/// The room a race of puts finds below a cap of `n`, after `n − 4` puts.
fn split(n: usize) -> (usize, usize) {
    let pre = n.saturating_sub(4);
    (pre, n - pre)
}

/// Puts racing for one principal at one client stop at the lowest cap
/// that holds them (invariant 30, D54), across both handles.
pub(super) async fn code_cap_race_per_principal(
    stores: [Arc<dyn GrantStore>; 2],
    caps: ContractCaps,
) -> Outcome {
    let n = caps
        .codes_per_principal
        .min(caps.codes_per_principal_total)
        .min(caps.codes_per_client);
    let (pre, room) = split(n);
    race_puts(
        &stores,
        pre,
        room,
        |i| code(&format!("rpp-{i}"), "contract-client", "alice"),
        "cap per principal",
    )
    .await
}

/// Puts racing for one principal, each at another client, stop at the
/// cap across clients (invariant 43, D57), across both handles.
pub(super) async fn code_cap_race_across_clients(
    stores: [Arc<dyn GrantStore>; 2],
    caps: ContractCaps,
) -> Outcome {
    let (pre, room) = split(caps.codes_per_principal_total);
    race_puts(
        &stores,
        pre,
        room,
        |i| {
            code(
                &format!("rpt-{i}"),
                &format!("contract-client-{i}"),
                "alice",
            )
        },
        "cap across clients",
    )
    .await
}

/// Puts racing at one client, each for another principal, stop at the
/// client's cap (invariant 30), across both handles.
pub(super) async fn code_cap_race_per_client(
    stores: [Arc<dyn GrantStore>; 2],
    caps: ContractCaps,
) -> Outcome {
    let (pre, room) = split(caps.codes_per_client);
    race_puts(
        &stores,
        pre,
        room,
        |i| {
            code(
                &format!("rpc-{i}"),
                "contract-client",
                &format!("person-{i}"),
            )
        },
        "cap per client",
    )
    .await
}

/// Makes grants from `make(i)` for `i` in `0..pre`, one at a time; puts
/// `m` more codes; takes those together, and expects exactly the room
/// left below the grant cap `Fresh` and the rest `AtCapacity` (invariant
/// 30, D38).
async fn race_takes(
    stores: &[Arc<dyn GrantStore>; 2],
    caps: ContractCaps,
    m: usize,
    make: impl Fn(usize) -> CodeRecord,
    cap: &str,
) -> Outcome {
    // Room for half the racers, so the race goes over the cap however few
    // codes the code caps let it put.
    let room = (m / 2).max(1).min(caps.grants);
    let pre = caps.grants - room;
    for i in 0..pre {
        let c = make(i);
        let digest = c.digest;
        let put = ok("put_code", stores[0].put_code(c, at(T0)).await)?;
        ensure!(put == CodePut::Stored, "code {i}, one at a time: {put:?}");
        let grant = GrantId::new(format!("contract-race-grant-{i}"));
        let took = ok(
            "take_code",
            stores[1].take_code(&digest, &grant, at(T0)).await,
        )?;
        ensure!(
            matches!(took, CodeTake::Fresh { .. }),
            "take {i}, one at a time, below the {cap}: {took:?}"
        );
    }
    let mut digests = Vec::new();
    for i in pre..pre + m {
        let c = make(i);
        digests.push((i, c.digest));
        let put = ok("put_code", stores[0].put_code(c, at(T0)).await)?;
        ensure!(put == CodePut::Stored, "racing code {i}: {put:?}");
    }
    let racing: Vec<BoxFut<'static, Result<CodeTake, GrantStoreError>>> = digests
        .into_iter()
        .map(|(i, digest)| {
            let s = handle(stores, i);
            let grant = GrantId::new(format!("contract-race-grant-{i}"));
            Box::pin(async move { s.take_code(&digest, &grant, at(T0)).await })
                as BoxFut<'static, _>
        })
        .collect();
    let mut fresh = 0;
    for got in join_all(racing).await {
        match ok("take_code", got)? {
            CodeTake::Fresh { .. } => fresh += 1,
            CodeTake::AtCapacity => {}
            other => return Err(format!("a racing take of its own code answered {other:?}")),
        }
    }
    ensure!(
        fresh == room.min(m),
        "{fresh} of {m} racing takes were fresh with room for {} under the {cap}",
        room.min(m)
    );
    Ok(())
}

/// Takes racing for one client, each of another principal's code, stop at
/// the cap of live grants per client (invariant 30), across both handles.
pub(super) async fn grant_cap_race_per_client(
    stores: [Arc<dyn GrantStore>; 2],
    caps: ContractCaps,
) -> Outcome {
    let m = RACERS.min(caps.codes_per_client);
    race_takes(
        &stores,
        caps,
        m,
        |i| {
            code(
                &format!("rgc-{i}"),
                "contract-client",
                &format!("person-{i}"),
            )
        },
        "grant cap per client",
    )
    .await
}

/// Takes racing for one principal, each of a code at another client, stop
/// at the cap of live grants per principal (invariant 30), across both
/// handles.
pub(super) async fn grant_cap_race_per_principal(
    stores: [Arc<dyn GrantStore>; 2],
    caps: ContractCaps,
) -> Outcome {
    let m = RACERS.min(caps.codes_per_principal_total);
    race_takes(
        &stores,
        caps,
        m,
        |i| {
            code(
                &format!("rgp-{i}"),
                &format!("contract-client-{i}"),
                "alice",
            )
        },
        "grant cap per principal",
    )
    .await
}

/// One racing call's answer: a take's, or a revocation's, with the
/// generation `revoke_subject` advanced the subject to.
enum Raced {
    Took(Box<CodeTake>),
    Revoked(Option<u64>),
}

/// A revocation to race against a take, answering the generation it
/// advanced the subject to, if it did.
type Revoke = BoxFut<'static, Result<Option<u64>, GrantStoreError>>;

/// Puts a code of `client` for `subject` through the first handle, then
/// races its take there against `revoke`, made on the second, polled
/// first when `revoke_first`. The take is ordered wholly before the
/// revocation, and its grant is revoked, or wholly after it, and finds no
/// code: a take that answers `Fresh` makes a grant that never activates,
/// unless it read the generation the revocation advanced to.
async fn race_take_against(
    a: &Arc<dyn GrantStore>,
    name: &str,
    client: &str,
    subject: &str,
    revoke_first: bool,
    revoke: Revoke,
) -> Outcome {
    let c = code(name, client, subject);
    let digest = c.digest;
    let put = ok("put_code", a.put_code(c, at(T0)).await)?;
    ensure!(put == CodePut::Stored, "put_code of {name}: {put:?}");
    let grant = GrantId::new(format!("contract-grant-{name}"));
    let revoking: BoxFut<'static, Result<Raced, GrantStoreError>> =
        Box::pin(async move { revoke.await.map(Raced::Revoked) });
    let taking: BoxFut<'static, Result<Raced, GrantStoreError>> = {
        let (s, g) = (a.clone(), grant.clone());
        Box::pin(async move {
            s.take_code(&digest, &g, at(T0 + 1))
                .await
                .map(|t| Raced::Took(Box::new(t)))
        })
    };
    let racing = if revoke_first {
        vec![revoking, taking]
    } else {
        vec![taking, revoking]
    };
    let (mut took, mut advanced) = (None, None);
    for answer in join_all(racing).await {
        match ok("a racing call", answer)? {
            Raced::Took(t) => took = Some(*t),
            Raced::Revoked(g) => advanced = g,
        }
    }
    if let Some(CodeTake::Fresh { generation, .. }) = took {
        let token = format!("contract-{name}-r0");
        let got = ok(
            "activate_grant",
            a.activate_grant(&grant, Some(issue(&token, T0 + 7 * DAY)), at(T0 + 400))
                .await,
        )?;
        ensure!(
            got == GrantActivation::Revoked || advanced == Some(generation),
            "{name}: a take racing the revocation, fresh at generation {generation} (the \
             revocation's: {advanced:?}), made a grant that activated: {got:?}"
        );
    }
    Ok(())
}

/// A take racing `revoke_client` never makes a grant that activates
/// (invariant 49), whichever call is polled first. A store that revokes
/// the client's grants and forgets its codes in two steps lets a take
/// land between them: a revoked client mints.
pub(super) async fn take_racing_revoke_client([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    for (name, client, first) in [
        ("trc-1", "https://meta.contract.test/race-1", true),
        ("trc-2", "https://meta.contract.test/race-2", false),
    ] {
        let s = b.clone();
        let revoke: Revoke = Box::pin(async move {
            s.revoke_client(&ClientId::new(client), at(T0 + 1))
                .await
                .map(|_| None)
        });
        race_take_against(&a, name, client, "alice", first, revoke).await?;
    }
    Ok(())
}

/// A take racing `revoke_subject` never makes a grant that activates at
/// the old generation (invariant 45), whichever call is polled first. A
/// store that revokes the principal's grants, then forgets its codes and
/// advances the generation in a second step, lets a take land between
/// them at the old generation.
pub(super) async fn take_racing_revoke_subject([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    for (name, subject, first) in [("trs-1", "alice", true), ("trs-2", "bob", false)] {
        let s = b.clone();
        let revoke: Revoke = Box::pin(async move {
            s.revoke_subject(
                &IssuerId::new(UPSTREAM),
                &SubjectId::new(subject),
                at(T0 + 1),
            )
            .await
            .map(|r| Some(r.generation))
        });
        race_take_against(&a, name, "contract-client", subject, first, revoke).await?;
    }
    Ok(())
}

/// Charges racing at one instant, through both handles, take exactly what
/// the buckets hold: 16 charges of one share of 5 take 5; then 16 of four
/// shares of 4, from a deployment of 6, take 6, and the refused ones take
/// nothing from it, so a second on it holds exactly one (D35).
pub(super) async fn issuance_charge_race([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let stores = [a, b];
    let race = |limit: IssuanceLimit, share: fn(usize) -> IssuanceShare, secs: u64| {
        let racing: Vec<BoxFut<'static, Result<IssuanceCharge, GrantStoreError>>> = (0..16)
            .map(|i| {
                let s = handle(&stores, i);
                Box::pin(async move {
                    s.charge_issuance(
                        &share(i),
                        &limit,
                        &InstanceId::new(format!("contract-{}", i % 2)),
                        at(T0 + secs),
                    )
                    .await
                }) as BoxFut<'static, _>
            })
            .collect();
        join_all(racing)
    };
    let count = |got: Vec<Result<IssuanceCharge, GrantStoreError>>| -> Result<usize, String> {
        let mut n = 0;
        for g in got {
            if ok("charge_issuance", g)? == IssuanceCharge::Charged {
                n += 1;
            }
        }
        Ok(n)
    };
    let bucket = |capacity, secs| IssuanceBucket {
        capacity,
        interval: Duration::from_secs(secs),
    };
    let one = IssuanceLimit {
        deployment: bucket(1000, 1),
        client: bucket(5, 1),
    };
    let n = count(
        race(
            one,
            |_| IssuanceShare::Client(ClientId::new("contract-one")),
            0,
        )
        .await,
    )?;
    ensure!(n == 5, "{n} of 16 racing charges of one share of 5");
    let several = IssuanceLimit {
        deployment: bucket(6, 1),
        client: bucket(4, 1),
    };
    // An hour on, so the first race's buckets are full again.
    let n = count(
        race(
            several,
            |i| IssuanceShare::Client(ClientId::new(format!("contract-c{}", i % 4))),
            3600,
        )
        .await,
    )?;
    ensure!(n == 6, "{n} of 16 racing charges from a deployment of 6");
    let next = |share: &'static str| {
        ok_charge(
            &stores[0],
            IssuanceShare::Client(ClientId::new(share)),
            several,
            T0 + 3601,
        )
    };
    let fresh = next("contract-fresh").await?;
    ensure!(
        fresh == IssuanceCharge::Charged,
        "a second after the race, the deployment's one regained: {fresh:?}"
    );
    let again = next("contract-fresh-2").await?;
    ensure!(
        matches!(again, IssuanceCharge::Exhausted { .. }),
        "a second after the race, a second charge: the refused racers took from the \
         deployment? {again:?}"
    );
    Ok(())
}

async fn ok_charge(
    store: &Arc<dyn GrantStore>,
    share: IssuanceShare,
    limit: IssuanceLimit,
    secs: u64,
) -> Result<IssuanceCharge, String> {
    ok(
        "charge_issuance",
        store
            .charge_issuance(&share, &limit, &InstanceId::new("contract-0"), at(secs))
            .await,
    )
}
