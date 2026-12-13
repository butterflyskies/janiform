//! The contract's restart case (invariant 52; D30's restart; increment
//! 6), run only for a store opened with [`super::ContractStores::with_reopen`].
//! It writes one of everything the store keeps, drops every handle, opens
//! the store again on the same data, and expects every answer an
//! uninterrupted store would give. What the contract lets a store forget
//! (a revoked grant, D47; an instance's dispute) is never asked about in
//! a way that needs it kept.
//!
//! Each grant is of its own principal at its own client, so any caps of
//! one or more leave room for it, but for those that fill a cap before
//! the restart, each cap by a principal or a client of its own: ivy the
//! grant cap per principal, mae's client the grant cap per client, jack
//! the lowest code cap at one client, kit's client the code cap per
//! client, and lee the code cap across clients. A store that counts in
//! the process what one of its caps holds admits them again after it.
//! Deletions are asked about as writes are: a `Pending` grant revoked, a
//! code forgotten by `revoke_client` and one by `revoke_subject`, an
//! `Active` and a `Pending` grant revoked by `revoke_client`, a consent
//! revoked, and one narrowed, each before the restart, stay so after it.
//! A store that kept the client's grants, or the wider consent, in its
//! data would let a revoked client mint again (invariant 49), or skip the
//! consent page for a scope withdrawn (D13), once it restarted.
//!
//! A reopen answers new handles: the case keeps a [`Weak`] of each handle
//! it was given, and fails if any is still held once it has dropped them,
//! before `reopen` or after it. A reopen that handed back the handles it
//! was given would pass every check below without a restart.

use std::sync::{Arc, Weak};
use std::time::Duration;

use super::{
    active, at, code, issue, ok, ContractCaps, Outcome, Reopen, DAY, OWN, RESOURCE, T0, UPSTREAM,
};
use crate::grants::{
    AssertionUse, CodePut, CodeTake, GrantActivation, GrantId, GrantStore, InstanceId,
    IssuanceBucket, IssuanceCharge, IssuanceLimit, IssuanceShare, RefreshRotation, Revocation,
    RevocationPage, SubjectRevocation, TokenDigest,
};
use crate::principal::{ClientId, IssuerId, SubjectId};

fn limit() -> IssuanceLimit {
    let b = IssuanceBucket {
        capacity: 4,
        interval: Duration::from_secs(1),
    };
    IssuanceLimit {
        deployment: b,
        client: b,
    }
}

/// One charge for the share named after `instance`, at `T0 + secs`.
async fn charge(
    store: &dyn GrantStore,
    instance: &str,
    secs: u64,
) -> Result<IssuanceCharge, String> {
    ok(
        "charge_issuance",
        store
            .charge_issuance(
                &IssuanceShare::Client(ClientId::new(instance)),
                &limit(),
                &InstanceId::new(instance),
                at(T0 + secs),
            )
            .await,
    )
}

fn disputed(behind_ms: u64, retry_after_ms: u64) -> IssuanceCharge {
    IssuanceCharge::ClockDisputed {
        behind: Duration::from_millis(behind_ms),
        retry_after: Duration::from_millis(retry_after_ms),
    }
}

fn exhausted(retry_after_ms: u64) -> IssuanceCharge {
    IssuanceCharge::Exhausted {
        retry_after: Duration::from_millis(retry_after_ms),
    }
}

/// Fails unless every handle `given` is gone.
fn ensure_dropped(given: &[Weak<dyn GrantStore>; 2], when: &str) -> Outcome {
    ensure!(
        given.iter().all(|w| w.upgrade().is_none()),
        "a handle the restart case was given and dropped is still held {when}: a reopen \
         answers new handles onto the same data, not the ones it was given"
    );
    Ok(())
}

/// What [`write_everything`] wrote, for [`check_everything`] to ask about.
pub(super) struct Written {
    client: ClientId,
    upstream: IssuerId,
    own: IssuerId,
    svc: SubjectId,
    jti: &'static str,
    live_digest: TokenDigest,
    g1: GrantId,
    r0: TokenDigest,
    r1: TokenDigest,
    g2: GrantId,
    bob: SubjectRevocation,
    before: RevocationPage,
    scope: Vec<String>,
    hana: SubjectId,
    ines: SubjectId,
    narrow: Vec<String>,
    g5: GrantId,
    g_lena: GrantId,
    g_mona: GrantId,
    docs_digest: TokenDigest,
    bobs_digest: TokenDigest,
}

/// What came between [`write_everything`] and [`check_everything`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Between {
    /// A restart onto the same data: every answer is the uninterrupted
    /// store's, the issuance buckets, give-ways and the list's cursor
    /// included.
    Restart,
    /// An export imported into an empty store of the same kind (ADR-0023
    /// D100, D104): every answer is the source's but those of what no
    /// export carries. The target's buckets are full, its instances
    /// undisputed, and its list numbered anew, so a cursor the source
    /// answered means nothing there and is not asked with.
    Import,
}

/// Every operation answers after a restart as it would without one
/// (invariant 52).
pub(super) async fn restart(
    [a, b]: [Arc<dyn GrantStore>; 2],
    reopen: Reopen<dyn GrantStore>,
    caps: ContractCaps,
) -> Outcome {
    let written = write_everything(&*a, &*b, caps).await?;

    // ----- The restart -----

    let given = [Arc::downgrade(&a), Arc::downgrade(&b)];
    drop((a, b));
    ensure_dropped(&given, "before reopen")?;
    let [c, d] = reopen().await.map_err(|e| format!("reopen failed: {e}"))?;
    ensure_dropped(&given, "after reopen")?;
    check_everything(&*c, &*d, written, Between::Restart).await
}

/// Writes one of everything a store keeps, through `a` and `b`, two
/// handles onto one store, at `T0` to `T0 + 2` (the issuance buckets at
/// `T0 + 10_000`).
pub(super) async fn write_everything(
    a: &dyn GrantStore,
    b: &dyn GrantStore,
    caps: ContractCaps,
) -> Result<Written, String> {
    let client = ClientId::new("contract-client");
    let upstream = IssuerId::new(UPSTREAM);
    let own = IssuerId::new(OWN);
    let svc = SubjectId::new("contract-svc-restart");
    let jti = "contract-restart-jti";

    // ----- Before: one of everything the store keeps -----

    // A used assertion.
    ensure_eq!(
        ok(
            "use_assertion",
            a.use_assertion(&client, jti, at(T0 + 60), at(T0)).await
        )?,
        AssertionUse::Fresh,
        "a first use, before the restart"
    );
    // A live code.
    let live = code("rs-live", "contract-client-live", "dave");
    let live_digest = live.digest;
    ensure_eq!(
        ok("put_code", a.put_code(live, at(T0)).await)?,
        CodePut::Stored,
        "a code left live"
    );
    // An active grant whose first token is used: its code is a tombstone.
    let g1 = active(a, "rs-1", "contract-client-1", "alice", "contract-rs-r0").await?;
    let r0 = TokenDigest::of("contract-rs-r0");
    let r1 = TokenDigest::of("contract-rs-r1");
    ensure_eq!(
        ok(
            "rotate_refresh",
            b.rotate_refresh(
                &r0,
                issue("contract-rs-r1", T0 + 8 * DAY),
                at(T0 + 1),
                at(T0 + 401)
            )
            .await
        )?,
        RefreshRotation::Rotated(g1.clone()),
        "a rotation before the restart"
    );
    // A pending grant.
    let pending = code("rs-2", "contract-client-2", "carol");
    let pending_digest = pending.digest;
    ok("put_code", a.put_code(pending, at(T0)).await)?;
    let g2 = GrantId::new("contract-grant-rs-2");
    let took = ok("take_code", b.take_code(&pending_digest, &g2, at(T0)).await)?;
    ensure!(
        matches!(took, CodeTake::Fresh { .. }),
        "a take before the restart: {took:?}"
    );
    // A subject revoked, with a grant and a live code: its generation has
    // advanced, and the code is forgotten.
    active(a, "rs-3", "contract-client-3", "bob", "contract-rs-b0").await?;
    let bobs = code("rs-bob-live", "contract-client-6", "bob");
    let bobs_digest = bobs.digest;
    ensure_eq!(
        ok("put_code", a.put_code(bobs, at(T0)).await)?,
        CodePut::Stored,
        "bob's code, left live until his revocation"
    );
    let bob = ok(
        "revoke_subject",
        b.revoke_subject(&upstream, &SubjectId::new("bob"), at(T0 + 2))
            .await,
    )?;
    // A service subject's `live_until`.
    ok(
        "issue_service",
        a.issue_service(&own, &svc, at(T0 + 300)).await,
    )?;
    // A token's entry on the list, and a poll's cursor past it.
    ok(
        "revoke_token",
        a.revoke_token(&own, "contract-rs-token", at(T0 + 300), at(T0 + 2))
            .await,
    )?;
    let before = ok(
        "revocations_since",
        b.revocations_since(None, at(T0 + 2)).await,
    )?;
    // The issuance buckets, spent by a correct clock, and a give-way to a
    // clock behind, whose cooldown outlasts the restart.
    for i in 0..4 {
        ensure_eq!(
            charge(a, "good", 10_000).await?,
            IssuanceCharge::Charged,
            "charge {i} of the correct clock"
        );
    }
    ensure_eq!(
        charge(a, "good", 10_000).await?,
        exhausted(1000),
        "the correct clock, both buckets spent"
    );
    ensure_eq!(
        charge(b, "x", 5_000).await?,
        disputed(5_000_000, 60_000),
        "a clock behind"
    );
    ensure_eq!(
        charge(b, "x", 5_060).await?,
        exhausted(1000),
        "given way to the clock behind"
    );
    // A remembered consent.
    let scope = vec!["notes:read".to_string(), "notes:write".to_string()];
    ok(
        "put_consent",
        a.put_consent(
            &upstream,
            &SubjectId::new("alice"),
            &client,
            RESOURCE,
            &scope,
        )
        .await,
    )?;
    // A consent remembered, then revoked.
    let hana = SubjectId::new("hana");
    ok(
        "put_consent",
        a.put_consent(&upstream, &hana, &client, RESOURCE, &scope)
            .await,
    )?;
    ok(
        "revoke_consent",
        b.revoke_consent(&upstream, &hana, &client, RESOURCE).await,
    )?;
    // A Pending grant, revoked.
    let revoked_pending = code("rs-5", "contract-client-5", "frank");
    let revoked_pending_digest = revoked_pending.digest;
    ok("put_code", a.put_code(revoked_pending, at(T0)).await)?;
    let g5 = GrantId::new("contract-grant-rs-5");
    let took = ok(
        "take_code",
        b.take_code(&revoked_pending_digest, &g5, at(T0)).await,
    )?;
    ensure!(
        matches!(took, CodeTake::Fresh { .. }),
        "frank's take before the restart: {took:?}"
    );
    ok("revoke_grant", a.revoke_grant(&g5, at(T0 + 2)).await)?;
    // A client revoked, with an Active grant and a live code, and another
    // with a Pending grant: the grants are revoked and the code forgotten.
    let doc = ClientId::new("https://meta.contract.test/restart");
    let g_lena = active(a, "rs-doc-lena", doc.as_str(), "lena", "contract-rs-l0").await?;
    let doc2 = ClientId::new("https://meta.contract.test/restart-2");
    let monas = code("rs-doc-mona", doc2.as_str(), "mona");
    let monas_digest = monas.digest;
    ok("put_code", a.put_code(monas, at(T0)).await)?;
    let g_mona = GrantId::new("contract-grant-rs-doc-mona");
    let took = ok(
        "take_code",
        b.take_code(&monas_digest, &g_mona, at(T0)).await,
    )?;
    ensure!(
        matches!(took, CodeTake::Fresh { .. }),
        "mona's take before the restart: {took:?}"
    );
    let docs = code("rs-doc", doc.as_str(), "gina");
    let docs_digest = docs.digest;
    ensure_eq!(
        ok("put_code", a.put_code(docs, at(T0)).await)?,
        CodePut::Stored,
        "gina's code at the client, left live until its revocation"
    );
    ok("revoke_client", b.revoke_client(&doc, at(T0 + 2)).await)?;
    ok("revoke_client", a.revoke_client(&doc2, at(T0 + 2)).await)?;
    // A consent remembered, then narrowed.
    let ines = SubjectId::new("ines");
    let narrow = vec!["notes:read".to_string()];
    for s in [&scope, &narrow] {
        ok(
            "put_consent",
            a.put_consent(&upstream, &ines, &client, RESOURCE, s).await,
        )?;
    }
    // Ivy's grants fill the grant cap, each at its own client; Jack's
    // live codes fill the lowest code cap at one client.
    for i in 0..caps.grants {
        let c = code(
            &format!("rs-ivy-{i}"),
            &format!("contract-client-ivy-{i}"),
            "ivy",
        );
        let digest = c.digest;
        ok("put_code", a.put_code(c, at(T0)).await)?;
        let took = ok(
            "take_code",
            b.take_code(
                &digest,
                &GrantId::new(format!("contract-grant-rs-ivy-{i}")),
                at(T0),
            )
            .await,
        )?;
        ensure!(
            matches!(took, CodeTake::Fresh { .. }),
            "ivy's take {i}, below the grant cap: {took:?}"
        );
    }
    let jacks = caps
        .codes_per_principal
        .min(caps.codes_per_principal_total)
        .min(caps.codes_per_client);
    for i in 0..jacks {
        ensure_eq!(
            ok(
                "put_code",
                a.put_code(
                    code(&format!("rs-jack-{i}"), "contract-client-jack", "jack"),
                    at(T0)
                )
                .await
            )?,
            CodePut::Stored,
            "jack's code {i}, below the code caps"
        );
    }
    // Mae's client fills the grant cap per client, each grant of its own
    // principal; kit's client fills the code cap per client, each code of
    // its own principal; lee fills the code cap across clients, one code
    // at each client.
    for i in 0..caps.grants {
        let c = code(
            &format!("rs-mae-{i}"),
            "contract-client-mae",
            &format!("mae-{i}"),
        );
        let digest = c.digest;
        ok("put_code", a.put_code(c, at(T0)).await)?;
        let took = ok(
            "take_code",
            b.take_code(
                &digest,
                &GrantId::new(format!("contract-grant-rs-mae-{i}")),
                at(T0),
            )
            .await,
        )?;
        ensure!(
            matches!(took, CodeTake::Fresh { .. }),
            "the take of mae-{i}'s code, below the grant cap per client: {took:?}"
        );
    }
    for i in 0..caps.codes_per_client {
        let c = code(
            &format!("rs-kit-{i}"),
            "contract-client-kit",
            &format!("kit-{i}"),
        );
        ensure_eq!(
            ok("put_code", a.put_code(c, at(T0)).await)?,
            CodePut::Stored,
            "kit-{i}'s code, below the code cap per client"
        );
    }
    for i in 0..caps.codes_per_principal_total {
        let c = code(
            &format!("rs-lee-{i}"),
            &format!("contract-client-lee-{i}"),
            "lee",
        );
        ensure_eq!(
            ok("put_code", b.put_code(c, at(T0)).await)?,
            CodePut::Stored,
            "lee's code {i}, below the code cap across clients"
        );
    }

    Ok(Written {
        client,
        upstream,
        own,
        svc,
        jti,
        live_digest,
        g1,
        r0,
        r1,
        g2,
        bob,
        before,
        scope,
        hana,
        ines,
        narrow,
        g5,
        g_lena,
        g_mona,
        docs_digest,
        bobs_digest,
    })
}

/// Asks `c` and `d`, two handles onto the store [`write_everything`] wrote
/// before `between`, from `T0 + 1` to `T0 + 6`, and expects every answer
/// an uninterrupted store would give, but those `between` says.
pub(super) async fn check_everything(
    c: &dyn GrantStore,
    d: &dyn GrantStore,
    written: Written,
    between: Between,
) -> Outcome {
    let Written {
        client,
        upstream,
        own,
        svc,
        jti,
        live_digest,
        g1,
        r0,
        r1,
        g2,
        bob,
        before,
        scope,
        hana,
        ines,
        narrow,
        g5,
        g_lena,
        g_mona,
        docs_digest,
        bobs_digest,
    } = written;

    // ----- After: as if uninterrupted -----

    ensure_eq!(
        ok(
            "use_assertion",
            c.use_assertion(&client, jti, at(T0 + 60), at(T0 + 1)).await
        )?,
        AssertionUse::Replayed,
        "the used jti after the restart"
    );
    let took = ok(
        "take_code",
        d.take_code(
            &live_digest,
            &GrantId::new("contract-grant-rs-live"),
            at(T0 + 3),
        )
        .await,
    )?;
    ensure!(
        matches!(took, CodeTake::Fresh { generation: 0, .. }),
        "the live code after the restart: {took:?}"
    );
    let replay = ok(
        "take_code",
        c.take_code(
            &TokenDigest::of("contract-code-rs-1"),
            &GrantId::new("contract-grant-rs-1-again"),
            at(T0 + 3),
        )
        .await,
    )?;
    ensure_eq!(
        replay,
        CodeTake::Redeemed { grant: g1.clone() },
        "the taken code's tombstone after the restart"
    );
    let used = ok("refresh", d.refresh(&r0).await)?;
    ensure!(
        used.as_ref()
            .is_some_and(|v| v.used && !v.revoked && v.grant == g1 && v.generation == 0),
        "the used token after the restart: {used:?}"
    );
    let current = ok("refresh", d.refresh(&r1).await)?;
    ensure!(
        current.as_ref().is_some_and(|v| !v.used && !v.revoked),
        "the current token after the restart: {current:?}"
    );
    ensure_eq!(
        ok(
            "activate_grant",
            c.activate_grant(
                &g2,
                Some(issue("contract-rs-p0", T0 + 7 * DAY)),
                at(T0 + 400)
            )
            .await
        )?,
        GrantActivation::Activated,
        "the pending grant after the restart"
    );
    ensure_eq!(
        ok(
            "rotate_refresh",
            d.rotate_refresh(
                &r1,
                issue("contract-rs-r2", T0 + 8 * DAY),
                at(T0 + 4),
                at(T0 + 404)
            )
            .await
        )?,
        RefreshRotation::Rotated(g1.clone()),
        "the current token rotates after the restart"
    );
    ensure_eq!(
        ok(
            "rotate_refresh",
            c.rotate_refresh(
                &r0,
                issue("contract-rs-r3", T0 + 8 * DAY),
                at(T0 + 5),
                at(T0 + 405)
            )
            .await
        )?,
        RefreshRotation::Reused {
            grant: g1.clone(),
            entry: Some(Revocation::Grant {
                grant: g1.clone(),
                until: at(T0 + 404),
            }),
        },
        "the used token, presented after the restart"
    );
    let later = code("rs-4", "contract-client-4", "bob");
    let later_digest = later.digest;
    ok("put_code", d.put_code(later, at(T0 + 5)).await)?;
    let took = ok(
        "take_code",
        c.take_code(
            &later_digest,
            &GrantId::new("contract-grant-rs-4"),
            at(T0 + 5),
        )
        .await,
    )?;
    ensure!(
        matches!(took, CodeTake::Fresh { generation, .. } if generation == bob.generation),
        "a take for the revoked subject after the restart, at generation {}: {took:?}",
        bob.generation
    );
    ensure_eq!(
        ok(
            "rotate_refresh",
            d.rotate_refresh(
                &TokenDigest::of("contract-rs-b0"),
                issue("contract-rs-b1", T0 + 8 * DAY),
                at(T0 + 5),
                at(T0 + 405)
            )
            .await
        )?,
        RefreshRotation::Unknown,
        "the revoked subject's grant after the restart"
    );
    let revoked = ok(
        "revoke_subject",
        d.revoke_subject(&own, &svc, at(T0 + 6)).await,
    )?;
    let svc_entry = Revocation::Subject {
        issuer: own.clone(),
        subject: svc.clone(),
        below: revoked.generation,
        until: at(T0 + 300),
    };
    ensure!(
        revoked.generation == 1 && revoked.entries.contains(&svc_entry),
        "the service subject, its live_until kept, revoked after the restart: {revoked:?}"
    );
    ok(
        "revoke_token",
        c.revoke_token(&own, "contract-rs-token-2", at(T0 + 300), at(T0 + 6))
            .await,
    )?;
    let token = |jti: &str| Revocation::Token {
        issuer: own.clone(),
        jti: jti.into(),
        until: at(T0 + 300),
    };
    // Lena's grant entry, written by `revoke_client` after `before`.
    let lena_entry = Revocation::Grant {
        grant: g_lena,
        until: at(T0 + 400),
    };
    if between == Between::Restart {
        let after = ok(
            "revocations_since",
            d.revocations_since(Some(before.cursor), at(T0 + 6)).await,
        )?;
        ensure!(
            after.cursor > before.cursor
                && after.entries.contains(&token("contract-rs-token-2"))
                && after.entries.contains(&svc_entry)
                && after.entries.contains(&lena_entry)
                && !after.entries.contains(&token("contract-rs-token"))
                && !after.entries.iter().any(|e| before.entries.contains(e)),
            "a poll from the cursor answered before the restart, {:?}: {after:?}",
            before.cursor
        );
    }
    let all = ok(
        "revocations_since",
        c.revocations_since(None, at(T0 + 6)).await,
    )?;
    ensure!(
        before.entries.iter().all(|e| all.entries.contains(e)),
        "the entries written before the {}, {:?}, in a poll from no cursor: {:?}",
        match between {
            Between::Restart => "restart",
            Between::Import => "import",
        },
        before.entries,
        all.entries
    );
    if between == Between::Import {
        // The target numbered the list anew, and no cursor the source
        // answered is asked with: from no cursor, it answers what was
        // written after the import with what came before it.
        ensure!(
            all.entries.contains(&token("contract-rs-token-2"))
                && all.entries.contains(&svc_entry)
                && all.entries.contains(&lena_entry),
            "the entries written before and after the import, in a poll from no cursor: {:?}",
            all.entries
        );
    } else {
        // The issuance limit's state, which no export carries (ADR-0023
        // D100, decided question 5).
        ensure_eq!(
            charge(d, "x", 5_050).await?,
            exhausted(11_000),
            "the clock 10 s behind the give-way's, the buckets as it left them"
        );
        ensure_eq!(
            charge(c, "good", 10_001).await?,
            IssuanceCharge::Charged,
            "the correct clock after the restart"
        );
        ensure_eq!(
            charge(d, "x", 5_050).await?,
            disputed(4_951_000, 60_000),
            "the clock behind, disputed again"
        );
        ensure_eq!(
            charge(d, "x", 5_110).await?,
            disputed(4_891_000, 10_000),
            "60 s into its dispute, still in the cooldown of its give-way before the restart"
        );
    }
    ensure_eq!(
        ok(
            "consent",
            c.consent(&upstream, &SubjectId::new("alice"), &client, RESOURCE)
                .await
        )?,
        Some(scope),
        "the remembered consent after the restart"
    );
    ensure_eq!(
        ok(
            "consent",
            d.consent(&upstream, &ines, &client, RESOURCE).await
        )?,
        Some(narrow),
        "a consent narrowed before the restart, read after it"
    );

    // ----- What was deleted before the restart stays deleted -----

    ensure_eq!(
        ok(
            "consent",
            d.consent(&upstream, &hana, &client, RESOURCE).await
        )?,
        None,
        "a consent revoked before the restart"
    );
    ensure_eq!(
        ok(
            "activate_grant",
            c.activate_grant(
                &g5,
                Some(issue("contract-rs-f0", T0 + 7 * DAY)),
                at(T0 + 400)
            )
            .await
        )?,
        GrantActivation::Revoked,
        "a Pending grant revoked before the restart"
    );
    for (digest, whose) in [
        (docs_digest, "gina's, forgotten by revoke_client"),
        (bobs_digest, "bob's, forgotten by revoke_subject"),
    ] {
        let took = ok(
            "take_code",
            d.take_code(
                &digest,
                &GrantId::new("contract-grant-rs-forgotten"),
                at(T0 + 6),
            )
            .await,
        )?;
        ensure!(
            !matches!(took, CodeTake::Fresh { .. }),
            "a code forgotten before the restart, {whose}, taken after it: {took:?}"
        );
    }
    let rotated = ok(
        "rotate_refresh",
        c.rotate_refresh(
            &TokenDigest::of("contract-rs-l0"),
            issue("contract-rs-l1", T0 + 8 * DAY),
            at(T0 + 6),
            at(T0 + 406),
        )
        .await,
    )?;
    ensure!(
        !matches!(rotated, RefreshRotation::Rotated(_)),
        "lena's Active grant, of a client revoked before the restart, rotated after it: \
         {rotated:?}"
    );
    ensure_eq!(
        ok(
            "activate_grant",
            d.activate_grant(
                &g_mona,
                Some(issue("contract-rs-m0", T0 + 7 * DAY)),
                at(T0 + 400)
            )
            .await
        )?,
        GrantActivation::Revoked,
        "mona's Pending grant, of a client revoked before the restart, activated after it"
    );

    // ----- The caps count what was held before the restart -----

    let over = code("rs-ivy-over", "contract-client-ivy-over", "ivy");
    let over_digest = over.digest;
    ok("put_code", c.put_code(over, at(T0 + 6)).await)?;
    ensure_eq!(
        ok(
            "take_code",
            d.take_code(
                &over_digest,
                &GrantId::new("contract-grant-rs-ivy-over"),
                at(T0 + 6)
            )
            .await
        )?,
        CodeTake::AtCapacity,
        "a take over the grant cap ivy filled before the restart"
    );
    let over = code("rs-mae-over", "contract-client-mae", "mae-over");
    let over_digest = over.digest;
    ok("put_code", d.put_code(over, at(T0 + 6)).await)?;
    ensure_eq!(
        ok(
            "take_code",
            c.take_code(
                &over_digest,
                &GrantId::new("contract-grant-rs-mae-over"),
                at(T0 + 6)
            )
            .await
        )?,
        CodeTake::AtCapacity,
        "a take over the grant cap per client mae's client filled before the restart"
    );
    ensure_eq!(
        ok(
            "put_code",
            c.put_code(
                code("rs-jack-over", "contract-client-jack", "jack"),
                at(T0 + 6)
            )
            .await
        )?,
        CodePut::AtCapacity,
        "a code over the code cap jack filled before the restart"
    );
    ensure_eq!(
        ok(
            "put_code",
            d.put_code(
                code("rs-kit-over", "contract-client-kit", "kit-over"),
                at(T0 + 6)
            )
            .await
        )?,
        CodePut::AtCapacity,
        "a code over the code cap per client kit's client filled before the restart"
    );
    ensure_eq!(
        ok(
            "put_code",
            c.put_code(
                code("rs-lee-over", "contract-client-lee-over", "lee"),
                at(T0 + 6)
            )
            .await
        )?,
        CodePut::AtCapacity,
        "a code over the code cap across clients lee filled before the restart"
    );
    Ok(())
}
