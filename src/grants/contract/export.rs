//! The contract's export and import cases (ADR-0023 D105, "What proves
//! it"), run on every store, the memory store included: an export is in
//! canonical order and the same twice; an export imported into an empty
//! store of the same kind answers every call the restart case asks as the
//! source does (invariant 52, against the target); an import into a store
//! that holds anything is `NotEmpty` and changes nothing; an import that
//! fails part-way leaves the store empty (invariant 53); and an export at a
//! `now` past a record's forgetting does not hold it, while a store that
//! holds only what it may forget, or the issuance limit's state, is empty.
//!
//! The failure part-way is injected through the export itself: a record
//! under a key another record of the export holds, which no store keeps
//! both of. A SQL store meets it as its key's constraint, a backend error
//! in the middle of its one transaction, after the rows before it were
//! written; the memory store, which has no write that can fail, refuses it
//! before its one swap. The SQLite store's own tests also fail an import
//! part-way on a full disk (`src/sqlite/tests.rs`).

use std::sync::Arc;
use std::time::Duration;

use super::restart::{check_everything, write_everything, Between};
use super::{active, at, code, ok, ContractCaps, Outcome, DAY, OWN, RESOURCE, T0, UPSTREAM};
use crate::grants::{
    CodeTombstone, GrantExport, GrantId, GrantRecord, GrantState, GrantStore, InstanceId,
    IssuanceBucket, IssuanceLimit, IssuanceShare, RefreshIssue, RefreshRecord, Revocation,
    StoreImport, TokenDigest,
};
use crate::principal::{ClientId, IssuerId, SubjectId};
use crate::BoxFut;

/// One case given two fresh stores, each as two handles: the source, and
/// the target an export of it is imported into.
pub(super) type PairCase = fn(
    [Arc<dyn GrantStore>; 2],
    [Arc<dyn GrantStore>; 2],
    ContractCaps,
) -> BoxFut<'static, Outcome>;

/// Every case given two stores, by its stable name, in the order run.
pub(super) fn pair_cases() -> Vec<(&'static str, PairCase)> {
    vec![
        ("export_imported_answers_as_the_source", |s, t, c| {
            Box::pin(export_imported_answers_as_the_source(s, t, c))
        }),
        (
            "import_into_a_store_holding_anything_is_not_empty",
            |s, t, _| Box::pin(import_into_a_store_holding_anything_is_not_empty(s, t)),
        ),
        (
            "import_failing_part_way_leaves_the_store_empty",
            |s, t, _| Box::pin(import_failing_part_way_leaves_the_store_empty(s, t)),
        ),
        ("export_holds_nothing_the_store_may_forget", |s, t, _| {
            Box::pin(export_holds_nothing_the_store_may_forget(s, t))
        }),
    ]
}

async fn export(store: &dyn GrantStore, now: u64) -> Result<GrantExport, String> {
    ok("export", store.export(at(now)).await)
}

/// [`export`] at an instant that need not be a whole second.
async fn export_at(
    store: &dyn GrantStore,
    now: std::time::SystemTime,
) -> Result<GrantExport, String> {
    ok("export", store.export(now).await)
}

async fn import(
    store: &dyn GrantStore,
    export: GrantExport,
    now: u64,
) -> Result<StoreImport, String> {
    ok("import", store.import(export, at(now)).await)
}

/// Fails unless each section of `e` is in canonical order: strictly
/// increasing by its key's bytes, so no key is held twice either.
fn canonical(e: &GrantExport) -> Outcome {
    fn increasing<T, K: Ord>(what: &str, items: &[T], key: impl Fn(&T) -> K) -> Outcome {
        ensure!(
            items.windows(2).all(|w| key(&w[0]) < key(&w[1])),
            "the export's {what} are not in canonical order, by their key's bytes"
        );
        Ok(())
    }
    increasing("codes", &e.codes, |c| *c.digest.as_bytes())?;
    increasing("tombstones", &e.tombstones, |t| *t.digest.as_bytes())?;
    increasing("grants", &e.grants, |g| g.id.as_str().to_string())?;
    for g in &e.grants {
        increasing("refresh tokens", &g.refresh, |r| *r.digest.as_bytes())?;
    }
    increasing("subjects", &e.subjects, |s| *s.digest.as_bytes())?;
    increasing("consents", &e.consents, |c| *c.digest.as_bytes())?;
    increasing("assertions", &e.assertions, |a| *a.digest.as_bytes())?;
    Ok(())
}

/// The ids of the grants the restart case's writes revoke: no export holds
/// them, D47 letting a store forget a revoked grant at once.
const REVOKED: [&str; 4] = [
    "contract-grant-rs-3",
    "contract-grant-rs-5",
    "contract-grant-rs-doc-lena",
    "contract-grant-rs-doc-mona",
];

/// An export of one of everything a store keeps is in canonical order,
/// the same through either handle and twice, holds every section, no
/// revoked grant, and the list's live entries in the order a poll from no
/// cursor answers them (ADR-0023 D100, D103).
pub(super) async fn export_is_canonical(
    [a, b]: [Arc<dyn GrantStore>; 2],
    caps: ContractCaps,
) -> Outcome {
    write_everything(&*a, &*b, caps).await?;
    let first = export(&*a, T0 + 2).await?;
    let again = export(&*b, T0 + 2).await?;
    ensure!(
        first == again,
        "two exports of one state at one now differ: {first:?} and {again:?}"
    );
    canonical(&first)?;
    ensure!(
        !first.codes.is_empty()
            && !first.tombstones.is_empty()
            && first.grants.iter().any(|g| g.refresh.len() == 2)
            && !first.subjects.is_empty()
            && !first.revocations.is_empty()
            && !first.consents.is_empty()
            && !first.assertions.is_empty(),
        "an export of one of everything left a section out: {first:?}"
    );
    ensure!(
        first
            .grants
            .iter()
            .all(|g| g.state != GrantState::Revoked && !REVOKED.contains(&g.id.as_str())),
        "an export holds a revoked grant: {:?}",
        first.grants
    );
    let page = ok(
        "revocations_since",
        a.revocations_since(None, at(T0 + 2)).await,
    )?;
    ensure_eq!(
        first.revocations,
        page.entries,
        "the export's revocation list, against a poll from no cursor"
    );
    Ok(())
}

/// An export of one of everything a store keeps, imported into an empty
/// store of the same kind, answers every call the restart case asks as the
/// source would have (invariant 52, against the target), but for what no
/// export carries: the issuance limit's state and the list's cursor. The
/// target's export is the source's.
async fn export_imported_answers_as_the_source(
    [a, b]: [Arc<dyn GrantStore>; 2],
    [c, d]: [Arc<dyn GrantStore>; 2],
    caps: ContractCaps,
) -> Outcome {
    let written = write_everything(&*a, &*b, caps).await?;
    let source = export(&*a, T0 + 2).await?;
    canonical(&source)?;
    ensure_eq!(
        import(&*c, source.clone(), T0 + 2).await?,
        StoreImport::Imported,
        "an import into an empty store"
    );
    ensure_eq!(
        export(&*d, T0 + 2).await?,
        source.clone(),
        "the target's export, through its other handle, against the source's"
    );
    let theirs = ok(
        "revocations_since",
        b.revocations_since(None, at(T0 + 2)).await,
    )?;
    let ours = ok(
        "revocations_since",
        c.revocations_since(None, at(T0 + 2)).await,
    )?;
    ensure_eq!(
        ours.entries,
        theirs.entries,
        "the target's list from no cursor, against the source's"
    );
    check_everything(&*c, &*d, written, Between::Import)
        .await
        .map_err(|e| format!("after the import: {e}"))
}

/// An import into a store that holds anything an export would answer is
/// `NotEmpty`, and changes nothing: each kind of record alone refuses it,
/// the earlier kinds held only until a `now` past their forgetting.
async fn import_into_a_store_holding_anything_is_not_empty(
    [a, _]: [Arc<dyn GrantStore>; 2],
    [c, d]: [Arc<dyn GrantStore>; 2],
) -> Outcome {
    let client = ClientId::new("contract-client");
    let upstream = IssuerId::new(UPSTREAM);
    let own = IssuerId::new(OWN);
    let scope = vec!["notes:read".to_string()];
    // The source: a grant, a consent and a token's entry.
    active(
        &*a,
        "ne-src",
        "contract-client-ne",
        "olga",
        "contract-ne-r0",
    )
    .await?;
    let olga = SubjectId::new("olga");
    ok(
        "put_consent",
        a.put_consent(&upstream, &olga, &client, RESOURCE, &scope)
            .await,
    )?;
    ok(
        "revoke_token",
        a.revoke_token(&own, "contract-ne-src", at(T0 + 9_000), at(T0))
            .await,
    )?;
    let source = export(&*a, T0).await?;

    // Each refusal changes nothing: the target's export is as it was, and
    // nothing of the source's is read through it.
    let refused = |now: u64, holding: &'static str| {
        let (c, d, source, upstream, olga, client) = (
            c.clone(),
            d.clone(),
            source.clone(),
            upstream.clone(),
            olga.clone(),
            client.clone(),
        );
        async move {
            let before = export(&*d, now).await?;
            ensure!(
                !before.is_empty(),
                "a store holding {holding} exports nothing at T0 + {}",
                now - T0
            );
            ensure_eq!(
                import(&*c, source, now).await?,
                StoreImport::NotEmpty,
                "an import into a store holding {holding}"
            );
            ensure_eq!(
                export(&*d, now).await?,
                before,
                "the export of a store holding {holding}, after a refused import"
            );
            ensure_eq!(
                ok(
                    "consent",
                    d.consent(&upstream, &olga, &client, RESOURCE).await
                )?,
                None,
                "the source's consent, read at a store holding {holding} after a refused import"
            );
            ensure_eq!(
                ok(
                    "refresh",
                    d.refresh(&TokenDigest::of("contract-ne-r0")).await
                )?,
                None,
                "the source's refresh token, read at a store holding {holding} after a refused \
                 import"
            );
            Ok::<(), String>(())
        }
    };

    // A consent alone, then revoked.
    let nadia = SubjectId::new("nadia");
    ok(
        "put_consent",
        c.put_consent(&upstream, &nadia, &client, RESOURCE, &scope)
            .await,
    )?;
    refused(T0, "a remembered consent").await?;
    ok(
        "revoke_consent",
        c.revoke_consent(&upstream, &nadia, &client, RESOURCE).await,
    )?;
    // A used assertion alone, held until T0 + 120.
    ok(
        "use_assertion",
        c.use_assertion(&client, "contract-ne-jti", at(T0 + 60), at(T0))
            .await,
    )?;
    refused(T0, "a used assertion").await?;
    // A token's entry alone, live until T0 + 200.
    ok(
        "revoke_token",
        c.revoke_token(&own, "contract-ne-token", at(T0 + 200), at(T0 + 120))
            .await,
    )?;
    refused(T0 + 120, "a revocation list entry").await?;
    // A live code alone, held until T0 + 360.
    let live = crate::grants::CodeRecord {
        expires_at: at(T0 + 300),
        ..code("ne-live", "contract-client-ne-t", "pia")
    };
    ok("put_code", c.put_code(live, at(T0 + 200)).await)?;
    refused(T0 + 200, "a live code").await?;
    // A taken code's tombstone, with its Pending grant and then alone once
    // the grant is revoked; both held until T0 + 560.
    let taken = crate::grants::CodeRecord {
        expires_at: at(T0 + 500),
        ..code("ne-taken", "contract-client-ne-t", "pia")
    };
    let taken_digest = taken.digest;
    ok("put_code", c.put_code(taken, at(T0 + 360)).await)?;
    let pending = GrantId::new("contract-grant-ne-taken");
    ok(
        "take_code",
        d.take_code(&taken_digest, &pending, at(T0 + 360)).await,
    )?;
    refused(T0 + 360, "a Pending grant and its code's tombstone").await?;
    ok("revoke_grant", c.revoke_grant(&pending, at(T0 + 361)).await)?;
    refused(T0 + 361, "a taken code's tombstone").await?;
    // An Active grant alone, once its code's tombstone is forgotten at
    // T0 + 760; kept until T0 + 1000.
    let grant_code = crate::grants::CodeRecord {
        expires_at: at(T0 + 700),
        ..code("ne-active", "contract-client-ne-t", "pia")
    };
    let grant_digest = grant_code.digest;
    ok("put_code", c.put_code(grant_code, at(T0 + 600)).await)?;
    let grant = GrantId::new("contract-grant-ne-active");
    ok(
        "take_code",
        d.take_code(&grant_digest, &grant, at(T0 + 600)).await,
    )?;
    let end = RefreshIssue {
        digest: TokenDigest::of("contract-ne-t0"),
        expires_at: at(T0 + 1000),
        grant_ends_at: at(T0 + 1000),
    };
    ok(
        "activate_grant",
        c.activate_grant(&grant, Some(end), at(T0 + 1000)).await,
    )?;
    refused(T0 + 800, "an Active grant").await?;
    // A subject's generation record alone, kept for good.
    ok(
        "issue_service",
        c.issue_service(&own, &SubjectId::new("contract-ne-svc"), at(T0 + 1100))
            .await,
    )?;
    refused(T0 + 2 * DAY, "a subject's generation record").await?;
    Ok(())
}

/// A source holding every section, a token's and a subject's entry both
/// among the list's, at `T0 + 2`.
async fn every_section(a: &dyn GrantStore) -> Result<GrantExport, String> {
    let client = ClientId::new("contract-client");
    let upstream = IssuerId::new(UPSTREAM);
    let own = IssuerId::new(OWN);
    let svc = SubjectId::new("contract-svc-pw");
    active(a, "pw-1", "contract-client-pw", "quinn", "contract-pw-r0").await?;
    ok(
        "put_code",
        a.put_code(code("pw-live", "contract-client-pw", "rhea"), at(T0))
            .await,
    )?;
    ok(
        "put_consent",
        a.put_consent(
            &upstream,
            &SubjectId::new("quinn"),
            &client,
            RESOURCE,
            &["notes:read".to_string()],
        )
        .await,
    )?;
    ok(
        "use_assertion",
        a.use_assertion(&client, "contract-pw-jti", at(T0 + 60), at(T0))
            .await,
    )?;
    ok(
        "revoke_token",
        a.revoke_token(&own, "contract-pw-token", at(T0 + 300), at(T0 + 1))
            .await,
    )?;
    ok(
        "issue_service",
        a.issue_service(&own, &svc, at(T0 + 300)).await,
    )?;
    ok(
        "revoke_subject",
        a.revoke_subject(&own, &svc, at(T0 + 1)).await,
    )?;
    let e = export(a, T0 + 2).await?;
    ensure!(
        !e.codes.is_empty()
            && !e.tombstones.is_empty()
            && e.grants.iter().any(|g| !g.refresh.is_empty())
            && !e.subjects.is_empty()
            && e.revocations
                .iter()
                .any(|r| matches!(r, Revocation::Token { .. }))
            && e.revocations
                .iter()
                .any(|r| matches!(r, Revocation::Subject { .. }))
            && !e.consents.is_empty()
            && !e.assertions.is_empty(),
        "the source's export left a section out: {e:?}"
    );
    Ok(e)
}

/// `e` with one record more, under a key another of its records holds.
fn twice(e: &GrantExport, what: &str) -> GrantExport {
    let mut bad = e.clone();
    let one_second = Duration::from_secs(1);
    match what {
        "a tombstone under a live code's digest" => bad.tombstones.push(CodeTombstone {
            digest: e.codes[0].digest,
            grant: GrantId::new("contract-grant-pw-twice"),
            expires_at: e.codes[0].expires_at,
        }),
        "two grants under one id" => bad.grants.push(GrantRecord {
            refresh: vec![RefreshRecord {
                digest: TokenDigest::of("contract-pw-other"),
                expires_at: at(T0 + DAY),
                used: false,
            }],
            ..e.grants[0].clone()
        }),
        "one refresh token in two grants" => bad.grants.push(GrantRecord {
            id: GrantId::new("contract-grant-pw-twice"),
            ..e.grants[0].clone()
        }),
        "two subjects under one digest" => {
            let mut s = e.subjects[0];
            s.generation += 1;
            bad.subjects.push(s);
        }
        "two token entries of one key" | "two subject entries of one key" => {
            let token = what.starts_with("two token");
            let mut entry = e
                .revocations
                .iter()
                .find(|r| matches!(r, Revocation::Token { .. }) == token)
                .cloned()
                .expect("every_section holds both kinds");
            match &mut entry {
                Revocation::Token { until, .. } | Revocation::Subject { until, .. } => {
                    *until += one_second;
                }
                Revocation::Grant { .. } => {}
            }
            bad.revocations.push(entry);
        }
        "two consents under one digest" => {
            let mut c = e.consents[0].clone();
            c.scope = vec!["notes:other".to_string()];
            bad.consents.push(c);
        }
        _ => {
            let mut a = e.assertions[0];
            a.exp += one_second;
            bad.assertions.push(a);
        }
    }
    bad
}

/// An import that fails part-way, on a record under a key another of the
/// export holds, is an error and leaves the store empty (invariant 53),
/// for a duplicate in each section; the store, still empty, then takes the
/// export whole.
async fn import_failing_part_way_leaves_the_store_empty(
    [a, _]: [Arc<dyn GrantStore>; 2],
    [c, d]: [Arc<dyn GrantStore>; 2],
) -> Outcome {
    let source = every_section(&*a).await?;
    let client = ClientId::new("contract-client");
    let upstream = IssuerId::new(UPSTREAM);
    for what in [
        "a tombstone under a live code's digest",
        "two grants under one id",
        "one refresh token in two grants",
        "two subjects under one digest",
        "two token entries of one key",
        "two subject entries of one key",
        "two consents under one digest",
        "two assertions under one digest",
    ] {
        let got = c.import(twice(&source, what), at(T0 + 2)).await;
        ensure!(
            got.is_err(),
            "an import holding {what} answered {got:?}, not an error"
        );
        ensure_eq!(
            export(&*d, T0 + 2).await?,
            GrantExport::default(),
            "the store's export after an import holding {what} failed"
        );
        ensure_eq!(
            ok(
                "consent",
                d.consent(&upstream, &SubjectId::new("quinn"), &client, RESOURCE)
                    .await
            )?,
            None,
            "the source's consent, after an import holding {what} failed"
        );
        ensure_eq!(
            ok(
                "refresh",
                d.refresh(&TokenDigest::of("contract-pw-r0")).await
            )?,
            None,
            "the source's refresh token, after an import holding {what} failed"
        );
    }
    ensure_eq!(
        import(&*c, source.clone(), T0 + 2).await?,
        StoreImport::Imported,
        "the export whole, into the store the failed imports left empty"
    );
    ensure_eq!(
        export(&*d, T0 + 2).await?,
        source,
        "the store's export after the import"
    );
    Ok(())
}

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

/// A charge of the issuance limit at `T0`, whose state no export holds.
async fn charge(store: &dyn GrantStore) -> Outcome {
    ok(
        "charge_issuance",
        store
            .charge_issuance(
                &IssuanceShare::Client(ClientId::new("contract-fg")),
                &limit(),
                &InstanceId::new("contract-fg"),
                at(T0),
            )
            .await,
    )?;
    Ok(())
}

/// The ids of the grants `e` holds.
fn grant_ids(e: &GrantExport) -> Vec<&str> {
    e.grants.iter().map(|g| g.id.as_str()).collect()
}

/// An export holds a record until the contract lets the store forget it
/// and not from then: a used assertion until its `exp` + 60 s, a code and
/// a tombstone until their expiry + 60 s, a `Pending` grant until its
/// code's, an `Active` one until its absolute end, a list entry until its
/// `until`; a revoked grant never; a consent and a subject's record for
/// good (ADR-0023 D100). A store holding only what it may forget at `now`,
/// and the issuance limit's state, is empty, and takes an import (D105),
/// a leftover under the grant id and refresh digest the export holds
/// included: a forgotten grant is removed before the export's records go
/// in, never met as a key held twice. (Codes, assertions and list entries
/// have no leftover here: the export imported holds none.)
async fn export_holds_nothing_the_store_may_forget(
    [a, b]: [Arc<dyn GrantStore>; 2],
    [c, d]: [Arc<dyn GrantStore>; 2],
) -> Outcome {
    let client = ClientId::new("contract-client");
    let upstream = IssuerId::new(UPSTREAM);
    let own = IssuerId::new(OWN);
    ok(
        "use_assertion",
        a.use_assertion(&client, "contract-fg-jti", at(T0 + 60), at(T0))
            .await,
    )?;
    ok(
        "put_code",
        a.put_code(code("fg-live", "contract-client-fg", "sara"), at(T0))
            .await,
    )?;
    let kept = active(
        &*a,
        "fg-1",
        "contract-client-fg-1",
        "tess",
        "contract-fg-r0",
    )
    .await?;
    let pending = code("fg-2", "contract-client-fg-2", "uma");
    let pending_digest = pending.digest;
    ok("put_code", a.put_code(pending, at(T0)).await)?;
    let pending_grant = GrantId::new("contract-grant-fg-2");
    ok(
        "take_code",
        b.take_code(&pending_digest, &pending_grant, at(T0)).await,
    )?;
    let revoked = active(
        &*a,
        "fg-3",
        "contract-client-fg-3",
        "vera",
        "contract-fg-v0",
    )
    .await?;
    ok("revoke_grant", b.revoke_grant(&revoked, at(T0 + 1)).await)?;
    ok(
        "revoke_token",
        a.revoke_token(&own, "contract-fg-token", at(T0 + 300), at(T0 + 1))
            .await,
    )?;
    ok(
        "put_consent",
        a.put_consent(
            &upstream,
            &SubjectId::new("tess"),
            &client,
            RESOURCE,
            &["notes:read".to_string()],
        )
        .await,
    )?;
    ok(
        "issue_service",
        a.issue_service(&own, &SubjectId::new("contract-fg-svc"), at(T0 + 300))
            .await,
    )?;
    charge(&*a).await?;

    // Each record is held strictly before its boundary and forgotten at
    // it: an assertion's `exp` + 60 s (T0 + 120); a code's and a
    // tombstone's expiry + 60 s, and the `Pending` grant's `live_until`,
    // its code's expiry + 60 s (T0 + 180); a list entry's `until` (the
    // token's T0 + 300, the revoked grant's T0 + 400); the `Active`
    // grant's absolute end (T0 + 30 days). Each is read one nanosecond
    // before and at the instant.
    let before = |secs: u64| at(secs) - Duration::from_nanos(1);
    let early = export_at(&*b, before(T0 + 120)).await?;
    canonical(&early)?;
    ensure!(
        early.assertions.len() == 1
            && early.codes.len() == 1
            && early.tombstones.len() == 3
            && grant_ids(&early) == [kept.as_str(), pending_grant.as_str()]
            && early.revocations.len() == 2
            && early.consents.len() == 1
            && early.subjects.len() == 1,
        "the export just before T0 + 120, before anything may be forgotten but the revoked \
         grant: {early:?}"
    );
    let at_120 = export(&*b, T0 + 120).await?;
    ensure!(
        at_120.assertions.is_empty()
            && at_120.codes.len() == 1
            && at_120.tombstones.len() == 3
            && grant_ids(&at_120) == [kept.as_str(), pending_grant.as_str()],
        "the export at T0 + 120, the assertion's forgetting: {at_120:?}"
    );
    let before_180 = export_at(&*a, before(T0 + 180)).await?;
    ensure!(
        before_180.codes.len() == 1
            && before_180.tombstones.len() == 3
            && grant_ids(&before_180) == [kept.as_str(), pending_grant.as_str()],
        "the export just before T0 + 180, the codes and the Pending grant held: {before_180:?}"
    );
    let at_180 = export(&*b, T0 + 180).await?;
    ensure!(
        at_180.assertions.is_empty()
            && at_180.codes.is_empty()
            && at_180.tombstones.is_empty()
            && grant_ids(&at_180) == [kept.as_str()]
            && at_180.revocations.len() == 2,
        "the export at T0 + 180, the codes' and the Pending grant's forgetting: {at_180:?}"
    );
    let before_300 = export_at(&*a, before(T0 + 300)).await?;
    let at_300 = export(&*b, T0 + 300).await?;
    ensure!(
        before_300.revocations.len() == 2 && at_300.revocations.len() == 1,
        "the token's entry held just before its until, T0 + 300, and not at it: \
         {before_300:?} {at_300:?}"
    );
    let before_400 = export_at(&*b, before(T0 + 400)).await?;
    ensure!(
        before_400.revocations.len() == 1,
        "the revoked grant's entry held just before its until, T0 + 400: {before_400:?}"
    );
    let at_400 = export(&*a, T0 + 400).await?;
    ensure!(
        at_400.revocations.is_empty()
            && grant_ids(&at_400) == [kept.as_str()]
            && at_400.grants[0].refresh.len() == 1,
        "the export at T0 + 400, past every entry's until, the Active grant kept until its \
         end: {at_400:?}"
    );
    let before_end = export_at(&*b, before(T0 + 30 * DAY)).await?;
    ensure!(
        grant_ids(&before_end) == [kept.as_str()],
        "the Active grant held just before its end: {before_end:?}"
    );
    let at_end = export(&*a, T0 + 30 * DAY).await?;
    ensure!(
        at_end.grants.is_empty()
            && at_end.consents.len() == 1
            && at_end.subjects.len() == 1
            && at_end.codes.is_empty()
            && at_end.assertions.is_empty(),
        "the export at the Active grant's end, holding the consent and the subject alone: \
         {at_end:?}"
    );

    // The target holds only what it may forget by T0 + 400, and the
    // issuance limit's state: it is empty then, and takes the import.
    ok(
        "use_assertion",
        c.use_assertion(&client, "contract-fg-t-jti", at(T0 + 60), at(T0))
            .await,
    )?;
    ok(
        "put_code",
        c.put_code(code("fg-t-live", "contract-client-fg-t", "wren"), at(T0))
            .await,
    )?;
    let gone = active(
        &*c,
        "fg-t",
        "contract-client-fg-t2",
        "xena",
        "contract-fg-x0",
    )
    .await?;
    ok("revoke_grant", d.revoke_grant(&gone, at(T0 + 1)).await)?;
    // A leftover under the kept grant's id and refresh token (its code
    // collides with nothing: the export holds no code), revoked at once
    // and so forgotten by T0 + 400.
    let leftover = active(
        &*c,
        "fg-1",
        "contract-client-fg-1",
        "tess",
        "contract-fg-r0",
    )
    .await?;
    ok("revoke_grant", d.revoke_grant(&leftover, at(T0 + 1)).await)?;
    ok(
        "revoke_token",
        c.revoke_token(&own, "contract-fg-t-token", at(T0 + 300), at(T0 + 1))
            .await,
    )?;
    charge(&*c).await?;
    ensure_eq!(
        export(&*d, T0 + 400).await?,
        GrantExport::default(),
        "the export at T0 + 400 of a store holding only what it may forget by then"
    );
    ensure_eq!(
        import(&*c, at_400.clone(), T0 + 400).await?,
        StoreImport::Imported,
        "an import at T0 + 400 into a store holding only what it may forget by then"
    );
    ensure_eq!(
        export(&*d, T0 + 400).await?,
        at_400,
        "the store's export after the import"
    );
    Ok(())
}
