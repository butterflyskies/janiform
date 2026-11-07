//! The `GrantStore` contract a host runs against its own store (#25
//! increment 5; ADR-0003, "Storage contracts run against every backend").
//! Janiform's own tests run it against [`super::MemoryGrantStore`]; a host
//! with another backend calls [`grant_store_contract`] from a test of its
//! own.
//!
//! The cases: a client assertion's `jti` is single-use (invariant 23); a
//! code is taken at most once (11); the admission caps on live codes and
//! grants (30, 43); a refresh token rotates at most once, and a used one
//! revokes its grant even when expired (20), answering the grant's live
//! entry to the handle whose reuse revoked it (47), while a later reuse
//! may answer that entry again or, from a store that has forgotten the
//! revoked grant, `Unknown` (D47); the grant's end is the one
//! given at activation, whatever a rotation's `next` names (20, D6); a
//! rotation raises the grant's `live_until`, never lowers it (46); a
//! revoked grant never rotates again (21); `revoke_subject` advances the
//! generation, revokes a `Pending` grant too, and a take after it is at
//! the new one (45);
//! `issue_service` raises a service account's `live_until`, so a
//! revocation after it writes the subject's entry, and an issuance after
//! the revocation answers the new generation (45, 46); the revocation
//! list's entries and their expiry (46). The races run through two
//! handles onto one store.
//!
//! Names and shape are provisional (increment 5).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use super::{
    AssertionUse, CodePut, CodeRecord, CodeTake, GrantActivation, GrantId, GrantStore,
    RefreshIssue, RefreshRotation, Revocation, TokenDigest,
};
use crate::principal::{ClientId, IssuerId, SubjectId};
use crate::BoxFut;

/// The admission caps of the store under test, as its host set them
/// (invariants 30 and 43): the cases fill each cap and check that the next
/// write is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContractCaps {
    /// Live codes per client.
    pub codes_per_client: usize,
    /// Live codes per principal at one client (D54).
    pub codes_per_principal: usize,
    /// Live codes per principal across all clients (D57).
    pub codes_per_principal_total: usize,
    /// Live grants per principal and per client.
    pub grants: usize,
}

/// One case of the contract the store failed, by name, with what it did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractFailure {
    /// The case, a stable name.
    pub case: &'static str,
    /// What the store answered, and what the case expected.
    pub detail: String,
}

/// Runs every case of the `GrantStore` contract. `open` makes a fresh,
/// empty store and answers two handles onto it, as two instances of a
/// host would hold it; each case calls it once. `caps` are the caps that
/// store was made with.
///
/// The races run their calls together on the caller's task, polled at
/// once, so a networked backend sees them overlap; a backend that answers
/// within one poll sees them in some order, which the contract allows.
///
/// # Errors
///
/// Every case the store failed, in the order run.
pub async fn grant_store_contract<F>(
    open: F,
    caps: ContractCaps,
) -> Result<(), Vec<ContractFailure>>
where
    F: Fn() -> [Arc<dyn GrantStore>; 2],
{
    let mut failures = Vec::new();
    for (case, run) in cases() {
        let stores = open();
        if let Err(detail) = run(stores, caps).await {
            failures.push(ContractFailure { case, detail });
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures)
    }
}

/// What one case answers: `Err` with what the store did.
type Outcome = Result<(), String>;

/// One case: it is given two handles onto a fresh store, and the caps.
type Case = fn([Arc<dyn GrantStore>; 2], ContractCaps) -> BoxFut<'static, Outcome>;

/// Every case, by its stable name, in the order run.
fn cases() -> Vec<(&'static str, Case)> {
    vec![
        ("assertion_single_use", |s, _| {
            Box::pin(assertion_single_use(s))
        }),
        ("code_taken_once", |s, _| Box::pin(code_taken_once(s))),
        ("code_cap_per_principal", |s, c| {
            Box::pin(code_cap_per_principal(s, c))
        }),
        ("code_cap_across_clients", |s, c| {
            Box::pin(code_cap_across_clients(s, c))
        }),
        ("code_cap_per_client", |s, c| {
            Box::pin(code_cap_per_client(s, c))
        }),
        ("grant_cap", |s, c| Box::pin(grant_cap(s, c))),
        ("refresh_single_use", |s, _| Box::pin(refresh_single_use(s))),
        ("refresh_reuse_revokes_even_expired", |s, _| {
            Box::pin(refresh_reuse_revokes_even_expired(s))
        }),
        ("refresh_reuse_answers_the_grants_entry", |s, _| {
            Box::pin(refresh_reuse_answers_the_grants_entry(s))
        }),
        ("refresh_dead_at_its_expiry", |s, _| {
            Box::pin(refresh_dead_at_its_expiry(s))
        }),
        ("refresh_grant_end_from_activation", |s, _| {
            Box::pin(refresh_grant_end_from_activation(s))
        }),
        ("revoked_grant_never_rotates_or_activates", |s, _| {
            Box::pin(revoked_grant_never_rotates_or_activates(s))
        }),
        ("refresh_rotation_raises_live_until", |s, _| {
            Box::pin(refresh_rotation_raises_live_until(s))
        }),
        ("revoke_subject_advances_the_generation", |s, _| {
            Box::pin(revoke_subject_advances_the_generation(s))
        }),
        ("revoke_subject_revokes_a_pending_grant", |s, _| {
            Box::pin(revoke_subject_revokes_a_pending_grant(s))
        }),
        ("revoke_subject_forgets_a_code_not_yet_taken", |s, _| {
            Box::pin(revoke_subject_forgets_a_code_not_yet_taken(s))
        }),
        ("issue_service_raises_live_until", |s, _| {
            Box::pin(issue_service_raises_live_until(s))
        }),
        ("issue_service_racing_revoke_subject", |s, _| {
            Box::pin(issue_service_racing_revoke_subject(s))
        }),
        ("revocation_entries_live_until_their_until", |s, _| {
            Box::pin(revocation_entries_live_until_their_until(s))
        }),
        ("revocation_cursor", |s, _| Box::pin(revocation_cursor(s))),
        ("revoke_client", |s, _| Box::pin(revoke_client(s))),
        ("revoke_client_forgets_a_code_not_yet_taken", |s, _| {
            Box::pin(revoke_client_forgets_a_code_not_yet_taken(s))
        }),
    ]
}

/// Every future of `all` polled together on this task, in turn, until
/// each has answered: a networked backend sees the calls overlap.
struct JoinAll<T> {
    pending: Vec<Option<BoxFut<'static, T>>>,
    done: Vec<Option<T>>,
}

fn join_all<T>(all: Vec<BoxFut<'static, T>>) -> JoinAll<T> {
    let done = all.iter().map(|_| None).collect();
    JoinAll {
        pending: all.into_iter().map(Some).collect(),
        done,
    }
}

// Nothing is ever pinned through a `JoinAll`: its futures are boxed, and
// its answers are only moved out.
impl<T> Unpin for JoinAll<T> {}

impl<T> Future for JoinAll<T> {
    type Output = Vec<T>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Vec<T>> {
        let this = self.get_mut();
        for (slot, done) in this.pending.iter_mut().zip(this.done.iter_mut()) {
            if let Some(fut) = slot {
                if let Poll::Ready(v) = fut.as_mut().poll(cx) {
                    *done = Some(v);
                    *slot = None;
                }
            }
        }
        if this.pending.iter().all(Option::is_none) {
            Poll::Ready(
                this.done
                    .iter_mut()
                    .map(|d| d.take().expect("every future has answered"))
                    .collect(),
            )
        } else {
            Poll::Pending
        }
    }
}

/// Fails the case with the message unless `cond` holds.
macro_rules! ensure {
    ($cond:expr, $($arg:tt)*) => {
        if !$cond {
            return Err(format!($($arg)*));
        }
    };
}

/// A store call's answer, or the case's failure naming the call.
fn ok<T>(what: &str, got: Result<T, super::GrantStoreError>) -> Result<T, String> {
    got.map_err(|e| format!("{what}: the store failed: {e}"))
}

const T0: u64 = 2_000_000_000;
const UPSTREAM: &str = "https://idp.contract.test";
const OWN: &str = "https://as.contract.test/oauth";
const RESOURCE: &str = "https://app.contract.test/mcp";
const DAY: u64 = 86_400;

fn at(secs: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
}

/// A code of `client` for `subject` at the contract's upstream, live
/// until `T0 + 120`.
fn code(name: &str, client: &str, subject: &str) -> CodeRecord {
    CodeRecord {
        digest: TokenDigest::of(&format!("contract-code-{name}")),
        client_id: ClientId::new(client),
        redirect_uri: "https://client.contract.test/cb".into(),
        code_challenge: "c".repeat(43),
        subject: SubjectId::new(subject),
        issuer: IssuerId::new(UPSTREAM),
        scope: vec!["read".into()],
        resource: RESOURCE.into(),
        expires_at: at(T0 + 120),
        refresh_token: true,
    }
}

/// A refresh token `token` expiring at `expires`, in a grant that ends at
/// `T0 + 30` days.
fn issue(token: &str, expires: u64) -> RefreshIssue {
    RefreshIssue {
        digest: TokenDigest::of(token),
        expires_at: at(expires),
        grant_ends_at: at(T0 + 30 * DAY),
    }
}

/// A grant `name` of `client` for `subject`, active at `T0` with the
/// refresh token `token` (7 days) and live until `T0 + 400`.
async fn active(
    store: &dyn GrantStore,
    name: &str,
    client: &str,
    subject: &str,
    token: &str,
) -> Result<GrantId, String> {
    let c = code(name, client, subject);
    let digest = c.digest;
    let put = ok("put_code", store.put_code(c, at(T0)).await)?;
    ensure!(put == CodePut::Stored, "put_code of {name}: {put:?}");
    let grant = GrantId::new(format!("contract-grant-{name}"));
    let took = ok("take_code", store.take_code(&digest, &grant, at(T0)).await)?;
    ensure!(
        matches!(took, CodeTake::Fresh { .. }),
        "take_code of {name}: {took:?}"
    );
    let activated = ok(
        "activate_grant",
        store
            .activate_grant(&grant, Some(issue(token, T0 + 7 * DAY)), at(T0 + 400))
            .await,
    )?;
    ensure!(
        activated == GrantActivation::Activated,
        "activate_grant of {name}: {activated:?}"
    );
    Ok(grant)
}

/// A client assertion's `jti` is single-use until its `exp`, across
/// handles, and per client (invariant 23).
async fn assertion_single_use([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let client = ClientId::new("contract-client");
    let other = ClientId::new("contract-other");
    let exp = at(T0 + 60);
    let first = ok(
        "use_assertion",
        a.use_assertion(&client, "j", exp, at(T0)).await,
    )?;
    ensure!(first == AssertionUse::Fresh, "a first use: {first:?}");
    let again = ok(
        "use_assertion",
        b.use_assertion(&client, "j", exp, at(T0 + 1)).await,
    )?;
    ensure!(again == AssertionUse::Replayed, "a second use: {again:?}");
    let theirs = ok(
        "use_assertion",
        b.use_assertion(&other, "j", exp, at(T0)).await,
    )?;
    ensure!(
        theirs == AssertionUse::Fresh,
        "another client's same jti: {theirs:?}"
    );
    let racing: Vec<BoxFut<'static, Result<AssertionUse, super::GrantStoreError>>> = (0..8)
        .map(|i| {
            let s = if i % 2 == 0 { a.clone() } else { b.clone() };
            let client = client.clone();
            Box::pin(async move { s.use_assertion(&client, "race", exp, at(T0)).await })
                as BoxFut<'static, _>
        })
        .collect();
    let mut fresh = 0;
    for got in join_all(racing).await {
        if ok("use_assertion", got)? == AssertionUse::Fresh {
            fresh += 1;
        }
    }
    ensure!(fresh == 1, "{fresh} of 8 racing uses were fresh");
    Ok(())
}

/// A code is taken at most once under concurrency, and every other take
/// is told the first one's grant (invariant 11).
async fn code_taken_once([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let c = code("once", "contract-client", "alice");
    let digest = c.digest;
    ensure!(
        ok("put_code", a.put_code(c, at(T0)).await)? == CodePut::Stored,
        "put_code refused a first code"
    );
    let racing: Vec<BoxFut<'static, _>> = (0..8)
        .map(|i| {
            let s = if i % 2 == 0 { a.clone() } else { b.clone() };
            let grant = GrantId::new(format!("contract-take-{i}"));
            Box::pin(async move {
                let got = s.take_code(&digest, &grant, at(T0 + 1)).await;
                (grant, got)
            }) as BoxFut<'static, _>
        })
        .collect();
    let mut fresh = Vec::new();
    let mut redeemed = Vec::new();
    for (grant, got) in join_all(racing).await {
        match ok("take_code", got)? {
            CodeTake::Fresh { .. } => fresh.push(grant),
            CodeTake::Redeemed { grant } => redeemed.push(grant),
            other => return Err(format!("a racing take answered {other:?}")),
        }
    }
    ensure!(fresh.len() == 1, "{} takes were fresh", fresh.len());
    ensure!(
        redeemed.iter().all(|g| *g == fresh[0]),
        "a replay was told another grant: {redeemed:?}"
    );
    Ok(())
}

/// Stores codes from `make` until `n` are held, then expects the next
/// refused.
async fn fill_codes(
    store: &dyn GrantStore,
    n: usize,
    make: impl Fn(usize) -> CodeRecord,
    cap: &str,
) -> Outcome {
    for i in 0..n {
        let got = ok("put_code", store.put_code(make(i), at(T0)).await)?;
        ensure!(
            got == CodePut::Stored,
            "code {i} of {n} refused below the {cap}: {got:?}"
        );
    }
    let over = ok("put_code", store.put_code(make(n), at(T0)).await)?;
    ensure!(
        over == CodePut::AtCapacity,
        "a code over the {cap} was {over:?}"
    );
    Ok(())
}

/// One principal's live codes at one client stop at the lowest cap that
/// holds them (invariant 30, D54).
async fn code_cap_per_principal([a, _]: [Arc<dyn GrantStore>; 2], caps: ContractCaps) -> Outcome {
    let n = caps
        .codes_per_principal
        .min(caps.codes_per_principal_total)
        .min(caps.codes_per_client);
    fill_codes(
        &*a,
        n,
        |i| code(&format!("pp-{i}"), "contract-client", "alice"),
        "cap per principal",
    )
    .await
}

/// One principal's live codes across clients stop at the cap across
/// clients, one code at each client (invariant 43, D57).
async fn code_cap_across_clients([a, _]: [Arc<dyn GrantStore>; 2], caps: ContractCaps) -> Outcome {
    fill_codes(
        &*a,
        caps.codes_per_principal_total,
        |i| code(&format!("pt-{i}"), &format!("contract-client-{i}"), "alice"),
        "cap across clients",
    )
    .await
}

/// One client's live codes stop at its cap, one code of each principal
/// (invariant 30).
async fn code_cap_per_client([a, _]: [Arc<dyn GrantStore>; 2], caps: ContractCaps) -> Outcome {
    fill_codes(
        &*a,
        caps.codes_per_client,
        |i| {
            code(
                &format!("pc-{i}"),
                "contract-client",
                &format!("person-{i}"),
            )
        },
        "cap per client",
    )
    .await
}

/// One principal's live grants stop at the cap: the take over it spends
/// the code and reserves nothing; a revoked grant frees its place
/// (invariant 30, D47).
async fn grant_cap([a, b]: [Arc<dyn GrantStore>; 2], caps: ContractCaps) -> Outcome {
    let mut first = None;
    for i in 0..=caps.grants {
        let c = code(&format!("g-{i}"), "contract-client", "alice");
        let digest = c.digest;
        let put = ok("put_code", a.put_code(c, at(T0)).await)?;
        ensure!(put == CodePut::Stored, "code {i} refused: {put:?}");
        let grant = GrantId::new(format!("contract-gcap-{i}"));
        let took = ok("take_code", b.take_code(&digest, &grant, at(T0)).await)?;
        if i < caps.grants {
            ensure!(
                matches!(took, CodeTake::Fresh { .. }),
                "take {i} below the grant cap: {took:?}"
            );
            first.get_or_insert(grant);
        } else {
            ensure!(
                took == CodeTake::AtCapacity,
                "a take over the grant cap was {took:?}"
            );
        }
    }
    if let Some(first) = first {
        ok("revoke_grant", a.revoke_grant(&first, at(T0)).await)?;
        let c = code("g-freed", "contract-client", "alice");
        let digest = c.digest;
        ok("put_code", a.put_code(c, at(T0)).await)?;
        let took = ok(
            "take_code",
            b.take_code(&digest, &GrantId::new("contract-gcap-freed"), at(T0))
                .await,
        )?;
        ensure!(
            matches!(took, CodeTake::Fresh { .. }),
            "a revoked grant did not free its place: {took:?}"
        );
    }
    Ok(())
}

/// Of concurrent rotations of one refresh token through two handles,
/// exactly one rotates, and the grant is then revoked (invariant 20).
/// While the store still holds the grant, every other call is a reuse
/// that answers the grant's live entry. A store that has forgotten the
/// revoked grant (D47) may answer `Unknown` to the calls ordered after
/// the revocation, but one call still met the reuse that revoked it and
/// answered its entry, and the list holds every entry answered. No call
/// but the one rotates.
///
/// A store that both forgets the revoked grant and answers `Unknown`,
/// without revoking, to a reuse racing the rotation stays undetectable
/// here: a later racer's reuse revokes the grant, and the store then
/// reads as one that forgot it.
async fn refresh_single_use([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let grant = active(&*a, "r", "contract-client", "alice", "contract-r0").await?;
    let racing: Vec<BoxFut<'static, _>> = (0..8)
        .map(|i| {
            let s = if i % 2 == 0 { a.clone() } else { b.clone() };
            Box::pin(async move {
                let next = issue(&format!("contract-r1-{i}"), T0 + 8 * DAY);
                let got = s
                    .rotate_refresh(
                        &TokenDigest::of("contract-r0"),
                        next,
                        at(T0 + 1),
                        at(T0 + 401),
                    )
                    .await;
                (i, got)
            }) as BoxFut<'static, _>
        })
        .collect();
    let mut answers = Vec::new();
    for (i, got) in join_all(racing).await {
        answers.push((i, ok("rotate_refresh", got)?));
    }
    let held = ok("refresh", a.refresh(&TokenDigest::of("contract-r0")).await)?.is_some();
    let (mut rotated, mut answered) = (Vec::new(), Vec::new());
    for (i, got) in answers {
        match got {
            RefreshRotation::Rotated(g) if g == grant => rotated.push(i),
            RefreshRotation::Reused { grant: g, entry } if g == grant => {
                ensure!(
                    matches!(
                        &entry,
                        Some(Revocation::Grant { grant: g, until })
                            if *g == grant && at(T0 + 1) < *until
                    ),
                    "a racing reuse answered no live entry for its grant: {entry:?}"
                );
                answered.extend(entry);
            }
            // Ordered after the revocation, of a grant the store forgot.
            RefreshRotation::Unknown if !held => {}
            RefreshRotation::Unknown => {
                return Err(
                    "a racing reuse answered Unknown, its grant still held: the reuse may not \
                     have revoked it"
                        .into(),
                )
            }
            other => return Err(format!("a racing rotation answered {other:?}")),
        }
    }
    ensure!(rotated.len() == 1, "{} rotations rotated", rotated.len());
    // Implied while the grant is held (every other call is a reuse); of
    // a forgotten grant, the one call that met the revoking reuse.
    ensure!(
        !answered.is_empty(),
        "no racing call met the reuse that revokes the grant"
    );
    let winner = TokenDigest::of(&format!("contract-r1-{}", rotated[0]));
    let view = ok("refresh", a.refresh(&winner).await)?;
    ensure!(
        view.as_ref().is_none_or(|v| v.revoked),
        "a reuse left the grant live: {view:?}"
    );
    let again = ok(
        "rotate_refresh",
        b.rotate_refresh(
            &winner,
            issue("contract-r2", T0 + 9 * DAY),
            at(T0 + 2),
            at(T0 + 402),
        )
        .await,
    )?;
    ensure!(
        again == RefreshRotation::Unknown,
        "the winner's token of a revoked grant rotated: {again:?}"
    );
    let page = ok(
        "revocations_since",
        b.revocations_since(None, at(T0 + 1)).await,
    )?;
    ensure!(
        answered.iter().all(|entry| page.entries.contains(entry)),
        "an answered entry is not on the list: {answered:?}, {:?}",
        page.entries
    );
    Ok(())
}

/// A used token presented after its own expiry still revokes its grant,
/// and the grant's current token then never rotates (invariants 20, 21).
async fn refresh_reuse_revokes_even_expired([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let grant = active(&*a, "e", "contract-client", "alice", "contract-e0").await?;
    let then = T0 + 6 * DAY;
    let first = ok(
        "rotate_refresh",
        a.rotate_refresh(
            &TokenDigest::of("contract-e0"),
            issue("contract-e1", then + 7 * DAY),
            at(then),
            at(then + 400),
        )
        .await,
    )?;
    ensure!(
        first == RefreshRotation::Rotated(grant.clone()),
        "a current token's rotation: {first:?}"
    );
    let view = ok("refresh", b.refresh(&TokenDigest::of("contract-e0")).await)?;
    ensure!(
        view.as_ref().is_some_and(|v| v.used && !v.revoked),
        "a used digest is read as used, its grant live: {view:?}"
    );
    let late = T0 + 8 * DAY;
    let reused = ok(
        "rotate_refresh",
        b.rotate_refresh(
            &TokenDigest::of("contract-e0"),
            issue("contract-e2", late + 7 * DAY),
            at(late),
            at(late + 400),
        )
        .await,
    )?;
    ensure!(
        reused
            == RefreshRotation::Reused {
                grant: grant.clone(),
                entry: None,
            },
        "an expired used token presented again, past every live_until: {reused:?}"
    );
    let current = ok(
        "rotate_refresh",
        a.rotate_refresh(
            &TokenDigest::of("contract-e1"),
            issue("contract-e3", late + 7 * DAY),
            at(late),
            at(late + 400),
        )
        .await,
    )?;
    ensure!(
        current == RefreshRotation::Unknown,
        "the current token of a grant a reuse revoked: {current:?}"
    );
    Ok(())
}

/// The reuse that revokes a grant answers its live entry, and the list
/// holds it: the instance that revoked holds that entry at once
/// (invariant 47), and has no other call to read it from. A later reuse
/// finds the grant revoked and writes nothing again. A store that keeps
/// the revoked grant answers it as a reuse with the same entry; one that
/// has forgotten it, as D47 allows from the revocation on, answers
/// `Unknown`. Either way the later call rotates nothing, so the token it
/// offered as `next` never refreshes.
async fn refresh_reuse_answers_the_grants_entry([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let grant = active(&*a, "u", "contract-client", "alice", "contract-u0").await?;
    let presented = TokenDigest::of("contract-u0");
    let first = ok(
        "rotate_refresh",
        a.rotate_refresh(
            &presented,
            issue("contract-u1", T0 + 8 * DAY),
            at(T0 + 1),
            at(T0 + 401),
        )
        .await,
    )?;
    ensure!(
        first == RefreshRotation::Rotated(grant.clone()),
        "a current token's rotation: {first:?}"
    );
    let mut answered = Vec::new();
    for (i, s) in [&b, &a].into_iter().enumerate() {
        let now = T0 + 2 + i as u64;
        let got = ok(
            "rotate_refresh",
            s.rotate_refresh(
                &presented,
                issue(&format!("contract-u2-{i}"), T0 + 8 * DAY),
                at(now),
                at(now + 400),
            )
            .await,
        )?;
        match got {
            RefreshRotation::Reused {
                grant: g,
                entry:
                    Some(
                        ref entry @ Revocation::Grant {
                            grant: ref e,
                            until,
                        },
                    ),
            } if g == grant && *e == grant && at(now) < until => answered.push(entry.clone()),
            // The grant this loop's first reuse revoked, forgotten (D47).
            RefreshRotation::Unknown if i == 1 => {}
            other => {
                return Err(format!(
                    "reuse {} of a used token, its grant live until T0 + 401: {other:?}",
                    i + 1
                ))
            }
        }
    }
    ensure!(
        answered.iter().all(|entry| *entry == answered[0]),
        "a second reuse answered another entry: {answered:?}"
    );
    let later = ok(
        "rotate_refresh",
        b.rotate_refresh(
            &TokenDigest::of("contract-u2-1"),
            issue("contract-u3", T0 + 8 * DAY),
            at(T0 + 4),
            at(T0 + 404),
        )
        .await,
    )?;
    ensure!(
        later == RefreshRotation::Unknown,
        "the next token a later reuse offered rotated: {later:?}"
    );
    let page = ok(
        "revocations_since",
        b.revocations_since(None, at(T0 + 4)).await,
    )?;
    ensure!(
        page.entries.contains(&answered[0]),
        "the answered entry is not on the list: {:?}",
        page.entries
    );
    Ok(())
}

/// A refresh token is dead at its own expiry and live a second before
/// (invariant 44, step 4, at the store).
async fn refresh_dead_at_its_expiry([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let live = active(&*a, "x1", "contract-client", "alice", "contract-x1").await?;
    let expires = T0 + 7 * DAY;
    let before = ok(
        "rotate_refresh",
        b.rotate_refresh(
            &TokenDigest::of("contract-x1"),
            issue("contract-x1b", expires + 7 * DAY),
            at(expires - 1),
            at(expires + 399),
        )
        .await,
    )?;
    ensure!(
        before == RefreshRotation::Rotated(live),
        "a second before its expiry: {before:?}"
    );
    active(&*a, "x2", "contract-client", "bob", "contract-x2").await?;
    let at_expiry = ok(
        "rotate_refresh",
        b.rotate_refresh(
            &TokenDigest::of("contract-x2"),
            issue("contract-x2b", expires + 7 * DAY),
            at(expires),
            at(expires + 400),
        )
        .await,
    )?;
    ensure!(
        at_expiry == RefreshRotation::Unknown,
        "at its expiry: {at_expiry:?}"
    );
    Ok(())
}

/// The grant's end is the one given at activation: a rotation's `next`
/// naming a later end cannot move it (D6).
async fn refresh_grant_end_from_activation([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let c = code("end", "contract-client", "alice");
    let digest = c.digest;
    ok("put_code", a.put_code(c, at(T0)).await)?;
    let grant = GrantId::new("contract-grant-end");
    ok("take_code", a.take_code(&digest, &grant, at(T0)).await)?;
    let end = T0 + 10 * DAY;
    let first = RefreshIssue {
        digest: TokenDigest::of("contract-n0"),
        expires_at: at(T0 + 7 * DAY),
        grant_ends_at: at(end),
    };
    let activated = ok(
        "activate_grant",
        a.activate_grant(&grant, Some(first), at(T0 + 400)).await,
    )?;
    ensure!(
        activated == GrantActivation::Activated,
        "activate_grant: {activated:?}"
    );
    let later = |token: &str, expires: u64| RefreshIssue {
        digest: TokenDigest::of(token),
        expires_at: at(expires),
        grant_ends_at: at(end + 50 * DAY),
    };
    let then = T0 + 6 * DAY;
    let rotated = ok(
        "rotate_refresh",
        b.rotate_refresh(
            &TokenDigest::of("contract-n0"),
            later("contract-n1", end + 5 * DAY),
            at(then),
            at(then + 400),
        )
        .await,
    )?;
    ensure!(
        rotated == RefreshRotation::Rotated(grant.clone()),
        "a rotation before the end: {rotated:?}"
    );
    let past = ok(
        "rotate_refresh",
        a.rotate_refresh(
            &TokenDigest::of("contract-n1"),
            later("contract-n2", end + 6 * DAY),
            at(end),
            at(end + 400),
        )
        .await,
    )?;
    ensure!(
        past == RefreshRotation::Unknown,
        "a token rotated at the end activation gave: {past:?}"
    );
    Ok(())
}

/// A revoked grant never rotates, and a revoked `Pending` one never
/// activates: revocation is sticky (invariant 21).
async fn revoked_grant_never_rotates_or_activates([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let grant = active(&*a, "v", "contract-client", "alice", "contract-v0").await?;
    ok("revoke_grant", b.revoke_grant(&grant, at(T0 + 1)).await)?;
    let got = ok(
        "rotate_refresh",
        a.rotate_refresh(
            &TokenDigest::of("contract-v0"),
            issue("contract-v1", T0 + 8 * DAY),
            at(T0 + 2),
            at(T0 + 402),
        )
        .await,
    )?;
    ensure!(
        got == RefreshRotation::Unknown,
        "a revoked grant's token rotated: {got:?}"
    );
    let c = code("pending", "contract-client", "alice");
    let digest = c.digest;
    ok("put_code", a.put_code(c, at(T0)).await)?;
    let pending = GrantId::new("contract-grant-pending");
    ok("take_code", a.take_code(&digest, &pending, at(T0)).await)?;
    ok("revoke_grant", b.revoke_grant(&pending, at(T0)).await)?;
    let activated = ok(
        "activate_grant",
        a.activate_grant(&pending, None, at(T0 + 400)).await,
    )?;
    ensure!(
        activated == GrantActivation::Revoked,
        "a revoked pending grant activated: {activated:?}"
    );
    Ok(())
}

/// `revoke_subject` revokes that principal's grants and no other's, and
/// advances the generation; a take after it is at the new generation
/// (invariant 45).
async fn revoke_subject_advances_the_generation([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    active(&*a, "s-alice", "contract-client", "alice", "contract-sa").await?;
    active(&*a, "s-bob", "contract-client", "bob", "contract-sb").await?;
    let old = ok("refresh", a.refresh(&TokenDigest::of("contract-sa")).await)?
        .ok_or("an active grant's refresh token is not held")?
        .generation;
    let revoked = ok(
        "revoke_subject",
        b.revoke_subject(
            &IssuerId::new(UPSTREAM),
            &SubjectId::new("alice"),
            at(T0 + 1),
        )
        .await,
    )?;
    ensure!(
        revoked.generation > old,
        "the generation went from {old} to {}",
        revoked.generation
    );
    let alices = ok("rotate_refresh", {
        a.rotate_refresh(
            &TokenDigest::of("contract-sa"),
            issue("contract-sa1", T0 + 8 * DAY),
            at(T0 + 2),
            at(T0 + 402),
        )
        .await
    })?;
    ensure!(
        alices == RefreshRotation::Unknown,
        "a revoked subject's grant rotated: {alices:?}"
    );
    let bobs = ok("rotate_refresh", {
        a.rotate_refresh(
            &TokenDigest::of("contract-sb"),
            issue("contract-sb1", T0 + 8 * DAY),
            at(T0 + 2),
            at(T0 + 402),
        )
        .await
    })?;
    ensure!(
        matches!(bobs, RefreshRotation::Rotated(_)),
        "another principal's grant: {bobs:?}"
    );
    let c = code("s-after", "contract-client", "alice");
    let digest = c.digest;
    ok("put_code", a.put_code(c, at(T0 + 3)).await)?;
    let took = ok(
        "take_code",
        b.take_code(&digest, &GrantId::new("contract-grant-s-after"), at(T0 + 3))
            .await,
    )?;
    match took {
        CodeTake::Fresh { generation, .. } if generation == revoked.generation => Ok(()),
        other => Err(format!(
            "a take after the revocation, at generation {}: {other:?}",
            revoked.generation
        )),
    }
}

/// A rotation raises the grant's `live_until` to the later of its old
/// value and the one given, never lowers it (D12a): a revocation after
/// activation's `live_until` but before the rotation's writes the grant's
/// entry, until the rotation's. A store that kept activation's value, or
/// took the last rotation's, would write none, and the grant's access
/// tokens from the rotation would stay open everywhere but the store.
async fn refresh_rotation_raises_live_until([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let grant = active(&*a, "l", "contract-client", "alice", "contract-l0").await?;
    for (from, to, now, live_until) in [
        ("contract-l0", "contract-l1", T0 + 300, T0 + 700),
        ("contract-l1", "contract-l2", T0 + 301, T0 + 450),
    ] {
        let got = ok(
            "rotate_refresh",
            b.rotate_refresh(
                &TokenDigest::of(from),
                issue(to, T0 + 8 * DAY),
                at(now),
                at(live_until),
            )
            .await,
        )?;
        ensure!(
            got == RefreshRotation::Rotated(grant.clone()),
            "a current token's rotation at {now}: {got:?}"
        );
    }
    let want = Revocation::Grant {
        grant: grant.clone(),
        until: at(T0 + 700),
    };
    let entry = ok("revoke_grant", a.revoke_grant(&grant, at(T0 + 500)).await)?;
    ensure!(
        entry.as_ref() == Some(&want),
        "revoked at T0 + 500, past activation's live_until (T0 + 400) and \
         short of the first rotation's (T0 + 700): {entry:?}"
    );
    let page = ok(
        "revocations_since",
        b.revocations_since(None, at(T0 + 500)).await,
    )?;
    ensure!(
        page.entries.contains(&want),
        "the entry is on the list: {:?}",
        page.entries
    );
    Ok(())
}

/// `revoke_subject` revokes a `Pending` grant of the principal too: a
/// take ordered before it made the grant at the old generation, so its
/// activation after the revocation fails (invariant 45). A store that
/// revoked only active grants would let that sign-in activate at the old
/// generation.
async fn revoke_subject_revokes_a_pending_grant([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let c = code("p", "contract-client", "alice");
    let digest = c.digest;
    ok("put_code", a.put_code(c, at(T0)).await)?;
    let grant = GrantId::new("contract-grant-p");
    let took = ok("take_code", a.take_code(&digest, &grant, at(T0)).await)?;
    ensure!(
        matches!(took, CodeTake::Fresh { .. }),
        "take_code of p: {took:?}"
    );
    ok(
        "revoke_subject",
        b.revoke_subject(
            &IssuerId::new(UPSTREAM),
            &SubjectId::new("alice"),
            at(T0 + 1),
        )
        .await,
    )?;
    let activated = ok(
        "activate_grant",
        a.activate_grant(
            &grant,
            Some(issue("contract-p0", T0 + 7 * DAY)),
            at(T0 + 400),
        )
        .await,
    )?;
    ensure!(
        activated == GrantActivation::Revoked,
        "a Pending grant activated after revoke_subject: {activated:?}"
    );
    Ok(())
}

/// A code put before `revoke_subject` and taken after it is not
/// redeemed: its take would read the new generation and make a grant
/// with a refresh token for the person just revoked (invariant 45;
/// review 2941, P1-1). Another subject's code, put before it at the same
/// client, still takes `Fresh`, and so does a code of the same subject at
/// another issuer, so the store forgets only the principal's codes: the
/// issuer and the subject together, not the subject alone.
async fn revoke_subject_forgets_a_code_not_yet_taken([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let mine = code("rs-alice", "contract-client", "alice");
    let theirs = code("rs-bob", "contract-client", "bob");
    let elsewhere = CodeRecord {
        issuer: IssuerId::new(OWN),
        ..code("rs-alice-own", "contract-client", "alice")
    };
    let (mine_digest, theirs_digest, elsewhere_digest) =
        (mine.digest, theirs.digest, elsewhere.digest);
    for (name, c) in [
        ("rs-alice", mine),
        ("rs-bob", theirs),
        ("rs-alice-own", elsewhere),
    ] {
        let put = ok("put_code", a.put_code(c, at(T0)).await)?;
        ensure!(put == CodePut::Stored, "put_code of {name}: {put:?}");
    }
    ok(
        "revoke_subject",
        b.revoke_subject(
            &IssuerId::new(UPSTREAM),
            &SubjectId::new("alice"),
            at(T0 + 1),
        )
        .await,
    )?;
    let took = ok(
        "take_code",
        a.take_code(
            &mine_digest,
            &GrantId::new("contract-grant-rs-alice"),
            at(T0 + 2),
        )
        .await,
    )?;
    ensure!(
        !matches!(took, CodeTake::Fresh { .. }),
        "a code put before revoke_subject was redeemed after it: {took:?}"
    );
    let took = ok(
        "take_code",
        a.take_code(
            &theirs_digest,
            &GrantId::new("contract-grant-rs-bob"),
            at(T0 + 2),
        )
        .await,
    )?;
    ensure!(
        matches!(took, CodeTake::Fresh { .. }),
        "another subject's code, put before revoke_subject: {took:?}"
    );
    let took = ok(
        "take_code",
        a.take_code(
            &elsewhere_digest,
            &GrantId::new("contract-grant-rs-alice-own"),
            at(T0 + 2),
        )
        .await,
    )?;
    ensure!(
        matches!(took, CodeTake::Fresh { .. }),
        "the same subject's code at another issuer, put before revoke_subject: {took:?}"
    );
    Ok(())
}

/// A code put before `revoke_client` and taken after it is not
/// redeemed (invariant 49; review 2941, P1-1). Another client's code for
/// the same person, put before it, still takes `Fresh`, so the store
/// forgets only that client's codes.
async fn revoke_client_forgets_a_code_not_yet_taken([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let doc = "https://meta.contract.test/app";
    let mine = code("rc-doc", doc, "alice");
    let theirs = code("rc-other", "contract-client", "alice");
    let (mine_digest, theirs_digest) = (mine.digest, theirs.digest);
    for (name, c) in [("rc-doc", mine), ("rc-other", theirs)] {
        let put = ok("put_code", a.put_code(c, at(T0)).await)?;
        ensure!(put == CodePut::Stored, "put_code of {name}: {put:?}");
    }
    ok(
        "revoke_client",
        b.revoke_client(&ClientId::new(doc), at(T0 + 1)).await,
    )?;
    let took = ok(
        "take_code",
        a.take_code(
            &mine_digest,
            &GrantId::new("contract-grant-rc-doc"),
            at(T0 + 2),
        )
        .await,
    )?;
    ensure!(
        !matches!(took, CodeTake::Fresh { .. }),
        "a code put before revoke_client was redeemed after it: {took:?}"
    );
    let took = ok(
        "take_code",
        a.take_code(
            &theirs_digest,
            &GrantId::new("contract-grant-rc-other"),
            at(T0 + 2),
        )
        .await,
    )?;
    ensure!(
        matches!(took, CodeTake::Fresh { .. }),
        "another client's code, put before revoke_client: {took:?}"
    );
    Ok(())
}

/// `issue_service` answers the subject's generation and raises its
/// `live_until`, never lowers it; a revocation after it writes the
/// subject's entry until then, and an issuance after the revocation is at
/// the new generation (invariants 45, 46).
async fn issue_service_raises_live_until([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let issuer = IssuerId::new(OWN);
    let svc = SubjectId::new("contract-svc");
    let first = ok(
        "issue_service",
        a.issue_service(&issuer, &svc, at(T0 + 300)).await,
    )?;
    ensure!(first == 0, "a subject with no record: generation {first}");
    ok(
        "issue_service",
        b.issue_service(&issuer, &svc, at(T0 + 100)).await,
    )?;
    let revoked = ok(
        "revoke_subject",
        b.revoke_subject(&issuer, &svc, at(T0 + 1)).await,
    )?;
    let entry = Revocation::Subject {
        issuer: issuer.clone(),
        subject: svc.clone(),
        below: revoked.generation,
        until: at(T0 + 300),
    };
    ensure!(
        revoked.generation > 0 && revoked.entries.contains(&entry),
        "the subject's entry until the highest live_until: {revoked:?}"
    );
    let after = ok(
        "issue_service",
        a.issue_service(&issuer, &svc, at(T0 + 301)).await,
    )?;
    ensure!(
        after == revoked.generation,
        "an issuance after the revocation: generation {after}"
    );
    Ok(())
}

/// Issuances racing one `revoke_subject` are each ordered wholly before
/// it, and covered by its entry, or after it, at the new generation
/// (invariants 45, 46).
async fn issue_service_racing_revoke_subject([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    /// One racing call's answer.
    enum Raced {
        /// An issuance: the generation answered, and its `live_until`.
        Issued(u64, u64),
        /// The revocation.
        Revoked(super::SubjectRevocation),
    }
    let issuer = IssuerId::new(OWN);
    let svc = SubjectId::new("contract-svc-race");
    let mut all: Vec<BoxFut<'static, Result<Raced, String>>> = Vec::new();
    for i in 0..8u64 {
        let s = if i % 2 == 0 { a.clone() } else { b.clone() };
        let (iss, sub) = (issuer.clone(), svc.clone());
        all.push(Box::pin(async move {
            let until = T0 + 100 + i;
            let g = ok(
                "issue_service",
                s.issue_service(&iss, &sub, at(until)).await,
            )?;
            Ok(Raced::Issued(g, until))
        }));
        if i == 3 {
            let (s, iss, sub) = (b.clone(), issuer.clone(), svc.clone());
            all.push(Box::pin(async move {
                let r = ok("revoke_subject", s.revoke_subject(&iss, &sub, at(T0)).await)?;
                Ok(Raced::Revoked(r))
            }));
        }
    }
    let mut issued = Vec::new();
    let mut revoked = None;
    for answer in join_all(all).await {
        match answer? {
            Raced::Issued(g, until) => issued.push((g, until)),
            Raced::Revoked(r) => revoked = Some(r),
        }
    }
    let revoked = revoked.ok_or("the revocation did not answer")?;
    let covered = revoked.entries.iter().find_map(|e| match e {
        Revocation::Subject { below, until, .. } if *below == revoked.generation => Some(*until),
        _ => None,
    });
    for (g, until) in issued {
        if g < revoked.generation {
            ensure!(
                covered.is_some_and(|c| c >= at(until)),
                "an issuance at generation {g}, before the cutoff {}, is not covered: {revoked:?}",
                revoked.generation
            );
        } else {
            ensure!(
                g == revoked.generation,
                "an issuance after the revocation at generation {g}, not {}",
                revoked.generation
            );
        }
    }
    Ok(())
}

/// Each entry is read until its `until` and not from then on; a revoked
/// grant's entry is answered by the revocation; a subject revoked twice
/// holds one entry, its newest cutoff (invariant 46).
async fn revocation_entries_live_until_their_until([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let grant = active(&*a, "l", "contract-client", "alice", "contract-l0").await?;
    let written = ok("revoke_grant", b.revoke_grant(&grant, at(T0 + 1)).await)?;
    let grant_entry = Revocation::Grant {
        grant: grant.clone(),
        until: at(T0 + 400),
    };
    ensure!(
        written.as_ref() == Some(&grant_entry),
        "revoke_grant answered {written:?}"
    );
    let own = IssuerId::new(OWN);
    ok(
        "revoke_token",
        a.revoke_token(&own, "contract-jti", at(T0 + 200), at(T0 + 1))
            .await,
    )?;
    let svc = SubjectId::new("contract-svc-twice");
    ok(
        "issue_service",
        a.issue_service(&own, &svc, at(T0 + 300)).await,
    )?;
    ok(
        "revoke_subject",
        a.revoke_subject(&own, &svc, at(T0 + 1)).await,
    )?;
    let last = ok(
        "revoke_subject",
        b.revoke_subject(&own, &svc, at(T0 + 2)).await,
    )?
    .generation;
    let read = |now: u64| {
        let b = b.clone();
        async move {
            ok(
                "revocations_since",
                b.revocations_since(None, at(now)).await,
            )
        }
    };
    let early = read(T0 + 10).await?.entries;
    ensure!(early.contains(&grant_entry), "the grant entry: {early:?}");
    ensure!(
        early.contains(&Revocation::Token {
            issuer: own.clone(),
            jti: "contract-jti".into(),
            until: at(T0 + 200)
        }),
        "the token entry: {early:?}"
    );
    let cutoffs: Vec<u64> = early
        .iter()
        .filter_map(|e| match e {
            Revocation::Subject { subject, below, .. } if *subject == svc => Some(*below),
            _ => None,
        })
        .collect();
    ensure!(
        cutoffs == [last],
        "one subject entry, the newest cutoff {last}: {early:?}"
    );
    let mid = read(T0 + 200).await?.entries;
    ensure!(
        !mid.iter().any(|e| matches!(e, Revocation::Token { .. })),
        "a token entry read at its until: {mid:?}"
    );
    ensure!(
        mid.contains(&grant_entry),
        "the grant entry before its until: {mid:?}"
    );
    let late = read(T0 + 400).await?.entries;
    ensure!(
        !late.contains(&grant_entry),
        "a grant entry read at its until: {late:?}"
    );
    Ok(())
}

/// A read after a cursor returns only what was written after it, with a
/// later cursor (invariant 47's poll).
async fn revocation_cursor([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let own = IssuerId::new(OWN);
    ok(
        "revoke_token",
        a.revoke_token(&own, "contract-one", at(T0 + 300), at(T0))
            .await,
    )?;
    let first = ok("revocations_since", b.revocations_since(None, at(T0)).await)?;
    ensure!(first.entries.len() == 1, "the first read: {first:?}");
    ok(
        "revoke_token",
        a.revoke_token(&own, "contract-two", at(T0 + 300), at(T0))
            .await,
    )?;
    let second = ok(
        "revocations_since",
        b.revocations_since(Some(first.cursor), at(T0)).await,
    )?;
    let want = Revocation::Token {
        issuer: own,
        jti: "contract-two".into(),
        until: at(T0 + 300),
    };
    ensure!(
        second.entries == [want] && second.cursor > first.cursor,
        "the read after {:?}: {second:?}",
        first.cursor
    );
    Ok(())
}

/// `revoke_client` revokes every grant of that client, whoever's, and no
/// other client's, answering a grant entry for each (D74).
async fn revoke_client([a, b]: [Arc<dyn GrantStore>; 2]) -> Outcome {
    let doc = "https://meta.contract.test/app";
    active(&*a, "c-a", doc, "alice", "contract-ca").await?;
    active(&*a, "c-b", doc, "bob", "contract-cb").await?;
    active(&*a, "c-w", "contract-client", "alice", "contract-cw").await?;
    let written = ok(
        "revoke_client",
        b.revoke_client(&ClientId::new(doc), at(T0 + 1)).await,
    )?;
    ensure!(
        written.len() == 2,
        "one grant entry for each grant revoked: {written:?}"
    );
    for (t, revoked) in [
        ("contract-ca", true),
        ("contract-cb", true),
        ("contract-cw", false),
    ] {
        let rotated = ok(
            "rotate_refresh",
            a.rotate_refresh(
                &TokenDigest::of(t),
                issue(&format!("{t}-next"), T0 + 8 * DAY),
                at(T0 + 2),
                at(T0 + 402),
            )
            .await,
        )?;
        ensure!(
            matches!(rotated, RefreshRotation::Rotated(_)) != revoked,
            "{t}: {rotated:?}"
        );
    }
    Ok(())
}
