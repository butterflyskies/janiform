//! The `GrantStore` contract a host runs against its own store (#25
//! increment 5; ADR-0003, "Storage contracts run against every backend"),
//! and increment 5's store operations by example, against
//! `MemoryGrantStore`:
//!
//! - `grant_store_contract` passes for the memory store, and fails for a
//!   store that breaks the single use of a refresh token (20) or a cap
//!   (30), or skips the revoke on a reuse, racing the rotation or first
//!   after it (20), or answers no entry to the racing reuse that revoked
//!   (47), or answers another entry than the list's to a second
//!   `revoke_grant` (47), so a host's run of it can fail, and passes for a
//!   store that forgets a revoked grant at once, as D47 allows;
//! - `rotate_refresh` is single-use under concurrency, and a used token
//!   revokes its grant even once it has expired (20); a revoked grant
//!   never rotates (21); the grant's end is the one given at activation,
//!   and a rotation's `next` cannot move it (20, D6);
//! - `revoke_subject` advances the generation, and a take after it is at
//!   the new one (45); a service account's `issue_service` raises the
//!   subject's `live_until` so the revocation writes its entry, and each
//!   issuance racing a revocation is covered by it or after it (45, 46);
//! - the revocation list's entries live until their `until`, a subject
//!   holds one, and none is read once it has passed (46);
//! - `revoke_client` revokes every grant of that client, and no other
//!   (49, D74).

mod common;

use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use janiform::{
    grant_store_contract, BoxFut, ClientId, CodePut, CodeRecord, CodeTake, ContractCaps,
    ContractRun, ContractStores, GrantActivation, GrantId, GrantStore, GrantStoreError, IssuerId,
    MemoryGrantStore, RefreshIssue, RefreshRotation, Revocation, SubjectId, TokenDigest,
};

const T0: u64 = 2_000_000_000;
const UPSTREAM: &str = "https://idp.test";
const MCP: &str = "https://app.test/mcp";

fn at(secs: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
}

/// The caps the memory stores of this file are made with.
const CAPS: ContractCaps = ContractCaps {
    codes_per_client: 6,
    codes_per_principal: 3,
    codes_per_principal_total: 4,
    grants: 5,
};

fn memory() -> MemoryGrantStore {
    MemoryGrantStore::default()
        .with_caps(CAPS.codes_per_client, CAPS.grants)
        .with_principal_code_cap(CAPS.codes_per_principal)
        .with_principal_total_code_cap(CAPS.codes_per_principal_total)
}

/// Two handles onto `store`, one object, as the contract's `open`
/// answers them, for a store that cannot be opened again.
/// The memory store's `open` cannot fail.
fn both(store: Arc<dyn GrantStore>) -> Result<ContractStores<dyn GrantStore>, Infallible> {
    Ok(ContractStores::new([store.clone(), store]).without_restart())
}

/// Two handles onto one fresh memory store.
async fn open_memory() -> Result<ContractStores<dyn GrantStore>, Infallible> {
    both(Arc::new(memory()))
}

// ----- The host's harness (invariants 20, 30) -----

/// The memory store passes the contract a host runs against its own.
#[tokio::test]
async fn the_memory_store_passes_the_host_contract() {
    // Invariants 20, 21, 30, 45 and 46, through the harness.
    let got = grant_store_contract(open_memory, CAPS).await;
    // The memory store cannot be opened again on its data, and says so:
    // the restart case is the one not run.
    assert_eq!(
        got,
        Ok(ContractRun {
            not_run: vec!["restart"]
        })
    );
    assert!(!got.unwrap().is_complete());
}

/// At a grant cap of two the memory store passes too, and the cases that
/// reach every grant of a client or a principal still run, with one
/// `Active` grant and one `Pending` (review 2977, P3, the Security lens's):
/// `rs-one-grant` survived here when they went to `not_run`.
#[tokio::test]
async fn the_memory_store_passes_the_host_contract_at_a_grant_cap_of_two() {
    let caps = ContractCaps { grants: 2, ..CAPS };
    let got = grant_store_contract(
        || async move {
            both(Arc::new(
                MemoryGrantStore::default()
                    .with_caps(caps.codes_per_client, caps.grants)
                    .with_principal_code_cap(caps.codes_per_principal)
                    .with_principal_total_code_cap(caps.codes_per_principal_total),
            ))
        },
        caps,
    )
    .await;
    assert_eq!(
        got,
        Ok(ContractRun {
            not_run: vec!["restart"]
        })
    );
}

/// A store whose `open` says neither that it can be reopened nor that it
/// cannot fails the restart case, so a host's run that skipped it never
/// reads as a pass (review 2970, P2-4).
#[tokio::test]
async fn a_store_that_says_nothing_of_a_restart_fails_the_restart_case() {
    let failures = grant_store_contract(
        || async {
            let s: Arc<dyn GrantStore> = Arc::new(memory());
            Ok::<_, Infallible>(ContractStores::new([s.clone(), s]))
        },
        CAPS,
    )
    .await
    .unwrap_err();
    let cases: Vec<_> = failures.iter().map(|f| f.case).collect();
    assert_eq!(cases, ["restart"], "{failures:?}");
    assert!(
        failures[0]
            .detail
            .contains("neither with_reopen nor without_restart"),
        "{failures:?}"
    );
}

/// A store whose rotation answers `Rotated` where it found a reuse.
struct LaxRotation(MemoryGrantStore);

/// A store that stores a code over its caps and answers `Stored`.
struct NoCodeCap(MemoryGrantStore);

/// A store that forgets a grant the moment it is revoked, as D47 allows:
/// its tokens then read as `None`, and a used one rotates as `Unknown`. It
/// holds what it answers to a `revoke_grant` of a grant that call revoked
/// before, and those grants.
struct ForgetsRevoked(MemoryGrantStore, RevokedAgain, Mutex<Vec<GrantId>>);

/// What a [`ForgetsRevoked`] answers to a second `revoke_grant`.
#[derive(Clone, Copy)]
enum RevokedAgain {
    /// `None`, as the trait allows of a store that forgot the grant.
    Nothing,
    /// The grant's entry with an `until` a second later than the list's.
    AnotherEntry,
}

/// A store that answers `Unknown`, and skips the revoke, to the first
/// reuse it meets of a used token of a live grant at that token's
/// rotation `now`: a reuse racing the rotation (review 2939, P2-D). It
/// holds the tokens it rotated, each with its rotation's `now`, and
/// whether it has skipped.
struct SkipsARacingRevoke(
    MemoryGrantStore,
    Mutex<Vec<(TokenDigest, SystemTime)>>,
    Mutex<bool>,
);

/// A store that answers `Unknown` to one reuse of a used token of a live
/// grant, as its kind says, so the reuse's entry is never answered. It
/// holds the tokens it rotated, each with its rotation's `now`, and
/// whether it has answered so.
struct UnansweredReuse(
    MemoryGrantStore,
    Unanswered,
    Mutex<Vec<(TokenDigest, SystemTime)>>,
    Mutex<bool>,
);

/// Which reuse an [`UnansweredReuse`] answers `Unknown`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Unanswered {
    /// The first reuse it meets, at any `now`: the revoke is skipped.
    FirstSkipped,
    /// The first reuse it meets at the token's rotation `now`: the grant
    /// is revoked, and then forgotten at once, as `ForgetsRevoked` does.
    RacingForgotten,
}

/// `GrantStore` for a wrapper of the memory store that says itself how it
/// puts a code, reads a refresh token and rotates one, and, where given,
/// how it revokes a grant; the rest is the memory store's.
macro_rules! wrapper {
    ($ty:ident) => {
        wrapper!($ty, |store, grant, now| store.0.revoke_grant(grant, now));
    };
    ($ty:ident, |$store:ident, $grant:ident, $now:ident| $revoke:expr) => {
        impl GrantStore for $ty {
            fn use_assertion<'a>(
                &'a self,
                client: &'a ClientId,
                jti: &'a str,
                exp: SystemTime,
                now: SystemTime,
            ) -> BoxFut<'a, Result<janiform::AssertionUse, GrantStoreError>> {
                self.0.use_assertion(client, jti, exp, now)
            }

            fn charge_issuance<'a>(
                &'a self,
                share: &'a janiform::IssuanceShare,
                limit: &'a janiform::IssuanceLimit,
                instance: &'a janiform::InstanceId,
                now: SystemTime,
            ) -> BoxFut<'a, Result<janiform::IssuanceCharge, GrantStoreError>> {
                self.0.charge_issuance(share, limit, instance, now)
            }

            fn put_code(
                &self,
                code: CodeRecord,
                now: SystemTime,
            ) -> BoxFut<'_, Result<CodePut, GrantStoreError>> {
                self.put_code_here(code, now)
            }

            fn take_code<'a>(
                &'a self,
                digest: &'a TokenDigest,
                grant: &'a GrantId,
                now: SystemTime,
            ) -> BoxFut<'a, Result<CodeTake, GrantStoreError>> {
                self.0.take_code(digest, grant, now)
            }

            fn activate_grant<'a>(
                &'a self,
                grant: &'a GrantId,
                refresh: Option<RefreshIssue>,
                live_until: SystemTime,
            ) -> BoxFut<'a, Result<GrantActivation, GrantStoreError>> {
                self.0.activate_grant(grant, refresh, live_until)
            }

            fn revoke_grant<'a>(
                &'a self,
                grant: &'a GrantId,
                now: SystemTime,
            ) -> BoxFut<'a, Result<Option<Revocation>, GrantStoreError>> {
                let ($store, $grant, $now) = (self, grant, now);
                $revoke
            }

            fn refresh<'a>(
                &'a self,
                digest: &'a TokenDigest,
            ) -> BoxFut<'a, Result<Option<janiform::RefreshView>, GrantStoreError>> {
                self.refresh_here(digest)
            }

            fn rotate_refresh<'a>(
                &'a self,
                presented: &'a TokenDigest,
                next: RefreshIssue,
                now: SystemTime,
                live_until: SystemTime,
            ) -> BoxFut<'a, Result<RefreshRotation, GrantStoreError>> {
                self.rotate_here(presented, next, now, live_until)
            }

            fn issue_service<'a>(
                &'a self,
                issuer: &'a IssuerId,
                subject: &'a SubjectId,
                live_until: SystemTime,
            ) -> BoxFut<'a, Result<u64, GrantStoreError>> {
                self.0.issue_service(issuer, subject, live_until)
            }

            fn revoke_subject<'a>(
                &'a self,
                issuer: &'a IssuerId,
                subject: &'a SubjectId,
                now: SystemTime,
            ) -> BoxFut<'a, Result<janiform::SubjectRevocation, GrantStoreError>> {
                self.0.revoke_subject(issuer, subject, now)
            }

            fn revoke_client<'a>(
                &'a self,
                client: &'a ClientId,
                now: SystemTime,
            ) -> BoxFut<'a, Result<Vec<Revocation>, GrantStoreError>> {
                self.0.revoke_client(client, now)
            }

            fn revoke_token<'a>(
                &'a self,
                issuer: &'a IssuerId,
                jti: &'a str,
                until: SystemTime,
                now: SystemTime,
            ) -> BoxFut<'a, Result<(), GrantStoreError>> {
                self.0.revoke_token(issuer, jti, until, now)
            }

            fn revocations_since<'a>(
                &'a self,
                cursor: Option<janiform::RevocationCursor>,
                now: SystemTime,
            ) -> BoxFut<'a, Result<janiform::RevocationPage, GrantStoreError>> {
                self.0.revocations_since(cursor, now)
            }

            fn consent<'a>(
                &'a self,
                issuer: &'a IssuerId,
                subject: &'a SubjectId,
                client: &'a ClientId,
                resource: &'a str,
            ) -> BoxFut<'a, Result<Option<Vec<String>>, GrantStoreError>> {
                self.0.consent(issuer, subject, client, resource)
            }

            fn put_consent<'a>(
                &'a self,
                issuer: &'a IssuerId,
                subject: &'a SubjectId,
                client: &'a ClientId,
                resource: &'a str,
                scope: &'a [String],
            ) -> BoxFut<'a, Result<(), GrantStoreError>> {
                self.0.put_consent(issuer, subject, client, resource, scope)
            }

            fn add_consent_scopes<'a>(
                &'a self,
                issuer: &'a IssuerId,
                subject: &'a SubjectId,
                client: &'a ClientId,
                resource: &'a str,
                scope: &'a [String],
            ) -> BoxFut<'a, Result<(), GrantStoreError>> {
                self.0
                    .add_consent_scopes(issuer, subject, client, resource, scope)
            }

            fn revoke_consent<'a>(
                &'a self,
                issuer: &'a IssuerId,
                subject: &'a SubjectId,
                client: &'a ClientId,
                resource: &'a str,
            ) -> BoxFut<'a, Result<(), GrantStoreError>> {
                self.0.revoke_consent(issuer, subject, client, resource)
            }

            fn export(
                &self,
                now: SystemTime,
            ) -> BoxFut<'_, Result<janiform::GrantExport, GrantStoreError>> {
                self.0.export(now)
            }

            fn import(
                &self,
                export: janiform::GrantExport,
                now: SystemTime,
            ) -> BoxFut<'_, Result<janiform::StoreImport, GrantStoreError>> {
                self.0.import(export, now)
            }
        }
    };
}

impl LaxRotation {
    fn put_code_here(
        &self,
        code: CodeRecord,
        now: SystemTime,
    ) -> BoxFut<'_, Result<CodePut, GrantStoreError>> {
        self.0.put_code(code, now)
    }

    fn rotate_here<'a>(
        &'a self,
        presented: &'a TokenDigest,
        next: RefreshIssue,
        now: SystemTime,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<RefreshRotation, GrantStoreError>> {
        Box::pin(async move {
            match self
                .0
                .rotate_refresh(presented, next, now, live_until)
                .await?
            {
                RefreshRotation::Reused { grant, .. } => Ok(RefreshRotation::Rotated(grant)),
                other => Ok(other),
            }
        })
    }

    fn refresh_here<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFut<'a, Result<Option<janiform::RefreshView>, GrantStoreError>> {
        self.0.refresh(digest)
    }
}

impl ForgetsRevoked {
    fn put_code_here(
        &self,
        code: CodeRecord,
        now: SystemTime,
    ) -> BoxFut<'_, Result<CodePut, GrantStoreError>> {
        self.0.put_code(code, now)
    }

    /// The first revocation is the memory store's, its entry answered.
    fn revoke_here<'a>(
        &'a self,
        grant: &'a GrantId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<Option<Revocation>, GrantStoreError>> {
        Box::pin(async move {
            let got = self.0.revoke_grant(grant, now).await?;
            let mut revoked = self.2.lock().unwrap();
            if !revoked.contains(grant) {
                revoked.push(grant.clone());
                return Ok(got);
            }
            Ok(match (self.1, got) {
                (RevokedAgain::AnotherEntry, Some(Revocation::Grant { grant, until })) => {
                    Some(Revocation::Grant {
                        grant,
                        until: until + Duration::from_secs(1),
                    })
                }
                _ => None,
            })
        })
    }

    /// A token of a revoked grant is one the store no longer holds.
    fn refresh_here<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFut<'a, Result<Option<janiform::RefreshView>, GrantStoreError>> {
        Box::pin(async move { Ok(self.0.refresh(digest).await?.filter(|view| !view.revoked)) })
    }

    /// A used token of a revoked grant is not found: `Unknown`.
    fn rotate_here<'a>(
        &'a self,
        presented: &'a TokenDigest,
        next: RefreshIssue,
        now: SystemTime,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<RefreshRotation, GrantStoreError>> {
        Box::pin(async move {
            if self.refresh_here(presented).await?.is_none() {
                return Ok(RefreshRotation::Unknown);
            }
            self.0
                .rotate_refresh(presented, next, now, live_until)
                .await
        })
    }
}

impl SkipsARacingRevoke {
    fn put_code_here(
        &self,
        code: CodeRecord,
        now: SystemTime,
    ) -> BoxFut<'_, Result<CodePut, GrantStoreError>> {
        self.0.put_code(code, now)
    }

    fn refresh_here<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFut<'a, Result<Option<janiform::RefreshView>, GrantStoreError>> {
        self.0.refresh(digest)
    }

    fn rotate_here<'a>(
        &'a self,
        presented: &'a TokenDigest,
        next: RefreshIssue,
        now: SystemTime,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<RefreshRotation, GrantStoreError>> {
        Box::pin(async move {
            let view = self.0.refresh(presented).await?;
            let racing = view.is_some_and(|v| v.used && !v.revoked)
                && self.1.lock().unwrap().contains(&(*presented, now));
            if racing && !std::mem::replace(&mut *self.2.lock().unwrap(), true) {
                return Ok(RefreshRotation::Unknown);
            }
            let got = self
                .0
                .rotate_refresh(presented, next, now, live_until)
                .await?;
            if matches!(got, RefreshRotation::Rotated(_)) {
                self.1.lock().unwrap().push((*presented, now));
            }
            Ok(got)
        })
    }
}

impl UnansweredReuse {
    fn put_code_here(
        &self,
        code: CodeRecord,
        now: SystemTime,
    ) -> BoxFut<'_, Result<CodePut, GrantStoreError>> {
        self.0.put_code(code, now)
    }

    fn refresh_here<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFut<'a, Result<Option<janiform::RefreshView>, GrantStoreError>> {
        Box::pin(async move {
            let view = self.0.refresh(digest).await?;
            Ok(match self.1 {
                Unanswered::FirstSkipped => view,
                Unanswered::RacingForgotten => view.filter(|v| !v.revoked),
            })
        })
    }

    fn rotate_here<'a>(
        &'a self,
        presented: &'a TokenDigest,
        next: RefreshIssue,
        now: SystemTime,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<RefreshRotation, GrantStoreError>> {
        Box::pin(async move {
            let Some(view) = self.refresh_here(presented).await? else {
                return Ok(RefreshRotation::Unknown);
            };
            let racing = self.2.lock().unwrap().contains(&(*presented, now));
            let this_one = view.used
                && !view.revoked
                && (self.1 == Unanswered::FirstSkipped || racing)
                && !std::mem::replace(&mut *self.3.lock().unwrap(), true);
            if this_one && self.1 == Unanswered::FirstSkipped {
                return Ok(RefreshRotation::Unknown);
            }
            let got = self
                .0
                .rotate_refresh(presented, next, now, live_until)
                .await?;
            if matches!(got, RefreshRotation::Rotated(_)) {
                self.2.lock().unwrap().push((*presented, now));
            }
            Ok(if this_one {
                RefreshRotation::Unknown
            } else {
                got
            })
        })
    }
}

impl NoCodeCap {
    /// Over a cap, the code is dropped and `Stored` answered: a store
    /// that does not refuse at its cap.
    fn put_code_here(
        &self,
        code: CodeRecord,
        now: SystemTime,
    ) -> BoxFut<'_, Result<CodePut, GrantStoreError>> {
        Box::pin(async move {
            self.0.put_code(code, now).await?;
            Ok(CodePut::Stored)
        })
    }

    fn rotate_here<'a>(
        &'a self,
        presented: &'a TokenDigest,
        next: RefreshIssue,
        now: SystemTime,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<RefreshRotation, GrantStoreError>> {
        self.0.rotate_refresh(presented, next, now, live_until)
    }

    fn refresh_here<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFut<'a, Result<Option<janiform::RefreshView>, GrantStoreError>> {
        self.0.refresh(digest)
    }
}

wrapper!(LaxRotation);
wrapper!(NoCodeCap);
wrapper!(ForgetsRevoked, |store, grant, now| store
    .revoke_here(grant, now));
wrapper!(SkipsARacingRevoke);
wrapper!(UnansweredReuse);

async fn unanswered(kind: Unanswered) -> Result<ContractStores<dyn GrantStore>, Infallible> {
    both(Arc::new(UnansweredReuse(
        memory(),
        kind,
        Mutex::default(),
        Mutex::default(),
    )))
}

async fn forgets(again: RevokedAgain) -> Result<ContractStores<dyn GrantStore>, Infallible> {
    both(Arc::new(ForgetsRevoked(memory(), again, Mutex::default())))
}

/// A store that forgets a revoked grant at once, as D47 lets it, passes
/// the contract: a reuse met after the revocation may answer `Unknown`,
/// and no token comes of it either way; and a second `revoke_grant` may
/// answer `None`.
#[tokio::test]
async fn the_contract_accepts_a_store_that_forgets_a_revoked_grant() {
    // D47 against invariants 20 and 47, the harness's own check.
    let got = grant_store_contract(|| forgets(RevokedAgain::Nothing), CAPS).await;
    assert_eq!(
        got,
        Ok(ContractRun {
            not_run: vec!["restart"]
        })
    );
}

/// A store that answers a second `revoke_grant` with an entry the list
/// does not hold fails the contract, in the one case that revokes a grant
/// twice: the instance would hold an entry no other reads.
#[tokio::test]
async fn the_contract_fails_a_store_that_answers_another_entry_to_a_second_revoke() {
    // Invariant 47, the harness's own check.
    let failures = grant_store_contract(|| forgets(RevokedAgain::AnotherEntry), CAPS)
        .await
        .unwrap_err();
    let cases: Vec<_> = failures.iter().map(|f| f.case).collect();
    assert_eq!(cases, ["ids_holding_a_nul_round_trip"], "{failures:?}");
    assert!(
        failures[0].detail.contains("revoke_grant again"),
        "{failures:?}"
    );
}

/// A store whose rotation is not single-use fails the contract, in a
/// case about refresh: the harness can fail a host's store.
#[tokio::test]
async fn the_contract_fails_a_store_whose_rotation_is_not_single_use() {
    // Invariant 20, the harness's own check.
    let open = || async { both(Arc::new(LaxRotation(memory()))) };
    let failures = grant_store_contract(open, CAPS).await.unwrap_err();
    assert!(
        failures.iter().any(|f| f.case.contains("refresh")),
        "{failures:?}"
    );
}

/// A store that skips the revoke on a reuse racing the rotation fails
/// the contract, in the race case: the reuse it answers `Unknown` meets a
/// grant the store still holds.
#[tokio::test]
async fn the_contract_fails_a_store_that_skips_a_racing_revoke() {
    // Invariant 20 under D47, the harness's own check (review 2939).
    let open = || async {
        both(Arc::new(SkipsARacingRevoke(
            memory(),
            Mutex::default(),
            Mutex::default(),
        )))
    };
    let failures = grant_store_contract(open, CAPS).await.unwrap_err();
    assert!(
        failures.iter().any(|f| f.case == "refresh_single_use"),
        "{failures:?}"
    );
}

/// A store that revokes on a reuse racing the rotation, forgets the
/// grant at once and answers `Unknown`, so no racing call answers the
/// entry, fails the contract in the race case.
#[tokio::test]
async fn the_contract_fails_a_store_that_answers_no_racing_entry() {
    // Invariant 47 under D47, the harness's own check (review 2939).
    let open = || unanswered(Unanswered::RacingForgotten);
    let failures = grant_store_contract(open, CAPS).await.unwrap_err();
    assert!(
        failures.iter().any(|f| f.case == "refresh_single_use"),
        "{failures:?}"
    );
}

/// A store that skips the revoke on the first reuse of a used token, at
/// any time, fails the contract in the case of a sequential reuse: that
/// first reuse may not answer `Unknown`.
#[tokio::test]
async fn the_contract_fails_a_store_that_skips_a_first_reuse() {
    // Invariants 20 and 47, the harness's own check (review 2939).
    let open = || unanswered(Unanswered::FirstSkipped);
    let failures = grant_store_contract(open, CAPS).await.unwrap_err();
    assert!(
        failures
            .iter()
            .any(|f| f.case == "refresh_reuse_answers_the_grants_entry"),
        "{failures:?}"
    );
}

/// A store that does not refuse a code at its cap fails the contract, in
/// a case about the caps.
#[tokio::test]
async fn the_contract_fails_a_store_that_ignores_its_code_caps() {
    // Invariant 30, the harness's own check.
    let open = || async { both(Arc::new(NoCodeCap(memory()))) };
    let failures = grant_store_contract(open, CAPS).await.unwrap_err();
    assert!(
        failures.iter().any(|f| f.case.contains("cap")),
        "{failures:?}"
    );
}

// ----- The operations by example -----

fn code(n: u64, client: &str, subject: &str) -> CodeRecord {
    CodeRecord {
        digest: TokenDigest::of(&format!("code-{n}")),
        client_id: ClientId::new(client),
        redirect_uri: "https://client.test/cb".into(),
        code_challenge: "c".repeat(43),
        subject: SubjectId::new(subject),
        issuer: IssuerId::new(UPSTREAM),
        scope: vec!["notes:read".into()],
        resource: MCP.into(),
        expires_at: at(T0 + 120),
        refresh_token: true,
    }
}

fn issue(token: &str, expires: u64) -> RefreshIssue {
    RefreshIssue {
        digest: TokenDigest::of(token),
        expires_at: at(expires),
        grant_ends_at: at(T0 + 30 * 86_400),
    }
}

/// A grant of `client` for `subject`, active, whose first refresh token
/// is `token`, live until `T0 + 400`.
async fn active(
    store: &dyn GrantStore,
    n: u64,
    client: &str,
    subject: &str,
    token: &str,
) -> GrantId {
    let c = code(n, client, subject);
    let digest = c.digest;
    assert_eq!(store.put_code(c, at(T0)).await.unwrap(), CodePut::Stored);
    let grant = GrantId::new(format!("grant-{n}"));
    assert!(matches!(
        store.take_code(&digest, &grant, at(T0)).await.unwrap(),
        CodeTake::Fresh { .. }
    ));
    assert_eq!(
        store
            .activate_grant(&grant, Some(issue(token, T0 + 7 * 86_400)), at(T0 + 400))
            .await
            .unwrap(),
        GrantActivation::Activated
    );
    grant
}

/// Runs `f` on `n` OS threads at once, each on its own runtime, released
/// together by a barrier.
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

/// Many rotations of one token from parallel threads: exactly one is
/// `Rotated`, and every other is `Reused`, which revokes the grant, so
/// the winner's `next` is a token of a revoked grant.
#[test]
fn of_concurrent_rotations_of_one_token_exactly_one_rotates() {
    // Invariant 20 (tier 1), at the store.
    for round in 0..10u64 {
        let store = Arc::new(memory());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let grant = rt.block_on(active(&*store, round, "web", "alice", "r0"));
        let s = store.clone();
        let got = at_once(12, move |i| {
            let s = s.clone();
            async move {
                let next = issue(&format!("r1-{i}"), T0 + 7 * 86_400 + 1);
                s.rotate_refresh(&TokenDigest::of("r0"), next, at(T0 + 1), at(T0 + 401))
                    .await
                    .unwrap()
            }
        });
        let rotated: Vec<_> = got
            .iter()
            .enumerate()
            .filter(|(_, g)| matches!(g, RefreshRotation::Rotated(_)))
            .collect();
        assert_eq!(rotated.len(), 1, "round {round}: {got:?}");
        for g in &got {
            match g {
                RefreshRotation::Rotated(id) | RefreshRotation::Reused { grant: id, .. } => {
                    assert_eq!(*id, grant)
                }
                RefreshRotation::Unknown => panic!("round {round}: {got:?}"),
            }
        }
        let winner = TokenDigest::of(&format!("r1-{}", rotated[0].0));
        let view = rt.block_on(store.refresh(&winner)).unwrap().unwrap();
        assert!(view.revoked, "round {round}: a reuse revoked the grant");
    }
}

/// A used token presented after its own expiry still revokes its grant;
/// the grant's current token then never rotates (design page, step 3 and
/// `rotate_refresh`).
#[tokio::test]
async fn a_used_token_revokes_its_grant_even_after_it_expires() {
    // Invariants 20 and 21, at the store.
    let store = memory();
    let grant = active(&store, 1, "web", "alice", "r0").await;
    let r0 = TokenDigest::of("r0");
    let r1 = issue("r1", T0 + 14 * 86_400);
    assert_eq!(
        store
            .rotate_refresh(&r0, r1, at(T0 + 6 * 86_400), at(T0 + 6 * 86_400 + 400))
            .await
            .unwrap(),
        RefreshRotation::Rotated(grant.clone())
    );
    // Past r0's own expiry.
    let late = at(T0 + 8 * 86_400);
    let view = store
        .refresh(&r0)
        .await
        .unwrap()
        .expect("a used digest is kept");
    assert!(view.used && !view.revoked);
    assert_eq!(
        store
            .rotate_refresh(
                &r0,
                issue("r2", T0 + 15 * 86_400),
                late,
                at(T0 + 8 * 86_400 + 400)
            )
            .await
            .unwrap(),
        RefreshRotation::Reused {
            grant: grant.clone(),
            entry: None,
        }
    );
    assert_eq!(
        store
            .rotate_refresh(
                &TokenDigest::of("r1"),
                issue("r3", T0 + 15 * 86_400),
                late,
                at(T0 + 8 * 86_400 + 400)
            )
            .await
            .unwrap(),
        RefreshRotation::Unknown,
        "a revoked grant never rotates"
    );
}

/// `revoke_subject` revokes every grant of that principal and no other,
/// and answers a new generation; a grant taken after it is at that
/// generation, one taken before at the old.
#[tokio::test]
async fn revoke_subject_advances_the_generation_and_a_later_take_is_at_it() {
    // Invariant 45, at the store.
    let store = memory();
    active(&store, 1, "web", "alice", "a0").await;
    active(&store, 2, "web", "bob", "b0").await;
    let before = store
        .refresh(&TokenDigest::of("a0"))
        .await
        .unwrap()
        .unwrap();
    let issuer = IssuerId::new(UPSTREAM);
    let generation = store
        .revoke_subject(&issuer, &SubjectId::new("alice"), at(T0 + 1))
        .await
        .unwrap()
        .generation;
    assert!(generation > before.generation);
    assert!(
        store
            .refresh(&TokenDigest::of("a0"))
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    assert!(
        !store
            .refresh(&TokenDigest::of("b0"))
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    active(&store, 3, "web", "alice", "a1").await;
    let after = store
        .refresh(&TokenDigest::of("a1"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.generation, generation);
    assert!(!after.revoked);
}

/// A revoked grant's entry is read until its `live_until` and not from
/// then on; a `jti` entry until its `until`; a subject revoked twice holds
/// one entry, its newest cutoff (D12a).
#[tokio::test]
async fn revocation_entries_live_until_their_until_and_a_subject_holds_one() {
    // Invariant 46, at the store.
    let store = memory();
    let grant = active(&store, 1, "web", "alice", "a0").await;
    let written = store.revoke_grant(&grant, at(T0 + 1)).await.unwrap();
    assert_eq!(
        written,
        Some(Revocation::Grant {
            grant: grant.clone(),
            until: at(T0 + 400)
        }),
        "the entry written is answered"
    );
    assert_eq!(
        store.revoke_grant(&grant, at(T0 + 2)).await.unwrap(),
        written,
        "and again to a second revocation, while it is live"
    );
    let issuer = IssuerId::new("https://app.test/oauth");
    store
        .revoke_token(&issuer, "jti-1", at(T0 + 200), at(T0 + 1))
        .await
        .unwrap();
    let alice = SubjectId::new("alice");
    store
        .revoke_subject(&IssuerId::new(UPSTREAM), &alice, at(T0 + 1))
        .await
        .unwrap();
    let last = store
        .revoke_subject(&IssuerId::new(UPSTREAM), &alice, at(T0 + 2))
        .await
        .unwrap()
        .generation;
    let read = |now: u64| {
        let store = &store;
        async move {
            store
                .revocations_since(None, at(now))
                .await
                .unwrap()
                .entries
        }
    };
    let early = read(T0 + 10).await;
    assert!(early.contains(&Revocation::Grant {
        grant: grant.clone(),
        until: at(T0 + 400)
    }));
    assert!(early.contains(&Revocation::Token {
        issuer: issuer.clone(),
        jti: "jti-1".into(),
        until: at(T0 + 200)
    }));
    let subjects: Vec<_> = early
        .iter()
        .filter_map(|e| match e {
            Revocation::Subject { subject, below, .. } if *subject == alice => Some(*below),
            _ => None,
        })
        .collect();
    assert!(subjects.len() <= 1, "{early:?}");
    assert!(subjects.iter().all(|below| *below == last), "{early:?}");
    let mid = read(T0 + 200).await;
    assert!(
        !mid.iter().any(|e| matches!(e, Revocation::Token { .. })),
        "{mid:?}"
    );
    assert!(
        mid.iter().any(|e| matches!(e, Revocation::Grant { .. })),
        "{mid:?}"
    );
    let late = read(T0 + 400).await;
    assert!(
        !late.iter().any(|e| matches!(e, Revocation::Grant { .. })),
        "{late:?}"
    );
}

/// A read after a cursor returns only what was written after it.
#[tokio::test]
async fn a_poll_after_a_cursor_reads_only_what_came_after() {
    // Invariants 46 and 47, at the store.
    let store = memory();
    let issuer = IssuerId::new("https://app.test/oauth");
    store
        .revoke_token(&issuer, "one", at(T0 + 300), at(T0))
        .await
        .unwrap();
    let first = store.revocations_since(None, at(T0)).await.unwrap();
    assert_eq!(first.entries.len(), 1);
    store
        .revoke_token(&issuer, "two", at(T0 + 300), at(T0))
        .await
        .unwrap();
    let second = store
        .revocations_since(Some(first.cursor), at(T0))
        .await
        .unwrap();
    assert_eq!(
        second.entries,
        [Revocation::Token {
            issuer,
            jti: "two".into(),
            until: at(T0 + 300)
        }]
    );
    assert!(second.cursor > first.cursor);
}

/// `revoke_client` revokes every grant of that client, whoever's, and no
/// other client's (D74).
#[tokio::test]
async fn revoke_client_revokes_every_grant_of_that_client_and_no_other() {
    // Invariant 49, at the store.
    let store = memory();
    let doc = "https://meta.example/app";
    active(&store, 1, doc, "alice", "a0").await;
    active(&store, 2, doc, "bob", "b0").await;
    active(&store, 3, "web", "alice", "w0").await;
    let written = store
        .revoke_client(&ClientId::new(doc), at(T0 + 1))
        .await
        .unwrap();
    assert_eq!(
        written.len(),
        2,
        "one grant entry for each grant revoked: {written:?}"
    );
    for t in ["a0", "b0"] {
        assert!(
            store
                .refresh(&TokenDigest::of(t))
                .await
                .unwrap()
                .unwrap()
                .revoked,
            "{t}"
        );
    }
    assert!(
        !store
            .refresh(&TokenDigest::of("w0"))
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
}

/// The grant's absolute end is the one given at activation: a rotation
/// whose `next` names a later end moves nothing, and `next` is dead at
/// activation's end even though its own `expires_at` is later (the
/// stores table; D6).
#[tokio::test]
async fn activations_grant_end_wins_over_one_a_rotation_names() {
    // Invariants 20 and 44, at the store.
    let store = memory();
    let c = code(1, "web", "alice");
    let digest = c.digest;
    assert_eq!(store.put_code(c, at(T0)).await.unwrap(), CodePut::Stored);
    let grant = GrantId::new("grant-1");
    assert!(matches!(
        store.take_code(&digest, &grant, at(T0)).await.unwrap(),
        CodeTake::Fresh { .. }
    ));
    let end = T0 + 10 * 86_400;
    let first = RefreshIssue {
        digest: TokenDigest::of("r0"),
        expires_at: at(T0 + 7 * 86_400),
        grant_ends_at: at(end),
    };
    assert_eq!(
        store
            .activate_grant(&grant, Some(first), at(T0 + 400))
            .await
            .unwrap(),
        GrantActivation::Activated
    );
    // `next` names an end 50 days later, and outlives activation's.
    let next = RefreshIssue {
        digest: TokenDigest::of("r1"),
        expires_at: at(end + 5 * 86_400),
        grant_ends_at: at(end + 50 * 86_400),
    };
    let then = T0 + 6 * 86_400;
    assert_eq!(
        store
            .rotate_refresh(&TokenDigest::of("r0"), next, at(then), at(then + 400))
            .await
            .unwrap(),
        RefreshRotation::Rotated(grant.clone())
    );
    // Before activation's end, `next` rotates.
    let before = end - 1;
    let after_end = RefreshIssue {
        digest: TokenDigest::of("r2"),
        expires_at: at(end + 6 * 86_400),
        grant_ends_at: at(end + 50 * 86_400),
    };
    assert_eq!(
        store
            .rotate_refresh(
                &TokenDigest::of("r1"),
                after_end,
                at(before),
                at(before + 400)
            )
            .await
            .unwrap(),
        RefreshRotation::Rotated(grant.clone()),
        "r1 is live before the grant's end"
    );
    // At activation's end, `r2` is dead whatever its own expiry says.
    assert_eq!(
        store
            .rotate_refresh(
                &TokenDigest::of("r2"),
                issue("r3", end + 7 * 86_400),
                at(end),
                at(end + 400)
            )
            .await
            .unwrap(),
        RefreshRotation::Unknown,
        "dead at the end given at activation"
    );
}

// ----- A service account's issuance ("Two boundaries"; D12a) -----

/// Janiform's own issuer, at which a service account is a subject.
const ISSUER: &str = "https://app.test/oauth";

/// `issue_service` answers the subject's generation and raises its
/// record's `live_until`, never lowers it; a `revoke_subject` after it
/// writes the subject's entry until that `live_until` and answers it, and
/// an issuance after the revocation is at the new generation.
#[tokio::test]
async fn issue_service_raises_live_until_so_revoke_subject_writes_its_entry() {
    // Invariants 45 and 46, at the store.
    let store = memory();
    let issuer = IssuerId::new(ISSUER);
    let svc = SubjectId::new("svc");
    assert_eq!(
        store
            .issue_service(&issuer, &svc, at(T0 + 300))
            .await
            .unwrap(),
        0,
        "a subject with no record is at generation 0"
    );
    // An earlier `live_until` does not lower the record's.
    assert_eq!(
        store
            .issue_service(&issuer, &svc, at(T0 + 100))
            .await
            .unwrap(),
        0
    );
    let revoked = store
        .revoke_subject(&issuer, &svc, at(T0 + 1))
        .await
        .unwrap();
    assert!(revoked.generation > 0, "{revoked:?}");
    let entry = Revocation::Subject {
        issuer: issuer.clone(),
        subject: svc.clone(),
        below: revoked.generation,
        until: at(T0 + 300),
    };
    assert!(revoked.entries.contains(&entry), "{revoked:?}");
    assert_eq!(
        store
            .issue_service(&issuer, &svc, at(T0 + 301))
            .await
            .unwrap(),
        revoked.generation,
        "an issuance after the revocation is at the new generation"
    );
    let read = store.revocations_since(None, at(T0 + 299)).await.unwrap();
    assert!(read.entries.contains(&entry), "{read:?}");
    let gone = store.revocations_since(None, at(T0 + 300)).await.unwrap();
    assert!(
        !gone
            .entries
            .iter()
            .any(|e| matches!(e, Revocation::Subject { .. })),
        "{gone:?}"
    );
}

/// Issuances racing one `revoke_subject` from parallel threads are each
/// ordered wholly before or after it: every issuance that answered the
/// old generation is covered by the subject entry the revocation wrote,
/// until at least its own `live_until`, and every other answered the new
/// generation.
#[test]
fn issuances_racing_revoke_subject_are_each_covered_or_after_it() {
    // Invariants 45 and 46 (tier 1), at the store, from both sides.
    for round in 0..10u64 {
        let store = Arc::new(memory());
        let s = store.clone();
        let got = at_once(12, move |i| {
            let s = s.clone();
            async move {
                let issuer = IssuerId::new(ISSUER);
                let svc = SubjectId::new("svc");
                if i == 0 {
                    let r = s.revoke_subject(&issuer, &svc, at(T0)).await.unwrap();
                    Err(r)
                } else {
                    let until = T0 + 100 + i as u64;
                    let g = s.issue_service(&issuer, &svc, at(until)).await.unwrap();
                    Ok((g, until))
                }
            }
        });
        let revoked = got
            .iter()
            .find_map(|g| g.as_ref().err())
            .expect("one revocation")
            .clone();
        let covered_until = revoked.entries.iter().find_map(|e| match e {
            Revocation::Subject { below, until, .. } if *below == revoked.generation => {
                Some(*until)
            }
            _ => None,
        });
        for (g, until) in got.iter().filter_map(|g| g.as_ref().ok()) {
            if *g < revoked.generation {
                assert!(
                    covered_until.is_some_and(|c| c >= at(*until)),
                    "round {round}: an issuance at {g} before the cutoff {} is not covered: {revoked:?}",
                    revoked.generation
                );
            } else {
                assert_eq!(*g, revoked.generation, "round {round}");
            }
        }
    }
}

/// A take answers the generation it recorded with its grant: 0 before
/// any revocation, and the new one for a take after `revoke_subject`, so
/// the first access token of a grant with no refresh token carries it.
#[tokio::test]
async fn a_fresh_take_answers_the_generation_it_recorded() {
    // Invariant 45, at the store.
    let store = memory();
    let take = |n: u64| {
        let store = &store;
        async move {
            let c = code(n, "web", "alice");
            let digest = c.digest;
            assert_eq!(store.put_code(c, at(T0)).await.unwrap(), CodePut::Stored);
            match store
                .take_code(&digest, &GrantId::new(format!("grant-{n}")), at(T0))
                .await
                .unwrap()
            {
                CodeTake::Fresh { generation, .. } => generation,
                other => panic!("{other:?}"),
            }
        }
    };
    assert_eq!(take(1).await, 0);
    let revoked = store
        .revoke_subject(&IssuerId::new(UPSTREAM), &SubjectId::new("alice"), at(T0))
        .await
        .unwrap();
    assert_eq!(take(2).await, revoked.generation);
}

/// An `open` that fails, as a store that cannot connect does, fails every
/// case by name with its error, the restart case included, and panics
/// nothing.
#[tokio::test]
async fn an_open_that_fails_fails_each_case_with_its_error() {
    let failures = grant_store_contract(
        || async { Err::<ContractStores<dyn GrantStore>, _>("down") },
        CAPS,
    )
    .await
    .unwrap_err();
    assert!(failures.len() > 1, "{failures:?}");
    assert!(
        failures.iter().all(|f| f.detail == "open failed: down"),
        "{failures:?}"
    );
    assert_eq!(failures.last().map(|f| f.case), Some("restart"));
}

/// An `open` that fails once fails only the case it was opened for: the
/// cases after it open again and pass (review 2969).
#[tokio::test]
async fn an_open_that_fails_once_fails_only_that_case() {
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let failures = grant_store_contract(
        || {
            let first = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
            async move {
                if first {
                    return Err("down once");
                }
                both(Arc::new(memory())).map_err(|e| match e {})
            }
        },
        CAPS,
    )
    .await
    .unwrap_err();
    let cases: Vec<_> = failures.iter().map(|f| f.case).collect();
    assert_eq!(cases, ["assertion_single_use"], "{failures:?}");
    assert_eq!(failures[0].detail, "open failed: down once");
}
