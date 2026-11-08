//! The `GrantStore` contract's restart case (invariant 52; #25 increment
//! 6), run against stores that can be opened again, since
//! `MemoryGrantStore` cannot:
//!
//! - a store whose reopen answers new handles onto the same data, as an
//!   uninterrupted store would, passes the whole contract with nothing
//!   left unrun;
//! - a store whose reopen loses everything, or loses only one family of
//!   what it keeps (the used assertions, the issuance buckets and
//!   give-ways, the codes, grants and revocation list, or the remembered
//!   consents), fails the restart case and no other;
//! - so does one whose reopen has lost one kind of call: each kind of
//!   deletion (`revoke_grant` of a `Pending` grant, `revoke_subject`,
//!   `revoke_client`, `revoke_consent`), every take, or the caps, as a
//!   store that counts them in the process does; one whose
//!   `revoke_client` kept the client's grants, or whose put kept the wider
//!   consent it narrowed (review 2977, P2-1); and one whose reopen hands
//!   back the handles it was given (review 2969; review 2970, P2-4).
//!
//! The store here keeps each family in a `MemoryGrantStore` of its own,
//! so a reopen can start one family afresh and keep the others.

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use janiform::{
    grant_store_contract, AssertionUse, BoxFut, ClientId, CodePut, CodeRecord, CodeTake,
    ContractCaps, ContractRun, ContractStores, GrantActivation, GrantId, GrantStore,
    GrantStoreError, InstanceId, IssuanceCharge, IssuanceLimit, IssuanceShare, IssuerId,
    MemoryGrantStore, RefreshIssue, RefreshRotation, RefreshView, Revocation, RevocationCursor,
    RevocationPage, SubjectId, SubjectRevocation, TokenDigest, DEFAULT_CODE_CAP,
};

const CAPS: ContractCaps = ContractCaps {
    codes_per_client: 6,
    codes_per_principal: 3,
    codes_per_principal_total: 4,
    grants: 5,
};

fn memory() -> Arc<MemoryGrantStore> {
    Arc::new(
        MemoryGrantStore::default()
            .with_caps(CAPS.codes_per_client, CAPS.grants)
            .with_principal_code_cap(CAPS.codes_per_principal)
            .with_principal_total_code_cap(CAPS.codes_per_principal_total),
    )
}

/// What a store keeps, by family: each in a memory store of its own.
const ASSERTIONS: usize = 0;
const ISSUANCE: usize = 1;
const GRANTS: usize = 2;
const CONSENTS: usize = 3;

/// A grant store whose families are four memory stores.
struct Families([Arc<MemoryGrantStore>; 4]);

impl Families {
    fn of(&self, family: usize) -> &MemoryGrantStore {
        &self.0[family]
    }
}

/// What a reopen keeps: everything, nothing, or all but one family.
#[derive(Clone, Copy)]
enum Reopen {
    Keeps,
    LosesAll,
    Loses(usize),
}

/// Opens a fresh store, reopened as `how` says.
async fn open(how: Reopen) -> Result<ContractStores<dyn GrantStore>, Infallible> {
    let data = [memory(), memory(), memory(), memory()];
    let handle = |data: [Arc<MemoryGrantStore>; 4]| -> [Arc<dyn GrantStore>; 2] {
        let s: Arc<dyn GrantStore> = Arc::new(Families(data));
        [s.clone(), s]
    };
    let kept = data.clone();
    Ok(
        ContractStores::new(handle(data)).with_reopen(move || async move {
            let mut data = kept;
            match how {
                Reopen::Keeps => {}
                Reopen::LosesAll => data = [memory(), memory(), memory(), memory()],
                Reopen::Loses(family) => data[family] = memory(),
            }
            Ok::<_, Infallible>(handle(data))
        }),
    )
}

/// A store whose reopen keeps its data passes every case, the restart
/// case included, and leaves none unrun.
#[tokio::test]
async fn a_store_that_reopens_on_its_data_passes_the_restart_case() {
    // Invariant 52, the harness's own check: the case can pass.
    let got = grant_store_contract(|| open(Reopen::Keeps), CAPS).await;
    assert_eq!(got, Ok(ContractRun { not_run: vec![] }));
}

/// A store that loses all, or one family, of what it keeps across a
/// restart fails the restart case, and only it.
#[tokio::test]
async fn a_store_that_loses_data_across_a_restart_fails_the_restart_case() {
    // Invariant 52, the harness's own check: each family is asked about.
    for (how, what) in [
        (Reopen::LosesAll, "everything"),
        (Reopen::Loses(ASSERTIONS), "the used assertions"),
        (Reopen::Loses(ISSUANCE), "the issuance buckets"),
        (Reopen::Loses(GRANTS), "the codes, grants and list"),
        (Reopen::Loses(CONSENTS), "the consents"),
    ] {
        let failures = grant_store_contract(|| open(how), CAPS)
            .await
            .expect_err(what);
        let cases: Vec<_> = failures.iter().map(|f| f.case).collect();
        assert_eq!(cases, ["restart"], "losing {what}: {failures:?}");
    }
}

impl GrantStore for Families {
    fn use_assertion<'a>(
        &'a self,
        client: &'a ClientId,
        jti: &'a str,
        exp: SystemTime,
        now: SystemTime,
    ) -> BoxFut<'a, Result<AssertionUse, GrantStoreError>> {
        self.of(ASSERTIONS).use_assertion(client, jti, exp, now)
    }

    fn charge_issuance<'a>(
        &'a self,
        share: &'a IssuanceShare,
        limit: &'a IssuanceLimit,
        instance: &'a InstanceId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<IssuanceCharge, GrantStoreError>> {
        self.of(ISSUANCE)
            .charge_issuance(share, limit, instance, now)
    }

    fn put_code(
        &self,
        code: CodeRecord,
        now: SystemTime,
    ) -> BoxFut<'_, Result<CodePut, GrantStoreError>> {
        self.of(GRANTS).put_code(code, now)
    }

    fn take_code<'a>(
        &'a self,
        digest: &'a TokenDigest,
        grant: &'a GrantId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<CodeTake, GrantStoreError>> {
        self.of(GRANTS).take_code(digest, grant, now)
    }

    fn activate_grant<'a>(
        &'a self,
        grant: &'a GrantId,
        refresh: Option<RefreshIssue>,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<GrantActivation, GrantStoreError>> {
        self.of(GRANTS).activate_grant(grant, refresh, live_until)
    }

    fn revoke_grant<'a>(
        &'a self,
        grant: &'a GrantId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<Option<Revocation>, GrantStoreError>> {
        self.of(GRANTS).revoke_grant(grant, now)
    }

    fn refresh<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFut<'a, Result<Option<RefreshView>, GrantStoreError>> {
        self.of(GRANTS).refresh(digest)
    }

    fn rotate_refresh<'a>(
        &'a self,
        presented: &'a TokenDigest,
        next: RefreshIssue,
        now: SystemTime,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<RefreshRotation, GrantStoreError>> {
        self.of(GRANTS)
            .rotate_refresh(presented, next, now, live_until)
    }

    fn issue_service<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<u64, GrantStoreError>> {
        self.of(GRANTS).issue_service(issuer, subject, live_until)
    }

    fn revoke_subject<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<SubjectRevocation, GrantStoreError>> {
        self.of(GRANTS).revoke_subject(issuer, subject, now)
    }

    fn revoke_client<'a>(
        &'a self,
        client: &'a ClientId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<Vec<Revocation>, GrantStoreError>> {
        self.of(GRANTS).revoke_client(client, now)
    }

    fn revoke_token<'a>(
        &'a self,
        issuer: &'a IssuerId,
        jti: &'a str,
        until: SystemTime,
        now: SystemTime,
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        self.of(GRANTS).revoke_token(issuer, jti, until, now)
    }

    fn revocations_since<'a>(
        &'a self,
        cursor: Option<RevocationCursor>,
        now: SystemTime,
    ) -> BoxFut<'a, Result<RevocationPage, GrantStoreError>> {
        self.of(GRANTS).revocations_since(cursor, now)
    }

    fn consent<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
    ) -> BoxFut<'a, Result<Option<Vec<String>>, GrantStoreError>> {
        self.of(CONSENTS).consent(issuer, subject, client, resource)
    }

    fn put_consent<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
        scope: &'a [String],
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        self.of(CONSENTS)
            .put_consent(issuer, subject, client, resource, scope)
    }

    fn revoke_consent<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        self.of(CONSENTS)
            .revoke_consent(issuer, subject, client, resource)
    }
}

/// A `reopen` that fails fails the restart case with its error.
#[tokio::test]
async fn a_reopen_that_fails_fails_the_restart_case_with_its_error() {
    let open = || async {
        let s: Arc<dyn GrantStore> = memory();
        Ok::<_, Infallible>(
            ContractStores::new([s.clone(), s])
                .with_reopen(|| async { Err::<[Arc<dyn GrantStore>; 2], _>("refused") }),
        )
    };
    let failures = grant_store_contract(open, CAPS).await.unwrap_err();
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert_eq!(failures[0].case, "restart");
    assert_eq!(failures[0].detail, "reopen failed: refused");
}

// ----- Deletions, takes and caps across a restart (review 2969; review
// 2970, P2-4) -----

/// What a [`Mirrored`] store's durable copy is not given, so a reopen
/// onto that copy has lost it.
#[derive(Clone, Copy, Debug)]
enum Unkept {
    /// `revoke_grant`: a revoked grant is back.
    RevokeGrant,
    /// `revoke_subject`: the revoked subject's grants, codes and
    /// generation are back as they were.
    RevokeSubject,
    /// `revoke_client`: the client's grants and live codes are back.
    RevokeClient,
    /// `revoke_consent`: a revoked consent is back.
    RevokeConsent,
    /// `take_code`: every code taken is live again, and no grant it made
    /// is held.
    Takes,
    /// Nothing, but the copy holds no caps: the store counts its caps in
    /// the process, and a reopened one counts nothing it held before.
    Caps,
    /// `revoke_client` forgets the client's live codes in the copy, but
    /// revokes none of its grants there, as a store that revokes the
    /// grants in the process does (review 2977, P2-1).
    RevokeClientGrants,
    /// `put_consent` writes the copy a consent it does not hold and keeps
    /// one it does, as an upsert written `ON CONFLICT DO NOTHING` behind a
    /// cache that replaces (review 2977, P2-1).
    ConsentKeeps,
    /// Nothing, but the copy counts no cap of live codes per principal at
    /// one client of its own: the reopened store holds the memory store's
    /// default (review 2977, P3; the jack check had nothing to pin it).
    PrincipalCodeCap,
    /// Nothing, but the copy holds the default code cap per client
    /// (review 2977, P3, the Safety lens's).
    ClientCodeCap,
    /// Nothing, but the copy holds the default code cap across clients
    /// (review 2977, P3, the Safety lens's).
    TotalCodeCap,
}

/// A store whose answers come from `live`, and whose every call is made
/// again on `durable`, but those `unkept` names: a reopen answers handles
/// onto `durable` alone. Before the restart it answers as the memory
/// store does, so only the restart case can tell it apart.
struct Mirrored {
    live: Arc<MemoryGrantStore>,
    durable: Arc<MemoryGrantStore>,
    unkept: Unkept,
    /// The digests of the codes put, by client, for
    /// [`Unkept::RevokeClientGrants`].
    codes: Mutex<HashMap<String, Vec<TokenDigest>>>,
}

impl Mirrored {
    /// Opens one: its reopen answers new handles onto the durable copy.
    async fn open(unkept: Unkept) -> Result<ContractStores<dyn GrantStore>, Infallible> {
        let durable = match unkept {
            Unkept::Caps => Arc::new(MemoryGrantStore::default()),
            Unkept::PrincipalCodeCap => Arc::new(
                MemoryGrantStore::default()
                    .with_caps(CAPS.codes_per_client, CAPS.grants)
                    .with_principal_total_code_cap(CAPS.codes_per_principal_total),
            ),
            Unkept::ClientCodeCap => Arc::new(
                MemoryGrantStore::default()
                    .with_caps(DEFAULT_CODE_CAP, CAPS.grants)
                    .with_principal_code_cap(CAPS.codes_per_principal)
                    .with_principal_total_code_cap(CAPS.codes_per_principal_total),
            ),
            Unkept::TotalCodeCap => Arc::new(
                MemoryGrantStore::default()
                    .with_caps(CAPS.codes_per_client, CAPS.grants)
                    .with_principal_code_cap(CAPS.codes_per_principal),
            ),
            _ => memory(),
        };
        let kept = durable.clone();
        let s: Arc<dyn GrantStore> = Arc::new(Mirrored {
            live: memory(),
            durable,
            unkept,
            codes: Mutex::default(),
        });
        Ok(
            ContractStores::new([s.clone(), s]).with_reopen(move || async move {
                let s: Arc<dyn GrantStore> =
                    Arc::new(Families([kept.clone(), kept.clone(), kept.clone(), kept]));
                Ok::<_, Infallible>([s.clone(), s])
            }),
        )
    }

    fn keeps(&self, call: Unkept) -> bool {
        !matches!(
            (self.unkept, call),
            (Unkept::RevokeGrant, Unkept::RevokeGrant)
                | (Unkept::RevokeSubject, Unkept::RevokeSubject)
                | (Unkept::RevokeClient, Unkept::RevokeClient)
                | (Unkept::RevokeConsent, Unkept::RevokeConsent)
                | (Unkept::Takes, Unkept::Takes)
        )
    }
}

/// An argument passed again: a reference copied, a value cloned.
trait Again {
    fn again(&self) -> Self;
}

impl<T: ?Sized> Again for &T {
    fn again(&self) -> Self {
        self
    }
}

impl Again for CodeRecord {
    fn again(&self) -> Self {
        self.clone()
    }
}

impl Again for RefreshIssue {
    fn again(&self) -> Self {
        *self
    }
}

impl Again for Option<RefreshIssue> {
    fn again(&self) -> Self {
        *self
    }
}

impl Again for SystemTime {
    fn again(&self) -> Self {
        *self
    }
}

/// A call answered by `live`, then made on `durable` if it keeps `$kind`
/// (`None`: every call does).
macro_rules! mirror {
    ($self:ident, $kind:expr, $call:ident($($arg:expr),*)) => {
        Box::pin(async move {
            let got = $self.live.$call($($arg.again()),*).await;
            if $kind.is_none_or(|k| $self.keeps(k)) {
                // The copy's answer is its own; the live one is answered.
                let _ = $self.durable.$call($($arg),*).await;
            }
            got
        })
    };
}

impl GrantStore for Mirrored {
    fn use_assertion<'a>(
        &'a self,
        client: &'a ClientId,
        jti: &'a str,
        exp: SystemTime,
        now: SystemTime,
    ) -> BoxFut<'a, Result<AssertionUse, GrantStoreError>> {
        mirror!(self, None::<Unkept>, use_assertion(client, jti, exp, now))
    }

    fn charge_issuance<'a>(
        &'a self,
        share: &'a IssuanceShare,
        limit: &'a IssuanceLimit,
        instance: &'a InstanceId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<IssuanceCharge, GrantStoreError>> {
        mirror!(
            self,
            None::<Unkept>,
            charge_issuance(share, limit, instance, now)
        )
    }

    fn put_code(
        &self,
        code: CodeRecord,
        now: SystemTime,
    ) -> BoxFut<'_, Result<CodePut, GrantStoreError>> {
        self.codes
            .lock()
            .unwrap()
            .entry(code.client_id.as_str().to_string())
            .or_default()
            .push(code.digest);
        mirror!(self, None::<Unkept>, put_code(code, now))
    }

    fn take_code<'a>(
        &'a self,
        digest: &'a TokenDigest,
        grant: &'a GrantId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<CodeTake, GrantStoreError>> {
        mirror!(self, Some(Unkept::Takes), take_code(digest, grant, now))
    }

    fn activate_grant<'a>(
        &'a self,
        grant: &'a GrantId,
        refresh: Option<RefreshIssue>,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<GrantActivation, GrantStoreError>> {
        mirror!(
            self,
            None::<Unkept>,
            activate_grant(grant, refresh, live_until)
        )
    }

    fn revoke_grant<'a>(
        &'a self,
        grant: &'a GrantId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<Option<Revocation>, GrantStoreError>> {
        mirror!(self, Some(Unkept::RevokeGrant), revoke_grant(grant, now))
    }

    fn refresh<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFut<'a, Result<Option<RefreshView>, GrantStoreError>> {
        self.live.refresh(digest)
    }

    fn rotate_refresh<'a>(
        &'a self,
        presented: &'a TokenDigest,
        next: RefreshIssue,
        now: SystemTime,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<RefreshRotation, GrantStoreError>> {
        mirror!(
            self,
            None::<Unkept>,
            rotate_refresh(presented, next, now, live_until)
        )
    }

    fn issue_service<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        live_until: SystemTime,
    ) -> BoxFut<'a, Result<u64, GrantStoreError>> {
        mirror!(
            self,
            None::<Unkept>,
            issue_service(issuer, subject, live_until)
        )
    }

    fn revoke_subject<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<SubjectRevocation, GrantStoreError>> {
        mirror!(
            self,
            Some(Unkept::RevokeSubject),
            revoke_subject(issuer, subject, now)
        )
    }

    fn revoke_client<'a>(
        &'a self,
        client: &'a ClientId,
        now: SystemTime,
    ) -> BoxFut<'a, Result<Vec<Revocation>, GrantStoreError>> {
        if !matches!(self.unkept, Unkept::RevokeClientGrants) {
            return mirror!(self, Some(Unkept::RevokeClient), revoke_client(client, now));
        }
        Box::pin(async move {
            let got = self.live.revoke_client(client, now).await;
            // The copy's live codes of the client are spent, and the grant
            // a take made of each revoked; the client's grants are not.
            let digests = self
                .codes
                .lock()
                .unwrap()
                .get(client.as_str())
                .cloned()
                .unwrap_or_default();
            for (i, digest) in digests.iter().enumerate() {
                let spent = GrantId::new(format!("durable-spent-{i}-{}", client.as_str()));
                if let Ok(CodeTake::Fresh { .. }) =
                    self.durable.take_code(digest, &spent, now).await
                {
                    let _ = self.durable.revoke_grant(&spent, now).await;
                }
            }
            got
        })
    }

    fn revoke_token<'a>(
        &'a self,
        issuer: &'a IssuerId,
        jti: &'a str,
        until: SystemTime,
        now: SystemTime,
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        mirror!(self, None::<Unkept>, revoke_token(issuer, jti, until, now))
    }

    fn revocations_since<'a>(
        &'a self,
        cursor: Option<RevocationCursor>,
        now: SystemTime,
    ) -> BoxFut<'a, Result<RevocationPage, GrantStoreError>> {
        self.live.revocations_since(cursor, now)
    }

    fn consent<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
    ) -> BoxFut<'a, Result<Option<Vec<String>>, GrantStoreError>> {
        self.live.consent(issuer, subject, client, resource)
    }

    fn put_consent<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
        scope: &'a [String],
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        if !matches!(self.unkept, Unkept::ConsentKeeps) {
            return mirror!(
                self,
                None::<Unkept>,
                put_consent(issuer, subject, client, resource, scope)
            );
        }
        Box::pin(async move {
            let got = self
                .live
                .put_consent(issuer, subject, client, resource, scope)
                .await;
            // The copy keeps a consent it already holds.
            if matches!(
                self.durable
                    .consent(issuer, subject, client, resource)
                    .await,
                Ok(None)
            ) {
                let _ = self
                    .durable
                    .put_consent(issuer, subject, client, resource, scope)
                    .await;
            }
            got
        })
    }

    fn revoke_consent<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        mirror!(
            self,
            Some(Unkept::RevokeConsent),
            revoke_consent(issuer, subject, client, resource)
        )
    }
}

/// A store whose reopen has lost one kind of call fails the restart case,
/// and only it, at the check that kind is asked about: deletions of
/// every kind (a revoked consent back is Gwydion's `VolatileRevokes`),
/// takes, caps counted in the process (all of them, or one code cap of
/// three), a client's grants left unrevoked
/// and a narrowed consent kept wide (Gwydion's, review 2977, P2-1).
#[tokio::test]
async fn a_store_that_loses_deletions_takes_or_caps_across_a_restart_fails_the_restart_case() {
    for (unkept, says) in [
        (
            Unkept::RevokeGrant,
            "a Pending grant revoked before the restart",
        ),
        (
            Unkept::RevokeSubject,
            "a take for the revoked subject after the restart",
        ),
        (Unkept::RevokeClient, "forgotten by revoke_client"),
        (
            Unkept::RevokeConsent,
            "a consent revoked before the restart",
        ),
        (
            Unkept::Takes,
            "the taken code's tombstone after the restart",
        ),
        (
            Unkept::Caps,
            "over the grant cap ivy filled before the restart",
        ),
        (
            Unkept::PrincipalCodeCap,
            "a code over the code cap jack filled before the restart",
        ),
        (
            Unkept::ClientCodeCap,
            "a code over the code cap per client kit's client filled before the restart",
        ),
        (
            Unkept::TotalCodeCap,
            "a code over the code cap across clients lee filled before the restart",
        ),
        (
            Unkept::RevokeClientGrants,
            "lena's Active grant, of a client revoked before the restart",
        ),
        (
            Unkept::ConsentKeeps,
            "a consent narrowed before the restart",
        ),
    ] {
        let failures = grant_store_contract(|| Mirrored::open(unkept), CAPS)
            .await
            .expect_err(says);
        let cases: Vec<_> = failures.iter().map(|f| f.case).collect();
        assert_eq!(cases, ["restart"], "{unkept:?}: {failures:?}");
        assert!(
            failures[0].detail.contains(says),
            "{unkept:?}, expected at {says:?}: {failures:?}"
        );
    }
}

/// A reopen that hands back the handles it was given restarts nothing,
/// and fails the restart case, and only it (review 2970, P2-4, the Design
/// lens's).
#[tokio::test]
async fn a_reopen_that_hands_back_the_same_handles_fails_the_restart_case() {
    let failures =
        grant_store_contract(
            || async {
                let s: Arc<dyn GrantStore> = memory();
                let again = s.clone();
                Ok::<_, Infallible>(ContractStores::new([s.clone(), s]).with_reopen(
                    move || async move { Ok::<_, Infallible>([again.clone(), again]) },
                ))
            },
            CAPS,
        )
        .await
        .unwrap_err();
    let cases: Vec<_> = failures.iter().map(|f| f.case).collect();
    assert_eq!(cases, ["restart"], "{failures:?}");
    assert!(
        failures[0].detail.contains("still held before reopen"),
        "{failures:?}"
    );
}
