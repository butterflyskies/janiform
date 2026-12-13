//! The `GrantStore` contract against stores whose two handles are two
//! objects over one store's data, as two instances of a host hold it
//! (#25 increment 6; review 2970, P2-5). The memory store's handles are
//! one object, so what one handle keeps for itself can only be modelled
//! here: a store whose handle keeps each consent it first read, so a
//! revocation through the other is never seen, fails the case that reads
//! again after the other handle writes, and no other case.
//!
//! From Gwydion's review fixtures for #73 (`tests/review_consent_gaps.rs`
//! at `41cb2ac`, the Security lens's).
//!
//! A store whose `add_consent_scopes` reads the consent, awaits, and puts
//! the union, as an adapter with two statements and no lock between them
//! does, fails the case that races an add against a revocation, and no
//! other case (#74).

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use janiform::{
    grant_store_contract, AssertionUse, BoxFut, ClientId, CodePut, CodeRecord, CodeTake,
    ContractCaps, ContractStores, GrantActivation, GrantId, GrantStore, GrantStoreError,
    InstanceId, IssuanceCharge, IssuanceLimit, IssuanceShare, IssuerId, MemoryGrantStore,
    RefreshIssue, RefreshRotation, RefreshView, Revocation, RevocationCursor, RevocationPage,
    SubjectId, SubjectRevocation, TokenDigest,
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

type Key = (String, String, String, String);

fn key(i: &IssuerId, s: &SubjectId, c: &ClientId, r: &str) -> Key {
    (
        i.as_str().to_string(),
        s.as_str().to_string(),
        c.as_str().to_string(),
        r.to_string(),
    )
}

/// Every method but the four consent ones, forwarded to `self.inner`.
macro_rules! forward_all_but_consent {
    () => {
        fn use_assertion<'a>(
            &'a self,
            client: &'a ClientId,
            jti: &'a str,
            exp: SystemTime,
            now: SystemTime,
        ) -> BoxFut<'a, Result<AssertionUse, GrantStoreError>> {
            self.inner.use_assertion(client, jti, exp, now)
        }
        fn charge_issuance<'a>(
            &'a self,
            share: &'a IssuanceShare,
            limit: &'a IssuanceLimit,
            instance: &'a InstanceId,
            now: SystemTime,
        ) -> BoxFut<'a, Result<IssuanceCharge, GrantStoreError>> {
            self.inner.charge_issuance(share, limit, instance, now)
        }
        fn put_code(
            &self,
            code: CodeRecord,
            now: SystemTime,
        ) -> BoxFut<'_, Result<CodePut, GrantStoreError>> {
            self.inner.put_code(code, now)
        }
        fn take_code<'a>(
            &'a self,
            digest: &'a TokenDigest,
            grant: &'a GrantId,
            now: SystemTime,
        ) -> BoxFut<'a, Result<CodeTake, GrantStoreError>> {
            self.inner.take_code(digest, grant, now)
        }
        fn activate_grant<'a>(
            &'a self,
            grant: &'a GrantId,
            refresh: Option<RefreshIssue>,
            live_until: SystemTime,
        ) -> BoxFut<'a, Result<GrantActivation, GrantStoreError>> {
            self.inner.activate_grant(grant, refresh, live_until)
        }
        fn revoke_grant<'a>(
            &'a self,
            grant: &'a GrantId,
            now: SystemTime,
        ) -> BoxFut<'a, Result<Option<Revocation>, GrantStoreError>> {
            self.inner.revoke_grant(grant, now)
        }
        fn refresh<'a>(
            &'a self,
            digest: &'a TokenDigest,
        ) -> BoxFut<'a, Result<Option<RefreshView>, GrantStoreError>> {
            self.inner.refresh(digest)
        }
        fn rotate_refresh<'a>(
            &'a self,
            presented: &'a TokenDigest,
            next: RefreshIssue,
            now: SystemTime,
            live_until: SystemTime,
        ) -> BoxFut<'a, Result<RefreshRotation, GrantStoreError>> {
            self.inner.rotate_refresh(presented, next, now, live_until)
        }
        fn issue_service<'a>(
            &'a self,
            issuer: &'a IssuerId,
            subject: &'a SubjectId,
            live_until: SystemTime,
        ) -> BoxFut<'a, Result<u64, GrantStoreError>> {
            self.inner.issue_service(issuer, subject, live_until)
        }
        fn revoke_subject<'a>(
            &'a self,
            issuer: &'a IssuerId,
            subject: &'a SubjectId,
            now: SystemTime,
        ) -> BoxFut<'a, Result<SubjectRevocation, GrantStoreError>> {
            self.inner.revoke_subject(issuer, subject, now)
        }
        fn revoke_client<'a>(
            &'a self,
            client: &'a ClientId,
            now: SystemTime,
        ) -> BoxFut<'a, Result<Vec<Revocation>, GrantStoreError>> {
            self.inner.revoke_client(client, now)
        }
        fn revoke_token<'a>(
            &'a self,
            issuer: &'a IssuerId,
            jti: &'a str,
            until: SystemTime,
            now: SystemTime,
        ) -> BoxFut<'a, Result<(), GrantStoreError>> {
            self.inner.revoke_token(issuer, jti, until, now)
        }
        fn revocations_since<'a>(
            &'a self,
            cursor: Option<RevocationCursor>,
            now: SystemTime,
        ) -> BoxFut<'a, Result<RevocationPage, GrantStoreError>> {
            self.inner.revocations_since(cursor, now)
        }
        fn export(
            &self,
            now: SystemTime,
        ) -> BoxFut<'_, Result<janiform::GrantExport, GrantStoreError>> {
            self.inner.export(now)
        }
        fn import(
            &self,
            export: janiform::GrantExport,
            now: SystemTime,
        ) -> BoxFut<'_, Result<janiform::StoreImport, GrantStoreError>> {
            self.inner.import(export, now)
        }
    };
}

// ----- 1. A per-handle read cache: a revocation through one instance is
// never seen by another that already read the consent. -----

/// One handle (one instance) over a shared store, caching every consent
/// it reads as `Some`, and dropping its own entry on its own put or
/// revoke. Another handle's revoke never reaches this cache.
struct CachedConsents {
    inner: Arc<MemoryGrantStore>,
    cache: Mutex<HashMap<Key, Vec<String>>>,
}

impl GrantStore for CachedConsents {
    forward_all_but_consent!();

    fn consent<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
    ) -> BoxFut<'a, Result<Option<Vec<String>>, GrantStoreError>> {
        Box::pin(async move {
            let k = key(issuer, subject, client, resource);
            let cached = self.cache.lock().unwrap().get(&k).cloned();
            if let Some(scope) = cached {
                return Ok(Some(scope));
            }
            let got = self
                .inner
                .consent(issuer, subject, client, resource)
                .await?;
            if let Some(scope) = &got {
                self.cache.lock().unwrap().insert(k, scope.clone());
            }
            Ok(got)
        })
    }

    fn put_consent<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
        scope: &'a [String],
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        self.cache
            .lock()
            .unwrap()
            .remove(&key(issuer, subject, client, resource));
        self.inner
            .put_consent(issuer, subject, client, resource, scope)
    }

    fn add_consent_scopes<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
        scope: &'a [String],
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        self.cache
            .lock()
            .unwrap()
            .remove(&key(issuer, subject, client, resource));
        self.inner
            .add_consent_scopes(issuer, subject, client, resource, scope)
    }

    fn revoke_consent<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        self.cache
            .lock()
            .unwrap()
            .remove(&key(issuer, subject, client, resource));
        self.inner.revoke_consent(issuer, subject, client, resource)
    }
}

#[tokio::test]
async fn the_contract_fails_a_store_whose_instance_misses_another_instances_consent_revocation() {
    let open = || async {
        let data = memory();
        let handle = || -> Arc<dyn GrantStore> {
            Arc::new(CachedConsents {
                inner: data.clone(),
                cache: Mutex::default(),
            })
        };
        Ok::<_, Infallible>(ContractStores::new([handle(), handle()]).without_restart())
    };
    let failures = grant_store_contract(open, CAPS)
        .await
        .expect_err("a handle that serves a consent another handle revoked passed");
    let cases: Vec<_> = failures.iter().map(|f| f.case).collect();
    assert_eq!(
        cases,
        ["consent_read_again_after_another_handle_writes"],
        "{failures:?}"
    );
}

// ----- 2. An add made of a read and a put: a revocation between them is
// undone (#74). -----

/// A store whose `add_consent_scopes` reads the consent, yields, and puts
/// the union of what it read and the names added: two steps, as two
/// statements with no lock between them are. Everything else, the other
/// consent operations included, is the memory store's.
struct StaleUnion {
    inner: Arc<MemoryGrantStore>,
}

impl GrantStore for StaleUnion {
    forward_all_but_consent!();

    fn consent<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
    ) -> BoxFut<'a, Result<Option<Vec<String>>, GrantStoreError>> {
        self.inner.consent(issuer, subject, client, resource)
    }

    fn put_consent<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
        scope: &'a [String],
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        self.inner
            .put_consent(issuer, subject, client, resource, scope)
    }

    fn add_consent_scopes<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
        scope: &'a [String],
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        Box::pin(async move {
            let mut names = self
                .inner
                .consent(issuer, subject, client, resource)
                .await?
                .unwrap_or_default();
            // The read has answered; another call may run before the put.
            tokio::task::yield_now().await;
            for s in scope {
                if !names.contains(s) {
                    names.push(s.clone());
                }
            }
            self.inner
                .put_consent(issuer, subject, client, resource, &names)
                .await
        })
    }

    fn revoke_consent<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
        client: &'a ClientId,
        resource: &'a str,
    ) -> BoxFut<'a, Result<(), GrantStoreError>> {
        self.inner.revoke_consent(issuer, subject, client, resource)
    }
}

#[tokio::test]
async fn the_contract_fails_a_store_whose_add_puts_back_a_consent_revoked_between_its_read_and_its_put(
) {
    let open = || async {
        let data = memory();
        let handle = || -> Arc<dyn GrantStore> {
            Arc::new(StaleUnion {
                inner: data.clone(),
            })
        };
        Ok::<_, Infallible>(ContractStores::new([handle(), handle()]).without_restart())
    };
    let failures = grant_store_contract(open, CAPS)
        .await
        .expect_err("a store whose add undid a racing revocation passed");
    let cases: Vec<_> = failures.iter().map(|f| f.case).collect();
    assert_eq!(cases, ["consent_add_racing_revoke"], "{failures:?}");
    // At the check of what the race left, with the add sent first: the
    // names revoked are back.
    assert!(
        failures[0]
            .detail
            .contains("an add racing a revocation, the add sent first"),
        "{failures:?}"
    );
    assert!(
        failures[0]
            .detail
            .contains(r#"["notes:admin", "notes:read", "notes:write"]"#),
        "{failures:?}"
    );
}
