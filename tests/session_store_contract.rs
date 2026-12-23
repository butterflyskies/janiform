//! The `SessionStore` contract a host runs against its own store
//! (ADR-0003, "Storage contracts run against every backend"; ADR-0021
//! D90, D92):
//!
//! - `MemorySessionStore` passes it, and names the restart case as not
//!   run, since it cannot be opened again;
//! - a store that can be reopened on its sessions, on new handles, passes
//!   the restart case too, and one whose reopen loses them fails it, and
//!   only it; so does one that says nothing of a restart;
//! - a store whose `revoke` does nothing fails the two revocation cases,
//!   and no other the memory store's handles reach (invariant 8);
//! - a store that forgets a session at its expiry, with no allowance for a
//!   clock behind, fails that case, and no other (janiform#123);
//! - a store whose lookup by person matches the subject alone fails the
//!   lookup's own case, and no other (ADR-0021 D90);
//! - an `open` that fails fails every case with its error.
//!
//! The SQLite and Postgres session stores run it in `tests/sqlite_store.rs`
//! and `tests/postgres_store.rs`.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::SystemTime;

use janiform::{
    session_store_contract, BoxFut, ContractRun, ContractStores, MemorySessionStore, SessionDigest,
    SessionRecord, SessionStore, StoreError,
};

/// Two handles onto `store`, one object, for a store that cannot be
/// opened again.
fn both(store: Arc<dyn SessionStore>) -> ContractStores<dyn SessionStore> {
    ContractStores::new([store.clone(), store]).without_restart()
}

fn opened(store: Arc<dyn SessionStore>) -> Result<ContractStores<dyn SessionStore>, Infallible> {
    Ok(both(store))
}

/// The memory store passes, and says it ran no restart.
#[tokio::test]
async fn the_memory_store_passes_the_session_store_contract() {
    let got =
        session_store_contract(|| async { opened(Arc::new(MemorySessionStore::default())) }).await;
    assert_eq!(
        got,
        Ok(ContractRun {
            not_run: vec!["session_restart"]
        })
    );
}

/// A handle onto a memory store's sessions: a reopen makes new ones onto
/// the same sessions, as a host's instances would after a restart.
struct Handle(Arc<MemorySessionStore>);

impl SessionStore for Handle {
    fn load(&self, digest: SessionDigest) -> BoxFut<'_, Result<Option<SessionRecord>, StoreError>> {
        self.0.load(digest)
    }

    fn sessions_of<'a>(
        &'a self,
        issuer: &'a janiform::IssuerId,
        subject: &'a janiform::SubjectId,
    ) -> BoxFut<'a, Result<Vec<SessionDigest>, StoreError>> {
        self.0.sessions_of(issuer, subject)
    }

    fn save(&self, rec: SessionRecord, now: SystemTime) -> BoxFut<'_, Result<(), StoreError>> {
        self.0.save(rec, now)
    }

    fn revoke(&self, digest: SessionDigest) -> BoxFut<'_, Result<(), StoreError>> {
        self.0.revoke(digest)
    }

    fn export(
        &self,
        now: std::time::SystemTime,
    ) -> BoxFut<'_, Result<Vec<SessionRecord>, StoreError>> {
        self.0.export(now)
    }

    fn import(
        &self,
        sessions: Vec<SessionRecord>,
        now: std::time::SystemTime,
    ) -> BoxFut<'_, Result<janiform::StoreImport, StoreError>> {
        self.0.import(sessions, now)
    }
}

fn handles(data: &Arc<MemorySessionStore>) -> [Arc<dyn SessionStore>; 2] {
    let s: Arc<dyn SessionStore> = Arc::new(Handle(data.clone()));
    [s.clone(), s]
}

/// A memory store that can be reopened, on new handles: on the same
/// sessions when `keeps`, on none otherwise.
async fn reopenable(keeps: bool) -> Result<ContractStores<dyn SessionStore>, Infallible> {
    let data = Arc::new(MemorySessionStore::default());
    let kept = data.clone();
    Ok(
        ContractStores::new(handles(&data)).with_reopen(move || async move {
            let data = if keeps {
                kept
            } else {
                Arc::new(MemorySessionStore::default())
            };
            Ok::<_, Infallible>(handles(&data))
        }),
    )
}

/// A store reopened on its sessions passes the restart case; one whose
/// reopen loses them fails it, and nothing else (invariant 52).
#[tokio::test]
async fn the_restart_case_passes_kept_sessions_and_fails_lost_ones() {
    let kept = session_store_contract(|| reopenable(true)).await;
    assert_eq!(kept, Ok(ContractRun { not_run: vec![] }));
    let lost = session_store_contract(|| reopenable(false))
        .await
        .unwrap_err();
    let cases: Vec<_> = lost.iter().map(|f| f.case).collect();
    assert_eq!(cases, ["session_restart"], "{lost:?}");
}

/// A store whose `open` says nothing of a restart fails the restart case.
#[tokio::test]
async fn a_store_that_says_nothing_of_a_restart_fails_the_restart_case() {
    let failures = session_store_contract(|| async {
        let s: Arc<dyn SessionStore> = Arc::new(MemorySessionStore::default());
        Ok::<_, Infallible>(ContractStores::new([s.clone(), s]))
    })
    .await
    .unwrap_err();
    let cases: Vec<_> = failures.iter().map(|f| f.case).collect();
    assert_eq!(cases, ["session_restart"], "{failures:?}");
}

/// A session store whose `revoke` answers and changes nothing.
#[derive(Default)]
struct RevokeDoesNothing(MemorySessionStore);

impl SessionStore for RevokeDoesNothing {
    fn load(&self, digest: SessionDigest) -> BoxFut<'_, Result<Option<SessionRecord>, StoreError>> {
        self.0.load(digest)
    }

    fn sessions_of<'a>(
        &'a self,
        issuer: &'a janiform::IssuerId,
        subject: &'a janiform::SubjectId,
    ) -> BoxFut<'a, Result<Vec<SessionDigest>, StoreError>> {
        self.0.sessions_of(issuer, subject)
    }

    fn save(&self, rec: SessionRecord, now: SystemTime) -> BoxFut<'_, Result<(), StoreError>> {
        self.0.save(rec, now)
    }

    fn revoke(&self, _digest: SessionDigest) -> BoxFut<'_, Result<(), StoreError>> {
        Box::pin(async { Ok(()) })
    }

    fn export(
        &self,
        now: std::time::SystemTime,
    ) -> BoxFut<'_, Result<Vec<SessionRecord>, StoreError>> {
        self.0.export(now)
    }

    fn import(
        &self,
        sessions: Vec<SessionRecord>,
        now: std::time::SystemTime,
    ) -> BoxFut<'_, Result<janiform::StoreImport, StoreError>> {
        self.0.import(sessions, now)
    }
}

/// A store whose revocation does nothing fails the two revocation cases,
/// the one by digest and the one by the digests a lookup answered, and no
/// other: the harness can fail a host's session store (invariant 8).
#[tokio::test]
async fn the_contract_fails_a_store_whose_revoke_does_nothing() {
    let failures =
        session_store_contract(|| async { opened(Arc::new(RevokeDoesNothing::default())) })
            .await
            .expect_err("a store whose revoke does nothing passed");
    let cases: Vec<_> = failures.iter().map(|f| f.case).collect();
    assert_eq!(
        cases,
        [
            "session_revoked_is_gone",
            "sessions_of_a_person_end_when_revoked"
        ],
        "{failures:?}"
    );
}

/// A session store whose save forgets every session expired at `now`, with
/// no allowance for an instance whose clock is behind.
#[derive(Default)]
struct ForgetsAtExpiry {
    inner: MemorySessionStore,
    saved: std::sync::Mutex<Vec<(SystemTime, SessionDigest)>>,
}

impl SessionStore for ForgetsAtExpiry {
    fn load(&self, digest: SessionDigest) -> BoxFut<'_, Result<Option<SessionRecord>, StoreError>> {
        self.inner.load(digest)
    }

    fn sessions_of<'a>(
        &'a self,
        issuer: &'a janiform::IssuerId,
        subject: &'a janiform::SubjectId,
    ) -> BoxFut<'a, Result<Vec<SessionDigest>, StoreError>> {
        self.inner.sessions_of(issuer, subject)
    }

    fn save(&self, rec: SessionRecord, now: SystemTime) -> BoxFut<'_, Result<(), StoreError>> {
        let mut dead = Vec::new();
        {
            let mut saved = self.saved.lock().unwrap();
            saved.retain(|(_, digest)| *digest != rec.digest);
            saved.push((rec.expires_at, rec.digest));
            saved.retain(|(expires_at, digest)| {
                let live = now < *expires_at;
                if !live {
                    dead.push(*digest);
                }
                live
            });
        }
        Box::pin(async move {
            self.inner.save(rec, now).await?;
            for digest in dead {
                self.inner.revoke(digest).await?;
            }
            Ok(())
        })
    }

    fn revoke(&self, digest: SessionDigest) -> BoxFut<'_, Result<(), StoreError>> {
        self.inner.revoke(digest)
    }

    fn export(&self, now: SystemTime) -> BoxFut<'_, Result<Vec<SessionRecord>, StoreError>> {
        self.inner.export(now)
    }

    fn import(
        &self,
        sessions: Vec<SessionRecord>,
        now: SystemTime,
    ) -> BoxFut<'_, Result<janiform::StoreImport, StoreError>> {
        self.inner.import(sessions, now)
    }
}

/// A store that forgets a session the moment it expires on the saving
/// instance's clock fails that case, and no other: an instance behind it
/// would end the session early.
#[tokio::test]
async fn the_contract_fails_a_store_that_forgets_at_expiry() {
    let failures =
        session_store_contract(|| async { opened(Arc::new(ForgetsAtExpiry::default())) })
            .await
            .expect_err("a store that forgets at expiry passed");
    let cases: Vec<_> = failures.iter().map(|f| f.case).collect();
    assert_eq!(cases, ["session_in_force_is_not_forgotten"], "{failures:?}");
}

/// A session store whose lookup by person matches the subject and not the
/// issuer.
#[derive(Default)]
struct LookupIgnoresIssuer(MemorySessionStore);

impl SessionStore for LookupIgnoresIssuer {
    fn load(&self, digest: SessionDigest) -> BoxFut<'_, Result<Option<SessionRecord>, StoreError>> {
        self.0.load(digest)
    }

    fn save(&self, rec: SessionRecord, now: SystemTime) -> BoxFut<'_, Result<(), StoreError>> {
        self.0.save(rec, now)
    }

    fn revoke(&self, digest: SessionDigest) -> BoxFut<'_, Result<(), StoreError>> {
        self.0.revoke(digest)
    }

    fn sessions_of<'a>(
        &'a self,
        _issuer: &'a janiform::IssuerId,
        subject: &'a janiform::SubjectId,
    ) -> BoxFut<'a, Result<Vec<SessionDigest>, StoreError>> {
        Box::pin(async move {
            let mut all = Vec::new();
            for issuer in ["https://idp.test", "https://other.test"] {
                let issuer = janiform::IssuerId::new(issuer);
                all.extend(self.0.sessions_of(&issuer, subject).await?);
            }
            Ok(all)
        })
    }

    fn export(
        &self,
        now: std::time::SystemTime,
    ) -> BoxFut<'_, Result<Vec<SessionRecord>, StoreError>> {
        self.0.export(now)
    }

    fn import(
        &self,
        sessions: Vec<SessionRecord>,
        now: std::time::SystemTime,
    ) -> BoxFut<'_, Result<janiform::StoreImport, StoreError>> {
        self.0.import(sessions, now)
    }
}

/// A store whose lookup by person ignores the issuer fails the lookup's
/// case, and no other: a subject means something only with its issuer.
#[tokio::test]
async fn the_contract_fails_a_lookup_that_ignores_the_issuer() {
    let failures =
        session_store_contract(|| async { opened(Arc::new(LookupIgnoresIssuer::default())) })
            .await
            .expect_err("a lookup that ignores the issuer passed");
    let cases: Vec<_> = failures.iter().map(|f| f.case).collect();
    assert_eq!(cases, ["sessions_of_a_person_are_found"], "{failures:?}");
}

/// An `open` that fails fails every case by name with its error, the
/// restart case included.
#[tokio::test]
async fn an_open_that_fails_fails_each_case_with_its_error() {
    let failures =
        session_store_contract(|| async { Err::<ContractStores<dyn SessionStore>, _>("down") })
            .await
            .unwrap_err();
    assert!(failures.len() > 1, "{failures:?}");
    assert!(
        failures.iter().all(|f| f.detail == "open failed: down"),
        "{failures:?}"
    );
    assert_eq!(failures.last().map(|f| f.case), Some("session_restart"));
}
