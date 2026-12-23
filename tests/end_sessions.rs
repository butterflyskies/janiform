//! `Janiform::end_sessions` (janiform#126; ADR-0020 D84, D85, D86): it
//! ends every session of one person on the session store, with or without
//! an authorization server, and under `AuditMode::Required` leaves exactly
//! one `EndSessions` record per call whichever way it went: after the
//! revokes on success, outcome `Error` when the store failed. A failed
//! write never undoes the revokes and comes back carrying how many were
//! ended. A call on the store itself ends a session and writes no record.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use common::audit::{required, Decide, Sink};
use janiform::{
    Actor, ActorEvidence, AuditError, AuditMode, AuditOutcome, AuditPoint, AuditRecord, AuditSink,
    BoxFut, Config, EndSessionsError, IssuerId, Janiform, ManualClock, MemorySessionStore, OnFail,
    ProviderConfig, SessionDigest, SessionId, SessionRecord, SessionStore, SessionsEnded,
    StoreError, SubjectId,
};

/// Who ends sessions in these tests: the host, as a job (D86).
const JOB: Actor = Actor::Host("deprovisioning-job");
/// The upstream provider, and another one.
const IDP: &str = "https://idp.test";
const OTHER_IDP: &str = "https://other-idp.test";
/// Invented people.
const ASH: &str = "subject-ash";
const BIRCH: &str = "subject-birch";

fn t0() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000)
}

fn idp() -> IssuerId {
    IssuerId::new(IDP)
}

fn ash() -> SubjectId {
    SubjectId::new(ASH)
}

/// Saves a live session of `subject` at `issuer` under the id `id`.
async fn seed(store: &dyn SessionStore, issuer: &str, subject: &str, id: &str) -> SessionDigest {
    let digest = SessionDigest::of(&SessionId::new(id));
    store
        .save(
            SessionRecord {
                digest,
                subject: SubjectId::new(subject),
                issuer: IssuerId::new(issuer),
                expires_at: t0() + Duration::from_secs(3600),
                auth_time: None,
            },
            t0(),
        )
        .await
        .unwrap();
    digest
}

/// A handle on `sessions`, with no authorization server, its clock at
/// [`t0`].
fn handle(sessions: Arc<dyn SessionStore>, audit: AuditMode) -> Janiform {
    let cfg = Config {
        provider: ProviderConfig::new(IDP, "app", "https://app.test/callback"),
        session_ttl: Duration::from_secs(3600),
    };
    Janiform::new(cfg, sessions, audit)
        .unwrap()
        .with_clock(Arc::new(ManualClock::new(t0())))
}

/// A handle whose sink acknowledges every write, or fails at `fail_at`.
fn audited(sessions: Arc<dyn SessionStore>, fail_at: &[AuditPoint]) -> (Janiform, Arc<Sink>) {
    let sink = Sink::failing_at(fail_at);
    let jf = handle(sessions, required(&sink, &Decide::new(OnFail::Proceed)));
    (jf, sink)
}

/// The record a call by [`JOB`] for Ash at [`IDP`] writes.
fn expected(outcome: AuditOutcome, reason: Option<&'static str>) -> AuditRecord {
    let mut rec = AuditRecord::new(AuditPoint::EndSessions, outcome, t0());
    rec.reason = reason;
    rec.subject = Some(ash());
    rec.issuer = Some(idp());
    rec.act = Some("end_sessions");
    rec.actor = Some(JOB);
    rec.actor_evidence = Some(ActorEvidence::Asserted);
    rec
}

async fn live(store: &dyn SessionStore, digest: SessionDigest) -> bool {
    store.load(digest).await.unwrap().is_some()
}

#[tokio::test]
async fn it_ends_every_session_of_the_person_and_no_one_else_s() {
    let store = Arc::new(MemorySessionStore::default());
    let a1 = seed(&*store, IDP, ASH, "ash-laptop").await;
    let a2 = seed(&*store, IDP, ASH, "ash-phone").await;
    let birch = seed(&*store, IDP, BIRCH, "birch-laptop").await;
    let elsewhere = seed(&*store, OTHER_IDP, ASH, "ash-at-other-idp").await;
    let (jf, _sink) = audited(store.clone(), &[]);

    let done = jf.end_sessions(&JOB, &idp(), &ash()).await.unwrap();

    assert_eq!(done, SessionsEnded { ended: 2 });
    assert!(!live(&*store, a1).await);
    assert!(!live(&*store, a2).await);
    assert!(live(&*store, birch).await, "Birch is not Ash");
    assert!(
        live(&*store, elsewhere).await,
        "the same subject at another issuer is another person"
    );
}

#[tokio::test]
async fn it_needs_no_authorization_server() {
    let store = Arc::new(MemorySessionStore::default());
    let a = seed(&*store, IDP, ASH, "ash-laptop").await;
    let jf = handle(store.clone(), AuditMode::DiagnosticOnly);

    let done = jf.end_sessions(&JOB, &idp(), &ash()).await.unwrap();

    assert_eq!(done.ended, 1);
    assert!(!live(&*store, a).await);
}

/// What happened, in order: each revoke on the store and each record.
type Log = Arc<Mutex<Vec<String>>>;

/// A memory store that logs each revoke.
struct Logged {
    inner: MemorySessionStore,
    log: Log,
}

impl SessionStore for Logged {
    fn load(&self, digest: SessionDigest) -> BoxFut<'_, Result<Option<SessionRecord>, StoreError>> {
        self.inner.load(digest)
    }
    fn save(&self, rec: SessionRecord, now: SystemTime) -> BoxFut<'_, Result<(), StoreError>> {
        self.inner.save(rec, now)
    }
    fn revoke(&self, digest: SessionDigest) -> BoxFut<'_, Result<(), StoreError>> {
        self.log.lock().unwrap().push("revoke".into());
        self.inner.revoke(digest)
    }
    fn sessions_of<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
    ) -> BoxFut<'a, Result<Vec<SessionDigest>, StoreError>> {
        self.inner.sessions_of(issuer, subject)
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

/// A sink that logs and keeps each record.
struct LoggedSink {
    log: Log,
    records: Mutex<Vec<AuditRecord>>,
}

impl AuditSink for LoggedSink {
    fn write(&self, rec: AuditRecord) -> BoxFut<'_, Result<(), AuditError>> {
        self.log.lock().unwrap().push("record".into());
        self.records.lock().unwrap().push(rec);
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn it_writes_one_record_after_the_revokes_naming_the_act_the_actor_and_the_person() {
    let log = Log::default();
    let store = Arc::new(Logged {
        inner: MemorySessionStore::default(),
        log: log.clone(),
    });
    seed(&*store, IDP, ASH, "ash-laptop").await;
    seed(&*store, IDP, ASH, "ash-phone").await;
    let sink = Arc::new(LoggedSink {
        log: log.clone(),
        records: Mutex::default(),
    });
    let audit = AuditMode::Required {
        sink: sink.clone(),
        on_fail: Decide::new(OnFail::Proceed),
    };
    let jf = handle(store, audit);

    let done = jf.end_sessions(&JOB, &idp(), &ash()).await.unwrap();

    assert_eq!(done.ended, 2);
    assert_eq!(*log.lock().unwrap(), ["revoke", "revoke", "record"]);
    assert_eq!(
        *sink.records.lock().unwrap(),
        [expected(AuditOutcome::Ok, None)]
    );
}

#[tokio::test]
async fn a_record_not_acknowledged_leaves_the_sessions_ended_and_carries_the_count() {
    let store = Arc::new(MemorySessionStore::default());
    let a1 = seed(&*store, IDP, ASH, "ash-laptop").await;
    let a2 = seed(&*store, IDP, ASH, "ash-phone").await;
    let (jf, sink) = audited(store.clone(), &[AuditPoint::EndSessions]);

    let err = jf.end_sessions(&JOB, &idp(), &ash()).await.unwrap_err();

    assert!(
        matches!(err, EndSessionsError::AuditUnacknowledged { ended: 2, .. }),
        "{err:?}"
    );
    assert!(!live(&*store, a1).await);
    assert!(!live(&*store, a2).await);
    assert_eq!(sink.records(), [expected(AuditOutcome::Ok, None)]);
}

/// A memory store whose revokes succeed `ok` times, then fail.
struct FailsAfter {
    inner: MemorySessionStore,
    ok: usize,
    revokes: AtomicUsize,
}

impl SessionStore for FailsAfter {
    fn load(&self, digest: SessionDigest) -> BoxFut<'_, Result<Option<SessionRecord>, StoreError>> {
        self.inner.load(digest)
    }
    fn save(&self, rec: SessionRecord, now: SystemTime) -> BoxFut<'_, Result<(), StoreError>> {
        self.inner.save(rec, now)
    }
    fn revoke(&self, digest: SessionDigest) -> BoxFut<'_, Result<(), StoreError>> {
        if self.revokes.fetch_add(1, Ordering::SeqCst) < self.ok {
            self.inner.revoke(digest)
        } else {
            Box::pin(async { Err(common::sentinel::session_error()) })
        }
    }
    fn sessions_of<'a>(
        &'a self,
        issuer: &'a IssuerId,
        subject: &'a SubjectId,
    ) -> BoxFut<'a, Result<Vec<SessionDigest>, StoreError>> {
        self.inner.sessions_of(issuer, subject)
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

#[tokio::test]
async fn a_store_failing_part_way_writes_one_error_record_and_carries_the_count() {
    let store = Arc::new(FailsAfter {
        inner: MemorySessionStore::default(),
        ok: 1,
        revokes: AtomicUsize::new(0),
    });
    let ids = ["ash-laptop", "ash-phone", "ash-tablet"];
    let mut digests = Vec::new();
    for id in ids {
        digests.push(seed(&*store, IDP, ASH, id).await);
    }
    let (jf, sink) = audited(store.clone(), &[]);

    let err = jf.end_sessions(&JOB, &idp(), &ash()).await.unwrap_err();

    assert!(
        matches!(err, EndSessionsError::Store { ended: 1, .. }),
        "{err:?}"
    );
    let mut still = 0;
    for d in digests {
        if live(&*store, d).await {
            still += 1;
        }
    }
    assert_eq!(still, 2, "one ended before the store failed");
    assert_eq!(
        sink.records(),
        [expected(AuditOutcome::Error, Some("session_store"))]
    );
}

/// A memory store whose lookup by person fails.
struct LookupFails {
    inner: MemorySessionStore,
}

impl SessionStore for LookupFails {
    fn load(&self, digest: SessionDigest) -> BoxFut<'_, Result<Option<SessionRecord>, StoreError>> {
        self.inner.load(digest)
    }
    fn save(&self, rec: SessionRecord, now: SystemTime) -> BoxFut<'_, Result<(), StoreError>> {
        self.inner.save(rec, now)
    }
    fn revoke(&self, digest: SessionDigest) -> BoxFut<'_, Result<(), StoreError>> {
        self.inner.revoke(digest)
    }
    fn sessions_of<'a>(
        &'a self,
        _issuer: &'a IssuerId,
        _subject: &'a SubjectId,
    ) -> BoxFut<'a, Result<Vec<SessionDigest>, StoreError>> {
        Box::pin(async { Err(common::sentinel::session_error()) })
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

/// A failed lookup is a store failure, not "no sessions": recording it as
/// `Ok` with nothing ended would be the audit lie this act exists to avoid.
#[tokio::test]
async fn a_failed_lookup_ends_nothing_and_writes_one_error_record() {
    let store = Arc::new(LookupFails {
        inner: MemorySessionStore::default(),
    });
    let laptop = seed(&*store, IDP, ASH, "ash-laptop").await;
    let (jf, sink) = audited(store.clone(), &[]);

    let err = jf.end_sessions(&JOB, &idp(), &ash()).await.unwrap_err();

    assert!(
        matches!(err, EndSessionsError::Store { ended: 0, .. }),
        "{err:?}"
    );
    assert!(live(&*store, laptop).await, "a failed lookup ends nothing");
    assert_eq!(
        sink.records(),
        [expected(AuditOutcome::Error, Some("session_store"))]
    );
}

#[tokio::test]
async fn a_second_call_ends_nothing_more_and_writes_its_own_record() {
    let store = Arc::new(MemorySessionStore::default());
    seed(&*store, IDP, ASH, "ash-laptop").await;
    let birch = seed(&*store, IDP, BIRCH, "birch-laptop").await;
    let (jf, sink) = audited(store.clone(), &[]);

    let first = jf.end_sessions(&JOB, &idp(), &ash()).await.unwrap();
    let second = jf.end_sessions(&JOB, &idp(), &ash()).await.unwrap();

    assert_eq!(first.ended, 1);
    assert_eq!(second.ended, 0);
    assert!(live(&*store, birch).await);
    assert_eq!(
        sink.records(),
        [
            expected(AuditOutcome::Ok, None),
            expected(AuditOutcome::Ok, None)
        ]
    );
}

#[tokio::test]
async fn a_revoke_on_the_store_writes_no_record_and_the_handle_s_act_writes_one() {
    // D84: a call on the store is not the act on the handle.
    let store = Arc::new(MemorySessionStore::default());
    let a1 = seed(&*store, IDP, ASH, "ash-laptop").await;
    seed(&*store, IDP, ASH, "ash-phone").await;
    let (jf, sink) = audited(store.clone(), &[]);

    store.revoke(a1).await.unwrap();
    assert!(!live(&*store, a1).await);
    assert!(sink.records().is_empty(), "the store has no audit sink");

    let done = jf.end_sessions(&JOB, &idp(), &ash()).await.unwrap();
    assert_eq!(done.ended, 1);
    assert_eq!(sink.records(), [expected(AuditOutcome::Ok, None)]);
}
