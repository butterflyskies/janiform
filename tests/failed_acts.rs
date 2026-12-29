//! A failed `Janiform::revoke_subject` or `Janiform::rotate_signing_key`
//! leaves one `Error` record under `AuditMode::Required` (janiform#273;
//! ADR-0020 D85, point 3): the act's point, name and actor, the reason,
//! and for a revocation the person. The host gets the act's own error
//! whether or not the sink acknowledged the record, and `OnAuditFailure`
//! is never asked. The record says that the call failed, not that nothing
//! changed. A call that reaches no store writes nothing. The
//! `janiform::audit` events of the failures are in `store_error_logs.rs`,
//! and a success's record in `admin_actor.rs`.

mod common;

use std::sync::Arc;

use common::audit::{required, Decide, Sink};
use common::keys::one_key_ring;
use common::sentinel::{SentinelGrantStore, SentinelKeyStore};
use common::token::{handle_on, host_on, known, t0, Host, ISSUER, UPSTREAM};
use janiform::{
    Actor, ActorEvidence, AuditMode, AuditOutcome, AuditPoint, AuditRecord, BoxFut, CompareAndSet,
    Config, GrantStore, IssuerId, Janiform, KeyRing, KeyStoreError, ManualClock,
    MemorySessionStore, MemorySigningKeyStore, OnFail, Principal, ProviderConfig, RevokeError,
    Rotated, SessionId, SigningKeyError, SigningKeyStore, SubjectId,
};

/// The host itself, as a job no person asked for.
const JOB: Actor = Actor::Host("deprovisioning-job");

/// An invented administrator, with `session` or none.
fn admin(session: Option<&str>) -> Actor {
    Actor::Person(Principal {
        subject: SubjectId::new("admin-wren"),
        issuer: IssuerId::new("https://idp.test"),
        session: session.map(SessionId::new),
    })
}

/// The record a call of `revoke_subject` for `indexer` by `actor` writes.
fn revocation(outcome: AuditOutcome, reason: Option<&'static str>, actor: Actor) -> AuditRecord {
    let mut rec = AuditRecord::new(AuditPoint::Revoke, outcome, t0());
    rec.reason = reason;
    rec.subject = Some(SubjectId::new("indexer"));
    rec.issuer = Some(IssuerId::new(ISSUER));
    rec.act = Some("revoke_subject");
    rec.actor = Some(actor);
    rec.actor_evidence = Some(ActorEvidence::Asserted);
    rec
}

/// The record a call of `rotate_signing_key` by `actor` writes.
fn rotation(outcome: AuditOutcome, reason: Option<&'static str>, actor: Actor) -> AuditRecord {
    let mut rec = AuditRecord::new(AuditPoint::RotateSigningKey, outcome, t0());
    rec.reason = reason;
    rec.act = Some("rotate_signing_key");
    rec.actor = Some(actor);
    rec.actor_evidence = Some(ActorEvidence::Asserted);
    rec
}

async fn revoke(jf: &Janiform, actor: &Actor) -> Result<(), RevokeError> {
    jf.revoke_subject(actor, &IssuerId::new(ISSUER), &SubjectId::new("indexer"))
        .await
}

/// A host whose grant store can be made to fail.
async fn grant_host(audit: AuditMode) -> (Host, Arc<SentinelGrantStore>) {
    let grants = Arc::new(SentinelGrantStore::default());
    let h = host_on(
        &known(),
        audit,
        Arc::new(ManualClock::new(t0())),
        Arc::new(MemorySigningKeyStore::default()),
        grants.clone() as Arc<dyn GrantStore>,
    )
    .await;
    (h, grants)
}

/// A key store that holds one Current key and can be made to fail.
async fn key_store() -> Arc<SentinelKeyStore> {
    let keys = Arc::new(SentinelKeyStore::default());
    keys.replace(0, one_key_ring()).await.unwrap();
    keys
}

/// The id of the Current key `keys` holds.
async fn current(keys: &dyn SigningKeyStore) -> String {
    let ring = keys.load().await.unwrap();
    ring.current().unwrap().kid().to_string()
}

#[tokio::test]
async fn a_failed_revocation_writes_one_error_record_naming_the_act_the_actor_and_the_person() {
    let sink = Sink::acking();
    let (h, grants) = grant_host(required(&sink, &Decide::new(OnFail::Proceed))).await;
    grants.fail("revoke_subject");

    let got = revoke(&h.jf, &admin(Some("not-a-real-session-id"))).await;

    assert!(matches!(got, Err(RevokeError::Store(_))), "{got:?}");
    assert_eq!(
        sink.records(),
        [revocation(
            AuditOutcome::Error,
            Some("grant_store"),
            admin(None)
        )]
    );
}

#[tokio::test]
async fn a_failed_revocation_whose_record_is_refused_still_answers_the_store_s_error() {
    let sink = Sink::failing_at(&[AuditPoint::Revoke]);
    let on_fail = Decide::new(OnFail::Proceed);
    let (h, grants) = grant_host(required(&sink, &on_fail)).await;
    grants.fail("revoke_subject");

    let got = revoke(&h.jf, &JOB).await;

    assert!(matches!(got, Err(RevokeError::Store(_))), "{got:?}");
    assert_eq!(
        sink.records(),
        [revocation(AuditOutcome::Error, Some("grant_store"), JOB)]
    );
    assert_eq!(on_fail.asked(), []);
}

#[tokio::test]
async fn a_failed_revocation_and_the_one_after_it_write_one_record_each() {
    let sink = Sink::acking();
    let (h, grants) = grant_host(required(&sink, &Decide::new(OnFail::Proceed))).await;

    grants.fail("revoke_subject");
    let first = revoke(&h.jf, &JOB).await;
    grants.recover("revoke_subject");
    let second = revoke(&h.jf, &JOB).await;

    assert!(matches!(first, Err(RevokeError::Store(_))), "{first:?}");
    assert!(second.is_ok(), "{second:?}");
    assert_eq!(
        sink.records(),
        [
            revocation(AuditOutcome::Error, Some("grant_store"), JOB),
            revocation(AuditOutcome::Ok, None, JOB),
        ]
    );
}

/// At either store call, the read or the write.
#[tokio::test]
async fn a_failed_rotation_writes_one_error_record_naming_the_act_and_the_actor() {
    for op in ["load", "replace"] {
        let sink = Sink::acking();
        let keys = key_store().await;
        let before = current(&*keys).await;
        let jf = handle_on(
            required(&sink, &Decide::new(OnFail::Proceed)),
            keys.clone() as Arc<dyn SigningKeyStore>,
        );
        keys.fail(op);

        let got = jf
            .rotate_signing_key(&admin(Some("not-a-real-session-id")), false)
            .await;

        assert!(
            matches!(got, Err(SigningKeyError::Store(_))),
            "{op}: {got:?}"
        );
        assert_eq!(
            sink.records(),
            [rotation(
                AuditOutcome::Error,
                Some("key_store"),
                admin(None)
            )],
            "{op}"
        );
        keys.recover(op);
        assert_eq!(current(&*keys).await, before, "{op}: the key stands");
    }
}

#[tokio::test]
async fn a_failed_rotation_whose_record_is_refused_still_answers_the_store_s_error() {
    let sink = Sink::failing_at(&[AuditPoint::RotateSigningKey]);
    let on_fail = Decide::new(OnFail::Proceed);
    let keys = key_store().await;
    let jf = handle_on(
        required(&sink, &on_fail),
        keys.clone() as Arc<dyn SigningKeyStore>,
    );
    keys.fail("replace");

    let got = jf.rotate_signing_key(&JOB, true).await;

    assert!(matches!(got, Err(SigningKeyError::Store(_))), "{got:?}");
    assert_eq!(
        sink.records(),
        [rotation(AuditOutcome::Error, Some("key_store"), JOB)]
    );
    assert_eq!(on_fail.asked(), []);
}

#[tokio::test]
async fn a_failed_rotation_and_the_one_after_it_write_one_record_each() {
    let sink = Sink::acking();
    let keys = key_store().await;
    let before = current(&*keys).await;
    let jf = handle_on(
        required(&sink, &Decide::new(OnFail::Proceed)),
        keys.clone() as Arc<dyn SigningKeyStore>,
    );

    keys.fail("replace");
    let first = jf.rotate_signing_key(&JOB, false).await;
    keys.recover("replace");
    let second = jf.rotate_signing_key(&JOB, false).await;

    assert!(matches!(first, Err(SigningKeyError::Store(_))), "{first:?}");
    assert!(
        matches!(
            second,
            Ok(Rotated {
                audit: Some(Ok(()))
            })
        ),
        "{second:?}"
    );
    assert_ne!(current(&*keys).await, before, "the second call rotated");
    assert_eq!(
        sink.records(),
        [
            rotation(AuditOutcome::Error, Some("key_store"), JOB),
            rotation(AuditOutcome::Ok, None, JOB),
        ]
    );
}

/// How [`OddWrites`] answers a write.
#[derive(Clone, Copy)]
enum Write {
    /// Another writer always won: nothing is written.
    Conflicts,
    /// The ring is written, and the answer is an error.
    LandsAndFails,
}

/// A memory key store holding one Current key, whose every write is
/// answered as `write` says.
struct OddWrites {
    inner: MemorySigningKeyStore,
    write: Write,
}

impl OddWrites {
    async fn new(write: Write) -> Arc<Self> {
        let inner = MemorySigningKeyStore::default();
        inner.replace(0, one_key_ring()).await.unwrap();
        Arc::new(Self { inner, write })
    }
}

impl SigningKeyStore for OddWrites {
    fn load(&self) -> BoxFut<'_, Result<KeyRing, KeyStoreError>> {
        self.inner.load()
    }

    fn replace(
        &self,
        expected_generation: u64,
        ring: KeyRing,
    ) -> BoxFut<'_, Result<CompareAndSet, KeyStoreError>> {
        Box::pin(async move {
            match self.write {
                Write::Conflicts => Ok(CompareAndSet::Conflict),
                Write::LandsAndFails => {
                    self.inner.replace(expected_generation, ring).await?;
                    Err(common::sentinel::key_store_error())
                }
            }
        })
    }
}

/// However many attempts it made, the call writes one record.
#[tokio::test]
async fn a_rotation_that_loses_every_attempt_writes_one_error_record() {
    let sink = Sink::acking();
    let keys = OddWrites::new(Write::Conflicts).await;
    let jf = handle_on(required(&sink, &Decide::new(OnFail::Proceed)), keys);

    let got = jf.rotate_signing_key(&JOB, false).await;

    assert!(matches!(got, Err(SigningKeyError::Contended)), "{got:?}");
    assert_eq!(
        sink.records(),
        [rotation(AuditOutcome::Error, Some("key_store"), JOB)]
    );
}

/// The record says that the call failed: the key may have rotated.
#[tokio::test]
async fn a_rotation_the_store_applied_and_answered_with_an_error_is_recorded_as_failed() {
    let sink = Sink::acking();
    let keys = OddWrites::new(Write::LandsAndFails).await;
    let before = current(&*keys).await;
    let jf = handle_on(
        required(&sink, &Decide::new(OnFail::Proceed)),
        keys.clone() as Arc<dyn SigningKeyStore>,
    );

    let got = jf.rotate_signing_key(&JOB, false).await;

    assert!(matches!(got, Err(SigningKeyError::Store(_))), "{got:?}");
    assert_ne!(current(&*keys).await, before, "the write landed");
    assert_eq!(
        sink.records(),
        [rotation(AuditOutcome::Error, Some("key_store"), JOB)]
    );
}

/// With no authorization server neither act reaches a store.
#[tokio::test]
async fn an_act_that_is_not_configured_writes_no_record() {
    let sink = Sink::acking();
    let jf = Janiform::new(
        Config {
            provider: ProviderConfig::new(UPSTREAM, "app", "https://app.test/callback"),
            session_ttl: std::time::Duration::from_secs(3600),
        },
        Arc::new(MemorySessionStore::default()),
        required(&sink, &Decide::new(OnFail::Proceed)),
    )
    .unwrap();

    let revoked = revoke(&jf, &JOB).await;
    let rotated = jf.rotate_signing_key(&JOB, false).await;

    assert!(
        matches!(revoked, Err(RevokeError::NotConfigured)),
        "{revoked:?}"
    );
    assert!(
        matches!(rotated, Err(SigningKeyError::NotConfigured)),
        "{rotated:?}"
    );
    assert_eq!(sink.records(), []);
}

/// `DiagnosticOnly` has no sink to write to: each act answers its own
/// error, and a success carries no write.
#[tokio::test]
async fn under_diagnostic_only_each_act_answers_as_its_store_did() {
    let (h, grants) = grant_host(AuditMode::DiagnosticOnly).await;
    grants.fail("revoke_subject");
    let got = revoke(&h.jf, &JOB).await;
    assert!(matches!(got, Err(RevokeError::Store(_))), "{got:?}");
    grants.recover("revoke_subject");
    let got = revoke(&h.jf, &JOB).await;
    assert!(got.is_ok(), "{got:?}");

    let keys = key_store().await;
    let jf = handle_on(
        AuditMode::DiagnosticOnly,
        keys.clone() as Arc<dyn SigningKeyStore>,
    );
    keys.fail("replace");
    let got = jf.rotate_signing_key(&JOB, false).await;
    assert!(matches!(got, Err(SigningKeyError::Store(_))), "{got:?}");
    keys.recover("replace");
    let got = jf.rotate_signing_key(&JOB, false).await;
    assert!(matches!(got, Ok(Rotated { audit: None })), "{got:?}");
}
