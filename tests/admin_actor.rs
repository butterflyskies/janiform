//! Every administrative act on the handle names its actor (ADR-0020 D86;
//! janiform#143): `revoke_subject` and `rotate_signing_key` take an
//! `Actor`, and the record each writes names the act, the actor, and how
//! the actor is known. On a handle call that is always asserted, the
//! host's word, and never resolved. A person's session id, a bearer
//! secret, never reaches the record (invariant 5).

mod common;

use common::audit::{required, Decide, Sink};
use common::token::{assertion, current_kid, form, host, known, post_token, Host, MCP, T0};
use http::StatusCode;
use janiform::{
    Actor, ActorEvidence, AuditOutcome, AuditPoint, AuditRecord, IssuerId, OnFail, Principal,
    Rotated, SessionId, SubjectId,
};

/// The host itself, as a job no person asked for.
const JOB: Actor = Actor::Host("deprovisioning-job");

/// An invented administrator, signed in with a session.
fn admin() -> Principal {
    Principal {
        subject: SubjectId::new("admin-wren"),
        issuer: IssuerId::new("https://idp.test"),
        session: Some(SessionId::new("not-a-real-session-id")),
    }
}

/// The administrator as a record holds them: no session.
fn admin_recorded() -> Actor {
    Actor::Person(Principal {
        subject: SubjectId::new("admin-wren"),
        issuer: IssuerId::new("https://idp.test"),
        session: None,
    })
}

/// A host whose sink acknowledges everything, or fails at `fail_at`.
async fn audited(fail_at: &[AuditPoint]) -> (Host, std::sync::Arc<Sink>) {
    let sink = Sink::failing_at(fail_at);
    let h = host(&known(), required(&sink, &Decide::new(OnFail::Proceed))).await;
    (h, sink)
}

/// The records written at `point`.
fn at(sink: &Sink, point: AuditPoint) -> Vec<AuditRecord> {
    sink.records()
        .into_iter()
        .filter(|r| r.point == point)
        .collect()
}

/// Issues one token, so the key store holds a ring to rotate.
async fn first_key(h: &Host) {
    let a = post_token(
        &h.router,
        &form(&assertion(&known()[0], "first-key", T0), MCP, None),
        &[],
    )
    .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text());
}

#[tokio::test]
async fn revoke_subject_records_the_act_and_the_person_as_asserted() {
    let (h, sink) = audited(&[]).await;
    h.jf.revoke_subject(
        &Actor::Person(admin()),
        &IssuerId::new(common::token::ISSUER),
        &SubjectId::new("indexer"),
    )
    .await
    .unwrap();

    let mut expected = AuditRecord::new(AuditPoint::Revoke, AuditOutcome::Ok, common::token::t0());
    expected.subject = Some(SubjectId::new("indexer"));
    expected.issuer = Some(IssuerId::new(common::token::ISSUER));
    expected.act = Some("revoke_subject");
    expected.actor = Some(admin_recorded());
    expected.actor_evidence = Some(ActorEvidence::Asserted);
    assert_eq!(at(&sink, AuditPoint::Revoke), vec![expected]);
}

#[tokio::test]
async fn revoke_subject_by_the_host_records_its_label() {
    let (h, sink) = audited(&[]).await;
    h.jf.revoke_subject(
        &JOB,
        &IssuerId::new(common::token::ISSUER),
        &SubjectId::new("indexer"),
    )
    .await
    .unwrap();

    let recs = at(&sink, AuditPoint::Revoke);
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(recs[0].act, Some("revoke_subject"));
    assert_eq!(recs[0].actor, Some(Actor::Host("deprovisioning-job")));
    assert_eq!(recs[0].actor_evidence, Some(ActorEvidence::Asserted));
}

#[tokio::test]
async fn rotate_signing_key_records_the_act_and_the_person_as_asserted() {
    let (h, sink) = audited(&[]).await;
    first_key(&h).await;
    let before = current_kid(&h.keys).await;

    let rotated =
        h.jf.rotate_signing_key(&Actor::Person(admin()), false)
            .await
            .unwrap();

    assert!(matches!(rotated.audit, Some(Ok(()))), "{rotated:?}");

    assert_ne!(current_kid(&h.keys).await, before, "the key rotated");
    let mut expected = AuditRecord::new(
        AuditPoint::RotateSigningKey,
        AuditOutcome::Ok,
        common::token::t0(),
    );
    expected.act = Some("rotate_signing_key");
    expected.actor = Some(admin_recorded());
    expected.actor_evidence = Some(ActorEvidence::Asserted);
    assert_eq!(at(&sink, AuditPoint::RotateSigningKey), vec![expected]);
}

#[tokio::test]
async fn rotating_an_empty_store_still_records_the_act() {
    let (h, sink) = audited(&[]).await;
    let rotated = h.jf.rotate_signing_key(&JOB, true).await.unwrap();
    assert!(matches!(rotated.audit, Some(Ok(()))), "{rotated:?}");

    let recs = at(&sink, AuditPoint::RotateSigningKey);
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(recs[0].outcome, AuditOutcome::Ok);
    assert_eq!(recs[0].act, Some("rotate_signing_key"));
    assert_eq!(recs[0].actor, Some(Actor::Host("deprovisioning-job")));
    assert_eq!(recs[0].actor_evidence, Some(ActorEvidence::Asserted));
}

/// The record follows the rotation, and a sink that does not acknowledge
/// it never undoes the rotation. The call still succeeds, carrying the
/// failed write, so a host retrying on `Err` never rotates a second time.
#[tokio::test]
async fn a_rotation_whose_record_is_not_acknowledged_still_stands() {
    let (h, sink) = audited(&[AuditPoint::RotateSigningKey]).await;
    first_key(&h).await;
    let before = current_kid(&h.keys).await;

    let got = h.jf.rotate_signing_key(&JOB, false).await;

    assert!(
        matches!(
            got,
            Ok(Rotated {
                audit: Some(Err(_))
            })
        ),
        "{got:?}"
    );
    assert_ne!(current_kid(&h.keys).await, before, "the rotation stands");
    assert_eq!(at(&sink, AuditPoint::RotateSigningKey).len(), 1);
}
