//! A check is an audit point. With required audit, each check writes one
//! record and returns the sink's answer next to the decision, without
//! asking the host's failure policy; a check that fails writes an error
//! record. The record never carries the session id.

mod common;

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use common::audit::{required, Decide, Gate, Sink};
use common::policy::{caller, folder, janiform_audited, note, policies, read, BrokenStore, ISSUER};
use janiform::{
    AuditMode, AuditOutcome, AuditPoint, CheckError, Decision, Facts, IssuerId, Janiform,
    ManualClock, MemoryPolicyStore, OnFail, PolicyStore, SubjectId,
};

const PERMIT_ALICE: &str = r#"
permit(principal, action == Action::"read", resource)
when { principal.subject == "alice" };
"#;

const AT: Duration = Duration::from_secs(1_700_000_000);

fn store(src: &str) -> Option<Arc<dyn PolicyStore>> {
    Some(Arc::new(MemoryPolicyStore::new(policies(src))))
}

/// A janiform handle with `audit`, a clock pinned at [`AT`], and `store`.
fn jf(store: Option<Arc<dyn PolicyStore>>, audit: AuditMode) -> Janiform {
    janiform_audited(store, audit)
        .with_clock(Arc::new(ManualClock::new(SystemTime::UNIX_EPOCH + AT)))
}

#[tokio::test]
async fn case_12_an_acking_sink_gets_one_record_per_check() {
    let sink = Sink::acking();
    let on_fail = Decide::new(OnFail::Proceed);
    let jf = jf(store(PERMIT_ALICE), required(&sink, &on_fail));

    let allowed = jf
        .check(&caller("alice"), &read(), &folder("f1"), &Facts::new())
        .await
        .unwrap();
    assert_eq!(allowed.decision, Decision::Allow);
    assert!(matches!(allowed.audit, Some(Ok(()))));
    let denied = jf
        .check(&caller("bob"), &read(), &folder("f2"), &Facts::new())
        .await
        .unwrap();
    assert_eq!(denied.decision, Decision::Deny);
    assert!(matches!(denied.audit, Some(Ok(()))));

    let records = sink.records();
    assert_eq!(records.len(), 2);
    for (rec, (who, id, decision)) in records.iter().zip([
        ("alice", "f1", Decision::Allow),
        ("bob", "f2", Decision::Deny),
    ]) {
        assert_eq!(rec.point, AuditPoint::Check);
        assert_eq!(rec.outcome, AuditOutcome::Ok);
        assert_eq!(rec.reason, None);
        assert_eq!(rec.decision, Some(decision));
        assert_eq!(rec.action, Some(read()));
        assert_eq!(rec.resource, Some(folder(id)));
        assert_eq!(rec.subject, Some(SubjectId::new(who)));
        assert_eq!(rec.issuer, Some(IssuerId::new(ISSUER)));
        assert_eq!(rec.at, SystemTime::UNIX_EPOCH + AT);
    }
    assert!(on_fail.asked().is_empty());
}

/// A Deny forced by an evaluation error is still a decided check, so its
/// record has outcome `Ok`, and it carries reason `policy_error` so that the
/// log tells it apart from a Deny no policy permitted.
#[tokio::test]
async fn case_12_a_deny_forced_by_a_policy_error_is_recorded_with_its_reason() {
    let sink = Sink::acking();
    let on_fail = Decide::new(OnFail::Proceed);
    let erroring = format!(
        "{PERMIT_ALICE}
        forbid(principal, action, resource is Notes::Note)
        when {{ resource.level + 9223372036854775807 > 0 }};"
    );
    let jf = jf(store(&erroring), required(&sink, &on_fail));
    let alice = caller("alice");
    let facts = Facts::new()
        .attr("owner", Facts::entity_of(&alice))
        .attr("level", 1);
    let c = jf
        .check(&alice, &read(), &note("n1"), &facts)
        .await
        .unwrap();
    assert_eq!(c.decision, Decision::Deny);
    assert!(matches!(c.audit, Some(Ok(()))));

    let records = sink.records();
    assert_eq!(records.len(), 1);
    let rec = &records[0];
    assert_eq!(
        (rec.point, rec.outcome, rec.reason, rec.decision),
        (
            AuditPoint::Check,
            AuditOutcome::Ok,
            Some("policy_error"),
            Some(Decision::Deny)
        )
    );
    assert!(on_fail.asked().is_empty());
}

#[tokio::test]
async fn case_13_a_failing_sink_leaves_the_decision_and_reports_the_write() {
    let sink = Sink::failing_at(&[AuditPoint::Check]);
    let on_fail = Decide::new(OnFail::Reject(http::StatusCode::SERVICE_UNAVAILABLE));
    let jf = jf(store(PERMIT_ALICE), required(&sink, &on_fail));
    let c = jf
        .check(&caller("alice"), &read(), &folder("f1"), &Facts::new())
        .await
        .unwrap();
    assert_eq!(c.decision, Decision::Allow);
    assert!(matches!(c.audit, Some(Err(_))), "{:?}", c.audit);
    assert_eq!(sink.records().len(), 1);
    assert_eq!(on_fail.asked(), vec![]);
}

#[tokio::test]
async fn case_14_check_does_not_return_while_its_write_is_held() {
    let gate = Arc::new(Gate::default());
    let sink = Sink::gated_failing_at(AuditPoint::Check, gate.clone());
    let on_fail = Decide::new(OnFail::Proceed);
    let jf = Arc::new(jf(store(PERMIT_ALICE), required(&sink, &on_fail)));
    let check = tokio::spawn({
        let jf = jf.clone();
        async move {
            jf.check(&caller("alice"), &read(), &folder("f1"), &Facts::new())
                .await
        }
    });
    gate.entered().await;
    // The sink holds the write, so the check cannot have answered.
    assert!(!check.is_finished());
    gate.release();
    let c = check.await.unwrap().unwrap();
    assert_eq!(c.decision, Decision::Allow);
    assert!(matches!(c.audit, Some(Err(_))));
}

#[tokio::test]
async fn q8_a_failed_check_writes_one_error_record() {
    // (store, reason, resource type)
    type Case = (Option<Arc<dyn PolicyStore>>, &'static str, &'static str);
    let cases: [Case; 3] = [
        (None, "not_configured", "f1"),
        (Some(Arc::new(BrokenStore)), "policy_store", "f1"),
        (store(PERMIT_ALICE), "invalid_request", "not a type"),
    ];
    for (store, reason, ty) in cases {
        let sink = Sink::acking();
        let on_fail = Decide::new(OnFail::Proceed);
        let jf = jf(store, required(&sink, &on_fail));
        let resource = if ty == "f1" {
            folder("f1")
        } else {
            janiform::Resource::new(ty, "x")
        };
        let err = jf
            .check(&caller("alice"), &read(), &resource, &Facts::new())
            .await
            .unwrap_err();
        let records = sink.records();
        assert_eq!(records.len(), 1, "{err:?}");
        let rec = &records[0];
        assert_eq!(
            (rec.point, rec.outcome, rec.reason),
            (AuditPoint::Check, AuditOutcome::Error, Some(reason)),
            "{err:?}"
        );
        assert_eq!(rec.decision, None);
        assert_eq!(rec.subject, Some(SubjectId::new("alice")));
        assert_eq!(rec.resource, Some(resource));
    }
}

#[tokio::test]
async fn q8_a_failed_error_record_write_still_returns_the_error() {
    let sink = Sink::failing();
    let on_fail = Decide::new(OnFail::Reject(http::StatusCode::SERVICE_UNAVAILABLE));
    let jf = jf(None, required(&sink, &on_fail));
    let err = jf
        .check(&caller("alice"), &read(), &folder("f1"), &Facts::new())
        .await
        .unwrap_err();
    assert!(matches!(err, CheckError::NotConfigured), "{err:?}");
    assert_eq!(sink.records().len(), 1);
    assert!(on_fail.asked().is_empty());
}
