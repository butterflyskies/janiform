//! A check is an audit point. With required audit, each check writes one
//! record and waits for the sink, without asking the host's failure
//! policy. An Allow the sink did not acknowledge is returned as
//! `CheckError::AuditUnacknowledged`, never as a decision; a Deny is
//! returned with the sink's answer next to it. A check that fails writes
//! an error record. The record never carries the session id.
//!
//! Mutant `case_13_only_an_audited_allow_is_returned` was seen to fail under
//! (applied to `src/`, run, and reverted):
//! - unacknowledged Allow returned: in `check`, the decided arm returns
//!   `Ok(Checked { decision, audit })` whatever the sink answered.

mod common;

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use common::audit::{required, Decide, Gate, Sink};
use common::policy::{caller, folder, janiform_audited, note, policies, read, BrokenStore, ISSUER};
use janiform::{
    AuditMode, AuditOutcome, AuditPoint, CheckError, Decision, Facts, IssuerId, Janiform,
    ManualClock, MemoryPolicyStore, OnFail, PolicyStore, SubjectId,
};
use proptest::prelude::*;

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
        .check(
            &caller("alice").await,
            &read(),
            &folder("f1"),
            &Facts::new(),
        )
        .await
        .unwrap();
    assert_eq!(allowed.decision, Decision::Allow);
    assert!(matches!(allowed.audit, Some(Ok(()))));
    let denied = jf
        .check(&caller("bob").await, &read(), &folder("f2"), &Facts::new())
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
    let alice = caller("alice").await;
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

/// A host that reads only the decision must not proceed unaudited: an
/// Allow whose record the sink refused comes back as an error, which a host
/// treats as a refusal, and carries the decision for diagnostics.
#[tokio::test]
async fn case_13_an_allow_the_sink_did_not_acknowledge_is_an_error() {
    let sink = Sink::failing_at(&[AuditPoint::Check]);
    // The host's failure policy says Proceed; a check does not ask it.
    let on_fail = Decide::new(OnFail::Proceed);
    let jf = jf(store(PERMIT_ALICE), required(&sink, &on_fail));
    let err = jf
        .check(
            &caller("alice").await,
            &read(),
            &folder("f1"),
            &Facts::new(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            CheckError::AuditUnacknowledged {
                decision: Decision::Allow,
                ..
            }
        ),
        "{err:?}"
    );
    // The record was handed to the sink, with the decision it refused.
    let records = sink.records();
    assert_eq!(records.len(), 1);
    assert_eq!(
        (records[0].outcome, records[0].decision),
        (AuditOutcome::Ok, Some(Decision::Allow))
    );
    assert_eq!(on_fail.asked(), vec![]);
}

/// A Deny is already the safe answer, so a refused write of its record
/// leaves it a decision, reported next to the sink's answer.
#[tokio::test]
async fn case_13_a_deny_the_sink_did_not_acknowledge_is_still_a_deny() {
    let sink = Sink::failing_at(&[AuditPoint::Check]);
    let on_fail = Decide::new(OnFail::Proceed);
    let jf = jf(store(PERMIT_ALICE), required(&sink, &on_fail));
    let c = jf
        .check(&caller("bob").await, &read(), &folder("f1"), &Facts::new())
        .await
        .unwrap();
    assert_eq!(c.decision, Decision::Deny);
    assert!(matches!(c.audit, Some(Err(_))), "{:?}", c.audit);
    assert_eq!(sink.records().len(), 1);
    assert_eq!(on_fail.asked(), vec![]);
}

#[tokio::test]
async fn case_13_an_allow_the_sink_acknowledged_is_returned() {
    let sink = Sink::acking();
    let on_fail = Decide::new(OnFail::Proceed);
    let jf = jf(store(PERMIT_ALICE), required(&sink, &on_fail));
    let c = jf
        .check(
            &caller("alice").await,
            &read(),
            &folder("f1"),
            &Facts::new(),
        )
        .await
        .unwrap();
    assert_eq!(c.decision, Decision::Allow);
    assert!(matches!(c.audit, Some(Ok(()))), "{:?}", c.audit);
}

/// How the generated check is audited.
#[derive(Debug, Clone, Copy)]
enum Delivery {
    DiagnosticOnly,
    Acking,
    Refusing,
}

/// What a check returned, reduced to what the invariant is about.
#[derive(Debug, PartialEq, Eq)]
enum Seen {
    /// `Ok` with this decision, and whether the sink acknowledged
    /// (`None` with diagnostic-only audit).
    Decided(Decision, Option<bool>),
    /// `Err(AuditUnacknowledged)` carrying this decision.
    Unacknowledged(Decision),
    /// Any other error.
    Other,
}

fn seen(delivery: Delivery, alice: bool) -> Seen {
    let sink = match delivery {
        Delivery::Refusing => Sink::failing_at(&[AuditPoint::Check]),
        _ => Sink::acking(),
    };
    let audit = match delivery {
        Delivery::DiagnosticOnly => AuditMode::DiagnosticOnly,
        _ => required(&sink, &Decide::new(OnFail::Proceed)),
    };
    let jf = jf(store(PERMIT_ALICE), audit);
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let who = rt.block_on(caller(if alice { "alice" } else { "bob" }));
    match rt.block_on(jf.check(&who, &read(), &folder("f1"), &Facts::new())) {
        Ok(c) => Seen::Decided(c.decision, c.audit.map(|r| r.is_ok())),
        Err(CheckError::AuditUnacknowledged { decision, .. }) => Seen::Unacknowledged(decision),
        Err(_) => Seen::Other,
    }
}

/// The model: `PERMIT_ALICE` allows alice and nobody else, and only an
/// Allow the sink refused is withheld.
fn expected(delivery: Delivery, alice: bool) -> Seen {
    match (delivery, alice) {
        (Delivery::DiagnosticOnly, true) => Seen::Decided(Decision::Allow, None),
        (Delivery::DiagnosticOnly, false) => Seen::Decided(Decision::Deny, None),
        (Delivery::Acking, true) => Seen::Decided(Decision::Allow, Some(true)),
        (Delivery::Acking, false) => Seen::Decided(Decision::Deny, Some(true)),
        (Delivery::Refusing, true) => Seen::Unacknowledged(Decision::Allow),
        (Delivery::Refusing, false) => Seen::Decided(Decision::Deny, Some(false)),
    }
}

fn delivery() -> impl Strategy<Value = Delivery> {
    prop_oneof![
        Just(Delivery::DiagnosticOnly),
        Just(Delivery::Acking),
        Just(Delivery::Refusing),
    ]
}

proptest! {
    /// Under any audit mode and sink answer, `check` returns `Ok` with
    /// `Allow` only when the record was acknowledged or no sink is
    /// required.
    #[test]
    fn case_13_only_an_audited_allow_is_returned(d in delivery(), alice in any::<bool>()) {
        let got = seen(d, alice);
        if let Seen::Decided(Decision::Allow, acked) = got {
            prop_assert!(acked != Some(false), "{:?}", d);
        }
        prop_assert_eq!(got, expected(d, alice), "{:?} alice={}", d, alice);
    }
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
            jf.check(
                &caller("alice").await,
                &read(),
                &folder("f1"),
                &Facts::new(),
            )
            .await
        }
    });
    gate.entered().await;
    // The sink holds the write, so the check cannot have answered.
    assert!(!check.is_finished());
    gate.release();
    let err = check.await.unwrap().unwrap_err();
    assert!(
        matches!(
            err,
            CheckError::AuditUnacknowledged {
                decision: Decision::Allow,
                ..
            }
        ),
        "{err:?}"
    );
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
            .check(&caller("alice").await, &read(), &resource, &Facts::new())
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
        .check(
            &caller("alice").await,
            &read(),
            &folder("f1"),
            &Facts::new(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, CheckError::NotConfigured), "{err:?}");
    assert_eq!(sink.records().len(), 1);
    assert!(on_fail.asked().is_empty());
}
