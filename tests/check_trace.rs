//! The `janiform::audit` events a check emits: one per check, with the
//! decision and ids only, never a fact value or the session id.
//!
//! Every test here installs a subscriber, so `tracing`'s per-callsite
//! interest is never cached as "off" by a test that runs without one.

mod common;

use std::sync::Arc;

use common::audit::{required, Decide, Sink};
use common::policy::{
    caller, folder, janiform_audited, janiform_with, note, policies, read, ISSUER,
};
use common::trace::{install, install_all, Collect, CollectAll};
use janiform::{
    AuditPoint, CheckError, Decision, Facts, MemoryPolicyStore, OnFail, PolicyStore, Principal,
};

use Decision::{Allow, Deny};

const OWNER_READS: &str = r#"
permit(principal, action == Action::"read", resource is Notes::Note)
when { resource.owner == principal };
"#;

fn owned_by(owner: &Principal) -> Facts {
    Facts::new()
        .attr("owner", Facts::entity_of(owner))
        .attr("level", 1)
}

#[tokio::test]
async fn case_11_diagnostic_only_one_event_with_the_decision_and_no_fact_values() {
    let collect = Collect::default();
    let _guard = install(&collect);
    let (jf, _) = janiform_with(OWNER_READS);
    let alice = caller("alice").await;
    let facts = Facts::new()
        .attr("owner", Facts::entity_of(&alice))
        .attr("level", 4242)
        .context("tenant", "tenant-fact-7f3a");
    let c = jf
        .check(&alice, &read(), &note("n1"), &facts)
        .await
        .unwrap();
    assert_eq!(c.decision, Allow);
    assert!(c.audit.is_none());

    let events = collect.0.lock().unwrap().clone();
    assert_eq!(events.len(), 1, "{events:?}");
    let e = &events[0];
    assert_eq!(e["point"], "check");
    assert_eq!(e["outcome"], "ok");
    assert_eq!(e["decision"], "allow");
    assert_eq!(e["subject"], "alice");
    assert_eq!(e["issuer"], ISSUER);
    assert_eq!(e["action"], "read");
    assert_eq!(e["resource_type"], "Notes::Note");
    assert_eq!(e["resource_id"], "n1");
    for (field, value) in e {
        assert!(
            !value.contains("4242") && !value.contains("tenant-fact-7f3a"),
            "{field} = {value}"
        );
    }
    assert!(!e.contains_key("reason"), "{e:?}");
}

#[tokio::test]
async fn case_11_a_deny_forced_by_a_policy_error_says_so() {
    let collect = Collect::default();
    let _guard = install(&collect);
    let (jf, _) = janiform_with(&format!(
        "{OWNER_READS}
        forbid(principal, action, resource is Notes::Note)
        when {{ resource.level + 9223372036854775807 > 0 }};"
    ));
    let alice = caller("alice").await;
    let c = jf
        .check(&alice, &read(), &note("n1"), &owned_by(&alice))
        .await
        .unwrap();
    assert_eq!(c.decision, Deny);
    let events = collect.0.lock().unwrap().clone();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["decision"], "deny");
    assert_eq!(events[0]["reason"], "policy_error");
}

/// Neither the session id nor a fact value reaches a check's record or any
/// `tracing` event, of any target, on a decided check or a failed one.
#[tokio::test]
async fn case_10_the_session_id_and_fact_values_are_in_no_record_and_no_event() {
    const MARKER: &str = "tenant-fact-c41d";
    let collect = CollectAll::default();
    let _guard = install_all(&collect);
    let sink = Sink::acking();
    let on_fail = Decide::new(OnFail::Proceed);
    let alice = caller("alice").await;
    let session = alice.session.as_ref().unwrap().as_str().to_string();
    let facts = Facts::new().context("tenant", MARKER);
    let store: Arc<dyn PolicyStore> = Arc::new(MemoryPolicyStore::new(policies(
        r#"permit(principal, action, resource)
        when {
            principal.subject == "alice"
                && context has tenant
                && context.tenant == "tenant-fact-c41d"
        };"#,
    )));
    let decided = janiform_audited(Some(store), required(&sink, &on_fail));
    let c = decided
        .check(&alice, &read(), &folder("f1"), &facts)
        .await
        .unwrap();
    // The policy read the fact, so it reached the evaluation.
    assert_eq!(c.decision, Allow);
    let failed = janiform_audited(None, required(&sink, &on_fail));
    let _ = failed.check(&alice, &read(), &folder("f1"), &facts).await;

    let records = sink.records();
    assert_eq!(records.len(), 2);
    for rec in &records {
        let seen = format!("{rec:?}");
        assert!(seen.contains("alice"), "{seen}");
        assert!(!seen.contains(&session), "{seen}");
        assert!(!seen.contains(MARKER), "{seen}");
    }
    let events = collect.0.lock().unwrap().clone();
    let audit = events
        .iter()
        .filter(|e| e["target"] == "janiform::audit")
        .collect::<Vec<_>>();
    assert_eq!(audit.len(), 2, "{events:?}");
    for e in &audit {
        assert_eq!(e["point"], "check");
    }
    for e in &events {
        for (field, value) in e {
            assert!(!value.contains(&session), "{field} = {value}");
            assert!(!value.contains(MARKER), "{field} = {value}");
        }
    }
}

/// A decided check whose record the sink refuses logs the failed write at
/// `warn` on the `janiform::check` target, as a check that ends in an
/// error does, so the lost record is in the host's logs whether the check
/// returned a Deny or, for an Allow, `CheckError::AuditUnacknowledged`;
/// `withheld` says which.
#[tokio::test]
async fn a_failed_record_write_on_a_decided_check_is_logged() {
    let collect = CollectAll::default();
    let _guard = install_all(&collect);
    let sink = Sink::failing_at(&[AuditPoint::Check]);
    let on_fail = Decide::new(OnFail::Proceed);
    let store: Arc<dyn PolicyStore> = Arc::new(MemoryPolicyStore::new(policies(
        r#"permit(principal, action, resource) when { principal.subject == "alice" };"#,
    )));
    let jf = janiform_audited(Some(store), required(&sink, &on_fail));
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
                decision: Allow,
                ..
            }
        ),
        "{err:?}"
    );
    let c = jf
        .check(&caller("bob").await, &read(), &folder("f1"), &Facts::new())
        .await
        .unwrap();
    assert_eq!(c.decision, Deny);
    assert!(matches!(c.audit, Some(Err(_))), "{:?}", c.audit);
    let warned = collect.with_message("audit write failed");
    assert_eq!(warned.len(), 2, "{:?}", collect.0.lock().unwrap());
    for w in &warned {
        assert_eq!(w["point"], "Check");
        assert_eq!(w["target"], "janiform::check");
    }
    // In order: alice's Allow, withheld; bob's Deny, returned.
    assert_eq!(warned[0]["withheld"], "true");
    assert_eq!(warned[1]["withheld"], "false");
    assert!(on_fail.asked().is_empty());
}
