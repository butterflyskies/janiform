//! The `janiform::audit` events a check emits: one per check, with the
//! decision and ids only.
//!
//! Every test here installs a subscriber, so `tracing`'s per-callsite
//! interest is never cached as "off" by a test that runs without one.

mod common;

use common::policy::{caller, janiform_with, note, read, ISSUER};
use common::trace::{install, Collect};
use janiform::{Decision, Facts, Principal};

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
    let alice = caller("alice");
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
    let alice = caller("alice");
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
