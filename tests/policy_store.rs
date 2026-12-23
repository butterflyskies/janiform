//! The policy store: every check reads the policies in force at that
//! moment, as one snapshot of policies and schema; only validated policy
//! sets get in, and registered probes keep erroring or decision-changing
//! sets out.

mod common;

use std::sync::Arc;

use common::audit::Gate;
use common::policy::{
    caller, decide, folder, janiform, janiform_with, person, policies, read, SCHEMA,
};
use janiform::{
    Action, BoxFut, CheckError, Decision, Facts, MemoryPolicyStore, Policies, PolicyStore,
    PolicyStoreError, Probe, ReplaceError, Resource,
};

use Decision::{Allow, Deny};

const PERMIT_ALICE: &str = r#"
permit(principal, action == Action::"read", resource)
when { principal.subject == "alice" };
"#;

const ERRORING_FORBID: &str = r#"
forbid(principal, action, resource) when { 9223372036854775807 + 1 > 0 };
"#;

#[tokio::test]
async fn case_5_a_replaced_policy_takes_effect_at_the_next_check() {
    let (jf, store) = janiform_with(PERMIT_ALICE);
    // One caller, one session, throughout: no new login.
    let alice = caller("alice").await;
    assert_eq!(decide(&jf, &alice, "n1").await, Allow);
    store.replace(policies("")).unwrap();
    assert_eq!(decide(&jf, &alice, "n1").await, Deny);
    store.replace(policies(PERMIT_ALICE)).unwrap();
    assert_eq!(decide(&jf, &alice, "n1").await, Allow);
}

/// A host store over a memory store whose `current()` takes its snapshot
/// and then waits for the test before handing it over.
struct HeldStore {
    inner: Arc<MemoryPolicyStore>,
    gate: Arc<Gate>,
    hold: std::sync::atomic::AtomicBool,
}

impl PolicyStore for HeldStore {
    fn current(&self) -> BoxFut<'_, Result<Arc<Policies>, PolicyStoreError>> {
        Box::pin(async move {
            let snapshot = self.inner.current().await;
            if self.hold.swap(false, std::sync::atomic::Ordering::SeqCst) {
                self.gate.enter_and_wait().await;
            }
            snapshot
        })
    }

    fn replace(&self, policies: Policies) -> BoxFut<'_, Result<(), PolicyStoreError>> {
        PolicyStore::replace(&*self.inner, policies)
    }
}

/// The new schema moves `read` onto another resource type, so the old
/// policy under the new schema, and the old request under the new schema,
/// both fail; only the old policy with the old schema allows.
const NEW_SCHEMA: &str = r#"
namespace Notes {
    entity Doc;
}
action read appliesTo {
    principal: [Janiform::Principal],
    resource: [Notes::Doc],
};
"#;

#[tokio::test]
async fn case_5b_a_check_in_flight_decides_on_the_snapshot_it_read() {
    let memory = Arc::new(MemoryPolicyStore::new(policies(PERMIT_ALICE)));
    let gate = Arc::new(Gate::default());
    let held = Arc::new(HeldStore {
        inner: memory.clone(),
        gate: gate.clone(),
        hold: true.into(),
    });
    let jf = janiform(held);
    let alice = caller("alice").await;

    let (action, resource, facts) = (read(), folder("n1"), Facts::new());
    let in_flight = jf.check(&alice, &action, &resource, &facts);
    let swap = async {
        gate.entered().await;
        memory
            .replace(Policies::parse("permit(principal, action, resource);", NEW_SCHEMA).unwrap())
            .unwrap();
        gate.release();
    };
    let (checked, ()) = tokio::join!(in_flight, swap);
    assert_eq!(checked.unwrap().decision, Allow);

    // The next check reads the new snapshot: the old request no longer fits
    // its schema, and a request that does is decided by the new policy.
    let err = jf
        .check(&alice, &read(), &folder("n1"), &Facts::new())
        .await
        .unwrap_err();
    assert!(matches!(err, CheckError::InvalidRequest(_)), "{err:?}");
    let doc = jf
        .check(
            &caller("bob").await,
            &read(),
            &Resource::new("Notes::Doc", "d1"),
            &Facts::new(),
        )
        .await
        .unwrap();
    assert_eq!(doc.decision, Allow);
}

#[tokio::test]
async fn case_5c_an_invalid_set_cannot_be_built_so_the_store_keeps_its_policies() {
    let (jf, store) = janiform_with(PERMIT_ALICE);
    // Neither a syntax error nor a schema violation yields a `Policies` to
    // hand to `replace`.
    for bad in [
        "permit(principal, action, resource",
        r#"permit(principal, action, resource) when { resource.level == "x" };"#,
    ] {
        match Policies::parse(bad, SCHEMA) {
            Ok(p) => store.replace(p).unwrap(),
            Err(_) => continue,
        }
        panic!("{bad} parsed");
    }
    assert_eq!(decide(&jf, &caller("alice").await, "n1").await, Allow);
    // Without probes, a validated set always goes in.
    assert_eq!(store.replace(policies("")), Ok(()));
}

fn probe(name: &str, who: &str) -> Probe {
    Probe::new(name, person(who), read(), folder("n1"), Facts::new())
}

#[tokio::test]
async fn case_5d_a_candidate_that_errors_on_a_probe_is_refused() {
    let store = MemoryPolicyStore::new(policies(PERMIT_ALICE))
        .with_probes(vec![probe("alice reads", "alice")])
        .unwrap();
    let store = Arc::new(store);
    let before = store.current().await.unwrap();
    let err = store
        .replace(policies(&format!("{PERMIT_ALICE}{ERRORING_FORBID}")))
        .unwrap_err();
    assert!(matches!(err, ReplaceError::ProbeErrored { .. }), "{err:?}");
    assert!(Arc::ptr_eq(&before, &store.current().await.unwrap()));
    let jf = janiform(store);
    assert_eq!(decide(&jf, &caller("alice").await, "n1").await, Allow);
}

#[tokio::test]
async fn case_5d_a_candidate_whose_schema_no_longer_fits_a_probe_is_refused() {
    let store = MemoryPolicyStore::new(policies(PERMIT_ALICE))
        .with_probes(vec![probe("alice reads", "alice")])
        .unwrap();
    let before = store.current().await.unwrap();
    let candidate = Policies::parse("permit(principal, action, resource);", NEW_SCHEMA).unwrap();
    let err = store.replace(candidate).unwrap_err();
    assert!(matches!(err, ReplaceError::ProbeErrored { .. }), "{err:?}");
    assert!(Arc::ptr_eq(&before, &store.current().await.unwrap()));
}

#[tokio::test]
async fn case_5e_a_candidate_that_flips_a_must_hold_allow_is_refused() {
    let store = MemoryPolicyStore::new(policies(PERMIT_ALICE))
        .with_probes(vec![probe("alice reads", "alice").must_hold(Allow)])
        .unwrap();
    let before = store.current().await.unwrap();
    let err = store.replace(policies("")).unwrap_err();
    assert_eq!(
        err,
        ReplaceError::ProbeChanged {
            probe: "alice reads".into(),
            expected: Allow,
            got: Deny,
        }
    );
    assert!(Arc::ptr_eq(&before, &store.current().await.unwrap()));
}

#[tokio::test]
async fn case_5e_a_candidate_that_flips_a_must_hold_deny_is_refused() {
    let store = MemoryPolicyStore::new(policies(PERMIT_ALICE))
        .with_probes(vec![probe("bob reads", "bob").must_hold(Deny)])
        .unwrap();
    let before = store.current().await.unwrap();
    let err = store
        .replace(policies("permit(principal, action, resource);"))
        .unwrap_err();
    assert!(matches!(err, ReplaceError::ProbeChanged { .. }), "{err:?}");
    assert!(Arc::ptr_eq(&before, &store.current().await.unwrap()));
}

#[tokio::test]
async fn case_5e_control_a_candidate_that_keeps_every_probe_goes_in() {
    let store = MemoryPolicyStore::new(policies(PERMIT_ALICE))
        .with_probes(vec![
            probe("alice reads", "alice").must_hold(Allow),
            probe("bob reads", "bob").must_hold(Deny),
        ])
        .unwrap();
    let candidate = policies(&format!(
        r#"{PERMIT_ALICE} forbid(principal, action, resource == Notes::Folder::"n9");"#
    ));
    assert_eq!(store.replace(candidate), Ok(()));
}

#[tokio::test]
async fn case_5f_an_erroring_candidate_cannot_pass_a_probe_that_expects_deny() {
    // Under deny-on-error the candidate's decision for bob is Deny, which
    // is what the probe expects; the gate still refuses, because it reads
    // the evaluation error before the decision is normalized.
    let store = MemoryPolicyStore::new(policies(PERMIT_ALICE))
        .with_probes(vec![probe("bob reads", "bob").must_hold(Deny)])
        .unwrap();
    let before = store.current().await.unwrap();
    let err = store
        .replace(policies(&format!("{PERMIT_ALICE}{ERRORING_FORBID}")))
        .unwrap_err();
    assert!(matches!(err, ReplaceError::ProbeErrored { .. }), "{err:?}");
    assert!(Arc::ptr_eq(&before, &store.current().await.unwrap()));
    // The erroring set does decide bob's probe as Deny once it is live.
    let live = Arc::new(MemoryPolicyStore::new(policies(&format!(
        "{PERMIT_ALICE}{ERRORING_FORBID}"
    ))));
    assert_eq!(
        decide(&janiform(live), &caller("bob").await, "n1").await,
        Deny
    );
}

#[test]
fn probes_are_checked_against_the_initial_policies_too() {
    let err = MemoryPolicyStore::new(policies(""))
        .with_probes(vec![probe("alice reads", "alice").must_hold(Allow)])
        .unwrap_err();
    assert!(matches!(err, ReplaceError::ProbeChanged { .. }), "{err:?}");
}

/// A host's own store, which the host's own code loads, and which
/// refuses a replacement. It can only hand out `Policies`, which only
/// `Policies::parse` builds.
struct HostStore(Arc<Policies>);

/// The host store's refusal of a replacement.
#[derive(Debug, thiserror::Error)]
#[error("the host's policies are loaded by the host")]
struct ReadOnly;

impl PolicyStore for HostStore {
    fn current(&self) -> BoxFut<'_, Result<Arc<Policies>, PolicyStoreError>> {
        let p = self.0.clone();
        Box::pin(async move { Ok(p) })
    }

    fn replace(&self, _policies: Policies) -> BoxFut<'_, Result<(), PolicyStoreError>> {
        Box::pin(async { Err(PolicyStoreError::Backend(Box::new(ReadOnly))) })
    }
}

#[tokio::test]
async fn case_5g_a_host_store_serves_validated_policies() {
    let jf = janiform(Arc::new(HostStore(Arc::new(policies(PERMIT_ALICE)))));
    assert_eq!(decide(&jf, &caller("alice").await, "n1").await, Allow);
    assert_eq!(decide(&jf, &caller("bob").await, "n1").await, Deny);
    let edit = jf
        .check(
            &caller("alice").await,
            &Action::new("edit"),
            &folder("n1"),
            &Facts::new(),
        )
        .await
        .unwrap();
    assert_eq!(edit.decision, Deny);
}

/// A policy set keeps the two sources it was parsed from, byte for byte,
/// whitespace, comments and non-ASCII text included: they are what a
/// durable store keeps and parses again (ADR-0021 D90).
#[test]
fn a_policy_set_keeps_its_sources_byte_for_byte() {
    let src = "// ノート\npermit(principal, action == Action::\"read\", resource)\n  when { principal.subject == \"ålice ☃\" };\n";
    let p = Policies::parse(src, SCHEMA).unwrap();
    assert_eq!(p.policy_source(), src);
    assert_eq!(p.schema_source(), SCHEMA);
}

/// Through the trait, the memory store's `replace` puts a set in force for
/// the next `current`, and a probe's refusal is `Refused`, carrying the
/// memory store's own `ReplaceError`, with the policies in force unchanged.
#[tokio::test]
async fn the_trait_s_replace_is_the_memory_store_s_and_refuses_as_it_does() {
    let store: Arc<dyn PolicyStore> = Arc::new(
        MemoryPolicyStore::new(policies(PERMIT_ALICE))
            .with_probes(vec![probe("alice reads", "alice").must_hold(Allow)])
            .unwrap(),
    );
    let kept = format!("{PERMIT_ALICE}// kept\n");
    store.replace(policies(&kept)).await.unwrap();
    let before = store.current().await.unwrap();
    assert_eq!(before.policy_source(), kept);
    let err = store.replace(policies("")).await.unwrap_err();
    assert!(
        matches!(
            &err,
            PolicyStoreError::Refused(ReplaceError::ProbeChanged { probe, .. }) if probe == "alice reads"
        ),
        "{err:?}"
    );
    assert!(Arc::ptr_eq(&before, &store.current().await.unwrap()));
}

/// A check against the SQLite policy store makes no decision while the
/// store holds nothing, decides once a set is in force, and makes none
/// again once the store cannot be read: an unreadable store fails the
/// check, never falling back to the set it read last (ADR-0022 D96).
#[cfg(feature = "sqlite")]
#[tokio::test]
async fn a_check_on_an_empty_or_closed_sqlite_policy_store_makes_no_decision() {
    let dir = std::env::temp_dir().join(format!(
        "janiform-policy-store-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir(&dir).unwrap();
    let file = janiform::SqliteConfig::new(dir.join("policies.db"))
        .open()
        .await
        .unwrap();
    let store = Arc::new(file.policy_store());
    let jf = janiform(store.clone());
    let alice = caller("alice").await;
    let err = jf
        .check(&alice, &read(), &folder("n1"), &Facts::new())
        .await
        .unwrap_err();
    assert!(
        matches!(err, CheckError::PolicyStore(PolicyStoreError::Empty)),
        "{err:?}"
    );
    PolicyStore::replace(&*store, policies(PERMIT_ALICE))
        .await
        .unwrap();
    assert_eq!(decide(&jf, &alice, "n1").await, Allow);
    file.close().await.unwrap();
    let err = jf
        .check(&alice, &read(), &folder("n1"), &Facts::new())
        .await
        .unwrap_err();
    assert!(
        matches!(err, CheckError::PolicyStore(PolicyStoreError::Backend(_))),
        "{err:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
