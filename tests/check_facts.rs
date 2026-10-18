//! Facts decide: the host's resource attributes and request context reach
//! the policies, must fit the schema, and can name a principal but never
//! rewrite one.

mod common;

use std::sync::Arc;

use common::policy::{caller, caller_of, janiform, janiform_with, note, read};
use janiform::{
    Action, CheckError, Decision, EntityRef, FactValue, Facts, MemoryPolicyStore, Policies,
    Principal, Resource,
};

use Decision::{Allow, Deny};

const OWNER_READS: &str = r#"
permit(principal, action == Action::"read", resource is Notes::Note)
when { resource.owner == principal };
"#;

/// Note facts: `owner` and `level`, nothing else.
fn owned_by(owner: &Principal) -> Facts {
    Facts::new()
        .attr("owner", Facts::entity_of(owner))
        .attr("level", 1)
}

#[tokio::test]
async fn case_4_the_owner_fact_decides() {
    let (jf, _) = janiform_with(OWNER_READS);
    let alice = caller("alice");
    let bob = caller("bob");
    // Two worlds that differ only in the owner fact.
    let mine = jf
        .check(&alice, &read(), &note("n1"), &owned_by(&alice))
        .await
        .unwrap();
    let theirs = jf
        .check(&alice, &read(), &note("n1"), &owned_by(&bob))
        .await
        .unwrap();
    assert_eq!(mine.decision, Allow);
    assert_eq!(theirs.decision, Deny);
}

#[tokio::test]
async fn case_4_the_context_reaches_the_policies() {
    let (jf, _) = janiform_with(&format!(
        r#"{OWNER_READS}
        forbid(principal, action, resource) when {{ context has tenant && context.tenant == "frozen" }};"#
    ));
    let alice = caller("alice");
    let facts = owned_by(&alice);
    let open = jf
        .check(
            &alice,
            &read(),
            &note("n1"),
            &facts.clone().context("tenant", "t1"),
        )
        .await
        .unwrap();
    let frozen = jf
        .check(
            &alice,
            &read(),
            &note("n1"),
            &facts.context("tenant", "frozen"),
        )
        .await
        .unwrap();
    assert_eq!(open.decision, Allow);
    assert_eq!(frozen.decision, Deny);
}

#[tokio::test]
async fn case_9b_entity_of_names_the_request_principal() {
    let (jf, _) = janiform_with(OWNER_READS);
    let alice = caller("alice");
    let decide = |owner: EntityRef| {
        let jf = &jf;
        let alice = &alice;
        async move {
            let facts = Facts::new().attr("owner", owner).attr("level", 1);
            jf.check(alice, &read(), &note("n1"), &facts)
                .await
                .unwrap()
                .decision
        }
    };
    assert_eq!(decide(Facts::entity_of(&alice)).await, Allow);
    // A reference the host spelled itself does not match, nor does the
    // same subject at another issuer.
    assert_eq!(
        decide(EntityRef::new("Janiform::Principal", "alice")).await,
        Deny
    );
    assert_eq!(
        decide(Facts::entity_of(&caller_of("https://other.test", "alice"))).await,
        Deny
    );
}

/// The schema with an action whose resource is a principal, so a host
/// could name the caller's own entity as the resource.
const COLLISION_SCHEMA: &str = r#"
action inspect appliesTo {
    principal: [Janiform::Principal],
    resource: [Janiform::Principal],
};
"#;

#[tokio::test]
async fn case_9d_a_resource_with_the_callers_uid_cannot_rewrite_the_caller() {
    let src = r#"
        permit(principal, action, resource) when { principal.issuer == "https://idp.test" };
        forbid(principal, action, resource) when { principal.subject == "mallory" };
        forbid(principal, action, resource) when { resource.issuer == "https://evil.test" };
    "#;
    let store = Arc::new(MemoryPolicyStore::new(
        Policies::parse(src, COLLISION_SCHEMA).unwrap(),
    ));
    let jf = janiform(store);
    let alice = caller("alice");
    let own = Facts::entity_of(&alice);
    let forged = Facts::new()
        .attr("issuer", "https://evil.test")
        .attr("subject", "mallory");
    let c = jf
        .check(
            &alice,
            &Action::new("inspect"),
            &Resource::new(own.type_name(), own.id()),
            &forged,
        )
        .await
        .unwrap();
    assert_eq!(c.decision, Allow);

    // Control: the same forged attributes on another principal's entity do
    // reach the policies, and the forbid on them fires.
    let bob = Facts::entity_of(&caller("bob"));
    let c = jf
        .check(
            &alice,
            &Action::new("inspect"),
            &Resource::new(bob.type_name(), bob.id()),
            &forged,
        )
        .await
        .unwrap();
    assert_eq!(c.decision, Deny);
}

async fn invalid(facts: Facts) -> CheckError {
    // A set that allows everything: any answer but an error would be Allow.
    let (jf, _) = janiform_with("permit(principal, action, resource);");
    jf.check(&caller("alice"), &read(), &note("n1"), &facts)
        .await
        .expect_err("facts that do not fit the schema are not a decision")
}

#[tokio::test]
async fn case_9e_a_missing_required_attribute_is_an_invalid_request() {
    let facts = Facts::new().attr("owner", Facts::entity_of(&caller("alice")));
    let err = invalid(facts).await;
    assert!(matches!(err, CheckError::InvalidRequest(_)), "{err:?}");
}

#[tokio::test]
async fn case_9e_a_string_where_the_schema_says_long_is_an_invalid_request() {
    let facts = owned_by(&caller("alice")).attr("level", "1");
    let err = invalid(facts).await;
    assert!(matches!(err, CheckError::InvalidRequest(_)), "{err:?}");
}

#[tokio::test]
async fn case_8_facts_that_do_not_fit_the_schema_are_an_invalid_request() {
    let alice = caller("alice");
    for facts in [
        // An attribute the schema does not declare.
        owned_by(&alice).attr("colour", "red"),
        // An entity of the wrong type where a principal is expected.
        Facts::new()
            .attr("owner", EntityRef::new("Notes::Note", "n2"))
            .attr("level", 1),
        // A context field of the wrong type, and one not declared.
        owned_by(&alice).context("tenant", 7),
        owned_by(&alice).context("mood", "good"),
        // A set where a long is expected.
        owned_by(&alice).attr("level", FactValue::Set(vec![1.into()])),
    ] {
        let err = invalid(facts.clone()).await;
        assert!(
            matches!(err, CheckError::InvalidRequest(_)),
            "{facts:?}: {err:?}"
        );
    }
}

#[tokio::test]
async fn case_8_control_facts_that_fit_are_decided() {
    let (jf, _) = janiform_with("permit(principal, action, resource);");
    let c = jf
        .check(
            &caller("alice"),
            &read(),
            &note("n1"),
            &owned_by(&caller("alice")).context("tenant", "t1"),
        )
        .await
        .unwrap();
    assert_eq!(c.decision, Allow);
}
