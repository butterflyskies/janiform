//! Facts decide: the host's resource attributes and request context reach
//! the policies, must fit the schema, and can name a principal but never
//! rewrite one.

mod common;

use std::sync::Arc;

use common::policy::{caller, janiform, janiform_with, note, person, person_of, read};
use janiform::{
    Action, CheckError, Decision, EntityRef, FactValue, Facts, MemoryPolicyStore, Policies,
    Principal, Resource, VerifiedPrincipal,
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
    let alice = caller("alice").await;
    let bob = person("bob");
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
    let alice = caller("alice").await;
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
    let alice = caller("alice").await;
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
        decide(Facts::entity_of(&person_of("https://other.test", "alice"))).await,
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

/// The decision for `who` inspecting the principal entity `target` with
/// `facts`, under `src` and [`COLLISION_SCHEMA`].
async fn inspect(
    src: &str,
    who: &VerifiedPrincipal,
    target: &EntityRef,
    facts: &Facts,
) -> Result<Decision, CheckError> {
    let store = Arc::new(MemoryPolicyStore::new(
        Policies::parse(src, COLLISION_SCHEMA).unwrap(),
    ));
    janiform(store)
        .check(
            who,
            &Action::new("inspect"),
            &Resource::new(target.type_name(), target.id()),
            facts,
        )
        .await
        .map(|c| c.decision)
}

/// Allows a caller to inspect a principal entity that carries the caller's
/// own issuer and subject.
const SAME_AS_CALLER: &str = r#"
permit(principal, action, resource)
when { resource.issuer == principal.issuer && resource.subject == principal.subject };
"#;

#[tokio::test]
async fn case_9d_another_principals_entity_carries_its_own_issuer_and_subject() {
    let alice = caller("alice").await;
    let bob = person_of("https://other.test", "bob");
    let theirs = Facts::entity_of(&bob);
    // Janiform builds bob's attributes from his uid: they are not alice's.
    let got = inspect(SAME_AS_CALLER, &alice, &theirs, &Facts::new()).await;
    assert!(matches!(got, Ok(Deny)), "{got:?}");
    let is_bob = r#"permit(principal, action, resource)
        when { resource.issuer == "https://other.test" && resource.subject == "bob" };"#;
    let got = inspect(is_bob, &alice, &theirs, &Facts::new()).await;
    assert!(matches!(got, Ok(Allow)), "{got:?}");
}

#[tokio::test]
async fn case_9d_facts_cannot_describe_another_principals_entity() {
    let alice = caller("alice").await;
    let bob = Facts::entity_of(&person_of("https://other.test", "bob"));
    // Alice's issuer and subject offered as bob's attributes.
    let forged = Facts::new()
        .attr("issuer", alice.issuer.as_str())
        .attr("subject", "alice");
    let got = inspect(SAME_AS_CALLER, &alice, &bob, &forged).await;
    assert!(matches!(got, Err(CheckError::InvalidRequest(_))), "{got:?}");
}

#[tokio::test]
async fn case_9d_facts_cannot_describe_the_callers_own_entity() {
    let src = r#"
        permit(principal, action, resource);
        forbid(principal, action, resource) when { resource.issuer == "https://evil.test" };
    "#;
    let alice = caller("alice").await;
    let own = Facts::entity_of(&alice);
    let forged = Facts::new()
        .attr("issuer", "https://evil.test")
        .attr("subject", "mallory");
    let got = inspect(src, &alice, &own, &forged).await;
    assert!(matches!(got, Err(CheckError::InvalidRequest(_))), "{got:?}");
    // Facts naming only one attribute, or the true values, are refused too:
    // the attributes are janiform's to set.
    for facts in [
        Facts::new().attr("issuer", "https://evil.test"),
        Facts::new()
            .attr("issuer", alice.issuer.as_str())
            .attr("subject", alice.subject.as_str()),
    ] {
        let got = inspect(src, &alice, &own, &facts).await;
        assert!(
            matches!(got, Err(CheckError::InvalidRequest(_))),
            "{facts:?}: {got:?}"
        );
    }
}

#[tokio::test]
async fn case_9d_the_callers_own_entity_as_resource_is_the_caller() {
    let alice = caller("alice").await;
    let own = Facts::entity_of(&alice);
    let got = inspect(SAME_AS_CALLER, &alice, &own, &Facts::new()).await;
    assert!(matches!(got, Ok(Allow)), "{got:?}");
}

#[tokio::test]
async fn case_9d_a_principal_resource_whose_id_is_not_a_principal_uid_is_an_invalid_request() {
    let alice = caller("alice").await;
    let any = "permit(principal, action, resource);";
    for id in [
        "alice",
        "",
        "x:alice",
        "99:short",
        "05:https://idp.testalice",
    ] {
        let target = EntityRef::new("Janiform::Principal", id);
        let got = inspect(any, &alice, &target, &Facts::new()).await;
        assert!(
            matches!(got, Err(CheckError::InvalidRequest(_))),
            "{id:?}: {got:?}"
        );
    }
}

async fn invalid(facts: Facts) -> CheckError {
    // A set that allows everything: any answer but an error would be Allow.
    let (jf, _) = janiform_with("permit(principal, action, resource);");
    jf.check(&caller("alice").await, &read(), &note("n1"), &facts)
        .await
        .expect_err("facts that do not fit the schema are not a decision")
}

#[tokio::test]
async fn case_9e_a_missing_required_attribute_is_an_invalid_request() {
    let facts = Facts::new().attr("owner", Facts::entity_of(&person("alice")));
    let err = invalid(facts).await;
    assert!(matches!(err, CheckError::InvalidRequest(_)), "{err:?}");
}

#[tokio::test]
async fn case_9e_a_string_where_the_schema_says_long_is_an_invalid_request() {
    let facts = owned_by(&person("alice")).attr("level", "1");
    let err = invalid(facts).await;
    assert!(matches!(err, CheckError::InvalidRequest(_)), "{err:?}");
}

#[tokio::test]
async fn an_invalid_request_says_which_attribute_and_why() {
    let missing = invalid(Facts::new().attr("owner", Facts::entity_of(&person("alice")))).await;
    let mistyped = invalid(owned_by(&person("alice")).attr("level", "1")).await;
    let undeclared = invalid(owned_by(&person("alice")).attr("colour", "red")).await;
    for (err, attr, why) in [
        (missing, "`level`", "does not"),
        (mistyped, "`level`", "type mismatch"),
        (undeclared, "`colour`", "should not exist"),
    ] {
        let msg = err.to_string();
        assert!(msg.contains(attr) && msg.contains(why), "{msg}");
    }
}

#[tokio::test]
async fn case_8_facts_that_do_not_fit_the_schema_are_an_invalid_request() {
    let alice = caller("alice").await;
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
            &caller("alice").await,
            &read(),
            &note("n1"),
            &owned_by(&person("alice")).context("tenant", "t1"),
        )
        .await
        .unwrap();
    assert_eq!(c.decision, Allow);
}
