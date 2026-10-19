//! A `Policies` value exists only for a policy set that parses and strictly
//! validates against the host's schema (case 7).

mod common;

use common::policy::SCHEMA;
use janiform::{Policies, PolicyError};

#[test]
fn a_valid_set_parses() {
    let p = Policies::parse(
        r#"permit(principal, action == Action::"read", resource is Notes::Note) when { resource.owner == principal };"#,
        SCHEMA,
    );
    assert!(p.is_ok(), "{p:?}");
}

#[test]
fn an_empty_set_parses() {
    assert!(Policies::parse("", SCHEMA).is_ok());
}

#[test]
fn case_7_a_syntax_error_is_refused() {
    let err = Policies::parse("permit(principal, action, resource", SCHEMA).unwrap_err();
    assert!(matches!(err, PolicyError::Syntax(_)), "{err:?}");
}

#[test]
fn case_7_a_policy_that_fails_schema_validation_is_refused() {
    // `level` is a Long; comparing it with a string fails strict validation.
    let err = Policies::parse(
        r#"permit(principal, action == Action::"read", resource is Notes::Note) when { resource.level == "high" };"#,
        SCHEMA,
    )
    .unwrap_err();
    assert!(matches!(err, PolicyError::Invalid(_)), "{err:?}");
}

#[test]
fn a_validation_error_names_the_failing_policy() {
    let err = Policies::parse(
        r#"permit(principal, action, resource);
           permit(principal, action == Action::"read", resource is Notes::Note) when { resource.level == "high" };"#,
        SCHEMA,
    )
    .unwrap_err();
    let PolicyError::Invalid(msg) = err else {
        panic!("{err:?}");
    };
    assert!(msg.contains("policy `policy1`"), "{msg}");
    assert!(!msg.contains("policy0"), "{msg}");
}

#[test]
fn case_7_an_unknown_attribute_is_refused() {
    let err = Policies::parse(
        r#"permit(principal, action == Action::"read", resource is Notes::Note) when { resource.colour == "red" };"#,
        SCHEMA,
    )
    .unwrap_err();
    assert!(matches!(err, PolicyError::Invalid(_)), "{err:?}");
}

#[test]
fn case_7_an_unknown_action_is_refused() {
    let err = Policies::parse(
        r#"permit(principal, action == Action::"delete", resource);"#,
        SCHEMA,
    )
    .unwrap_err();
    assert!(matches!(err, PolicyError::Invalid(_)), "{err:?}");
}

#[test]
fn a_schema_that_does_not_parse_is_refused() {
    let err = Policies::parse("", "entity {").unwrap_err();
    assert!(matches!(err, PolicyError::Schema(_)), "{err:?}");
}

#[test]
fn a_host_schema_may_not_redeclare_the_principal_type() {
    let err = Policies::parse(
        "",
        "namespace Janiform { entity Principal = { issuer: String }; }",
    )
    .unwrap_err();
    assert!(matches!(err, PolicyError::Schema(_)), "{err:?}");
}

#[test]
fn a_host_schema_may_not_declare_anything_in_the_janiform_namespace() {
    for schema in [
        "namespace Janiform { entity Tenant; }",
        "namespace Janiform { type Name = String; }",
        "namespace Janiform { action peek; }",
        "namespace Janiform::Extra { entity Tenant; }",
        "namespace Janiform {}",
    ] {
        let err = Policies::parse("", schema).unwrap_err();
        assert!(matches!(err, PolicyError::Schema(_)), "{schema}: {err:?}");
    }
}

#[test]
fn a_host_namespace_that_only_starts_with_janiform_is_the_hosts() {
    let p = Policies::parse(
        "",
        "namespace JaniformApp { entity Tenant; }
         action read appliesTo { principal: [Janiform::Principal], resource: [JaniformApp::Tenant] };",
    );
    assert!(p.is_ok(), "{p:?}");
}

/// The message of the `PolicyError::Schema` that `schema` gets from a parse
/// of `permit(principal, action, resource);`.
fn schema_refusal(schema: &str) -> String {
    match Policies::parse("permit(principal, action, resource);", schema) {
        Err(PolicyError::Schema(msg)) => msg,
        other => panic!("{other:?}"),
    }
}

#[test]
fn an_action_only_a_host_principal_can_call_is_refused() {
    let msg = schema_refusal(
        "namespace Host { entity User; entity Doc; }
         action read appliesTo { principal: [Host::User], resource: [Host::Doc] };",
    );
    assert!(msg.contains(r#"Action::"read""#), "{msg}");
}

#[test]
fn a_host_only_action_beside_a_good_one_is_refused_by_name() {
    let msg = schema_refusal(
        "namespace Host { entity User; entity Doc; }
         action read appliesTo { principal: [Janiform::Principal], resource: [Host::Doc] };
         action audit appliesTo { principal: [Host::User], resource: [Host::Doc] };",
    );
    assert!(msg.contains(r#"Action::"audit""#), "{msg}");
    assert!(!msg.contains(r#"Action::"read""#), "{msg}");
}

#[test]
fn every_host_only_action_is_named() {
    let msg = schema_refusal(
        "namespace Host { entity User; entity Doc; }
         action read appliesTo { principal: [Janiform::Principal], resource: [Host::Doc] };
         action audit appliesTo { principal: [Host::User], resource: [Host::Doc] };
         action purge appliesTo { principal: [Host::User], resource: [Host::Doc] };",
    );
    assert!(msg.contains(r#"Action::"audit""#), "{msg}");
    assert!(msg.contains(r#"Action::"purge""#), "{msg}");
    assert!(!msg.contains(r#"Action::"read""#), "{msg}");
}

#[test]
fn an_action_for_janiform_and_host_principals_parses() {
    let p = Policies::parse(
        "permit(principal, action, resource);",
        "namespace Host { entity User; entity Doc; }
         action read appliesTo { principal: [Janiform::Principal, Host::User], resource: [Host::Doc] };",
    );
    assert!(p.is_ok(), "{p:?}");
}

#[test]
fn an_action_group_without_principals_parses() {
    let p = Policies::parse(
        r#"permit(principal, action in Action::"readish", resource);"#,
        "namespace Host { entity Doc; }
         action readish;
         action read in [readish] appliesTo { principal: [Janiform::Principal], resource: [Host::Doc] };",
    );
    assert!(p.is_ok(), "{p:?}");
}

#[test]
fn a_schema_with_no_action_for_the_janiform_principal_is_refused() {
    for schema in [
        "action readish;",
        "action readish; action read in [readish];",
        "namespace Host { entity Doc; }",
        "",
    ] {
        let msg = schema_refusal(schema);
        assert!(msg.contains("no action applies"), "{schema}: {msg}");
    }
}

#[test]
fn the_principal_type_carries_issuer_and_subject() {
    let p = Policies::parse(
        r#"permit(principal, action == Action::"read", resource is Notes::Note)
           when { principal.issuer == "https://idp.test" && principal.subject == "alice" };"#,
        SCHEMA,
    );
    assert!(p.is_ok(), "{p:?}");
}

/// An explicit empty principal list is not a group: Cedar refuses it as
/// it parses the schema, before the reachability check runs.
#[test]
fn an_explicit_empty_principal_list_is_refused() {
    let msg = schema_refusal(
        "entity Doc; action noop appliesTo { principal: [], resource: [Doc] }; \
         action read appliesTo { principal: [Janiform::Principal], resource: [Doc] };",
    );
    assert!(msg.contains("noop"), "{msg}");
}
