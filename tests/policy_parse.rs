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
    let p = Policies::parse("", "namespace JaniformApp { entity Tenant; }");
    assert!(p.is_ok(), "{p:?}");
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
