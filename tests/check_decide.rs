//! What `check` decides: Cedar's answer, deny by default, with a forbid
//! beating a permit and an erroring policy never letting a request through;
//! and the failures that are not decisions at all.

mod common;

use std::sync::Arc;

use common::policy::{
    caller, decide, folder, janiform, janiform_audited, janiform_with, read, BrokenStore,
};
use janiform::{Action, AuditMode, CheckError, Decision, Facts, Resource};

use Decision::{Allow, Deny};

const PERMIT_ALICE: &str = r#"
permit(principal, action == Action::"read", resource == Notes::Folder::"n1")
when { principal.issuer == "https://idp.test" && principal.subject == "alice" };
"#;

#[tokio::test]
async fn case_1_a_matching_permit_allows() {
    let (jf, _) = janiform_with(PERMIT_ALICE);
    assert_eq!(decide(&jf, &caller("alice").await, "n1").await, Allow);
}

#[tokio::test]
async fn case_1_a_permit_naming_the_principal_uid_allows() {
    // The uid spelled out by hand: the issuer's byte length, ':', the
    // issuer, the subject.
    let (jf, _) = janiform_with(
        r#"permit(principal == Janiform::Principal::"16:https://idp.testalice", action, resource);"#,
    );
    assert_eq!(decide(&jf, &caller("alice").await, "n1").await, Allow);
    assert_eq!(decide(&jf, &caller("bob").await, "n1").await, Deny);
}

#[tokio::test]
async fn case_2_no_matching_permit_denies() {
    let (jf, _) = janiform_with(PERMIT_ALICE);
    // Another caller, another resource, another action: each misses the
    // permit in exactly one place.
    assert_eq!(decide(&jf, &caller("bob").await, "n1").await, Deny);
    assert_eq!(decide(&jf, &caller("alice").await, "n2").await, Deny);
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

#[tokio::test]
async fn case_2_an_empty_policy_set_denies_every_request() {
    let (jf, _) = janiform_with("");
    for who in ["alice", "bob", ""] {
        for action in ["read", "edit"] {
            for id in ["n1", "n2", ""] {
                let c = jf
                    .check(
                        &caller(who).await,
                        &Action::new(action),
                        &folder(id),
                        &Facts::new(),
                    )
                    .await
                    .unwrap();
                assert_eq!(c.decision, Deny, "{who} {action} {id}");
            }
        }
    }
}

#[tokio::test]
async fn case_3_a_matching_forbid_beats_a_matching_permit() {
    let (jf, _) = janiform_with(&format!(
        r#"{PERMIT_ALICE}
        forbid(principal, action, resource == Notes::Folder::"n1");"#
    ));
    assert_eq!(decide(&jf, &caller("alice").await, "n1").await, Deny);
}

#[tokio::test]
async fn case_3_control_the_permit_alone_allows() {
    let (jf, _) = janiform_with(&format!(
        r#"{PERMIT_ALICE}
        forbid(principal, action, resource == Notes::Folder::"n2");"#
    ));
    assert_eq!(decide(&jf, &caller("alice").await, "n1").await, Allow);
}

/// A forbid whose condition overflows a Long, so its evaluation always
/// raises an error. Validation cannot see this.
const ERRORING_FORBID: &str = r#"
forbid(principal, action, resource) when { 9223372036854775807 + 1 > 0 };
"#;

#[tokio::test]
async fn case_6_an_erroring_forbid_with_a_matching_permit_denies() {
    let (jf, _) = janiform_with(&format!("{PERMIT_ALICE}{ERRORING_FORBID}"));
    assert_eq!(decide(&jf, &caller("alice").await, "n1").await, Deny);
}

#[tokio::test]
async fn case_6_an_erroring_permit_does_not_allow() {
    let (jf, _) = janiform_with(
        r#"permit(principal, action, resource) when { 9223372036854775807 + 1 > 0 };"#,
    );
    assert_eq!(decide(&jf, &caller("alice").await, "n1").await, Deny);
}

#[tokio::test]
async fn case_8_a_failing_policy_store_is_an_error_not_a_decision() {
    let jf = janiform(Arc::new(BrokenStore));
    let err = jf
        .check(
            &caller("alice").await,
            &read(),
            &folder("n1"),
            &Facts::new(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, CheckError::PolicyStore(_)), "{err:?}");
    assert!(
        err.to_string().contains("policy store backend error"),
        "{err}"
    );
}

#[tokio::test]
async fn case_8_an_unknown_action_is_an_invalid_request() {
    let (jf, _) = janiform_with("permit(principal, action, resource);");
    let err = jf
        .check(
            &caller("alice").await,
            &Action::new("delete"),
            &folder("n1"),
            &Facts::new(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, CheckError::InvalidRequest(_)), "{err:?}");
}

#[tokio::test]
async fn case_8_a_resource_type_outside_the_schema_is_an_invalid_request() {
    let (jf, _) = janiform_with("permit(principal, action, resource);");
    for ty in ["Notes::Drawer", "not a type"] {
        let err = jf
            .check(
                &caller("alice").await,
                &read(),
                &Resource::new(ty, "n1"),
                &Facts::new(),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, CheckError::InvalidRequest(_)),
            "{ty}: {err:?}"
        );
    }
}

#[tokio::test]
async fn case_9c_without_a_policy_store_check_is_not_configured() {
    let jf = janiform_audited(None, AuditMode::DiagnosticOnly);
    let err = jf
        .check(
            &caller("alice").await,
            &read(),
            &folder("n1"),
            &Facts::new(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, CheckError::NotConfigured), "{err:?}");
}
