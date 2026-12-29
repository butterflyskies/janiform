//! The scopes a handler reads from its caller, `VerifiedPrincipal::scopes`,
//! for a session and for another issuer's token (ADR-0015, amended).
//! Janiform's own tokens are in `src/issuer/verified_scopes.rs`.

mod common;

use std::collections::BTreeSet;

use common::bearer::{rs_resource, Rs, SCOPE};
use common::policy::caller;
use http::StatusCode;
use janiform::{FactValue, Principal};
use serde_json::{json, Value};

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| n.to_string()).collect()
}

/// The status, and the scopes of the caller `/observe` saw, if it saw one.
async fn scopes_of(rs: &Rs, scope: Option<Value>) -> Option<Option<BTreeSet<String>>> {
    let token = rs.with(|_, c| match scope {
        Some(scope) => c["scope"] = scope,
        None => {
            c.as_object_mut().unwrap().remove("scope");
        }
    });
    let auth = format!("Bearer {token}");
    let status = rs.send("/observe", &[("authorization", &auth)]).await;
    assert_eq!(status, StatusCode::OK, "/observe answers every request");
    rs.observed_scopes.lock().unwrap().pop().unwrap()
}

/// No token authenticated a session's caller, which is not the same as a
/// token that grants nothing.
#[tokio::test]
async fn a_sessions_caller_has_no_scopes() {
    assert_eq!(caller("alice").await.scopes(), None);
}

/// Another issuer's scopes are the names it lists, whole and in its own
/// case. A claim of another shape, or none, grants nothing.
#[tokio::test]
async fn another_issuers_token_gives_the_names_it_lists() {
    let rs = rs_resource(None).await;
    for (claim, want) in [
        // Undeclared on one of janiform's own tokens, where it grants
        // nothing (`src/issuer/verified_scopes.rs`).
        (Some(json!("files:read")), &["files:read"] as &[&str]),
        (Some(json!("a b")), &["a", "b"]),
        (Some(json!("  b  a b ")), &["a", "b"]),
        (Some(json!("Admin admin")), &["Admin", "admin"]),
        (Some(json!("")), &[]),
        (Some(json!(["a"])), &[]),
        (Some(json!(null)), &[]),
        (None, &[]),
    ] {
        assert_eq!(
            scopes_of(&rs, claim.clone()).await,
            Some(Some(set(want))),
            "{claim:?}"
        );
    }
}

/// Where a scope is required, the caller carries every scope the token
/// lists, not only that one; a token without it gives no caller.
#[tokio::test]
async fn a_required_scope_does_not_narrow_what_the_caller_carries() {
    let rs = rs_resource(Some(SCOPE)).await;
    let listed = format!("other {SCOPE}");
    assert_eq!(
        scopes_of(&rs, Some(json!(listed))).await,
        Some(Some(set(&["other", SCOPE])))
    );
    assert_eq!(scopes_of(&rs, Some(json!("other"))).await, None);
}

/// The scopes become a Cedar set of strings, and the plain principal a
/// caller turns into has none to carry.
#[tokio::test]
async fn scopes_become_a_set_fact_and_stay_off_the_principal() {
    assert_eq!(
        FactValue::from(&set(&["b", "a"])),
        FactValue::Set(vec!["a".into(), "b".into()])
    );
    let Principal {
        subject: _,
        issuer: _,
        session: _,
    } = caller("alice").await.into_principal();
}
