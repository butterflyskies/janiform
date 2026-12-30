//! The scopes a verified caller carries for one of janiform's own tokens
//! (ADR-0015, amended): what the token grants under the declaration in
//! force, tied to the request and not to the person.
//!
//! The model is a table written out from `harness::scopes`: for each
//! declared scope, itself and what it implies. A token's scopes are the
//! union of the rows of the declared names its `scope` claim lists, and a
//! resource that requires `notes:read` accepts it exactly when that is in
//! the union. So the check and the caller are held to one answer. The same
//! property over random declarations is in `src/scopes/model.rs`.
//!
//! Mutants (ADR-0003), applied at `870b234f` to the set the caller of an
//! own token is given, after the required scope is checked, and seen to
//! fail:
//! - the listed names as they are, implied ones left out (all three tests
//!   here);
//! - only the resource's required scope (all three);
//! - the listed names added to the closure, so an undeclared one is carried
//!   (the model alone; its counterexample is now a test of its own).

use std::collections::BTreeSet;
use std::sync::Arc;

use proptest::prelude::*;
use proptest::test_runner::TestRunner;
use serde_json::{json, Value};

use super::harness::{
    current_key, host, parts, sign, t0, user, Host, Settings, REQUIRED, RESOURCES,
};
use crate::bearer::Refusal;
use crate::clock::ManualClock;
use crate::keys::MemorySigningKeyStore;
use crate::principal::VerifiedPrincipal;

/// Each declared scope with everything it grants, by hand.
const GRANTS: [(&str, &[&str]); 4] = [
    ("notes:read", &["notes:read"]),
    ("notes:write", &["notes:write", "notes:read"]),
    ("admin", &["admin", "notes:write", "notes:read"]),
    ("calendar:read", &["calendar:read"]),
];

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| n.to_string()).collect()
}

async fn verify(h: &Host, i: usize, token: &str) -> Result<VerifiedPrincipal, Refusal> {
    h.servers[i].validator.verify(token, &h.clock).await
}

/// A broad scope brings in the ones it implies, whether the token names
/// none of those or some of them.
#[tokio::test]
async fn a_caller_carries_the_scopes_its_token_implies() {
    let h = host(
        Arc::new(MemorySigningKeyStore::default()),
        Arc::new(ManualClock::new(t0())),
        Settings::default(),
    )
    .await;
    for (granted, want) in [
        (
            &["admin"] as &[&str],
            &["admin", "notes:read", "notes:write"] as &[&str],
        ),
        (&["notes:write"], &["notes:read", "notes:write"]),
        (
            &["calendar:read", "notes:write"],
            &["calendar:read", "notes:read", "notes:write"],
        ),
        (&["notes:read"], &["notes:read"]),
    ] {
        let token = h
            .issue(&user("alice", "desktop", RESOURCES[0], granted))
            .await;
        let (_, claims) = parts(&token);
        assert_eq!(
            claims["scope"],
            json!(granted.join(" ")),
            "the token names only what was granted"
        );
        let caller = verify(&h, 0, &token).await.unwrap();
        assert_eq!(caller.scopes(), Some(&set(want)), "{granted:?}");
    }
}

/// The model's counterexample to carrying the listed names, fixed: a name
/// the declaration does not hold grants nothing on janiform's own token. On
/// another issuer's it is carried
/// (`another_issuers_token_gives_the_names_it_lists`, `tests/verified_scopes.rs`).
#[tokio::test]
async fn an_undeclared_name_on_an_own_token_grants_nothing() {
    let store = Arc::new(MemorySigningKeyStore::default());
    let h = host(
        store.clone(),
        Arc::new(ManualClock::new(t0())),
        Settings::default(),
    )
    .await;
    let issued = h
        .issue(&user("alice", "desktop", RESOURCES[1], &["admin"]))
        .await;
    let (header, mut claims) = parts(&issued);
    claims["scope"] = json!("files:read");
    let token = sign(&header, &claims, &current_key(&*store).await);
    let caller = verify(&h, 1, &token).await.unwrap();
    assert_eq!(caller.scopes(), Some(&BTreeSet::new()));
}

/// Two tokens of one person: each request carries its own token's scopes,
/// in either order and at once, and the callers differ only there.
#[tokio::test]
async fn two_tokens_of_one_person_keep_their_own_scopes() {
    let h = host(
        Arc::new(MemorySigningKeyStore::default()),
        Arc::new(ManualClock::new(t0())),
        Settings::default(),
    )
    .await;
    let wide = h
        .issue(&user("alice", "desktop", RESOURCES[1], &["admin"]))
        .await;
    let narrow = h
        .issue(&user("alice", "desktop", RESOURCES[1], &["calendar:read"]))
        .await;
    // The copy of the ring is from before the key was made, and a request
    // does not wait for another's reload (D28): bring the key in first.
    verify(&h, 1, &wide).await.unwrap();
    let (a, b) = tokio::join!(verify(&h, 1, &wide), verify(&h, 1, &narrow));
    let (a, b) = (a.unwrap(), b.unwrap());
    let again = verify(&h, 1, &narrow).await.unwrap();
    assert_eq!(a.principal(), b.principal());
    assert_eq!(
        a.scopes(),
        Some(&set(&["admin", "notes:read", "notes:write"]))
    );
    assert_eq!(b.scopes(), Some(&set(&["calendar:read"])));
    assert_eq!(b, again);
    assert_ne!(a, b);
}

/// The token's `scope` claim: a list of names with any spacing, or not a
/// string at all.
#[derive(Debug, Clone)]
enum Claim {
    Text(Vec<&'static str>),
    Other(Value),
}

fn claim() -> impl Strategy<Value = Claim> {
    let word = prop::sample::select(vec![
        "notes:read",
        "notes:write",
        "admin",
        "calendar:read",
        // Not declared: another name, a prefix, another case, no name.
        "files:read",
        "notes",
        "ADMIN",
        "",
    ]);
    prop_oneof![
        8 => prop::collection::vec(word, 0..6).prop_map(Claim::Text),
        1 => prop::sample::select(vec![json!(["admin"]), json!(null), json!(1), json!({"admin": true})])
            .prop_map(Claim::Other),
    ]
}

fn model(claim: &Claim) -> BTreeSet<String> {
    let Claim::Text(words) = claim else {
        return BTreeSet::new();
    };
    GRANTS
        .iter()
        .filter(|(name, _)| words.contains(name))
        .flat_map(|(_, all)| all.iter().map(|n| n.to_string()))
        .collect()
}

#[test]
fn a_callers_scopes_match_the_model() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let store = Arc::new(MemorySigningKeyStore::default());
    let (h, key, tokens) = rt.block_on(async {
        let h = host(
            store.clone(),
            Arc::new(ManualClock::new(t0())),
            Settings::default(),
        )
        .await;
        let mut tokens = Vec::new();
        for resource in &RESOURCES[..2] {
            tokens.push(parts(
                &h.issue(&user("alice", "desktop", resource, &["admin"]))
                    .await,
            ));
        }
        let key = current_key(&*store).await;
        (h, key, tokens)
    });
    let mut runner = TestRunner::new(ProptestConfig::with_cases(512));
    let result = runner.run(&(claim(), 0..2usize), |(claim, i)| {
        let (header, mut claims) = tokens[i].clone();
        claims["scope"] = match &claim {
            Claim::Text(words) => json!(words.join(" ")),
            Claim::Other(v) => v.clone(),
        };
        let got = rt.block_on(verify(&h, i, &sign(&header, &claims, &key)));
        let want = model(&claim);
        // The first resource requires a scope; the second requires none.
        if i == 0 && !want.contains(REQUIRED) {
            prop_assert_eq!(got.err(), Some(Refusal::Scope), "{:?}", claim);
        } else {
            let caller = got.map_err(|e| TestCaseError::fail(format!("{claim:?}: {e:?}")))?;
            prop_assert_eq!(caller.scopes(), Some(&want), "{:?}", claim);
        }
        Ok(())
    });
    if let Err(err) = result {
        panic!("{err}");
    }
}
