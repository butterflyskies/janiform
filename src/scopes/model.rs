//! Model-based test of the scope declaration (ADR-0015). Random
//! declarations, drawn from a few names (some malformed, `offline_access`,
//! a name given twice, implications of undeclared names, cycles) and a
//! random default, are given to `Scopes::new`; random granted and required
//! lists are given to `Scopes::satisfies`. A model written from ADR-0015
//! decides each answer:
//!
//! - a declaration is valid exactly when every name is a `scope-token`
//!   other than `offline_access`, declared once, every implied and every
//!   default name is declared, no name reaches itself through
//!   implications, and a `Some` default is not empty; when it is invalid,
//!   the error names one of the faults the model found;
//! - `satisfies(granted, required)` holds exactly when every required name
//!   is reachable, by zero or more implications, from a granted name that
//!   is declared. The model walks the graph itself.
//!
//! Mutants this test is meant to catch (ADR-0003). NOT YET RECORDED: none
//! has been applied and seen to fail; to be confirmed by the mutant run:
//! - an undeclared granted name kept in the closure;
//! - the closure taken one step deep only;
//! - the cycle check removed;
//! - `DefaultScopes::Some(vec![])` accepted.

use std::collections::{BTreeMap, BTreeSet};

use super::{DefaultScopes, Scope, ScopeError, Scopes};
use proptest::prelude::*;

const NAMES: &[&str] = &["a", "b", "c", "d", "notes:read"];
const BAD: &[&str] = &["", "a b", "é", "a\"b", "a\\b", "offline_access"];

#[derive(Debug, Clone)]
struct Entry {
    name: &'static str,
    implies: Vec<&'static str>,
    advertised: bool,
}

fn any_name() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        8 => prop::sample::select(NAMES.to_vec()),
        1 => prop::sample::select(BAD.to_vec()),
    ]
}

fn entry() -> impl Strategy<Value = Entry> {
    (
        any_name(),
        prop::collection::vec(prop::sample::select(NAMES.to_vec()), 0..3),
        any::<bool>(),
    )
        .prop_map(|(name, implies, advertised)| Entry {
            name,
            implies,
            advertised,
        })
}

fn default() -> impl Strategy<Value = Option<Vec<&'static str>>> {
    prop::option::of(prop::collection::vec(
        prop::sample::select(NAMES.to_vec()),
        0..3,
    ))
}

fn is_token(name: &str) -> bool {
    !name.is_empty()
        && name.chars().all(|c| {
            let b = c as u32;
            b == 0x21 || (0x23..=0x5B).contains(&b) || (0x5D..=0x7E).contains(&b)
        })
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
enum Fault {
    Malformed,
    OfflineAccess,
    Duplicate,
    Undeclared,
    Cycle,
    EmptyDefault,
}

fn fault_of(e: &ScopeError) -> Fault {
    match e {
        ScopeError::Malformed { .. } => Fault::Malformed,
        ScopeError::OfflineAccess => Fault::OfflineAccess,
        ScopeError::Duplicate { .. } => Fault::Duplicate,
        ScopeError::Undeclared { .. } => Fault::Undeclared,
        ScopeError::Cycle { .. } => Fault::Cycle,
        ScopeError::EmptyDefault => Fault::EmptyDefault,
    }
}

/// Every name reachable from `from` by one or more implications.
fn reach(graph: &BTreeMap<&str, Vec<&str>>, from: &str) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut todo: Vec<&str> = graph.get(from).cloned().unwrap_or_default();
    while let Some(n) = todo.pop() {
        if seen.insert(n.to_string()) {
            todo.extend(graph.get(n).cloned().unwrap_or_default());
        }
    }
    seen
}

/// The faults in a declaration, as ADR-0015 lists them.
fn faults(entries: &[Entry], default: &Option<Vec<&str>>) -> BTreeSet<Fault> {
    let mut out = BTreeSet::new();
    let mut declared = BTreeSet::new();
    for e in entries {
        if e.name == "offline_access" {
            out.insert(Fault::OfflineAccess);
        } else if !is_token(e.name) {
            out.insert(Fault::Malformed);
        }
        if !declared.insert(e.name) {
            out.insert(Fault::Duplicate);
        }
    }
    if entries
        .iter()
        .flat_map(|e| e.implies.iter())
        .any(|n| !declared.contains(n))
    {
        out.insert(Fault::Undeclared);
    }
    let graph: BTreeMap<&str, Vec<&str>> = entries
        .iter()
        .map(|e| (e.name, e.implies.clone()))
        .collect();
    if entries
        .iter()
        .any(|e| reach(&graph, e.name).contains(e.name))
    {
        out.insert(Fault::Cycle);
    }
    match default {
        Some(d) if d.is_empty() => {
            out.insert(Fault::EmptyDefault);
        }
        Some(d) if d.iter().any(|n| !declared.contains(n)) => {
            out.insert(Fault::Undeclared);
        }
        _ => {}
    }
    out
}

fn build(entries: &[Entry], default: &Option<Vec<&str>>) -> Result<Scopes, ScopeError> {
    let scopes = entries.iter().map(|e| {
        let s = Scope::new(e.name, format!("{} access", e.name)).implies(e.implies.clone());
        if e.advertised {
            s.advertised()
        } else {
            s
        }
    });
    let default = match default {
        None => DefaultScopes::None,
        Some(d) => DefaultScopes::Some(d.iter().map(|s| s.to_string()).collect()),
    };
    Scopes::new(scopes, default)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    #[test]
    fn a_declaration_is_accepted_exactly_when_the_model_finds_no_fault(
        entries in prop::collection::vec(entry(), 0..6),
        default in default(),
    ) {
        let want = faults(&entries, &default);
        match build(&entries, &default) {
            Ok(_) => prop_assert!(want.is_empty(), "accepted with faults {:?}", want),
            Err(e) => prop_assert!(want.contains(&fault_of(&e)), "{:?} not in {:?}", e, want),
        }
    }

    #[test]
    fn satisfies_is_reachability_from_the_declared_granted_names(
        entries in prop::collection::vec(entry(), 0..6),
        granted in prop::collection::vec(prop::sample::select(vec!["a", "b", "c", "d", "notes:read", "x", ""]), 0..4),
        required in prop::collection::vec(prop::sample::select(vec!["a", "b", "c", "d", "notes:read", "x"]), 0..3),
    ) {
        let Ok(scopes) = build(&entries, &None) else { return Ok(()); };
        let graph: BTreeMap<&str, Vec<&str>> = entries.iter().map(|e| (e.name, e.implies.clone())).collect();
        let mut closure = BTreeSet::new();
        for g in &granted {
            if graph.contains_key(g) {
                closure.insert(g.to_string());
                closure.extend(reach(&graph, g));
            }
        }
        let want = required.iter().all(|r| closure.contains(*r));
        prop_assert_eq!(scopes.satisfies(&granted, &required), want, "{:?}", closure);
        // What a verified caller carries is that same closure.
        prop_assert_eq!(scopes.effective(&granted), closure);
        let names: BTreeSet<&str> = scopes.names().collect();
        let declared: BTreeSet<&str> = graph.keys().copied().collect();
        prop_assert_eq!(names, declared);
        let advertised: BTreeSet<&str> = scopes.advertised().collect();
        let want_adv: BTreeSet<&str> = entries.iter().filter(|e| e.advertised).map(|e| e.name).collect();
        prop_assert_eq!(advertised, want_adv);
    }
}

#[test]
fn an_empty_default_list_is_refused_and_none_is_accepted() {
    assert_eq!(
        Scopes::new([Scope::new("a", "A")], DefaultScopes::Some(vec![])),
        Err(ScopeError::EmptyDefault)
    );
    let s = Scopes::new([Scope::new("a", "A")], DefaultScopes::None).unwrap();
    assert!(s.default_scopes().is_empty());
    let s = Scopes::new(
        [Scope::new("a", "A")],
        DefaultScopes::Some(vec!["a".into()]),
    )
    .unwrap();
    assert_eq!(s.default_scopes(), ["a".to_string()]);
}

#[test]
fn a_broader_scope_satisfies_a_narrower_one_and_not_the_reverse() {
    let s = Scopes::new(
        [
            Scope::new("notes:read", "Read your notes").advertised(),
            Scope::new("notes:write", "Change your notes").implies(["notes:read"]),
            Scope::new("admin", "Everything").implies(["notes:write"]),
        ],
        DefaultScopes::Some(vec!["notes:read".into()]),
    )
    .unwrap();
    assert!(s.satisfies(&["admin"], &["notes:read"]));
    assert!(s.satisfies(&["notes:write"], &["notes:read", "notes:write"]));
    assert!(!s.satisfies(&["notes:read"], &["notes:write"]));
    assert!(!s.satisfies(&["undeclared"], &["undeclared"]));
    assert!(s.satisfies(&[], &[]));
    assert_eq!(s.advertised().collect::<Vec<_>>(), ["notes:read"]);
}
