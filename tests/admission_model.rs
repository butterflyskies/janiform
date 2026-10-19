//! Schema admission (#12): over generated host schemas, `Policies::parse`
//! accepts exactly the schemas a hand model accepts, and when it refuses
//! one for unreachable actions it names exactly the actions the model names.
//!
//! The generated model is a set of host entity types (some sharing the
//! basename `Principal` with janiform's type, in `Host` and in
//! `Host::Janiform`), each with parent types (cycles allowed, and a host
//! type may sit inside `Janiform::Principal`), and a set of actions, each in
//! the empty namespace or in `Host`, with or without principal types, and
//! members of earlier actions in its namespace (so groups nest).
//!
//! The model decides from its own structs. It resolves each written type
//! name by Cedar's documented rule (a name with `::` is itself; a bare name
//! is the current namespace's if declared there, else the empty
//! namespace's), then:
//! - an action that lists principal types none of which resolves to
//!   `Janiform::Principal` is unreachable, whatever its entity type's
//!   parents and whatever action groups it is in or contains;
//! - an action with no principal types is never unreachable;
//! - the schema is accepted iff no action is unreachable and at least one
//!   action's principal types include `Janiform::Principal`.
//!
//! It never calls janiform's schema code; the action names it expects are
//! spelled by hand in Cedar's display form (`Action::"read"`,
//! `Host::Action::"read"`).
//!
//! Mutants this test was seen to fail under (each applied to
//! `reachable` in `src/policy.rs`, run, and reverted):
//! - unreachable actions ignored: the `else if !principals.is_empty()`
//!   branch pushes nothing.
//! - groups refused: `else if !principals.is_empty()` -> `else`, so an
//!   action with no principal types is named.
//! - no-action check dropped: the `if !applies` refusal removed.
//! - basename match: `principals.contains(&&ours)` -> any principal whose
//!   `basename()` is `Principal` (`Host::Principal` passes).
//! - suffix match: `principals.contains(&&ours)` -> any principal whose
//!   name ends with `Janiform::Principal` (`Host::Janiform::Principal`
//!   passes).
//! - type hierarchy counted: an action also applies when one of its
//!   principal types has `Janiform::Principal` among its `schema.ancestors`.
//! - action groups exempt: an action that is an action group is never
//!   named, whatever its principal types.
//! - first name only: `unreachable.truncate(1)` after the sort.

use std::collections::BTreeSet;

use janiform::{Policies, PolicyError};
use proptest::prelude::*;

const JANIFORM_PRINCIPAL: &str = "Janiform::Principal";

/// Type names an action or entity declaration may write. Each is kept only
/// where it resolves to a declared type (see `resolve`).
const SPELLINGS: [&str; 8] = [
    "Janiform::Principal",
    "Principal",
    "Host::Principal",
    "Host::Janiform::Principal",
    "User",
    "Host::User",
    "Doc",
    "Host::Doc",
];

/// Action names. Cedar refuses `Action::"x"` beside `Host::Action::"x"`, so
/// each name lives in one namespace.
const ACTION_NAMES: [&str; 4] = ["read", "write", "list", "admin"];

/// A declared host entity type: its namespace (`""` for the empty one), its
/// basename, and the type names written in its `in [...]`.
#[derive(Debug, Clone)]
struct EntityDecl {
    ns: &'static str,
    name: &'static str,
    parents: Vec<&'static str>,
}

impl EntityDecl {
    fn full(&self) -> String {
        qualify(self.ns, self.name)
    }
}

#[derive(Debug, Clone)]
struct ActionDecl {
    ns: &'static str,
    name: &'static str,
    /// `None`: no `appliesTo`. Never `Some(empty)`: Cedar refuses
    /// `principal: []` (pinned in `tests/policy_parse.rs`).
    principals: Option<Vec<&'static str>>,
    /// Names of earlier actions in the same namespace.
    member_of: Vec<&'static str>,
}

#[derive(Debug, Clone)]
struct Model {
    entities: Vec<EntityDecl>,
    actions: Vec<ActionDecl>,
}

fn qualify(ns: &str, name: &str) -> String {
    if ns.is_empty() {
        name.to_string()
    } else {
        format!("{ns}::{name}")
    }
}

/// The full name `written` refers to from namespace `ns`, or `None` if it
/// names nothing declared. `declared` holds the full names of every
/// declared type, janiform's included.
fn resolve(written: &str, ns: &str, declared: &BTreeSet<String>) -> Option<String> {
    let candidates = if written.contains("::") {
        vec![written.to_string()]
    } else {
        vec![qualify(ns, written), written.to_string()]
    };
    candidates.into_iter().find(|c| declared.contains(c))
}

/// Raw generated choices, before the names that resolve to nothing and the
/// memberships Cedar would refuse are dropped.
type RawEntity = (bool, Vec<&'static str>);
type RawAction = (bool, bool, bool, bool, Vec<&'static str>, Vec<bool>);

fn model() -> impl Strategy<Value = Model> {
    let entity = || {
        (
            any::<bool>(),
            proptest::sample::subsequence(SPELLINGS.to_vec(), 0..=2),
        )
    };
    // Weighted so that accepted schemas, refusals naming one or more
    // actions, and "no action applies" refusals all occur often.
    let action = || {
        (
            proptest::bool::weighted(0.75),
            any::<bool>(),
            proptest::bool::weighted(0.8),
            proptest::bool::weighted(0.5),
            proptest::sample::subsequence(SPELLINGS[1..].to_vec(), 0..=2),
            proptest::collection::vec(any::<bool>(), ACTION_NAMES.len()),
        )
    };
    (
        // `User`: none, in the empty namespace, or in `Host` (not both:
        // Cedar refuses a qualified type shadowing an unqualified one).
        0u8..3,
        entity(),
        entity(),
        entity(),
        entity(),
        proptest::collection::vec(action(), ACTION_NAMES.len()),
    )
        .prop_map(
            |(user, doc, host_principal, nested_principal, user_e, actions)| {
                build(user, doc, host_principal, nested_principal, user_e, actions)
            },
        )
}

fn build(
    user: u8,
    doc: RawEntity,
    host_principal: RawEntity,
    nested_principal: RawEntity,
    user_e: RawEntity,
    raw_actions: Vec<RawAction>,
) -> Model {
    // `Host::Doc` is always declared: it is every action's resource type.
    let mut entities = vec![EntityDecl {
        ns: "Host",
        name: "Doc",
        parents: doc.1,
    }];
    if host_principal.0 {
        entities.push(EntityDecl {
            ns: "Host",
            name: "Principal",
            parents: host_principal.1,
        });
    }
    if nested_principal.0 {
        entities.push(EntityDecl {
            ns: "Host::Janiform",
            name: "Principal",
            parents: nested_principal.1,
        });
    }
    match user {
        1 => entities.push(EntityDecl {
            ns: "",
            name: "User",
            parents: user_e.1,
        }),
        2 => entities.push(EntityDecl {
            ns: "Host",
            name: "User",
            parents: user_e.1,
        }),
        _ => {}
    }
    let mut declared: BTreeSet<String> = entities.iter().map(EntityDecl::full).collect();
    declared.insert(JANIFORM_PRINCIPAL.to_string());
    for e in &mut entities {
        let ns = e.ns;
        e.parents.retain(|p| resolve(p, ns, &declared).is_some());
    }

    let mut actions: Vec<ActionDecl> = Vec::new();
    for (i, (present, in_host, has_principals, with_ours, others, member_bits)) in
        raw_actions.into_iter().enumerate()
    {
        if !present {
            continue;
        }
        let ns = if in_host { "Host" } else { "" };
        let ours = with_ours.then_some(JANIFORM_PRINCIPAL);
        let principals: Vec<&'static str> = ours
            .into_iter()
            .chain(others)
            .filter(|p| resolve(p, ns, &declared).is_some())
            .collect();
        let principals = (has_principals && !principals.is_empty()).then_some(principals);
        let member_of = actions
            .iter()
            .filter(|a| a.ns == ns)
            .filter(|a| {
                let j = ACTION_NAMES.iter().position(|n| *n == a.name).unwrap();
                member_bits[j]
            })
            .map(|a| a.name)
            .collect();
        actions.push(ActionDecl {
            ns,
            name: ACTION_NAMES[i],
            principals,
            member_of,
        });
    }
    Model { entities, actions }
}

fn render(m: &Model) -> String {
    let mut out = String::new();
    for ns in ["", "Host", "Host::Janiform"] {
        let mut body = String::new();
        for e in m.entities.iter().filter(|e| e.ns == ns) {
            if e.parents.is_empty() {
                body.push_str(&format!("entity {};\n", e.name));
            } else {
                body.push_str(&format!(
                    "entity {} in [{}];\n",
                    e.name,
                    e.parents.join(", ")
                ));
            }
        }
        for a in m.actions.iter().filter(|a| a.ns == ns) {
            body.push_str(&format!("action \"{}\"", a.name));
            if !a.member_of.is_empty() {
                let parents: Vec<String> = a.member_of.iter().map(|p| format!("\"{p}\"")).collect();
                body.push_str(&format!(" in [{}]", parents.join(", ")));
            }
            if let Some(ps) = &a.principals {
                body.push_str(&format!(
                    " appliesTo {{ principal: [{}], resource: [Host::Doc] }}",
                    ps.join(", ")
                ));
            }
            body.push_str(";\n");
        }
        if ns.is_empty() {
            out.push_str(&body);
        } else if !body.is_empty() {
            out.push_str(&format!("namespace {ns} {{\n{body}}}\n"));
        }
    }
    out
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Accepted,
    /// Refused, naming exactly these actions.
    Unreachable(BTreeSet<String>),
    /// Refused: no action applies to `Janiform::Principal`.
    NoneApplies,
    /// Anything else (the test fails on it).
    Other(String),
}

fn expected(m: &Model) -> Outcome {
    let mut declared: BTreeSet<String> = m.entities.iter().map(EntityDecl::full).collect();
    declared.insert(JANIFORM_PRINCIPAL.to_string());
    let mut unreachable = BTreeSet::new();
    let mut applies = false;
    for a in &m.actions {
        let Some(ps) = &a.principals else { continue };
        let reaches = ps
            .iter()
            .any(|p| resolve(p, a.ns, &declared).as_deref() == Some(JANIFORM_PRINCIPAL));
        if reaches {
            applies = true;
        } else {
            let prefix = if a.ns.is_empty() {
                String::new()
            } else {
                format!("{}::", a.ns)
            };
            unreachable.insert(format!("{prefix}Action::\"{}\"", a.name));
        }
    }
    if !unreachable.is_empty() {
        Outcome::Unreachable(unreachable)
    } else if !applies {
        Outcome::NoneApplies
    } else {
        Outcome::Accepted
    }
}

/// The refusal names its actions as a `, `-separated list before
/// ` never applies to `; the generated names contain neither.
fn observed(schema: &str) -> Outcome {
    match Policies::parse("", schema) {
        Ok(_) => Outcome::Accepted,
        Err(PolicyError::Schema(msg)) => {
            if let Some((names, _)) = msg.split_once(" never applies to ") {
                Outcome::Unreachable(names.split(", ").map(str::to_string).collect())
            } else if msg.contains("no action applies") {
                Outcome::NoneApplies
            } else {
                Outcome::Other(msg)
            }
        }
        Err(e) => Outcome::Other(format!("{e:?}")),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn admission_matches_the_model(m in model()) {
        let schema = render(&m);
        prop_assert_eq!(observed(&schema), expected(&m), "schema:\n{}", schema);
    }
}
