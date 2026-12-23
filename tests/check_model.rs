//! Case 16: decisions over generated callers, facts and permit/forbid sets
//! agree with a hand model of Cedar's rules plus janiform's mapping.
//!
//! The model decides from its own state: which templates are in the set,
//! who the caller is, and the facts. It never calls janiform. Principal
//! uids inside policy text are spelled out by hand from the documented
//! encoding (issuer byte length, `:`, issuer, subject).
//!
//! Mutants this test was seen to fail under (each applied to `src/`, run,
//! and reverted):
//! - forbid precedence flipped: in `evaluate`, a request that the permits
//!   alone would allow is decided Allow even when a forbid matches.
//! - facts dropped: `cedar_request` builds the context and the resource
//!   attributes from nothing instead of from `Facts`.
//! - error -> Allow: `evaluate` normalizes a decision with evaluation
//!   errors to Allow instead of Deny.
//! - issuer dropped from uid: `principal_ref` builds the id from the
//!   subject alone.

mod common;

use std::sync::Arc;

use common::policy::{caller_of, janiform, note, person_of, read, SCHEMA};
use janiform::{Decision, Facts, MemoryPolicyStore, Policies};
use proptest::prelude::*;

const A: &str = "https://a.test";
const B: &str = "https://b.test";

/// Callers and owners are drawn from these four identities: two subjects,
/// each at both issuers.
const PEOPLE: [(&str, &str); 4] = [(A, "alice"), (A, "bob"), (B, "alice"), (B, "bob")];

/// Policy templates and what each does in the model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Template {
    /// permit when the owner fact is the caller.
    PermitOwner,
    /// permit exactly alice at issuer A, by uid.
    PermitAliceAtA,
    /// permit every caller of issuer B.
    PermitIssuerB,
    /// forbid when level >= 2.
    ForbidHighLevel,
    /// forbid when the context tenant is "t2".
    ForbidTenantT2,
    /// forbid; its condition overflows (an evaluation error) for level >= 1
    /// and holds for level 0.
    ForbidErring,
    /// permit; its condition overflows for level >= 2, holds for level 1,
    /// and fails for level 0.
    PermitErring,
}

use Template::*;

const TEMPLATES: [Template; 7] = [
    PermitOwner,
    PermitAliceAtA,
    PermitIssuerB,
    ForbidHighLevel,
    ForbidTenantT2,
    ForbidErring,
    PermitErring,
];

fn source(t: Template) -> &'static str {
    match t {
        PermitOwner => {
            r#"permit(principal, action, resource is Notes::Note) when { resource.owner == principal };"#
        }
        PermitAliceAtA => {
            r#"permit(principal == Janiform::Principal::"14:https://a.testalice", action, resource);"#
        }
        PermitIssuerB => {
            r#"permit(principal, action, resource) when { principal.issuer == "https://b.test" };"#
        }
        ForbidHighLevel => {
            r#"forbid(principal, action, resource is Notes::Note) when { resource.level >= 2 };"#
        }
        ForbidTenantT2 => {
            r#"forbid(principal, action, resource) when { context has tenant && context.tenant == "t2" };"#
        }
        ForbidErring => {
            r#"forbid(principal, action, resource is Notes::Note) when { resource.level + 9223372036854775807 > 0 };"#
        }
        PermitErring => {
            r#"permit(principal, action, resource is Notes::Note) when { resource.level * 9223372036854775807 > 0 };"#
        }
    }
}

#[derive(Debug, Clone)]
struct World {
    caller: usize,
    owner: usize,
    level: i64,
    tenant: Option<&'static str>,
    set: Vec<Template>,
}

fn world() -> impl Strategy<Value = World> {
    (
        0..PEOPLE.len(),
        0..PEOPLE.len(),
        0i64..=2,
        prop_oneof![Just(None), Just(Some("t1")), Just(Some("t2"))],
        proptest::sample::subsequence(TEMPLATES.to_vec(), 0..=TEMPLATES.len()),
    )
        .prop_map(|(caller, owner, level, tenant, set)| World {
            caller,
            owner,
            level,
            tenant,
            set,
        })
}

/// Cedar's rules by hand: any evaluation error denies (janiform), any
/// matching forbid denies, otherwise a matching permit allows, otherwise
/// deny.
fn model(w: &World) -> Decision {
    let (issuer, subject) = PEOPLE[w.caller];
    let (mut permit, mut forbid, mut error) = (false, false, false);
    for t in &w.set {
        match t {
            PermitOwner => permit |= w.owner == w.caller,
            PermitAliceAtA => permit |= (issuer, subject) == (A, "alice"),
            PermitIssuerB => permit |= issuer == B,
            ForbidHighLevel => forbid |= w.level >= 2,
            ForbidTenantT2 => forbid |= w.tenant == Some("t2"),
            ForbidErring => {
                if w.level >= 1 {
                    error = true;
                } else {
                    forbid = true;
                }
            }
            PermitErring => match w.level {
                0 => {}
                1 => permit = true,
                _ => error = true,
            },
        }
    }
    if error || forbid || !permit {
        Decision::Deny
    } else {
        Decision::Allow
    }
}

fn decide(w: &World) -> Decision {
    let src: Vec<&str> = w.set.iter().map(|t| source(*t)).collect();
    let policies = Policies::parse(&src.join("\n"), SCHEMA).expect("templates validate");
    let jf = janiform(Arc::new(MemoryPolicyStore::new(policies)));
    let (issuer, subject) = PEOPLE[w.caller];
    let (o_issuer, o_subject) = PEOPLE[w.owner];
    let mut facts = Facts::new()
        .attr("owner", Facts::entity_of(&person_of(o_issuer, o_subject)))
        .attr("level", w.level);
    if let Some(t) = w.tenant {
        facts = facts.context("tenant", t);
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    rt.block_on(async {
        let caller = caller_of(issuer, subject).await;
        jf.check(&caller, &read(), &note("n1"), &facts).await
    })
    .expect("the generated request fits the schema")
    .decision
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn case_16_decisions_match_the_model(w in world()) {
        prop_assert_eq!(decide(&w), model(&w), "{:?}", w);
    }
}
