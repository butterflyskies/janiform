//! Refuses a policy with a test `check` can never answer.
//!
//! A check gives Cedar two entities, the caller and the resource, with
//! their attributes and nothing else: no parents, no tags, and no other
//! entity a fact names. Cedar answers three operators `false`, with no
//! error, when what they ask about is missing: `in`, `has` and `hasTag`. A
//! `forbid` that rests on one would be accepted and then never apply.
//! Every other read of something missing is an evaluation error, which
//! makes the decision a deny.
//!
//! So each `in` and `has` of a policy is put to Cedar's own validator, by
//! itself, for each action and resource type its policy can meet, under
//! the host's schema less what a check cannot supply ([`supplied`]). The
//! types decide, never the facts of one request: `principal in
//! context.readers` stands, whoever the readers are.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::str::FromStr;

use cedar_policy::{
    EntityTypeName, Policy, PolicyId, PolicySet, Schema, SchemaFragment, ValidationError,
    ValidationMode, ValidationWarning, Validator,
};
use serde_json::{json, Map, Value};

use super::{PolicyError, PRINCIPAL_SCHEMA};
use crate::check::PRINCIPAL_TYPE;

/// Refuses the first policy, in source order, that has such a test.
pub(super) fn answerable(
    set: &PolicySet,
    schema: &Schema,
    schema_src: &str,
) -> Result<(), PolicyError> {
    let mut policies: Vec<&Policy> = set.policies().collect();
    policies.sort_by_key(|p| position(p.id()));
    let mut asked = Vec::new();
    for policy in policies {
        let est = policy.to_json().map_err(|e| internal(&e))?;
        for test in tests_in(&est) {
            asked.push((policy.id().to_string(), est.clone(), test));
        }
    }
    if let Some((id, _, _)) = asked.iter().find(|(_, _, t)| matches!(t, Test::Tag)) {
        return Err(refusal(id, "an entity's tags"));
    }
    if asked.is_empty() {
        return Ok(());
    }
    let envs = environments(schema);
    let nested = nested(schema);
    let validator = Validator::new(supplied(schema_src, false)?);
    let declared = Validator::new(supplied(schema_src, true)?);
    let mut probes = Probes::default();
    for (i, (_, est, test)) in asked.iter().enumerate() {
        for (e, env) in envs.iter().enumerate() {
            // The policy's own scope in this environment, less any `in`,
            // which is one of the tests: where it cannot hold, the policy
            // has nothing to say and neither does the test.
            probes.add(0, format!("{i}/{e}/scope"), est, env, None)?;
            match test {
                Test::Tag => {}
                Test::In(expr) => {
                    probes.add(0, format!("{i}/{e}/in"), est, env, Some(expr))?;
                    for ty in &nested {
                        let of_type = json!({"&&": {
                            "left": {"is": {"left": expr["in"]["left"], "entity_type": ty}},
                            "right": expr,
                        }});
                        let id = format!("{i}/{e}/in/{ty}");
                        probes.add(0, id, est, env, Some(&of_type))?;
                    }
                }
                Test::Has { expr, level } => {
                    probes.add(*level, format!("{i}/{e}/has"), est, env, Some(expr))?;
                }
            }
        }
    }
    let as_declared = probes.run(&declared)?;
    let found = probes.run(&validator)?;
    for (i, (id, _, test)) in asked.iter().enumerate() {
        let (mut live, mut dead, mut lost) = (false, false, false);
        for e in 0..envs.len() {
            if found.never.contains(&format!("{i}/{e}/scope")) {
                continue;
            }
            match test {
                Test::Tag => {}
                Test::In(_) => {
                    let key = format!("{i}/{e}/in");
                    if found.never.contains(&key) {
                        dead = true;
                        lost |= !as_declared.never.contains(&key);
                    } else if !found.invalid.contains(&key) {
                        live = true;
                    }
                    lost |= nested.iter().any(|ty| {
                        let key = format!("{key}/{ty}");
                        !found.never.contains(&key) && !found.invalid.contains(&key)
                    });
                }
                Test::Has { .. } => {
                    dead |= found.too_far.contains(&format!("{i}/{e}/has"));
                }
            }
        }
        match test {
            // An `in` true for one resource type and false for another is
            // how a policy tells them apart, unless the host's schema says
            // the other could be `in` it too: then the policy means both.
            Test::In(_) if lost => {
                return Err(refusal(
                    id,
                    "`in` an entity that the schema lets others be in",
                ))
            }
            Test::In(_) if dead && !live => {
                return Err(refusal(id, "`in` an entity of another type"))
            }
            Test::Has { .. } if dead => {
                return Err(refusal(
                    id,
                    "`has` on an entity other than the caller or the resource",
                ))
            }
            _ => {}
        }
    }
    Ok(())
}

fn refusal(id: &str, what: &str) -> PolicyError {
    PolicyError::Invalid(format!(
        "policy `{id}`: it tests {what}, which a check can never answer: it is given \
         the attributes of the caller and of the resource, and no parents, tags or \
         other entities. Compare with `==`, test a set with `contains`, or give the \
         answer as a fact"
    ))
}

/// Cedar refused a policy or schema built here from ones it accepted.
fn internal(e: &dyn std::fmt::Display) -> PolicyError {
    PolicyError::Invalid(format!("cannot examine the policies: {e}"))
}

/// Where Cedar's id for a policy (`policy12`) puts it in the source.
fn position(id: &PolicyId) -> (usize, String) {
    let id = id.to_string();
    let n = id.trim_start_matches("policy").parse();
    (n.unwrap_or(usize::MAX), id)
}

/// One operator that answers `false` for what is missing.
enum Test {
    In(Value),
    /// `level` is how many entities Cedar's level validation (RFC 76) may
    /// read through: one, the caller or the resource, or none for an
    /// expression that starts from the context, whose entities a check
    /// never loads.
    Has {
        expr: Value,
        level: u32,
    },
    Tag,
}

/// Every such test in a policy's JSON form, its scope's included. An
/// `action in` is left out: the schema supplies the action hierarchy.
fn tests_in(policy: &Value) -> Vec<Test> {
    let mut out = Vec::new();
    for var in ["principal", "resource"] {
        let scope = &policy[var];
        let within = if scope["op"] == "in" {
            scope
        } else {
            &scope["in"]
        };
        if let Some(entity) = within.get("entity") {
            out.push(Test::In(json!({"in": {
                "left": {"Var": var},
                "right": {"Value": {"__entity": entity}},
            }})));
        }
    }
    for condition in policy["conditions"].as_array().into_iter().flatten() {
        walk(&condition["body"], &mut out);
    }
    out
}

/// An expression's one operator and its operands. Cedar's JSON form is an
/// object of one member, named for the operator.
fn operator(expr: &Value) -> Option<(&str, &Value)> {
    let (op, args) = expr.as_object()?.iter().next()?;
    Some((op, args))
}

/// The expressions an operator is applied to. `Value` and `Var` have none,
/// a record's are its members' values, and an extension function's are its
/// arguments.
fn operands<'a>(op: &str, args: &'a Value) -> Vec<&'a Value> {
    const OPERANDS: [&str; 7] = ["left", "right", "arg", "if", "then", "else", "in"];
    match (op, args) {
        ("Value" | "Var" | "Slot", _) => Vec::new(),
        ("Record", Value::Object(members)) => members.values().collect(),
        (_, Value::Array(items)) => items.iter().collect(),
        (_, Value::Object(args)) => OPERANDS.iter().filter_map(|k| args.get(*k)).collect(),
        _ => Vec::new(),
    }
}

fn walk(expr: &Value, out: &mut Vec<Test>) {
    let Some((op, args)) = operator(expr) else {
        return;
    };
    match op {
        "in" if args["left"] != json!({"Var": "action"}) => out.push(Test::In(expr.clone())),
        "is" if args.get("in").is_some() => out.push(Test::In(json!({"in": {
            "left": args["left"], "right": args["in"],
        }}))),
        "has" => out.push(Test::Has {
            expr: expr.clone(),
            level: u32::from(!starts_from_context(&args["left"])),
        }),
        "hasTag" | "getTag" => out.push(Test::Tag),
        _ => {}
    }
    for operand in operands(op, args) {
        walk(operand, out);
    }
}

/// Whether the value read may have come out of the context.
fn starts_from_context(expr: &Value) -> bool {
    match operator(expr) {
        Some(("Var", var)) => var == "context",
        Some((".", args)) => starts_from_context(&args["left"]),
        Some(("if-then-else", args)) => {
            starts_from_context(&args["then"]) || starts_from_context(&args["else"])
        }
        Some(("Record", Value::Object(members))) => members.values().any(starts_from_context),
        _ => false,
    }
}

/// An action, and a type of resource it applies to, as Cedar's JSON names
/// them. The caller's type is always janiform's, whatever other types the
/// schema lets call the action, and each probe says so.
struct Environment {
    action: Value,
    resource: String,
}

/// The types an entity of which can be in another of the same type, such as
/// a folder in a folder. An `in` between two of one type looks answerable,
/// since an entity is `in` itself, but it misses everything nested.
fn nested(schema: &Schema) -> Vec<String> {
    let within_itself = |ty: &&EntityTypeName| {
        schema
            .ancestors(ty)
            .is_some_and(|mut above| above.any(|a| a == *ty))
    };
    let types = schema.entity_types().filter(within_itself);
    types.map(ToString::to_string).collect()
}

fn environments(schema: &Schema) -> Vec<Environment> {
    let mut out = Vec::new();
    for action in schema.actions() {
        let types: BTreeSet<String> = schema
            .resources_for_action(action)
            .into_iter()
            .flatten()
            .map(ToString::to_string)
            .collect();
        for resource in types {
            out.push(Environment {
                action: json!({
                    "type": action.type_name().to_string(),
                    "id": action.id().unescaped(),
                }),
                resource,
            });
        }
    }
    out
}

/// The host's schema with janiform's, less what a check cannot supply: no
/// entity type but an action has parents or tags. With `parents`, those the
/// host declares are kept, to tell what its policies mean by them. Every
/// attribute is required, so that a test taken out from behind the `has`
/// that guards it still has a type.
fn supplied(schema_src: &str, parents: bool) -> Result<Schema, PolicyError> {
    let fragment = |src: &str| -> Result<SchemaFragment, PolicyError> {
        let (fragment, _) = SchemaFragment::from_cedarschema_str(src).map_err(|e| internal(&e))?;
        let mut json = fragment.to_json_value().map_err(|e| internal(&e))?;
        for ns in json.as_object_mut().into_iter().flat_map(Map::values_mut) {
            let types = ns.get_mut("entityTypes").and_then(Value::as_object_mut);
            for ty in types.into_iter().flat_map(Map::values_mut) {
                if let Some(ty) = ty.as_object_mut() {
                    if !parents {
                        ty.remove("memberOfTypes");
                    }
                    ty.remove("tags");
                }
            }
        }
        require_all(&mut json);
        SchemaFragment::from_json_value(json).map_err(|e| internal(&e))
    };
    Schema::from_schema_fragments([fragment(PRINCIPAL_SCHEMA)?, fragment(schema_src)?])
        .map_err(|e| internal(&e))
}

fn require_all(json: &mut Value) {
    match json {
        Value::Array(items) => items.iter_mut().for_each(require_all),
        Value::Object(members) => {
            if members.get("type").is_some_and(|t| t == "Record") {
                let attributes = members.get_mut("attributes").and_then(Value::as_object_mut);
                for attribute in attributes.into_iter().flat_map(Map::values_mut) {
                    if let Some(attribute) = attribute.as_object_mut() {
                        attribute.insert("required".into(), json!(true));
                    }
                }
            }
            members.values_mut().for_each(require_all);
        }
        _ => {}
    }
}

/// Policies of one test each, by the level they are validated at.
#[derive(Default)]
struct Probes(BTreeMap<u32, Vec<Policy>>);

/// The probes Cedar found never true, not valid, and reading too far.
#[derive(Default)]
struct Found {
    never: BTreeSet<String>,
    invalid: BTreeSet<String>,
    too_far: BTreeSet<String>,
}

impl Probes {
    fn add(
        &mut self,
        level: u32,
        id: String,
        policy: &Value,
        env: &Environment,
        test: Option<&Value>,
    ) -> Result<(), PolicyError> {
        let holds = |var: &str| match policy[var]["op"].as_str() {
            Some("==") => Some(json!({"==": {
                "left": {"Var": var},
                "right": {"Value": {"__entity": policy[var]["entity"]}},
            }})),
            Some("is") => Some(json!({"is": {
                "left": {"Var": var}, "entity_type": policy[var]["entity_type"],
            }})),
            _ => None,
        };
        let action = match policy["action"]["op"].as_str() {
            Some("==") => Some(json!({"==": {
                "left": {"Var": "action"},
                "right": {"Value": {"__entity": policy["action"]["entity"]}},
            }})),
            Some("in") => {
                let scope = &policy["action"];
                let one = scope.get("entity").into_iter();
                let many = scope["entities"].as_array().into_iter().flatten();
                let groups: Vec<Value> = one
                    .chain(many)
                    .map(|e| json!({"Value": {"__entity": e}}))
                    .collect();
                // `action in []` holds of nothing, and Cedar types no
                // empty set.
                Some(if groups.is_empty() {
                    json!({"Value": false})
                } else {
                    json!({"in": {"left": {"Var": "action"}, "right": {"Set": groups}}})
                })
            }
            _ => None,
        };
        let conditions: Vec<Value> = [holds("principal"), action, holds("resource")]
            .into_iter()
            .flatten()
            .chain(test.cloned())
            .map(|body| json!({"kind": "when", "body": body}))
            .collect();
        let probe = json!({
            "effect": "permit",
            "principal": {"op": "is", "entity_type": PRINCIPAL_TYPE},
            "action": {"op": "==", "entity": env.action},
            "resource": {"op": "is", "entity_type": env.resource},
            "conditions": conditions,
        });
        let id = PolicyId::from_str(&id).map_err(|e| internal(&e))?;
        let probe = Policy::from_json(Some(id), probe).map_err(|e| internal(&e))?;
        self.0.entry(level).or_default().push(probe);
        Ok(())
    }

    fn run(&self, validator: &Validator) -> Result<Found, PolicyError> {
        let mut found = Found::default();
        for (level, probes) in &self.0 {
            let mut unique = HashMap::new();
            for probe in probes {
                unique.insert(probe.id().to_string(), probe);
            }
            let set = PolicySet::from_policies(unique.into_values().cloned())
                .map_err(|e| internal(&e))?;
            let result = validator.validate_with_level(&set, ValidationMode::Strict, *level);
            for warning in result.validation_warnings() {
                if let ValidationWarning::ImpossiblePolicy(w) = warning {
                    found.never.insert(w.policy_id().to_string());
                }
            }
            for error in result.validation_errors() {
                let id = error.policy_id().to_string();
                if matches!(error, ValidationError::EntityDerefLevelViolation(_)) {
                    found.too_far.insert(id);
                } else {
                    found.invalid.insert(id);
                }
            }
        }
        Ok(found)
    }
}
