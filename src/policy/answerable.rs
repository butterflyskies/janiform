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
//! the host's schema less what a check cannot supply ([`Supplied`]). The
//! types decide, never the facts of one request: `principal in
//! context.readers` stands, whoever the readers are.
//!
//! Cedar types a policy for every action and resource type of the schema
//! it is given, whatever the policy says its action is. So the tests of
//! each action are put to a schema where that action alone applies to
//! anything, so they are typed for no other (#296). That schema still lists
//! every action, so a small part of the time grows with their square.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::str::FromStr;

use cedar_policy::{
    EntityTypeName, EntityUid, Policy, PolicyId, PolicySet, Schema, SchemaFragment,
    ValidationError, ValidationMode, ValidationWarning, Validator,
};
use serde_json::{json, Map, Value};

use super::position::{self, Located, Operator, Position};
use super::{PolicyError, PRINCIPAL_SCHEMA};
use crate::check::PRINCIPAL_TYPE;

/// Refuses the first policy, in source order, that has such a test.
pub(super) fn answerable(
    set: &PolicySet,
    schema: &Schema,
    policy_src: &str,
    schema_src: &str,
) -> Result<(), PolicyError> {
    let mut policies: Vec<&Policy> = set.policies().collect();
    policies.sort_by_key(|p| position(p.id()));
    let located = position::policies(policy_src);
    let mut asked = Vec::new();
    for policy in policies {
        let est = policy.to_json().map_err(|e| internal(&e))?;
        let tests = tests_in(&est);
        let places = places(&tests, located.get(position(policy.id()).0));
        for ((_, test), place) in tests.found.into_iter().zip(places) {
            let Some(test) = test else { continue };
            let named = Named {
                id: policy.id().to_string(),
                place,
            };
            asked.push((named, est.clone(), test));
        }
    }
    if let Some((named, _, _)) = asked.iter().find(|(_, _, t)| matches!(t, Test::Tag)) {
        return Err(refusal(named, "an entity's tags"));
    }
    if asked.is_empty() {
        return Ok(());
    }
    let nested = nested(schema);
    let supplied = Supplied::new(schema_src)?;
    let (mut found, mut as_declared) = (Found::default(), Found::default());
    let mut envs = 0;
    for (action, resources) in environments(schema) {
        if resources.is_empty() {
            continue;
        }
        let mut probes = Probes::default();
        let mut declared = Probes::default();
        for resource in resources {
            let e = envs;
            envs += 1;
            let env = &Environment { action, resource };
            for (i, (_, est, test)) in asked.iter().enumerate() {
                // The policy's own scope in this environment, less any `in`,
                // which is one of the tests: where it cannot hold, the policy
                // has nothing to say and neither does the test.
                probes.add(0, format!("{i}/{e}/scope"), est, env, None)?;
                match test {
                    Test::Tag => {}
                    Test::In(expr) => {
                        let id = format!("{i}/{e}/in");
                        declared.add(0, id.clone(), est, env, Some(expr))?;
                        probes.add(0, id, est, env, Some(expr))?;
                        for ty in &nested {
                            let of_type = json!({"&&": {
                                "left": {"is": {"left": expr["in"]["left"], "entity_type": ty}},
                                "right": expr,
                            }});
                            let id = format!("{i}/{e}/in/{ty}");
                            probes.add(0, id, est, env, Some(&of_type))?;
                        }
                    }
                    // Without the policy's scope, whose own probe says
                    // whether it can hold here: to Cedar an `action in`
                    // reads through an entity, which level 0 has none of.
                    Test::Has { expr, level } => {
                        let id = format!("{i}/{e}/has");
                        probes.add(*level, id, &Value::Null, env, Some(expr))?;
                    }
                }
            }
        }
        probes.run(&supplied.validator(action, false)?, &mut found)?;
        if !declared.0.is_empty() {
            declared.run(&supplied.validator(action, true)?, &mut as_declared)?;
        }
    }
    for (i, (named, _, test)) in asked.iter().enumerate() {
        let (mut live, mut dead, mut lost) = (false, false, false);
        for e in 0..envs {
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
                    named,
                    "`in` an entity that the schema lets others be in",
                ))
            }
            Test::In(_) if dead && !live => {
                return Err(refusal(named, "`in` an entity of another type"))
            }
            Test::Has { .. } if dead => {
                return Err(refusal(
                    named,
                    "`has` on an entity other than the caller or the resource",
                ))
            }
            _ => {}
        }
    }
    Ok(())
}

/// A policy as a refusal names it, and where its test is.
struct Named {
    id: String,
    place: String,
}

fn refusal(Named { id, place }: &Named, what: &str) -> PolicyError {
    PolicyError::Invalid(format!(
        "policy `{id}`: it tests {what} ({place}), which a check can never answer: it \
         is given the attributes of the caller and of the resource, and no parents, \
         tags or other entities. Compare with `==`, test a set with `contains`, or \
         give the answer as a fact"
    ))
}

/// Where each test is, for its refusal: the line and column of its
/// operator, or of the policy when the operators found in the source are
/// not the tests of the parsed policy one for one.
fn places(tests: &Tests, located: Option<&Located>) -> Vec<String> {
    let say = |at: Position| format!("line {}, column {}", at.line, at.column);
    let Some(policy) = located else {
        return vec!["position unknown".into(); tests.found.len()];
    };
    let same = tests.in_order
        && tests.found.len() == policy.operators.len()
        && tests
            .found
            .iter()
            .zip(&policy.operators)
            .all(|((test, _), (source, _))| test == source);
    if same {
        return policy.operators.iter().map(|(_, at)| say(*at)).collect();
    }
    vec![format!("in the policy at {}", say(policy.start)); tests.found.len()]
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

/// The tests of a policy, in the order of its source.
struct Tests {
    /// Each operator, with its test. An `action in` has none, since the
    /// schema supplies the action hierarchy. It is listed all the same, so
    /// that these are every such operator in the source, and finding those
    /// takes no guess at which are the action's.
    found: Vec<(Operator, Option<Test>)>,
    /// Whether that order is known. Cedar's JSON form sorts a record's
    /// members by name, so it is not when two of them hold tests.
    in_order: bool,
}

/// Every such test in a policy's JSON form, its scope's included.
fn tests_in(policy: &Value) -> Tests {
    let mut out = Tests {
        found: Vec::new(),
        in_order: true,
    };
    for var in ["principal", "action", "resource"] {
        let scope = &policy[var];
        if var == "action" {
            if scope["op"] == "in" {
                out.found.push((Operator::In, None));
            }
            continue;
        }
        let within = if scope["op"] == "in" {
            scope
        } else {
            &scope["in"]
        };
        if let Some(entity) = within.get("entity") {
            let test = Test::In(json!({"in": {
                "left": {"Var": var},
                "right": {"Value": {"__entity": entity}},
            }}));
            out.found.push((Operator::In, Some(test)));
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

fn walk(expr: &Value, out: &mut Tests) {
    let Some((op, args)) = operator(expr) else {
        return;
    };
    let test = match op {
        "in" => {
            let of_action = args["left"] == json!({"Var": "action"});
            let test = (!of_action).then(|| Test::In(expr.clone()));
            Some((Operator::In, test))
        }
        "is" if args.get("in").is_some() => {
            let test = Test::In(json!({"in": {
                "left": args["left"], "right": args["in"],
            }}));
            Some((Operator::In, Some(test)))
        }
        "has" => {
            let test = Test::Has {
                expr: expr.clone(),
                level: u32::from(!starts_from_context(&args["left"])),
            };
            Some((Operator::Has, Some(test)))
        }
        "hasTag" | "getTag" => Some((Operator::Tag, Some(Test::Tag))),
        _ => None,
    };
    let mut operands = operands(op, args).into_iter();
    // Each of these operators stands after its left operand, the first.
    if test.is_some() {
        if let Some(left) = operands.next() {
            walk(left, out);
        }
    }
    out.found.extend(test);
    let mut holding = 0;
    for operand in operands {
        let before = out.found.len();
        walk(operand, out);
        holding += usize::from(out.found.len() > before);
    }
    if op == "Record" && holding > 1 {
        out.in_order = false;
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

/// An action, and a type of resource it applies to. The caller's type is
/// always janiform's, whatever other types the schema lets call the action,
/// and each probe says so.
struct Environment<'a> {
    action: &'a EntityUid,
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

/// Each action, with the types of resource it applies to.
fn environments(schema: &Schema) -> Vec<(&EntityUid, BTreeSet<String>)> {
    let resources = |action| {
        let types = schema.resources_for_action(action).into_iter().flatten();
        types.map(ToString::to_string).collect()
    };
    schema.actions().map(|a| (a, resources(a))).collect()
}

/// The host's schema with janiform's, less what a check cannot supply: no
/// entity type but an action has parents or tags. Every attribute is
/// required, so that a test taken out from behind the `has` that guards it
/// still has a type.
struct Supplied {
    ours: Value,
    host: Value,
}

impl Supplied {
    fn new(schema_src: &str) -> Result<Self, PolicyError> {
        let fragment = |src: &str| -> Result<Value, PolicyError> {
            let (fragment, _) =
                SchemaFragment::from_cedarschema_str(src).map_err(|e| internal(&e))?;
            let mut json = fragment.to_json_value().map_err(|e| internal(&e))?;
            for ty in members_of(&mut json, "entityTypes") {
                ty.remove("tags");
            }
            require_all(&mut json);
            Ok(json)
        };
        Ok(Self {
            ours: fragment(PRINCIPAL_SCHEMA)?,
            host: fragment(schema_src)?,
        })
    }

    /// A validator under this schema for policies on `action` alone: every
    /// other action stays declared, with its groups, and applies to
    /// nothing. With `parents`, the parents the host declares its entity
    /// types may have are kept, to tell what its policies mean by them.
    fn validator(&self, action: &EntityUid, parents: bool) -> Result<Validator, PolicyError> {
        let mut host = self.host.clone();
        if !parents {
            for ty in members_of(&mut host, "entityTypes") {
                ty.remove("memberOfTypes");
            }
        }
        let mut kept = false;
        for (ns, body) in host.as_object_mut().into_iter().flatten() {
            let of_type = match ns.as_str() {
                "" => "Action".to_string(),
                ns => format!("{ns}::Action"),
            };
            let of_type = action.type_name().to_string() == of_type;
            let actions = body.get_mut("actions").and_then(Value::as_object_mut);
            for (id, declared) in actions.into_iter().flatten() {
                if of_type && id == action.id().unescaped() {
                    kept = true;
                } else if let Some(declared) = declared.as_object_mut() {
                    declared.remove("appliesTo");
                }
            }
        }
        // With no action left to apply, Cedar would find every test
        // impossible, and all of them would pass as having nothing to say.
        if !kept {
            return Err(internal(&format!("no action {action} in the schema")));
        }
        let fragment = |json| SchemaFragment::from_json_value(json).map_err(|e| internal(&e));
        Schema::from_schema_fragments([fragment(self.ours.clone())?, fragment(host)?])
            .map(Validator::new)
            .map_err(|e| internal(&e))
    }
}

/// The declarations of `kind` in every namespace of a schema's JSON form.
fn members_of<'a>(
    schema: &'a mut Value,
    kind: &'a str,
) -> impl Iterator<Item = &'a mut Map<String, Value>> {
    let namespaces = schema.as_object_mut().into_iter();
    namespaces
        .flat_map(Map::values_mut)
        .filter_map(move |ns| ns.get_mut(kind)?.as_object_mut())
        .flat_map(Map::values_mut)
        .filter_map(Value::as_object_mut)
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
            "action": {"op": "==", "entity": {
                "type": env.action.type_name().to_string(),
                "id": env.action.id().unescaped(),
            }},
            "resource": {"op": "is", "entity_type": env.resource},
            "conditions": conditions,
        });
        let id = PolicyId::from_str(&id).map_err(|e| internal(&e))?;
        let probe = Policy::from_json(Some(id), probe).map_err(|e| internal(&e))?;
        self.0.entry(level).or_default().push(probe);
        Ok(())
    }

    fn run(&self, validator: &Validator, found: &mut Found) -> Result<(), PolicyError> {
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
        Ok(())
    }
}
