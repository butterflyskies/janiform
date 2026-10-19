//! The host's Cedar policies, parsed and validated against its schema.

use std::str::FromStr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use cedar_policy::{EntityTypeName, PolicySet, Schema, SchemaFragment, ValidationMode, Validator};

use crate::check::{evaluate, Action, Decision, Facts, Resource, PRINCIPAL_TYPE};
use crate::principal::Principal;
use crate::BoxFut;

/// The namespace janiform's own Cedar types live in. A host schema refers
/// to the types in it and declares nothing in it or in a namespace nested
/// under it, so janiform can add types there without colliding with a
/// host's.
const RESERVED_NAMESPACE: &str = "Janiform";

/// The Cedar schema janiform contributes to every host schema: the entity
/// type a verified [`crate::Principal`] is mapped to. Host schemas name it
/// as `Janiform::Principal` and must not declare it themselves.
const PRINCIPAL_SCHEMA: &str = r#"
namespace Janiform {
    entity Principal = { issuer: String, subject: String };
}
"#;

/// A Cedar policy set, parsed and strictly validated against the host's
/// schema, together with that schema.
///
/// The only way to build one is [`Policies::parse`], so a set that does not
/// parse or does not validate never reaches a policy store, and every check
/// reads a policy set and the schema it was validated against as one value.
#[derive(Clone)]
pub struct Policies {
    set: PolicySet,
    schema: Schema,
}

impl Policies {
    /// Parses `policy_src` (Cedar policy syntax) and `schema_src` (Cedar
    /// schema syntax), then validates the policies against the schema in
    /// strict mode.
    ///
    /// Janiform adds the `Janiform::Principal` entity type, with `String`
    /// attributes `issuer` and `subject`, to the host's schema. The host
    /// schema refers to it (for example in an action's `appliesTo`) and does
    /// not declare it. The `Janiform` namespace, and every namespace nested
    /// under it, is reserved for janiform: a host schema declares nothing
    /// there. Every action that names principal types must include
    /// `Janiform::Principal`, since the principal of every check is one.
    ///
    /// # Errors
    ///
    /// - [`PolicyError::Schema`] when the schema does not parse, declares
    ///   anything in the `Janiform` namespace, or does not form a valid
    ///   schema together with janiform's principal type. Also when an
    ///   action lists principal types none of which is
    ///   `Janiform::Principal` (the message names every such action), or
    ///   when no action applies to `Janiform::Principal`.
    /// - [`PolicyError::Syntax`] when the policies do not parse.
    /// - [`PolicyError::Invalid`] when a policy fails strict validation
    ///   against the schema, for example by naming an unknown action or
    ///   attribute or comparing values of different types.
    pub fn parse(policy_src: &str, schema_src: &str) -> Result<Self, PolicyError> {
        let schema = schema(schema_src)?;
        let set =
            PolicySet::from_str(policy_src).map_err(|e| PolicyError::Syntax(e.to_string()))?;
        let result = Validator::new(schema.clone()).validate(&set, ValidationMode::Strict);
        if !result.validation_passed() {
            let msg = result
                .validation_errors()
                .map(|e| format!("policy `{}`: {e}", e.policy_id()))
                .collect::<Vec<_>>()
                .join("; ");
            return Err(PolicyError::Invalid(msg));
        }
        Ok(Self { set, schema })
    }

    pub(crate) fn set(&self) -> &PolicySet {
        &self.set
    }

    pub(crate) fn schema(&self) -> &Schema {
        &self.schema
    }
}

impl std::fmt::Debug for Policies {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Policies")
            .field("policies", &self.set.policies().count())
            .field("actions", &self.schema.actions().count())
            .finish_non_exhaustive()
    }
}

fn schema(schema_src: &str) -> Result<Schema, PolicyError> {
    let fragment = |src: &str| {
        SchemaFragment::from_cedarschema_str(src)
            .map(|(fragment, _warnings)| fragment)
            .map_err(|e| PolicyError::Schema(e.to_string()))
    };
    let ours = fragment(PRINCIPAL_SCHEMA)?;
    let host = fragment(schema_src)?;
    let reserved = host.namespaces().flatten().find(|ns| {
        let ns = ns.to_string();
        ns == RESERVED_NAMESPACE || ns.starts_with(&format!("{RESERVED_NAMESPACE}::"))
    });
    if let Some(ns) = reserved {
        return Err(PolicyError::Schema(format!(
            "namespace `{ns}` is reserved for janiform; declare host types in another namespace"
        )));
    }
    let schema = Schema::from_schema_fragments([ours, host])
        .map_err(|e| PolicyError::Schema(e.to_string()))?;
    reachable(&schema)?;
    Ok(schema)
}

/// Refuses a schema with an action `check` can never decide. `check`'s
/// principal is always a [`PRINCIPAL_TYPE`], so an action whose principal
/// types leave it out fails every request; refusing it here moves that
/// failure from each check to load time. An action with no principal types
/// (a group used only through `in`) is allowed, but at least one action
/// must apply to [`PRINCIPAL_TYPE`].
fn reachable(schema: &Schema) -> Result<(), PolicyError> {
    let ours =
        EntityTypeName::from_str(PRINCIPAL_TYPE).map_err(|e| PolicyError::Schema(e.to_string()))?;
    let mut unreachable = Vec::new();
    let mut applies = false;
    for action in schema.actions() {
        let principals: Vec<&EntityTypeName> = schema
            .principals_for_action(action)
            .into_iter()
            .flatten()
            .collect();
        if principals.contains(&&ours) {
            applies = true;
        } else if !principals.is_empty() {
            unreachable.push(action.to_string());
        }
    }
    if !unreachable.is_empty() {
        unreachable.sort();
        return Err(PolicyError::Schema(format!(
            "{} never applies to {PRINCIPAL_TYPE}, the principal of every check; \
             add {PRINCIPAL_TYPE} to its principal types",
            unreachable.join(", ")
        )));
    }
    if !applies {
        return Err(PolicyError::Schema(format!(
            "no action applies to {PRINCIPAL_TYPE}, the principal of every check"
        )));
    }
    Ok(())
}

/// [`Policies::parse`] refused the policies or the schema. Each variant
/// carries Cedar's description of the problem.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PolicyError {
    /// The schema does not parse, or does not form a valid schema.
    #[error("invalid schema: {0}")]
    Schema(String),
    /// The policies do not parse.
    #[error("policy syntax error: {0}")]
    Syntax(String),
    /// A policy fails strict validation against the schema. The message
    /// names each failing policy by the id Cedar assigns it from its
    /// position in the policy source: `policy0` for the first, `policy1`
    /// for the second, and so on.
    #[error("policy fails validation: {0}")]
    Invalid(String),
}

/// A policy store backend failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PolicyStoreError {
    /// The backend reported an error.
    #[error("policy store backend error: {0}")]
    Backend(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// Host-supplied policy storage, read on every check.
///
/// It hands out [`Policies`] only, so whatever backs it, every policy set a
/// check sees was parsed and validated by [`Policies::parse`].
pub trait PolicyStore: Send + Sync + 'static {
    /// The policies in force now. A check reads this once and decides
    /// entirely on the snapshot it returns.
    fn current(&self) -> BoxFut<'_, Result<Arc<Policies>, PolicyStoreError>>;
}

/// An in-process policy store whose policies the host replaces at run time.
///
/// Each check reads one snapshot. A [`MemoryPolicyStore::replace`] during
/// a check affects the next check, never one already reading.
///
/// The host may register [`Probe`]s: requests whose evaluation a candidate
/// policy set must survive before it goes live. Probes show that the
/// registered scenarios evaluate without error and keep their required
/// decisions. They say nothing about requests nobody registered, for which
/// a policy that raises an error still makes the decision
/// [`Decision::Deny`].
pub struct MemoryPolicyStore {
    live: ArcSwap<Policies>,
    probes: Vec<Probe>,
}

impl MemoryPolicyStore {
    /// A store holding `policies`, with no probes.
    pub fn new(policies: Policies) -> Self {
        Self {
            live: ArcSwap::from_pointee(policies),
            probes: Vec::new(),
        }
    }

    /// Registers `probes`, which every later [`MemoryPolicyStore::replace`]
    /// runs against its candidate.
    ///
    /// # Errors
    ///
    /// [`ReplaceError`] when the policies the store already holds fail a
    /// probe, so that a store with probes never starts from a set that
    /// would not have been let in.
    pub fn with_probes(mut self, probes: Vec<Probe>) -> Result<Self, ReplaceError> {
        gate(&self.live.load(), &probes)?;
        self.probes = probes;
        Ok(self)
    }

    /// Puts `policies` in force from the next check on.
    ///
    /// # Errors
    ///
    /// [`ReplaceError`] when a registered probe raises an error under
    /// `policies`, or a probe's required decision changes. The policies in
    /// force stay as they were.
    pub fn replace(&self, policies: Policies) -> Result<(), ReplaceError> {
        gate(&policies, &self.probes)?;
        self.live.store(Arc::new(policies));
        Ok(())
    }
}

impl std::fmt::Debug for MemoryPolicyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryPolicyStore")
            .field("live", &self.live.load())
            .field("probes", &self.probes.len())
            .finish()
    }
}

impl PolicyStore for MemoryPolicyStore {
    fn current(&self) -> BoxFut<'_, Result<Arc<Policies>, PolicyStoreError>> {
        let snapshot = self.live.load_full();
        Box::pin(async move { Ok(snapshot) })
    }
}

/// Evaluates every probe against `candidate`. The raw evaluation errors are
/// read before the decision is normalized, so a probe whose expected
/// decision is Deny still refuses a candidate that only reaches Deny by
/// raising an error.
fn gate(candidate: &Policies, probes: &[Probe]) -> Result<(), ReplaceError> {
    for probe in probes {
        let eval = evaluate(
            candidate,
            &probe.principal,
            &probe.action,
            &probe.resource,
            &probe.facts,
        )
        .map_err(|message| ReplaceError::ProbeErrored {
            probe: probe.name.clone(),
            message,
        })?;
        if !eval.errors.is_empty() {
            return Err(ReplaceError::ProbeErrored {
                probe: probe.name.clone(),
                message: eval.errors.join("; "),
            });
        }
        if let Some(expected) = probe.must {
            if eval.decision != expected {
                return Err(ReplaceError::ProbeChanged {
                    probe: probe.name.clone(),
                    expected,
                    got: eval.decision,
                });
            }
        }
    }
    Ok(())
}

/// A request a candidate policy set must evaluate without error before
/// [`MemoryPolicyStore::replace`] puts it in force, optionally with the
/// decision it must keep.
#[derive(Debug, Clone)]
pub struct Probe {
    name: String,
    principal: Principal,
    action: Action,
    resource: Resource,
    facts: Facts,
    must: Option<Decision>,
}

impl Probe {
    /// A probe called `name`: `principal` performing `action` on `resource`
    /// with `facts`. Without [`Probe::must_hold`], it only has to evaluate
    /// without error.
    pub fn new(
        name: impl Into<String>,
        principal: Principal,
        action: Action,
        resource: Resource,
        facts: Facts,
    ) -> Self {
        Self {
            name: name.into(),
            principal,
            action,
            resource,
            facts,
            must: None,
        }
    }

    /// Requires every candidate to decide this probe as `decision`.
    pub fn must_hold(mut self, decision: Decision) -> Self {
        self.must = Some(decision);
        self
    }
}

/// [`MemoryPolicyStore::replace`] refused a candidate; the policies in
/// force are unchanged.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ReplaceError {
    /// The probe's request does not fit the candidate's schema, or a policy
    /// raised an error evaluating it. The message may contain the probe's
    /// fact and context values, so a host that logs this error logs them.
    #[error("probe {probe:?} errors under the candidate: {message}")]
    ProbeErrored {
        /// The probe's name.
        probe: String,
        /// Cedar's description of the error, with its causes. It may quote
        /// the probe's fact and context values.
        message: String,
    },
    /// The candidate decides the probe differently from its required
    /// decision.
    #[error("probe {probe:?} must be {expected:?}, the candidate decides {got:?}")]
    ProbeChanged {
        /// The probe's name.
        probe: String,
        /// The decision the probe requires.
        expected: Decision,
        /// The candidate's decision.
        got: Decision,
    },
}
