//! The host's Cedar policies, parsed and validated against its schema.

use std::str::FromStr;

use cedar_policy::{PolicySet, Schema, SchemaFragment, ValidationMode, Validator};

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
    /// not declare it.
    ///
    /// # Errors
    ///
    /// - [`PolicyError::Schema`] when the schema does not parse or does not
    ///   form a valid schema together with janiform's principal type.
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
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ");
            return Err(PolicyError::Invalid(msg));
        }
        Ok(Self { set, schema })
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
    Schema::from_schema_fragments([ours, host]).map_err(|e| PolicyError::Schema(e.to_string()))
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
    /// A policy fails strict validation against the schema.
    #[error("policy fails validation: {0}")]
    Invalid(String),
}
