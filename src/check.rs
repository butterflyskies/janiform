//! Policy checks: what a host asks janiform to decide, and the answer.

use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::sync::Arc;

use cedar_policy::{
    AuthorizationError, Authorizer, Context, Entities, Entity, EntityId, EntityTypeName, EntityUid,
    Request, RestrictedExpression,
};

use crate::audit::AuditError;
use crate::policy::{Policies, PolicyStore, PolicyStoreError};
use crate::principal::Principal;
use crate::Janiform;

/// The Cedar entity type a verified [`Principal`] is mapped to. Its
/// attributes are `issuer` and `subject`.
pub(crate) const PRINCIPAL_TYPE: &str = "Janiform::Principal";

/// The operation a caller asks to perform, named as in the host's Cedar
/// schema. `Action::new("read")` is the Cedar action `Action::"read"`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Action(String);

impl Action {
    /// The action called `name`.
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    /// The action's name.
    pub fn name(&self) -> &str {
        &self.0
    }
}

/// What a caller asks to act on: a Cedar entity type from the host's schema
/// (for example `Notes::Note`) and the host's id for the resource.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Resource {
    type_name: String,
    id: String,
}

impl Resource {
    /// The resource of type `type_name` with id `id`.
    pub fn new(type_name: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            type_name: type_name.into(),
            id: id.into(),
        }
    }

    /// The resource's Cedar entity type.
    pub fn type_name(&self) -> &str {
        &self.type_name
    }

    /// The resource's id.
    pub fn id(&self) -> &str {
        &self.id
    }
}

/// A reference to a Cedar entity, by type and id, for use as a fact value.
///
/// A reference names an entity; it carries none of its attributes and
/// confers no authority over them.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EntityRef {
    type_name: String,
    id: String,
}

impl EntityRef {
    /// The entity of type `type_name` with id `id`. To refer to a principal,
    /// use [`Facts::entity_of`], which encodes it the way the request does.
    pub fn new(type_name: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            type_name: type_name.into(),
            id: id.into(),
        }
    }

    /// The entity's Cedar type.
    pub fn type_name(&self) -> &str {
        &self.type_name
    }

    /// The entity's id.
    pub fn id(&self) -> &str {
        &self.id
    }
}

/// What the host knows about the resource and the request, for policies to
/// decide on.
///
/// Facts are the host's own trusted state, such as its record of who owns a
/// resource. They are never taken unverified from the request a caller sent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {}

impl Facts {
    /// No facts.
    pub fn new() -> Self {
        Self::default()
    }

    /// A reference to `principal`'s Cedar entity, encoded exactly as the
    /// principal of a check is, so that a policy comparing a fact with
    /// `principal` matches the same caller. The host never builds this
    /// reference itself.
    pub fn entity_of(principal: &Principal) -> EntityRef {
        principal_ref(principal)
    }
}

/// The Cedar entity a principal is mapped to: type [`PRINCIPAL_TYPE`], and
/// an id made of the issuer's length in bytes, `:`, the issuer and the
/// subject. The length prefix makes the mapping injective whatever
/// characters the issuer and subject contain. The session id is not part
/// of it.
pub(crate) fn principal_ref(principal: &Principal) -> EntityRef {
    let issuer = principal.issuer.as_str();
    let subject = principal.subject.as_str();
    EntityRef::new(
        PRINCIPAL_TYPE,
        format!("{}:{issuer}{subject}", issuer.len()),
    )
}

/// The policies' answer. The host enforces it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Decision {
    /// A policy permits the request and none forbids it.
    Allow,
    /// No policy permits the request, a policy forbids it, or a policy
    /// could not be evaluated.
    Deny,
}

/// The result of a completed check.
///
/// [`Decision::Allow`] says that the caller may perform the operation. It
/// does not say that the operation was performed or committed.
#[derive(Debug)]
#[non_exhaustive]
pub struct Checked {
    /// The policies' answer.
    pub decision: Decision,
    /// With [`crate::AuditMode::Required`], whether the sink acknowledged
    /// the check's audit record; `None` with
    /// [`crate::AuditMode::DiagnosticOnly`]. A failed write does not change
    /// `decision`: the host decides what to do with it.
    pub audit: Option<Result<(), AuditError>>,
}

/// A check could not be completed. No decision was made, so the host treats
/// it as a refusal.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CheckError {
    /// The policy store could not supply the current policies.
    #[error("policy store failed: {0}")]
    PolicyStore(#[source] PolicyStoreError),
    /// The request or its facts do not fit the schema, for example an
    /// unknown action, a missing attribute or a value of the wrong type.
    #[error("request does not fit the schema: {0}")]
    InvalidRequest(String),
    /// No policy store was attached with [`Janiform::with_policies`].
    #[error("no policy store configured")]
    NotConfigured,
}

/// One evaluation of a request against a snapshot of the policies.
pub(crate) struct Evaluation {
    /// The decision janiform reports: Cedar's, except that any evaluation
    /// error makes it [`Decision::Deny`].
    pub(crate) decision: Decision,
    /// The policies whose evaluation raised an error, with Cedar's
    /// description of the error, before the decision is normalized.
    pub(crate) errors: Vec<String>,
    /// The ids of the policies that raised those errors.
    pub(crate) erroring: Vec<String>,
}

/// Builds the Cedar request for `principal` acting on `resource` and
/// evaluates it against `policies`. The request is validated against the
/// schema the policies were validated against.
///
/// # Errors
///
/// Cedar's description of the problem when the request does not fit the
/// schema.
pub(crate) fn evaluate(
    policies: &Policies,
    principal: &Principal,
    action: &Action,
    resource: &Resource,
    _facts: &Facts,
) -> Result<Evaluation, String> {
    let schema = policies.schema();
    let p = principal_entity(principal)?;
    let a = uid("Action", action.name())?;
    let r = uid(resource.type_name(), resource.id())?;
    let request =
        Request::new(p.uid(), a, r, Context::empty(), Some(schema)).map_err(|e| e.to_string())?;
    let entities = Entities::from_entities([p], Some(schema)).map_err(|e| e.to_string())?;
    let response = Authorizer::new().is_authorized(&request, policies.set(), &entities);
    let diagnostics = response.diagnostics();
    let errors: Vec<String> = diagnostics.errors().map(ToString::to_string).collect();
    let erroring = diagnostics
        .errors()
        .map(|e| match e {
            AuthorizationError::PolicyEvaluationError(e) => e.policy_id().to_string(),
        })
        .collect();
    let decision = if !errors.is_empty() {
        Decision::Deny
    } else {
        match response.decision() {
            cedar_policy::Decision::Allow => Decision::Allow,
            cedar_policy::Decision::Deny => Decision::Deny,
        }
    };
    Ok(Evaluation {
        decision,
        errors,
        erroring,
    })
}

fn uid(type_name: &str, id: &str) -> Result<EntityUid, String> {
    let ty = EntityTypeName::from_str(type_name).map_err(|e| e.to_string())?;
    Ok(EntityUid::from_type_name_and_id(ty, EntityId::new(id)))
}

/// The principal's Cedar entity, built by janiform alone from the verified
/// issuer and subject.
fn principal_entity(principal: &Principal) -> Result<Entity, String> {
    let r = principal_ref(principal);
    let attrs = HashMap::from([
        (
            "issuer".to_string(),
            RestrictedExpression::new_string(principal.issuer.as_str().to_string()),
        ),
        (
            "subject".to_string(),
            RestrictedExpression::new_string(principal.subject.as_str().to_string()),
        ),
    ]);
    Entity::new(uid(r.type_name(), r.id())?, attrs, HashSet::new()).map_err(|e| e.to_string())
}

impl Janiform {
    /// Attaches the store [`Janiform::check`] reads the policies from. Every
    /// check reads it again, so a policy change takes effect at the next
    /// check, without a new login.
    pub fn with_policies(mut self, store: Arc<dyn PolicyStore>) -> Self {
        self.policies = Some(store);
        self
    }

    /// Decides whether `principal` may perform `action` on `resource`,
    /// given the host's `facts`, under the policies the store currently
    /// holds. The host enforces the answer.
    ///
    /// Cedar denies by default: the answer is [`Decision::Allow`] only when
    /// a policy permits the request and none forbids it. A policy whose
    /// evaluation raises an error makes the answer [`Decision::Deny`], so an
    /// erroring `forbid` cannot let a `permit` through.
    ///
    /// Every check is an audit point: it emits one `janiform::audit`
    /// `tracing` event (`point = "check"`) naming the caller, the action,
    /// the resource and the decision, never a fact value or the session id.
    ///
    /// [`Decision::Allow`] says the operation is permitted, not that it was
    /// performed or committed.
    ///
    /// # Errors
    ///
    /// - [`CheckError::NotConfigured`] when no policy store was attached.
    /// - [`CheckError::PolicyStore`] when the store fails.
    /// - [`CheckError::InvalidRequest`] when the action, the resource or the
    ///   facts do not fit the schema.
    ///
    /// None of them is a decision; a host treats each as a refusal.
    pub async fn check(
        &self,
        principal: &Principal,
        action: &Action,
        resource: &Resource,
        facts: &Facts,
    ) -> Result<Checked, CheckError> {
        let event = Event {
            principal,
            action,
            resource,
        };
        let Some(store) = &self.policies else {
            event.error("not_configured");
            return Err(CheckError::NotConfigured);
        };
        // One snapshot (policies and schema together) for the whole check.
        let policies = match store.current().await {
            Ok(p) => p,
            Err(err) => {
                tracing::warn!(error = %err, "policy store failed; no decision");
                event.error("policy_store");
                return Err(CheckError::PolicyStore(err));
            }
        };
        let eval = match evaluate(&policies, principal, action, resource, facts) {
            Ok(eval) => eval,
            Err(msg) => {
                event.error("invalid_request");
                return Err(CheckError::InvalidRequest(msg));
            }
        };
        let reason = if eval.errors.is_empty() {
            None
        } else {
            tracing::warn!(
                policies = ?eval.erroring,
                "policy evaluation raised an error; the decision is deny"
            );
            Some("policy_error")
        };
        event.decided(eval.decision, reason);
        Ok(Checked {
            decision: eval.decision,
            audit: None,
        })
    }
}

/// The `janiform::audit` event for one check. It carries ids and the
/// decision only.
struct Event<'a> {
    principal: &'a Principal,
    action: &'a Action,
    resource: &'a Resource,
}

impl Event<'_> {
    fn decided(&self, decision: Decision, reason: Option<&'static str>) {
        let decision = match decision {
            Decision::Allow => "allow",
            Decision::Deny => "deny",
        };
        let (subject, issuer, action, resource_type, resource_id) = self.ids();
        if reason.is_some() {
            tracing::warn!(
                target: "janiform::audit",
                point = "check",
                outcome = "ok",
                decision,
                reason,
                subject,
                issuer,
                action,
                resource_type,
                resource_id,
            );
        } else {
            tracing::info!(
                target: "janiform::audit",
                point = "check",
                outcome = "ok",
                decision,
                subject,
                issuer,
                action,
                resource_type,
                resource_id,
            );
        }
    }

    fn error(&self, reason: &'static str) {
        let (subject, issuer, action, resource_type, resource_id) = self.ids();
        tracing::error!(
            target: "janiform::audit",
            point = "check",
            outcome = "error",
            reason,
            subject,
            issuer,
            action,
            resource_type,
            resource_id,
        );
    }

    fn ids(&self) -> (&str, &str, &str, &str, &str) {
        (
            self.principal.subject.as_str(),
            self.principal.issuer.as_str(),
            self.action.name(),
            self.resource.type_name(),
            self.resource.id(),
        )
    }
}
