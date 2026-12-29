//! Policy checks: what a host asks janiform to decide, and the answer.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::str::FromStr;
use std::sync::Arc;
use std::time::SystemTime;

use cedar_policy::{
    AuthorizationError, Authorizer, Context, Entities, Entity, EntityId, EntityTypeName, EntityUid,
    Request, RestrictedExpression,
};

use crate::audit::{AuditError, AuditMode, AuditOutcome, AuditPoint, AuditRecord};
use crate::policy::{Policies, PolicyStore, PolicyStoreError};
use crate::principal::{Principal, VerifiedPrincipal};
use crate::Janiform;

/// The Cedar entity type a [`Principal`] is mapped to. Its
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

/// One fact value: a Cedar string, long, boolean, entity reference or set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FactValue {
    /// A Cedar `String`.
    String(String),
    /// A Cedar `Long`.
    Long(i64),
    /// A Cedar `Bool`.
    Bool(bool),
    /// A reference to a Cedar entity.
    Entity(EntityRef),
    /// A Cedar `Set`.
    Set(Vec<FactValue>),
}

impl From<&str> for FactValue {
    fn from(v: &str) -> Self {
        Self::String(v.to_string())
    }
}

impl From<String> for FactValue {
    fn from(v: String) -> Self {
        Self::String(v)
    }
}

impl From<i64> for FactValue {
    fn from(v: i64) -> Self {
        Self::Long(v)
    }
}

impl From<bool> for FactValue {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}

impl From<EntityRef> for FactValue {
    fn from(v: EntityRef) -> Self {
        Self::Entity(v)
    }
}

impl From<Vec<FactValue>> for FactValue {
    fn from(v: Vec<FactValue>) -> Self {
        Self::Set(v)
    }
}

/// A Cedar `Set` of `String`, for
/// [`VerifiedPrincipal::scopes`](crate::VerifiedPrincipal::scopes).
impl From<&BTreeSet<String>> for FactValue {
    fn from(v: &BTreeSet<String>) -> Self {
        Self::Set(v.iter().map(|s| Self::String(s.clone())).collect())
    }
}

/// What the host knows about the resource and the request, for policies to
/// decide on: the resource's attributes ([`Facts::attr`]) and the request
/// context ([`Facts::context`]). Both must fit the schema; a missing
/// required attribute or a value of the wrong type makes the check fail
/// with [`CheckError::InvalidRequest`] before any policy is evaluated.
///
/// Facts are the host's own trusted state, such as its record of who owns a
/// resource or which tenant it belongs to. They are never taken unverified
/// from the request a caller sent: a policy that decides on a fact trusts
/// whoever supplied it.
///
/// A fact can name another entity ([`EntityRef`]) but says nothing more
/// about it: not its attributes, its tags or its parents. A policy
/// compares such a reference, and [`Policies::parse`](crate::Policies::parse)
/// refuses one that looks behind it.
///
/// Facts describe the resource, never a principal. Every
/// `Janiform::Principal` entity in a check is built by janiform alone: the
/// caller's from the verified issuer and subject, and a resource of that
/// type from the issuer and subject its uid encodes. A fact can name a
/// principal ([`Facts::entity_of`]) but cannot set or change its
/// attributes: resource attributes given for a `Janiform::Principal`
/// resource, including the caller's own entity, fail the check with
/// [`CheckError::InvalidRequest`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    attrs: BTreeMap<String, FactValue>,
    context: BTreeMap<String, FactValue>,
}

impl Facts {
    /// No facts.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the resource attribute `name` to `value`.
    pub fn attr(mut self, name: impl Into<String>, value: impl Into<FactValue>) -> Self {
        self.attrs.insert(name.into(), value.into());
        self
    }

    /// Sets the request context field `name` to `value`.
    pub fn context(mut self, name: impl Into<String>, value: impl Into<FactValue>) -> Self {
        self.context.insert(name.into(), value.into());
        self
    }

    /// A reference to `principal`'s Cedar entity, encoded exactly as the
    /// principal of a check is, so that a policy comparing a fact with
    /// `principal` matches the same caller. The host never builds this
    /// reference itself. `principal` may be a [`Principal`] the host built,
    /// such as a resource's owner, or the caller: a [`VerifiedPrincipal`]
    /// reads as its [`Principal`], so `Facts::entity_of(&caller)` works.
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
    EntityRef::new(
        PRINCIPAL_TYPE,
        encode_principal_id(principal.issuer.as_str(), principal.subject.as_str()),
    )
}

/// The entity id of the principal with `issuer` and `subject`.
fn encode_principal_id(issuer: &str, subject: &str) -> String {
    format!("{}:{issuer}{subject}", issuer.len())
}

/// The issuer and subject a principal entity id encodes, or `None` when
/// `id` is not exactly what [`encode_principal_id`] produces for some
/// issuer and subject.
fn decode_principal_id(id: &str) -> Option<(&str, &str)> {
    let (len, rest) = id.split_once(':')?;
    let len: usize = len.parse().ok()?;
    let issuer = rest.get(..len)?;
    let subject = &rest[len..];
    (encode_principal_id(issuer, subject) == id).then_some((issuer, subject))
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
pub struct Checked {
    /// The policies' answer.
    pub decision: Decision,
    /// With [`crate::AuditMode::Required`], whether the sink acknowledged
    /// the check's audit record; `None` with
    /// [`crate::AuditMode::DiagnosticOnly`]. An Allow is returned only when
    /// the sink acknowledged it (an unacknowledged one is
    /// [`CheckError::AuditUnacknowledged`]), so `Some(Err(_))` comes only
    /// with [`Decision::Deny`], which a failed write does not change.
    pub audit: Option<Result<(), AuditError>>,
}

/// A check could not be completed, or its Allow could not be audited. No
/// decision is returned, so the host treats it as a refusal.
#[derive(Debug, thiserror::Error)]
pub enum CheckError {
    /// The policy store could not supply the current policies.
    #[error("policy store failed: {0}")]
    PolicyStore(#[source] PolicyStoreError),
    /// The request or its facts do not fit the schema, for example an
    /// unknown action, a missing attribute or a value of the wrong type, or
    /// the resource is a `Janiform::Principal` entity and the facts give
    /// it attributes or its id is not a principal uid.
    ///
    /// The message is Cedar's description of the problem with each of its
    /// causes, and may quote fact and context values. A host that logs it
    /// logs those values.
    #[error("request does not fit the schema: {0}")]
    InvalidRequest(String),
    /// No policy store was attached with [`Janiform::with_policies`].
    #[error("no policy store configured")]
    NotConfigured,
    /// With [`crate::AuditMode::Required`], the policies decided
    /// [`Decision::Allow`] but the sink did not acknowledge the check's
    /// audit record. The Allow is withheld, so a host that reads only the
    /// decision does not perform an operation its audit log cannot show.
    /// A Deny whose write failed is returned as a decision, with the
    /// failure in [`Checked::audit`], so `decision` is always
    /// [`Decision::Allow`] today. It is carried so that the error says, in
    /// diagnostics, what the policies decided; it is not to be enforced.
    #[error("the audit sink did not acknowledge the record of a {decision:?} decision: {error}")]
    AuditUnacknowledged {
        /// What the policies decided: always [`Decision::Allow`].
        decision: Decision,
        /// Why the sink did not acknowledge the record.
        #[source]
        error: AuditError,
    },
}

/// One evaluation of a request against a snapshot of the policies.
pub(crate) struct Evaluation {
    /// The decision janiform reports: Cedar's, except that any evaluation
    /// error makes it [`Decision::Deny`].
    pub(crate) decision: Decision,
    /// The policies whose evaluation raised an error, with Cedar's
    /// description of the error, before the decision is normalized.
    pub(crate) errors: Vec<String>,
    /// The ids of the policies that raised those errors: the ids Cedar
    /// assigns from each policy's position in the source (`policy0`,
    /// `policy1`, ...), which an `@id` annotation does not change.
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
    facts: &Facts,
) -> Result<Evaluation, String> {
    let (request, entities) = cedar_request(policies, principal, action, resource, facts)?;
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

/// The Cedar request and entities for one check, validated against the
/// snapshot's schema. The principal entity carries the verified issuer and
/// subject. A resource of type [`PRINCIPAL_TYPE`] carries the issuer and
/// subject its uid encodes, and takes no fact attributes; any other
/// resource carries the fact attributes.
fn cedar_request(
    policies: &Policies,
    principal: &Principal,
    action: &Action,
    resource: &Resource,
    facts: &Facts,
) -> Result<(Request, Entities), String> {
    let schema = policies.schema();
    let p = principal_entity(principal.issuer.as_str(), principal.subject.as_str())?;
    let a = uid("Action", action.name())?;
    let r = uid(resource.type_name(), resource.id())?;
    let context = Context::from_pairs(expressions(&facts.context)?).map_err(|e| describe(&e))?;
    let request =
        Request::new(p.uid(), a, r.clone(), context, Some(schema)).map_err(|e| describe(&e))?;
    let resource_entity = if r.type_name() == p.uid().type_name() {
        if !facts.attrs.is_empty() {
            return Err(format!(
                "resource facts given for a {PRINCIPAL_TYPE} entity, whose \
                 attributes janiform sets from its uid"
            ));
        }
        let Some((issuer, subject)) = decode_principal_id(resource.id()) else {
            return Err(format!(
                "the resource id is not a {PRINCIPAL_TYPE} uid (use Facts::entity_of)"
            ));
        };
        // The caller's own entity is already in the set, built the same way.
        (r != p.uid())
            .then(|| principal_entity(issuer, subject))
            .transpose()?
    } else {
        let attrs = expressions(&facts.attrs)?;
        Some(Entity::new(r, attrs, HashSet::new()).map_err(|e| describe(&e))?)
    };
    let entities = std::iter::once(p).chain(resource_entity);
    let entities = Entities::from_entities(entities, Some(schema)).map_err(|e| describe(&e))?;
    Ok((request, entities))
}

/// `err`'s message followed by the message of each error in its source
/// chain, so that a wrapper such as Cedar's "entity does not conform to the
/// schema" also says which attribute and why.
fn describe(err: &dyn std::error::Error) -> String {
    let mut msg = err.to_string();
    let mut source = err.source();
    while let Some(e) = source {
        msg.push_str(": ");
        msg.push_str(&e.to_string());
        source = e.source();
    }
    msg
}

fn expressions(
    facts: &BTreeMap<String, FactValue>,
) -> Result<HashMap<String, RestrictedExpression>, String> {
    facts
        .iter()
        .map(|(k, v)| Ok((k.clone(), expression(v)?)))
        .collect()
}

fn expression(value: &FactValue) -> Result<RestrictedExpression, String> {
    Ok(match value {
        FactValue::String(s) => RestrictedExpression::new_string(s.clone()),
        FactValue::Long(n) => RestrictedExpression::new_long(*n),
        FactValue::Bool(b) => RestrictedExpression::new_bool(*b),
        FactValue::Entity(e) => RestrictedExpression::new_entity_uid(uid(e.type_name(), e.id())?),
        FactValue::Set(items) => RestrictedExpression::new_set(
            items
                .iter()
                .map(expression)
                .collect::<Result<Vec<_>, _>>()?,
        ),
    })
}

fn uid(type_name: &str, id: &str) -> Result<EntityUid, String> {
    let ty = EntityTypeName::from_str(type_name).map_err(|e| describe(&e))?;
    Ok(EntityUid::from_type_name_and_id(ty, EntityId::new(id)))
}

/// The Cedar entity of the principal with `issuer` and `subject`, built by
/// janiform alone: its uid is [`principal_ref`]'s and its attributes are
/// the issuer and subject themselves.
fn principal_entity(issuer: &str, subject: &str) -> Result<Entity, String> {
    let r = encode_principal_id(issuer, subject);
    let attrs = HashMap::from([
        (
            "issuer".to_string(),
            RestrictedExpression::new_string(issuer.to_string()),
        ),
        (
            "subject".to_string(),
            RestrictedExpression::new_string(subject.to_string()),
        ),
    ]);
    Entity::new(uid(PRINCIPAL_TYPE, &r)?, attrs, HashSet::new()).map_err(|e| describe(&e))
}

impl Janiform {
    /// Attaches the store [`Janiform::check`] reads the policies from. Every
    /// check reads it again, so a policy change takes effect at the next
    /// check, without a new login.
    pub fn with_policies(mut self, store: Arc<dyn PolicyStore>) -> Self {
        self.policies = Some(store);
        self
    }

    /// Decides whether `caller` may perform `action` on `resource`,
    /// given the host's `facts`, under the policies the store currently
    /// holds. The host enforces the answer.
    ///
    /// The caller is a [`VerifiedPrincipal`], which only janiform's
    /// authentication makes: a handler receives it from the extractor
    /// that [`PrincipalLayer`](crate::PrincipalLayer) feeds. A
    /// [`Principal`] the host built names someone in the facts
    /// ([`Facts::entity_of`]) but cannot be the caller.
    ///
    /// Cedar denies by default: the answer is [`Decision::Allow`] only when
    /// a policy permits the request and none forbids it. A policy whose
    /// evaluation raises an error makes the answer [`Decision::Deny`], so an
    /// erroring `forbid` cannot let a `permit` through. The erroring
    /// policies are logged at `warn` by the ids Cedar assigns from their
    /// position in the policy source (`policy0` for the first, and so on);
    /// an `@id` annotation does not change them.
    ///
    /// Every check is an audit point: it emits one `janiform::audit`
    /// `tracing` event (`point = "check"`) naming the caller, the action,
    /// the resource and the decision, never a fact value or the session id.
    /// With [`AuditMode::Required`] it also writes one [`AuditRecord`] with
    /// the same fields and waits for the sink, with no timeout, before it
    /// returns. [`crate::OnAuditFailure`] is not consulted. An Allow the
    /// sink did not acknowledge is returned as
    /// [`CheckError::AuditUnacknowledged`], never as a decision, so a host
    /// that reads only [`Checked::decision`] does not proceed unaudited. A
    /// Deny is returned whatever the sink answered, with the answer in
    /// [`Checked::audit`]. A failed write is also logged at `warn`, with
    /// `withheld = true` when it withheld an Allow, on the
    /// `janiform::check` target, as login, callback and logout log theirs
    /// on `janiform::oidc`. The `tracing` event still names the policies'
    /// decision, so a withheld Allow shows `decision = "allow"` there; that
    /// is a diagnostic, not a grant. A check that ends in any other error
    /// writes an `Error` record too; a failed write of that record is only
    /// logged, since the caller already gets the error.
    ///
    /// A host that wraps `check` in its own timeout and gives up gets no
    /// decision, while the check's record, even one with decision
    /// [`Decision::Allow`], may already be in the sink.
    ///
    /// [`Decision::Allow`] says the operation is permitted, not that it was
    /// performed or committed.
    ///
    /// # Errors
    ///
    /// - [`CheckError::NotConfigured`] when no policy store was attached.
    /// - [`CheckError::PolicyStore`] when the store fails.
    /// - [`CheckError::InvalidRequest`] when the action, the resource or the
    ///   facts do not fit the schema, or the facts give attributes to a
    ///   `Janiform::Principal` resource.
    /// - [`CheckError::AuditUnacknowledged`] when, with
    ///   [`AuditMode::Required`], the policies allowed the request and the
    ///   sink did not acknowledge its record.
    ///
    /// None of them is a decision; a host treats each as a refusal.
    pub async fn check(
        &self,
        caller: &VerifiedPrincipal,
        action: &Action,
        resource: &Resource,
        facts: &Facts,
    ) -> Result<Checked, CheckError> {
        let event = Event {
            principal: caller.principal(),
            action,
            resource,
        };
        match self.decide(caller, action, resource, facts).await {
            Ok((decision, reason)) => {
                event.decided(decision, reason);
                let mut rec = event.record(AuditOutcome::Ok, reason, self.clock.now());
                rec.decision = Some(decision);
                let audit = self.write(rec).await;
                // The log keeps the lost record visible whatever the host
                // does with the answer, and says whether an Allow was
                // withheld for it.
                if let Some(Err(_)) = &audit {
                    tracing::warn!(
                        operation = "write",
                        point = ?AuditPoint::Check,
                        withheld = matches!(decision, Decision::Allow),
                        "audit write failed"
                    );
                }
                // An unaudited Allow is withheld, so that the safe path is
                // the one a host gets by reading only the decision. A Deny
                // is already safe and stays a decision.
                match (decision, audit) {
                    (Decision::Allow, Some(Err(error))) => {
                        Err(CheckError::AuditUnacknowledged { decision, error })
                    }
                    (decision, audit) => Ok(Checked { decision, audit }),
                }
            }
            Err((err, reason)) => {
                event.error(reason);
                let rec = event.record(AuditOutcome::Error, Some(reason), self.clock.now());
                // The caller already gets the error; a failed write of its
                // record is only logged.
                if let Some(Err(_)) = self.write(rec).await {
                    tracing::warn!(
                        operation = "write",
                        point = ?AuditPoint::Check,
                        "audit write failed"
                    );
                }
                Err(err)
            }
        }
    }

    /// Reads one policy snapshot and evaluates the request against it: the
    /// decision and, for a Deny forced by an evaluation error, the reason;
    /// or the error and its audit reason.
    async fn decide(
        &self,
        caller: &VerifiedPrincipal,
        action: &Action,
        resource: &Resource,
        facts: &Facts,
    ) -> Result<(Decision, Option<&'static str>), (CheckError, &'static str)> {
        let Some(store) = &self.policies else {
            return Err((CheckError::NotConfigured, "not_configured"));
        };
        // One snapshot (policies and schema together) for the whole check.
        let policies = match store.current().await {
            Ok(p) => p,
            Err(err) => {
                tracing::warn!(operation = "current", "policy store failed; no decision");
                return Err((CheckError::PolicyStore(err), "policy_store"));
            }
        };
        let eval = evaluate(&policies, caller.principal(), action, resource, facts)
            .map_err(|msg| (CheckError::InvalidRequest(msg), "invalid_request"))?;
        if eval.errors.is_empty() {
            return Ok((eval.decision, None));
        }
        // Positional Cedar ids (`policy0`, ...), the same ones
        // `PolicyError::Invalid` names.
        tracing::warn!(
            policies = ?eval.erroring,
            "policy evaluation raised an error; the decision is deny"
        );
        Ok((eval.decision, Some("policy_error")))
    }

    /// With required audit, writes `rec` to the sink and returns whether it
    /// was acknowledged; `None` with diagnostic-only audit. The host's
    /// [`crate::OnAuditFailure`] is not consulted: `check` decides from the
    /// result what its caller gets.
    async fn write(&self, rec: AuditRecord) -> Option<Result<(), AuditError>> {
        let AuditMode::Required { sink, .. } = &self.audit else {
            return None;
        };
        Some(sink.write(rec).await)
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

    /// The audit record for this check: the caller, the action and the
    /// resource, ids only.
    fn record(
        &self,
        outcome: AuditOutcome,
        reason: Option<&'static str>,
        at: SystemTime,
    ) -> AuditRecord {
        let mut rec = AuditRecord::new(AuditPoint::Check, outcome, at);
        rec.reason = reason;
        rec.subject = Some(self.principal.subject.clone());
        rec.issuer = Some(self.principal.issuer.clone());
        rec.action = Some(self.action.clone());
        rec.resource = Some(self.resource.clone());
        rec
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::principal::{IssuerId, SessionId, SubjectId};

    const SCHEMA: &str = r#"
        entity Note = { owner: Janiform::Principal };
        action read appliesTo {
            principal: [Janiform::Principal],
            resource: [Note],
            context: { who: Janiform::Principal },
        };
    "#;

    /// Case 10, for the Cedar side: the session id is in no part of the
    /// request or the entities, even where a fact names the caller.
    #[test]
    fn case_10_the_session_id_never_enters_the_cedar_request() {
        let session = "session-secret-5f2c";
        let p = Principal {
            subject: SubjectId::new("alice"),
            issuer: IssuerId::new("https://idp.test"),
            session: Some(SessionId::new(session)),
        };
        let policies = Policies::parse("", SCHEMA).unwrap();
        let facts = Facts::new()
            .attr("owner", Facts::entity_of(&p))
            .context("who", Facts::entity_of(&p));
        let (request, entities) = cedar_request(
            &policies,
            &p,
            &Action::new("read"),
            &Resource::new("Note", "n1"),
            &facts,
        )
        .unwrap();
        let seen = format!("{request:?} {entities:?} {}", entities.to_dot_str());
        assert!(seen.contains("alice"), "{seen}");
        assert!(!seen.contains(session), "{seen}");
    }

    proptest::proptest! {
        /// Decoding a principal entity id gives back the issuer and subject
        /// it was encoded from, so the resource entity janiform builds for a
        /// principal uid is that principal's.
        #[test]
        fn a_principal_id_decodes_to_its_issuer_and_subject(
            issuer in "[a#:0-9é]{0,6}",
            subject in "[a#:0-9é]{0,6}",
        ) {
            let id = encode_principal_id(&issuer, &subject);
            proptest::prop_assert_eq!(
                decode_principal_id(&id),
                Some((issuer.as_str(), subject.as_str()))
            );
        }
    }

    #[test]
    fn an_id_janiform_did_not_encode_decodes_to_nothing() {
        for id in [
            "",
            "alice",
            "x:alice",
            "9:short",
            "05:abcdef",
            "+5:abcdef",
            "-1:a",
            "1:",
            // A length that ends inside a multi-byte character.
            "1:é",
        ] {
            assert_eq!(decode_principal_id(id), None, "{id:?}");
        }
    }
}
