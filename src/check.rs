//! Policy checks: what a host asks janiform to decide, and the answer.

use crate::audit::AuditError;
use crate::principal::Principal;
use crate::session::StoreError;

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
    PolicyStore(#[source] StoreError),
    /// The request or its facts do not fit the schema, for example an
    /// unknown action, a missing attribute or a value of the wrong type.
    #[error("request does not fit the schema: {0}")]
    InvalidRequest(String),
    /// No policy store was attached with `Janiform::with_policies`.
    #[error("no policy store configured")]
    NotConfigured,
}
