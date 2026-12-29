//! The caller janiform authenticated: the one value a [`Principal`] becomes
//! only on janiform's own authentication paths.
//!
//! Its fields are private to this module and its two constructors are
//! `pub(crate)`, each with one caller: `by_session`, the session path, after
//! the session is found live (`resolve` in `src/layer.rs`), and `by_token`,
//! the bearer path, after every check and the identity mapping
//! (`Bearer::verify_with_peer` in `src/bearer.rs`).

use std::collections::BTreeSet;
use std::ops::Deref;

use super::Principal;

/// A caller janiform authenticated on this request: a live session found by
/// its cookie, or a bearer access token that passed every check (ADR-0001,
/// ADR-0010, ADR-0017).
///
/// Use the caller extracted for the request in hand. The value is owned and
/// can be cloned and kept, but [`Janiform::check`](crate::Janiform::check)
/// does not revalidate the session or token behind it, nor tie a caller
/// saved from one request to a later one: kept past its request, it may
/// outlive the session that produced it.
///
/// The path is [`PrincipalLayer`](crate::PrincipalLayer), which attaches
/// one to the request, then this type's extractor, which hands it to the
/// handler or answers with a [`PrincipalRejection`](crate::PrincipalRejection),
/// then [`Janiform::check`](crate::Janiform::check), which takes it as the
/// caller. [`require_principal`](crate::require_principal) refuses a request
/// that carries none. Nothing outside janiform can make one: there is no
/// public constructor and no conversion from a [`Principal`].
///
/// It reads as the [`Principal`] it holds, so it can name the caller
/// elsewhere: [`Facts::entity_of`](crate::Facts::entity_of) takes it as it
/// is, and [`VerifiedPrincipal::into_principal`] gives the plain value, for
/// example for [`Actor::Person`](crate::Actor::Person).
///
/// A [`Principal`] the host builds itself names a person and verifies
/// nothing. It serves as an actor, an owner in the facts, or a probe's
/// principal:
///
/// ```
/// use janiform::{Actor, IssuerId, Principal, SubjectId};
///
/// let plain = Principal {
///     subject: SubjectId::new("alice"),
///     issuer: IssuerId::new("https://idp.example"),
///     session: None,
/// };
/// let actor = Actor::Person(plain);
/// # let _ = actor;
/// ```
///
/// A handler's caller, from the extractor, is what a check takes:
///
/// ```
/// use janiform::{Action, Facts, Janiform, Resource, VerifiedPrincipal};
///
/// async fn edit(jf: &Janiform, caller: VerifiedPrincipal) {
///     let note = Resource::new("Notes::Note", "n1");
///     let _ = jf.check(&caller, &Action::new("edit"), &note, &Facts::new()).await;
/// }
/// ```
///
/// A policy can ask for scopes. The host passes the ones this request's
/// token grants as a fact, since they belong to the request and not to the
/// person:
///
/// ```
/// use janiform::{Action, Facts, Janiform, Resource, VerifiedPrincipal};
///
/// // policy:  permit (principal, action == Action::"edit", resource)
/// //          when { context.scopes.containsAll(["notes:read", "notes:write"]) };
/// async fn edit(jf: &Janiform, caller: VerifiedPrincipal) {
///     let mut facts = Facts::new();
///     if let Some(scopes) = caller.scopes() {
///         facts = facts.context("scopes", scopes);
///     }
///     let note = Resource::new("Notes::Note", "n1");
///     let _ = jf.check(&caller, &Action::new("edit"), &note, &facts).await;
/// }
/// ```
///
/// The same check with a [`Principal`] the host built does not compile:
///
/// ```compile_fail,E0308
/// use janiform::{Action, Facts, Janiform, Principal, Resource};
///
/// async fn edit(jf: &Janiform, caller: Principal) {
///     let note = Resource::new("Notes::Note", "n1");
///     let _ = jf.check(&caller, &Action::new("edit"), &note, &Facts::new()).await;
/// }
/// ```
///
/// Nor does turning one into the other:
///
/// ```compile_fail,E0277
/// use janiform::{IssuerId, Principal, SubjectId, VerifiedPrincipal};
///
/// let plain = Principal {
///     subject: SubjectId::new("alice"),
///     issuer: IssuerId::new("https://idp.example"),
///     session: None,
/// };
/// let caller: VerifiedPrincipal = plain.into();
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VerifiedPrincipal {
    principal: Principal,
    /// `None` for a session.
    scopes: Option<BTreeSet<String>>,
}

impl VerifiedPrincipal {
    /// The caller of a session found live. It has no scopes: no token
    /// authenticated it.
    pub(crate) fn by_session(principal: Principal) -> Self {
        Self {
            principal,
            scopes: None,
        }
    }

    /// The caller of a bearer token that has passed every check, with the
    /// scopes that token grants.
    pub(crate) fn by_token(principal: Principal, scopes: BTreeSet<String>) -> Self {
        Self {
            principal,
            scopes: Some(scopes),
        }
    }

    /// The scopes the bearer token on this request grants, or `None` for a
    /// caller authenticated by a session, which has no token. A token that
    /// grants nothing gives `Some` of an empty set.
    ///
    /// For a token janiform issued, these are the declared scopes it names
    /// and every scope they imply, by the declaration in force when the
    /// request arrived: exactly the names [`Scopes::satisfies`](crate::Scopes::satisfies)
    /// accepts (ADR-0015). For another issuer's token, they are the names in
    /// its `scope` claim, since janiform knows no relation between them.
    ///
    /// They belong to this request, not to the person: another token of the
    /// same person can grant others. So two callers with the same
    /// [`principal`](Self::principal) and different scopes are not equal,
    /// and [`into_principal`](Self::into_principal) drops them.
    ///
    /// To decide on them in a policy, pass them as a
    /// [context fact](crate::Facts::context), as in the example above. In a
    /// schema for requests that always carry a token, declare the field
    /// required (`scopes: Set<String>`): a check that leaves it out then
    /// fails, whatever the policies say. Where sessions and tokens share a
    /// schema it has to be optional (`scopes?: Set<String>`), and a policy
    /// cannot tell a session from a check that forgot to pass a token's
    /// scopes. There, a `forbid` guarded by `context has scopes` does not
    /// apply to such a check, so name the scopes in the `permit` instead.
    ///
    /// A policy refusal is the host's to answer: it carries no
    /// `insufficient_scope` challenge.
    pub fn scopes(&self) -> Option<&BTreeSet<String>> {
        self.scopes.as_ref()
    }

    /// The caller's identity.
    pub fn principal(&self) -> &Principal {
        &self.principal
    }

    /// The caller's identity, as a plain [`Principal`].
    pub fn into_principal(self) -> Principal {
        self.principal
    }
}

impl Deref for VerifiedPrincipal {
    type Target = Principal;

    fn deref(&self) -> &Principal {
        &self.principal
    }
}

impl From<VerifiedPrincipal> for Principal {
    fn from(caller: VerifiedPrincipal) -> Self {
        caller.principal
    }
}
