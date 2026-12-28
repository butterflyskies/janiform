//! The caller janiform authenticated: the one value a [`Principal`] becomes
//! only on janiform's own authentication paths.
//!
//! Its field is private to this module and its one constructor is
//! `pub(crate)`. The constructor's callers are the session path, after the
//! session is found live (`resolve` in `src/layer.rs`), and the bearer
//! path, after every check and the identity mapping (`Bearer::verify_with_peer` in
//! `src/bearer.rs`).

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
}

impl VerifiedPrincipal {
    /// `principal`, as janiform's authentication found it. Called only
    /// once a session is found live or a bearer token has passed every
    /// check.
    pub(crate) fn authenticated(principal: Principal) -> Self {
        Self { principal }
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
