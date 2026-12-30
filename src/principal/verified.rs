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

use super::{ClientId, IssuerId, Principal};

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
/// A policy can also tell the person from an app acting for them. The host
/// passes the token's client, both its [issuer](TokenClient::issuer) and
/// its [id](TokenClient::id), since an id means something only under the
/// issuer that gave it. A session has no client. An empty id says so, since
/// no token has one:
///
/// ```
/// use janiform::{Action, Facts, Janiform, Resource, VerifiedPrincipal};
///
/// // schema:  context: { client_issuer: String, client_id: String }
/// // policy:  permit (principal, action, resource);
/// //          forbid (principal, action == Action::"delete", resource)
/// //          when { context.client_issuer == "https://app.example/oauth"
/// //                 && context.client_id == "slack-agent" };
/// async fn delete(jf: &Janiform, caller: VerifiedPrincipal) {
///     let (issuer, id) = match caller.client() {
///         Some(client) => (client.issuer().as_str(), client.id().as_str()),
///         None => ("", ""),
///     };
///     let facts = Facts::new()
///         .context("client_issuer", issuer)
///         .context("client_id", id);
///     let note = Resource::new("Notes::Note", "n1");
///     let _ = jf.check(&caller, &Action::new("delete"), &note, &facts).await;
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
    /// `None` for a session.
    client: Option<TokenClient>,
}

/// The client a bearer token was issued to: the token's issuer and the
/// client id it names, from [`VerifiedPrincipal::client`].
///
/// The two are one name. Two issuers can each have a client called
/// `slack-agent`, so compare both.
///
/// # What the id proves
///
/// The token is genuine, and its issuer issued it to this client. That is
/// about when it was issued, **not about who presents it now**: whoever
/// holds an ordinary bearer token can use it (RFC 6750 section 1.2). How
/// sure the issuer was of the client then depends on the client:
///
/// - A **public client** of janiform's (ADR-0016) identifies itself by its
///   `client_id` and does not authenticate, so anyone can present that id
///   (RFC 6749 section 2.2). It is a claim, not proof. A policy must not
///   grant anything because of it, and a policy that refuses it does not
///   stop an app that presents another public client's.
/// - A **confidential client** of janiform's authenticated at the token
///   endpoint, with a signed assertion, when the token was issued.
/// - For another issuer's token, the id is what that issuer vouches for.
///
/// This type does not say which of the three it is: the host knows its own
/// clients and its issuer.
///
/// Only janiform makes one, for the reason only janiform makes a
/// [`VerifiedPrincipal`]:
///
/// ```compile_fail,E0451
/// use janiform::{ClientId, IssuerId, TokenClient};
///
/// let client = TokenClient {
///     issuer: IssuerId::new("https://app.example/oauth"),
///     id: ClientId::new("slack-agent"),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TokenClient {
    issuer: IssuerId,
    id: ClientId,
}

impl TokenClient {
    /// Who issued the token: its checked `iss`. This is not always the
    /// [`Principal`]'s issuer. When janiform issued the token to act for a
    /// person, the principal's issuer is the identity provider that person
    /// signed in with (ADR-0017), and this is janiform's own authorization
    /// server.
    pub fn issuer(&self) -> &IssuerId {
        &self.issuer
    }

    /// The token's `client_id`, never empty.
    pub fn id(&self) -> &ClientId {
        &self.id
    }
}

impl VerifiedPrincipal {
    /// The caller of a session found live. It has no scopes and no client:
    /// no token authenticated it.
    pub(crate) fn by_session(principal: Principal) -> Self {
        Self {
            principal,
            scopes: None,
            client: None,
        }
    }

    /// The caller of a bearer token that has passed every check, with the
    /// scopes that token grants, and its checked `iss` and `client_id`.
    /// `token_issuer` is not `principal.issuer`, which may be the person's
    /// upstream.
    pub(crate) fn by_token(
        principal: Principal,
        scopes: BTreeSet<String>,
        token_issuer: IssuerId,
        client_id: ClientId,
    ) -> Self {
        Self {
            principal,
            scopes: Some(scopes),
            client: Some(TokenClient {
                issuer: token_issuer,
                id: client_id,
            }),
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

    /// The client the bearer token on this request was issued to, or `None`
    /// for a caller authenticated by a session, which has no token.
    ///
    /// It tells a person's session from an app acting for that person, where
    /// the [`principal`](Self::principal) has the same subject and issuer
    /// for both. When janiform issues a token to a client acting for
    /// itself, the client's id is also the subject, and the token's issuer
    /// also the principal's. Another issuer may choose a different subject.
    ///
    /// **It names who the token was issued to, not who presents it now**,
    /// and a public client's id is a claim, not proof: see [`TokenClient`].
    ///
    /// It belongs to this request, not to the person. So two callers with
    /// the same [`principal`](Self::principal) and different clients are not
    /// equal, and [`into_principal`](Self::into_principal) drops it.
    ///
    /// To decide on it in a policy, pass its issuer and its id as
    /// [context facts](crate::Facts::context), as in the example above.
    /// Declare both fields required, even where sessions and tokens share a
    /// schema, and pass an empty id for a session: a check that forgets them
    /// then fails with [`CheckError::InvalidRequest`](crate::CheckError::InvalidRequest),
    /// whatever the policies say. With optional fields, a check that forgot
    /// them looks like a session's: a `forbid` guarded by `context has
    /// client_id` does not apply to it, and the app gets what the person
    /// gets.
    ///
    /// A `forbid` that names one client stops that client only. To keep an
    /// action for sessions alone, forbid it unless the id is empty:
    ///
    /// ```text
    /// forbid (principal, action == Action::"delete", resource)
    /// unless { context.client_id == "" };
    /// ```
    ///
    /// A condition on a `permit` is not enough, since any broader permit
    /// lets the app through. An empty id says a session made the request,
    /// not that a person is present.
    pub fn client(&self) -> Option<&TokenClient> {
        self.client.as_ref()
    }

    /// The caller's identity.
    pub fn principal(&self) -> &Principal {
        &self.principal
    }

    /// The caller's identity, as a plain [`Principal`], without the token's
    /// scopes and client.
    pub fn into_principal(self) -> Principal {
        self.principal
    }
}

/// A host cannot call the constructors. These examples are built for the
/// doc tests alone, not shown in the documentation. Each compiles once its
/// constructor is public. Stable rustdoc does not check the error code, so
/// one that came to fail for another reason would still pass.
///
/// ```compile_fail,E0624
/// let _ = |p: janiform::Principal| janiform::VerifiedPrincipal::by_session(p);
/// ```
///
/// ```compile_fail,E0624
/// let _ = |p: janiform::Principal, issuer: janiform::IssuerId, id: janiform::ClientId| {
///     janiform::VerifiedPrincipal::by_token(p, Default::default(), issuer, id)
/// };
/// ```
#[cfg(doctest)]
struct ConstructorsArePrivate;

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
