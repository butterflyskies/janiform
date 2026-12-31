//! Caller identities: the [`Principal`] that names one, and the
//! [`VerifiedPrincipal`] a protected handler receives.

use std::fmt;

mod verified;

pub use verified::{TokenClient, VerifiedPrincipal};

macro_rules! string_id {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq, Hash)]
        pub struct $name(String);

        impl $name {
            /// Wraps an identifier string.
            pub fn new(value: impl Into<String>) -> Self {
                Self(value.into())
            }

            /// The identifier as a string slice.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }
    };
}

#[cfg(feature = "workspaces")]
pub(crate) use string_id;

string_id!(
    /// The subject identifier the identity provider asserted for the caller.
    #[derive(Debug)]
    SubjectId
);

string_id!(
    /// An issuer: for a [`Principal`], the identity provider that asserted
    /// the subject, and for a [`TokenClient`], whoever issued the token.
    #[derive(Debug)]
    IssuerId
);

string_id!(
    /// A client of an authorization server, by its client id: the
    /// `client_id` of an access token, and, for a token janiform issued to
    /// a client acting for itself, its `sub` too (ADR-0016, ADR-0017).
    /// Another server can give the same id to another client, so a
    /// [`TokenClient`] names the issuer beside it.
    #[derive(Debug)]
    ClientId
);

string_id!(
    /// An opaque session identifier: the value of the session cookie.
    ///
    /// It is a bearer secret, so its `Debug` output is redacted.
    SessionId
);

impl fmt::Debug for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionId(<redacted>)")
    }
}

/// A caller identity: who, and which issuer vouched. Constructing one
/// yourself verifies nothing; janiform's authentication layer hands
/// handlers a [`VerifiedPrincipal`], and only that is a caller for
/// [`Janiform::check`](crate::Janiform::check). A host builds a
/// `Principal` to name a person: an actor
/// ([`Actor::Person`](crate::Actor::Person), ADR-0020 D86), an owner in
/// the facts ([`Facts::entity_of`](crate::Facts::entity_of)), a probe's
/// principal.
///
/// `==` compares the session too, so a person signed in twice is two
/// unequal values, and neither equals the `Principal` a host builds with
/// no session. To ask whether two name one person, compare `issuer` and
/// `subject`.
///
/// It is protocol-independent. It carries no protocol claim types and no
/// tenant: tenant membership is a host fact.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Principal {
    /// Who the caller is, according to `issuer`.
    pub subject: SubjectId,
    /// Which identity provider vouched for `subject`.
    pub issuer: IssuerId,
    /// The session this request was authenticated by, or `None` for a
    /// caller that has no session: one authenticated by a bearer access
    /// token on the request itself (ADR-0010).
    pub session: Option<SessionId>,
}
