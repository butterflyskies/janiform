//! The verified caller identity a protected handler receives.

use std::fmt;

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

string_id!(
    /// The subject identifier the identity provider asserted for the caller.
    #[derive(Debug)]
    SubjectId
);

string_id!(
    /// The identity provider that asserted the subject.
    #[derive(Debug)]
    IssuerId
);

string_id!(
    /// A pre-registered client of janiform's authorization server, by its
    /// client id (ADR-0016): the `client_id` of an access token, and the
    /// `sub` of a client's own token (ADR-0017).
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

/// A verified, protocol-independent caller identity.
///
/// It carries no protocol claim types and no tenant: tenant membership is a
/// host fact.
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
