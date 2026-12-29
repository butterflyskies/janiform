//! Bearer access tokens for a resource server: the `Authorization: Bearer`
//! header, verified into a [`VerifiedPrincipal`] (ADR-0010).
//!
//! A token is a JWT access token (RFC 9068) from the configured issuer. The
//! checks run in a fixed order: the JOSE header (an asymmetric algorithm,
//! ML-DSA-65 and ML-DSA-87 included, `typ` of `at+jwt`, no `crit` or
//! `cty`), the signature against the issuer's key set (refetched on an
//! unknown key id and from its refresh age, and refused past its deadline,
//! ADR-0008, D28; ADR-0027 D119), then `iss`,
//! then `aud`, then `exp` and `nbf` on the host clock, then `sub`, then
//! `iat`, `jti` and `client_id`, and, when the resource requires one, the
//! scope (ADR-0011). A token that fails any of them yields no principal,
//! and the request carries the challenge its refusal answers with instead.
//!
//! With janiform's own authorization server configured (D22), the same
//! checks run on its tokens with five differences: the key set is the key
//! ring, read in process, with a deadline of its own (D28), the token
//! must name its key by `kid` and that key decides which `alg` it may have,
//! whatever its algorithm (RFC 8725, section 3.1; ADR-0027), an Ed25519
//! signature is verified with ed25519-dalek's `verify_strict`, which
//! refuses a small-order public key or `R` that openidconnect's plain
//! `verify` accepts (D32; an external server's tokens stay on the plain
//! one), `exp` may be at most the access token lifetime plus 60 s after the
//! host clock (D28), and the scope check uses the declaration's hierarchy
//! (ADR-0015). Before the scope, a token that passed every other claim
//! check is judged against the handle's revocation list, in memory (D12,
//! D24): one an entry names is refused, and a stale list the host chose to
//! fail closed answers 503 (invariant 47).
//!
//! In either mode, a token that carries `cnf` is bound to a TLS client
//! certificate (RFC 8705, section 3; ADR-0026): after the claims and the
//! revocation list, and before the scope, it is refused unless the
//! request's [`PeerLeaf`] is the certificate it names. A resource may also
//! refuse every token without `cnf`.
//!
//! After every other check the principal is mapped by `jf_idp` (ADR-0017):
//! a configured upstream gives the user's principal, no claim gives the
//! client's, and anything else is refused. The caller also carries the
//! token's own issuer and `client_id`, in either mode.

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use base64::Engine as _;
use http::{header, HeaderMap};
use openidconnect::core::{CoreJsonWebKey, CoreJwsSigningAlgorithm};
use openidconnect::{
    JsonWebKey as _, JsonWebKeyAlgorithm, JsonWebKeyUse as _, JwsSigningAlgorithm,
};
use serde::Deserialize;

use crate::clock::Clock;
use crate::config::ProviderConfig;
use crate::jwks::{AgeLimit, FetchedKeys as _, KeySet};
use crate::keys::SigningAlgorithm;
use crate::oidc::{issuer_url, provider_client, OidcError, ASYMMETRIC_ALGS};
use crate::own_keys::{key_named, OwnKeys};
use crate::peer::PeerLeaf;
use crate::principal::{ClientId, IssuerId, Principal, SubjectId, VerifiedPrincipal};
use crate::remote_keys::RemoteKeys;
use crate::resource::{Challenge, Challenges, ProtectedResource};
use crate::revocations::{Revocable, RevocationList, Verdict};
use crate::scopes::Scopes;

/// Why a token was refused. Logged at `debug` by its tag, never with the
/// token or anything read from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// Not a compact JWS, or its header or claims are not the JSON
    /// expected.
    Malformed,
    /// The header names an algorithm that is neither in [`ASYMMETRIC_ALGS`]
    /// nor an ML-DSA one janiform knows, or, for one of janiform's own
    /// tokens, one its key does not accept.
    Algorithm,
    /// The header's `typ` is missing or is not `at+jwt`.
    Type,
    /// The header carries `crit` or `cty`, which janiform does not process.
    Header,
    /// No single key in the key set can verify this token. An external
    /// authorization server's token whose `alg` is not its key's is one.
    NoKey,
    /// The signature does not verify.
    Signature,
    /// `iss` is not the configured issuer.
    Issuer,
    /// `aud` does not contain this resource.
    Audience,
    /// The host clock is at or past `exp`, or `exp` is missing.
    Expired,
    /// The host clock is before `nbf`.
    NotYetValid,
    /// `sub` is missing or empty.
    Subject,
    /// `iat` is missing, or is not a valid NumericDate.
    IssuedAt,
    /// `jti` is missing or empty.
    TokenId,
    /// `client_id` is missing or empty.
    ClientId,
    /// The token is valid but its `scope` does not grant the one the
    /// resource requires.
    Scope,
    /// The issuer's key set, or janiform's copy of its own key ring, is
    /// past its deadline (D28): every token is refused until a fetch or a
    /// reload succeeds.
    StaleKeys,
    /// One of janiform's own tokens whose `jf_idp` names no configured
    /// upstream issuer, or is not a string (ADR-0017).
    Upstream,
    /// One of janiform's own tokens whose `exp` is further from the host
    /// clock than the access token lifetime plus 60 s (D28): a token signed
    /// with a compromised key may carry any `exp`, and this bounds what is
    /// left of its life.
    Lifetime,
    /// One of janiform's own tokens that an entry of the revocation list
    /// names (D12).
    Revoked,
    /// The revocation list is past its maximum trusted age and the host
    /// chose fail-closed (invariant 47): 503, never `invalid_token`.
    RevocationsStale,
    /// The token's `cnf` is not one janiform accepts, names another
    /// certificate than the request's, or came with no proven certificate;
    /// or the resource requires a bound token and this one has no `cnf`
    /// (ADR-0026).
    Binding,
}

impl Refusal {
    fn tag(self) -> &'static str {
        match self {
            Refusal::Malformed => "malformed",
            Refusal::Algorithm => "algorithm",
            Refusal::Type => "type",
            Refusal::Header => "header",
            Refusal::NoKey => "no_key",
            Refusal::Signature => "signature",
            Refusal::Issuer => "issuer",
            Refusal::Audience => "audience",
            Refusal::Expired => "expired",
            Refusal::NotYetValid => "not_yet_valid",
            Refusal::Subject => "subject",
            Refusal::IssuedAt => "issued_at",
            Refusal::TokenId => "token_id",
            Refusal::ClientId => "client_id",
            Refusal::Scope => "scope",
            Refusal::StaleKeys => "stale_keys",
            Refusal::Upstream => "upstream",
            Refusal::Lifetime => "lifetime",
            Refusal::Revoked => "revoked",
            Refusal::RevocationsStale => "revocations_stale",
            Refusal::Binding => "binding",
        }
    }
}

/// The header fields janiform reads. Every one is attacker-controlled until
/// the signature verifies. `crit` and `cty` are refused by their presence,
/// whatever their value, so they are not fields here (see [`object`]).
#[derive(Deserialize)]
struct Header {
    alg: serde_json::Value,
    typ: Option<String>,
    kid: Option<String>,
}

/// One value or a list, as `aud` may be either (RFC 7519, section 4.1.3).
#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

impl Audience {
    fn contains(&self, resource: &str) -> bool {
        match self {
            Audience::One(a) => a == resource,
            Audience::Many(all) => all.iter().any(|a| a == resource),
        }
    }
}

/// The claims janiform reads. Other claims are ignored, but no claim may be
/// given twice (see [`object`]).
#[derive(Deserialize)]
struct Claims {
    iss: Option<String>,
    sub: Option<String>,
    aud: Option<Audience>,
    exp: Option<f64>,
    nbf: Option<f64>,
    /// A NumericDate, checked only for shape: never compared with the host
    /// clock (RFC 9068, section 2.2; zero clock skew, ADR-0010).
    iat: Option<f64>,
    /// Required, but not tracked: janiform keeps no replay store, so a
    /// `jti` is never compared with one seen before.
    jti: Option<String>,
    client_id: Option<String>,
    /// Read for every token that passes the other checks, whether or not the
    /// resource requires a scope, since the caller carries what it grants.
    /// Only a string is read, so a token whose `scope` has another shape is
    /// not malformed: it grants no scope.
    scope: Option<serde_json::Value>,
    /// Read only for janiform's own tokens (ADR-0017), and of any type, so
    /// that a wrong type is refused as `upstream`, not as malformed.
    jf_idp: Option<serde_json::Value>,
    /// The grant of one of janiform's own user tokens (D12); read only
    /// for janiform's own tokens, and of any type.
    jf_grant: Option<serde_json::Value>,
    /// The subject's generation in one of janiform's own tokens (D12);
    /// read only for janiform's own tokens, and of any type.
    jf_gen: Option<serde_json::Value>,
    /// The certificate the token is bound to (RFC 8705, section 3.1), read
    /// from every issuer's tokens. A wrong shape is not malformed: it is
    /// refused at the binding check, in its place in the order.
    #[serde(default)]
    cnf: Confirmation,
}

/// The `cnf` claim (RFC 7800, section 3.1), read strictly (ADR-0026): the
/// one form accepted is an object whose only member, given once, is
/// `x5t#S256`, the unpadded canonical base64url of 32 bytes.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Confirmation {
    /// No such claim: the token is bound to nothing.
    #[default]
    Absent,
    /// The SHA-256 thumbprint of the leaf certificate's DER.
    Leaf([u8; 32]),
    /// Present with any other value, `null` included.
    Invalid,
}

impl<'de> Deserialize<'de> for Confirmation {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visit;
        impl<'de> serde::de::Visitor<'de> for Visit {
            type Value = Confirmation;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a confirmation claim")
            }
            fn visit_unit<E>(self) -> Result<Confirmation, E> {
                Ok(Confirmation::Invalid)
            }
            fn visit_bool<E>(self, _: bool) -> Result<Confirmation, E> {
                Ok(Confirmation::Invalid)
            }
            fn visit_i64<E>(self, _: i64) -> Result<Confirmation, E> {
                Ok(Confirmation::Invalid)
            }
            fn visit_u64<E>(self, _: u64) -> Result<Confirmation, E> {
                Ok(Confirmation::Invalid)
            }
            fn visit_f64<E>(self, _: f64) -> Result<Confirmation, E> {
                Ok(Confirmation::Invalid)
            }
            fn visit_str<E>(self, _: &str) -> Result<Confirmation, E> {
                Ok(Confirmation::Invalid)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Confirmation, A::Error> {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(Confirmation::Invalid)
            }
            // Member names are compared after their escapes are decoded, so
            // a second copy is seen however it is written.
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Confirmation, A::Error> {
                let mut read = Confirmation::Absent;
                while let Some(name) = map.next_key::<String>()? {
                    if name == "x5t#S256" && read == Confirmation::Absent {
                        read = map.next_value::<WireThumbprint>()?.0;
                    } else {
                        map.next_value::<serde::de::IgnoredAny>()?;
                        read = Confirmation::Invalid;
                    }
                }
                // An empty object names no certificate.
                Ok(match read {
                    Confirmation::Absent => Confirmation::Invalid,
                    read => read,
                })
            }
        }
        d.deserialize_any(Visit)
    }
}

/// The 32 bytes `text` encodes in unpadded base64url, which is 43
/// characters. The engine refuses padding and non-zero trailing bits, so
/// each value has one accepted spelling.
fn thumbprint(text: &str) -> Option<[u8; 32]> {
    if text.len() != 43 {
        return None;
    }
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .ok()?
        .try_into()
        .ok()
}

/// Read the JSON wire type directly. Going through `serde_json::Value` can
/// interpret its private raw-value marker instead of preserving an object.
struct WireThumbprint(Confirmation);

impl<'de> Deserialize<'de> for WireThumbprint {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visit;
        impl<'de> serde::de::Visitor<'de> for Visit {
            type Value = WireThumbprint;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a certificate thumbprint string")
            }
            fn visit_str<E>(self, text: &str) -> Result<Self::Value, E> {
                Ok(WireThumbprint(
                    thumbprint(text).map_or(Confirmation::Invalid, Confirmation::Leaf),
                ))
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(WireThumbprint(Confirmation::Invalid))
            }
            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(WireThumbprint(Confirmation::Invalid))
            }
            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(WireThumbprint(Confirmation::Invalid))
            }
            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(WireThumbprint(Confirmation::Invalid))
            }
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(WireThumbprint(Confirmation::Invalid))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(WireThumbprint(Confirmation::Invalid))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(WireThumbprint(Confirmation::Invalid))
            }
        }
        d.deserialize_any(Visit)
    }
}

/// What the claims checks pass on: the subject, the client, the `scope`
/// claim, and, for janiform's own tokens only, the `jf_idp` claim, and what
/// the revocation list judges.
struct Valid {
    subject: String,
    /// `client_id`, not empty.
    client: String,
    scope: Option<serde_json::Value>,
    upstream: Upstream,
    jti: String,
    /// `jf_grant`, when a string.
    grant: Option<String>,
    /// `jf_gen`, when an unsigned integer; otherwise 0, the lowest, which
    /// any subject cutoff refuses.
    generation: u64,
    /// The `cnf` claim, not yet compared with the request's certificate.
    confirmation: Confirmation,
}

/// The `jf_idp` claim of one of janiform's own tokens. It is never read
/// from an external authorization server's token (ADR-0017).
enum Upstream {
    /// No such claim, or a token from an external authorization server.
    Absent,
    /// A string.
    Named(String),
    /// Present with another type, `null` included.
    Other,
}

/// Where the validator's keys come from.
enum KeySource {
    /// The provider's published key set, fetched over HTTP (ADR-0008,
    /// D28).
    Remote {
        keys: Arc<KeySet<RemoteKeys>>,
        limit: AgeLimit,
        http: reqwest::Client,
    },
    /// Janiform's own key ring, read in process (ADR-0014, D28).
    Own(Arc<OwnKeys>),
}

/// How a token's principal is found, after every check has passed.
enum Mode {
    /// An external authorization server: the principal's issuer is the
    /// configured issuer, and `jf_idp` is never read (ADR-0010, ADR-0017).
    External,
    /// Janiform's own: `jf_idp` names the user's upstream, or its absence
    /// makes the token a client's (ADR-0017).
    Own {
        /// The configured upstream issuers a `jf_idp` may name.
        upstreams: Vec<String>,
        /// The declaration the required scope is checked against.
        scopes: Scopes,
        /// The most `exp − now` may be: the access token lifetime plus
        /// 60 s (D28).
        max_remaining: Duration,
        /// The authorization server's revocation list on this handle
        /// (D12), when given.
        revocations: Option<Arc<RevocationList>>,
    },
}

/// The scopes a `scope` claim lists: it is a string, a list of scopes
/// separated by spaces (RFC 9068, section 2.2.3; RFC 6749, section 3.3).
/// A claim of another shape lists none, and the empty text between two
/// spaces is not a scope.
fn listed(claim: Option<&serde_json::Value>) -> Vec<&str> {
    match claim {
        Some(serde_json::Value::String(s)) => s.split(' ').filter(|t| !t.is_empty()).collect(),
        _ => Vec::new(),
    }
}

/// A compact JWS split into its parts. Nothing in it is verified. `A` is
/// how its issuer's algorithms are named: [`RemoteAlgorithm`] for an
/// external authorization server, the header's own text for janiform.
struct Jws<'t, A> {
    kid: Option<String>,
    alg: A,
    signing_input: &'t str,
    payload: Vec<u8>,
    signature: Vec<u8>,
}

/// The algorithm an external authorization server's token names, by the type
/// its key is read as ([`RemoteKeys`]).
enum RemoteAlgorithm {
    /// One of [`ASYMMETRIC_ALGS`].
    Core(CoreJwsSigningAlgorithm),
    /// An ML-DSA one.
    MlDsa(SigningAlgorithm),
}

/// The bearer token validator for one resource.
pub(crate) struct Bearer {
    keys: KeySource,
    mode: Mode,
    /// The configured issuer, verbatim: `iss` must equal it. In external
    /// mode the principal's issuer is it, and so is a client's in own mode.
    issuer: String,
    /// This resource's canonical URI, verbatim: `aud` must contain it.
    resource: String,
    /// The scope a token must grant, if any.
    scope: Option<String>,
    /// Whether a token with no `cnf` is refused (ADR-0026).
    certificate_binding: bool,
    /// What a refusal answers with.
    challenges: Challenges,
}

impl Bearer {
    /// Discovers the issuer's key set and builds the validator for
    /// `resource`, which the caller has checked.
    pub(crate) async fn discover(
        provider: &ProviderConfig,
        resource: &ProtectedResource,
        challenges: Challenges,
        clock: &Arc<dyn Clock>,
    ) -> Result<Self, OidcError> {
        let issuer = issuer_url(provider)?;
        let http = provider_client(provider, &issuer)?;
        let loaded_at = clock.monotonic();
        let (uri, keys) = RemoteKeys::discover(issuer, &http).await?;
        Ok(Self {
            keys: KeySource::Remote {
                keys: KeySet::new(uri, keys, loaded_at, provider.jwks_refetch_interval),
                limit: AgeLimit {
                    refresh: provider.jwks_refresh_age,
                    deadline: provider.jwks_deadline,
                },
                http,
            },
            mode: Mode::External,
            issuer: provider.issuer_url.clone(),
            resource: resource.resource().to_string(),
            scope: resource.scope().map(str::to_string),
            certificate_binding: resource.requires_certificate_binding(),
            challenges,
        })
    }

    /// The validator for janiform's own tokens for `resource` (D22): `iss`
    /// is the authorization server's issuer, the keys are the ring's copy
    /// `keys`, a required scope is checked with `scopes`, `upstreams` are
    /// the issuers a user token's `jf_idp` may name, and `exp` may be at
    /// most `max_remaining` after the host clock: the access token
    /// lifetime plus 60 s, from [`max_remaining`] (D28).
    pub(crate) fn own(
        issuer: &str,
        keys: Arc<OwnKeys>,
        upstreams: Vec<String>,
        scopes: Scopes,
        max_remaining: Duration,
        resource: &ProtectedResource,
        challenges: Challenges,
    ) -> Self {
        Self {
            keys: KeySource::Own(keys),
            mode: Mode::Own {
                upstreams,
                scopes,
                max_remaining,
                revocations: None,
            },
            issuer: issuer.to_string(),
            resource: resource.resource().to_string(),
            scope: resource.scope().map(str::to_string),
            certificate_binding: resource.requires_certificate_binding(),
            challenges,
        }
    }

    /// The validator, judging each of janiform's own tokens against
    /// `list` once its other claims pass (D12, D24): a token an entry
    /// names is refused, and a stale list the host chose to fail closed
    /// refuses every token with 503 (invariant 47). An external
    /// validator is left as it is.
    pub(crate) fn with_revocations(mut self, list: Arc<RevocationList>) -> Self {
        if let Mode::Own { revocations, .. } = &mut self.mode {
            *revocations = Some(list);
        }
        self
    }

    /// The principal for the request's bearer token, or, when it carries
    /// none or the token is refused, the challenge to answer with: with no
    /// error code when there was no token (RFC 6750, section 3.1),
    /// `insufficient_scope` for a valid token without the required scope,
    /// and `invalid_token` for any other refusal.
    ///
    /// `peer` is the certificate the host proved for the request's
    /// connection, if any; it only confirms a bound token, and never
    /// authenticates a request by itself.
    pub(crate) async fn principal(
        &self,
        headers: &HeaderMap,
        peer: Option<&PeerLeaf>,
        clock: &Arc<dyn Clock>,
    ) -> Result<VerifiedPrincipal, Challenge> {
        let Some(token) = bearer_token(headers) else {
            return Err(self.challenges.missing());
        };
        match self.verify_with_peer(token, peer, clock).await {
            Ok(principal) => Ok(principal),
            Err(refusal) => {
                tracing::debug!(reason = refusal.tag(), "bearer token refused");
                Err(match refusal {
                    Refusal::Scope => self.challenges.insufficient(),
                    Refusal::RevocationsStale => self.challenges.unavailable(),
                    _ => self.challenges.invalid(),
                })
            }
        }
    }

    /// [`Bearer::verify_with_peer`] for a request with no proven
    /// certificate.
    #[cfg(test)]
    pub(crate) async fn verify(
        &self,
        token: &str,
        clock: &Arc<dyn Clock>,
    ) -> Result<VerifiedPrincipal, Refusal> {
        self.verify_with_peer(token, None, clock).await
    }

    /// Verifies `token`, presented over a connection with the proven
    /// certificate `peer`, if any, and returns its principal.
    pub(crate) async fn verify_with_peer(
        &self,
        token: &str,
        peer: Option<&PeerLeaf>,
        clock: &Arc<dyn Clock>,
    ) -> Result<VerifiedPrincipal, Refusal> {
        let payload = match &self.keys {
            KeySource::Remote { keys, limit, http } => {
                let jws = parse(token, remote)?;
                self.verify_remote(&jws, keys, *limit, http, clock).await?;
                jws.payload
            }
            KeySource::Own(own) => {
                let jws = parse(token, named)?;
                let could_pass = || self.claims(&jws.payload, clock.now()).is_ok();
                verify_own(&jws, own, clock, could_pass).await?;
                jws.payload
            }
        };
        let valid = self.claims(&payload, clock.now())?;
        // The revocation list, read in memory, never the store (D24): after
        // the claims, so only a token valid in every other way is looked
        // up, and before the scope, so a revoked token is `invalid_token`.
        if let Mode::Own {
            revocations: Some(list),
            ..
        } = &self.mode
        {
            let principal_issuer = match &valid.upstream {
                Upstream::Named(named) => named.as_str(),
                Upstream::Absent | Upstream::Other => self.issuer.as_str(),
            };
            let token = Revocable {
                iss: &self.issuer,
                jti: &valid.jti,
                grant: valid.grant.as_deref(),
                principal_issuer,
                subject: &valid.subject,
                generation: valid.generation,
            };
            match list.verdict(&token, clock.now(), clock.monotonic()) {
                Verdict::Accept => {}
                Verdict::Revoked => return Err(Refusal::Revoked),
                Verdict::Stale => return Err(Refusal::RevocationsStale),
            }
        }
        // The certificate, before the scope, so a token presented without
        // its certificate is `invalid_token` whatever it grants. Not part
        // of `claims`, so the precheck before a refetch asks for no proof
        // (ADR-0026).
        if !self.confirmed(valid.confirmation, peer) {
            return Err(Refusal::Binding);
        }
        // Last, so that 403 means the token is valid in every other way.
        // Not part of `claims`, so a token signed by a new key that lacks
        // only the scope still triggers a refetch, and is answered 403.
        // The set checked here is the one the caller carries, so the two
        // cannot disagree. An external server's names are compared as they
        // are, since janiform knows no hierarchy there (ADR-0011); janiform's
        // own are followed through the declaration (ADR-0015).
        let listed = listed(valid.scope.as_ref());
        let granted: BTreeSet<String> = match &self.mode {
            Mode::External => listed.into_iter().map(str::to_string).collect(),
            Mode::Own { scopes, .. } => scopes.effective(&listed),
        };
        if let Some(required) = &self.scope {
            if !granted.contains(required) {
                return Err(Refusal::Scope);
            }
        }
        // The identity mapping runs only after every check against the
        // trusted configuration has passed (ADR-0017).
        let issuer = match (&self.mode, valid.upstream) {
            (Mode::External, _) => self.issuer.clone(),
            (Mode::Own { .. }, Upstream::Absent) => self.issuer.clone(),
            (Mode::Own { upstreams, .. }, Upstream::Named(named)) => upstreams
                .iter()
                .find(|u| **u == named)
                .cloned()
                .ok_or(Refusal::Upstream)?,
            (Mode::Own { .. }, Upstream::Other) => return Err(Refusal::Upstream),
        };
        Ok(VerifiedPrincipal::by_token(
            Principal {
                subject: SubjectId::new(valid.subject),
                issuer: IssuerId::new(issuer),
                session: None,
            },
            granted,
            // The token's issuer, which `claims` compared with `iss`. The
            // principal's may be a person's upstream.
            IssuerId::new(self.issuer.clone()),
            ClientId::new(valid.client),
        ))
    }

    /// Verifies the signature of an external authorization server's token
    /// with the one published key that fits it ([`verify_with`]).
    async fn verify_remote(
        &self,
        jws: &Jws<'_, RemoteAlgorithm>,
        keys: &Arc<KeySet<RemoteKeys>>,
        limit: AgeLimit,
        http: &reqwest::Client,
        clock: &Arc<dyn Clock>,
    ) -> Result<(), Refusal> {
        let cached = keys
            .fresh(limit, http, clock)
            .await
            .ok_or(Refusal::StaleKeys)?;
        let Err(refusal) = verify_with(&cached, jws) else {
            return Ok(());
        };
        // The header decides, as at the callback (ADR-0008): only a key id
        // the cached set lacks is worth a fetch, and only for a token whose
        // unverified claims could pass.
        let Some(kid) = jws.kid.as_deref() else {
            return Err(refusal);
        };
        if cached.holds(kid) || self.claims(&jws.payload, clock.now()).is_err() {
            return Err(refusal);
        }
        tracing::debug!("unknown signing key id; refreshing the key set");
        let refreshed = keys.refresh(kid, http, clock).await;
        // The deadline is checked again, and before the first refusal is
        // given: the wait may have been long, whether the fetch succeeded or
        // not.
        let current = keys
            .within(limit.deadline, clock)
            .ok_or(Refusal::StaleKeys)?;
        if !refreshed {
            return Err(refusal);
        }
        verify_with(&current, jws)
    }

    /// Whether a token's `cnf` allows it on a request with the certificate
    /// `peer`: a bound token needs the very leaf it names, and an unbound
    /// one passes unless the resource requires binding (ADR-0026).
    fn confirmed(&self, confirmation: Confirmation, peer: Option<&PeerLeaf>) -> bool {
        match confirmation {
            Confirmation::Absent => !self.certificate_binding,
            Confirmation::Leaf(leaf) => peer.is_some_and(|peer| peer.thumbprint() == leaf),
            Confirmation::Invalid => false,
        }
    }

    /// Checks the claims in order: issuer, audience, expiry, not-before,
    /// subject, issued-at, token id, client id. Returns the subject,
    /// the client id and the `scope` claim, and the `cnf` claim unchecked.
    fn claims(&self, payload: &[u8], now: SystemTime) -> Result<Valid, Refusal> {
        let (claims, names): (Claims, _) = object(payload).ok_or(Refusal::Malformed)?;
        if claims.iss.as_deref() != Some(self.issuer.as_str()) {
            return Err(Refusal::Issuer);
        }
        if !claims.aud.is_some_and(|aud| aud.contains(&self.resource)) {
            return Err(Refusal::Audience);
        }
        // Live exactly while now < exp, as a session is (ADR-0004).
        let exp = claims.exp.and_then(instant).ok_or(Refusal::Expired)?;
        if now >= exp {
            return Err(Refusal::Expired);
        }
        // D28: `exp − now ≤ access token lifetime + 60 s`, for janiform's
        // own tokens, whatever `exp` a forged one carries.
        if let Mode::Own { max_remaining, .. } = &self.mode {
            if exp
                .duration_since(now)
                .is_ok_and(|left| left > *max_remaining)
            {
                return Err(Refusal::Lifetime);
            }
        }
        if let Some(nbf) = claims.nbf {
            let nbf = instant(nbf).ok_or(Refusal::NotYetValid)?;
            if now < nbf {
                return Err(Refusal::NotYetValid);
            }
        }
        let subject = match claims.sub {
            Some(sub) if !sub.is_empty() => sub,
            _ => return Err(Refusal::Subject),
        };
        // Checked only for shape: never against the host clock (no clock
        // skew is allowed, ADR-0010, so a near-future `iat` is as valid as
        // a past one).
        if claims.iat.and_then(instant).is_none() {
            return Err(Refusal::IssuedAt);
        }
        let jti = match claims.jti {
            Some(jti) if !jti.is_empty() => jti,
            _ => return Err(Refusal::TokenId),
        };
        let client = match claims.client_id {
            Some(client_id) if !client_id.is_empty() => client_id,
            _ => return Err(Refusal::ClientId),
        };
        // `jf_grant` and `jf_gen` are read only from janiform's own tokens
        // ("Two boundaries").
        let own = matches!(self.mode, Mode::Own { .. });
        Ok(Valid {
            subject,
            client,
            scope: claims.scope,
            upstream: match (&self.mode, claims.jf_idp) {
                (Mode::External, _) => Upstream::Absent,
                (Mode::Own { .. }, _) if !names.contains("jf_idp") => Upstream::Absent,
                (Mode::Own { .. }, Some(serde_json::Value::String(s))) => Upstream::Named(s),
                (Mode::Own { .. }, _) => Upstream::Other,
            },
            jti,
            grant: match claims.jf_grant {
                Some(serde_json::Value::String(g)) if own => Some(g),
                _ => None,
            },
            generation: claims
                .jf_gen
                .filter(|_| own)
                .and_then(|g| g.as_u64())
                .unwrap_or(0),
            confirmation: claims.cnf,
        })
    }
}

/// What `/revoke` reads of one of janiform's own live access tokens (RFC
/// 7009; D12): its `jti`, and its `exp`.
pub(crate) struct OwnToken {
    pub(crate) jti: String,
    pub(crate) exp: SystemTime,
    /// The token's `sub`.
    pub(crate) subject: String,
    /// The token's `jf_idp`, a user's upstream; none for a client's.
    pub(crate) upstream: Option<String>,
}

/// The claims `/revoke` reads, each checked for its type below.
#[derive(Deserialize)]
struct RevokedClaims {
    iss: Option<String>,
    sub: Option<String>,
    exp: Option<f64>,
    jti: Option<String>,
    client_id: Option<String>,
    jf_idp: Option<String>,
}

/// `token` as one of janiform's own access tokens that `/revoke` may add
/// to the revocation list, for any resource: a compact JWS with the
/// header the validator requires, signed under `keys` (`verify_strict`,
/// D32; the copy refetched once on an unknown key id, as the validator
/// does), `iss` the issuer, live at the host clock and with at most
/// `max_remaining` of its life left (D28), a `jti`, and `client_id` equal
/// to `client`. `None` for anything else: another client's token, an
/// expired one, another issuer's or garbage, which `/revoke` leaves as
/// they are (invariant 22).
pub(crate) async fn own_token_of(
    keys: &OwnKeys,
    issuer: &str,
    max_remaining: Duration,
    client: &str,
    token: &str,
    clock: &Arc<dyn Clock>,
) -> Option<OwnToken> {
    let jws = parse(token, named).ok()?;
    verify_own(&jws, keys, clock, || true).await.ok()?;
    let (claims, _): (RevokedClaims, _) = object(&jws.payload)?;
    if claims.iss.as_deref() != Some(issuer) || claims.client_id.as_deref() != Some(client) {
        return None;
    }
    let now = clock.now();
    let exp = claims.exp.and_then(instant)?;
    if now >= exp
        || exp
            .duration_since(now)
            .is_ok_and(|left| left > max_remaining)
    {
        return None;
    }
    let jti = claims.jti.filter(|j| !j.is_empty())?;
    let subject = claims.sub.filter(|s| !s.is_empty())?;
    Some(OwnToken {
        jti,
        exp,
        subject,
        upstream: claims.jf_idp,
    })
}

/// What D28 allows `exp − now` beyond the access token lifetime, for
/// janiform's own tokens: 60 s.
pub(crate) const EXP_ALLOWANCE: Duration = Duration::from_secs(60);

/// The most `exp − now` may be for janiform's own tokens: the access token
/// lifetime plus [`EXP_ALLOWANCE`], or `None` when a `Duration` cannot
/// hold it (D28).
pub(crate) fn max_remaining(access_token_ttl: Duration) -> Option<Duration> {
    access_token_ttl.checked_add(EXP_ALLOWANCE)
}

/// The instant `secs` seconds after the epoch (a JWT NumericDate). `None`
/// for a negative or non-finite value. The token endpoint reads client
/// assertions' dates with it too, so both read a NumericDate alike.
pub(crate) fn instant(secs: f64) -> Option<SystemTime> {
    let d = Duration::try_from_secs_f64(secs).ok()?;
    SystemTime::UNIX_EPOCH.checked_add(d)
}

/// The token of the request's one `Authorization: Bearer` header: the
/// scheme in any case, one or more spaces, then a `b64token`. More
/// than one `Authorization` header is ambiguous, so it yields none, and so
/// do another scheme and an empty token. Nothing else on the request, such
/// as the query string or a cookie, is read.
pub(crate) fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let value = values.next()?;
    if values.next().is_some() {
        tracing::debug!("multiple Authorization headers; ignoring all");
        return None;
    }
    let (scheme, token) = value.to_str().ok()?.split_once(' ')?;
    // The scheme is case-insensitive (RFC 9110, section 11.1).
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return None;
    }
    // One or more spaces separate the scheme from the token (RFC 6750,
    // section 2.1: `"Bearer" 1*SP b64token`).
    let token = token.trim_start_matches(' ');
    is_b64token(token).then_some(token)
}

/// Whether `token` is a `b64token` (RFC 6750, section 2.1): one or more of
/// `A`-`Z`, `a`-`z`, `0`-`9`, `-`, `.`, `_`, `~`, `+` and `/`, then any
/// number of `=`.
fn is_b64token(token: &str) -> bool {
    let body = token.trim_end_matches('=');
    !body.is_empty()
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b))
}

/// The algorithm of an external authorization server's token: one of
/// [`ASYMMETRIC_ALGS`], or an ML-DSA one janiform knows, which that list,
/// the one ID tokens are held to, doesn't have (ADR-0027 D119).
fn remote(alg: serde_json::Value) -> Result<RemoteAlgorithm, Refusal> {
    if let Some(alg) = alg.as_str().and_then(SigningAlgorithm::ml_dsa) {
        return Ok(RemoteAlgorithm::MlDsa(alg));
    }
    serde_json::from_value(alg)
        .ok()
        .filter(|alg| ASYMMETRIC_ALGS.contains(alg))
        .map(RemoteAlgorithm::Core)
        .ok_or(Refusal::Algorithm)
}

/// The algorithm one of janiform's own tokens names, whatever it is:
/// [`verify_own`] asks the token's key whether it accepts it.
fn named(alg: serde_json::Value) -> Result<String, Refusal> {
    match alg {
        serde_json::Value::String(alg) => Ok(alg),
        _ => Err(Refusal::Algorithm),
    }
}

/// Splits a compact JWS and checks its header: an algorithm `read_alg`
/// takes, `typ` of `at+jwt`, and no `crit` or `cty`.
fn parse<A>(
    token: &str,
    read_alg: impl FnOnce(serde_json::Value) -> Result<A, Refusal>,
) -> Result<Jws<'_, A>, Refusal> {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Refusal::Malformed);
    };
    let (header, names): (Header, _) = b64
        .decode(h)
        .ok()
        .and_then(|json| object(&json))
        .ok_or(Refusal::Malformed)?;
    let alg = read_alg(header.alg)?;
    if !header.typ.as_deref().is_some_and(is_access_token_type) {
        return Err(Refusal::Type);
    }
    // Present at all, even as `null` or `[]`, they are refused: janiform
    // processes neither (RFC 7515, sections 4.1.10 and 4.1.11).
    if names.contains("crit") || names.contains("cty") {
        return Err(Refusal::Header);
    }
    let payload = b64.decode(p).map_err(|_| Refusal::Malformed)?;
    let signature = b64.decode(s).map_err(|_| Refusal::Malformed)?;
    Ok(Jws {
        kid: header.kid,
        alg,
        signing_input: &token[..h.len() + 1 + p.len()],
        payload,
        signature,
    })
}

/// `json` read as `T`, with the names of its top-level members, when it is
/// a JSON object that gives no member twice; `None` otherwise.
///
/// RFC 7519 requires the header and the claims set to be objects, but a
/// derived `Deserialize` would also read a list into `T`, field by field in
/// order. And a parser that keeps the first copy of a member given twice
/// reads a different token from one that keeps the last (RFC 7519, section
/// 4, lets a recipient refuse either way). [`Names`] reads only an object,
/// and refuses a name it has seen, after its escapes are decoded.
pub(crate) fn object<T: serde::de::DeserializeOwned>(json: &[u8]) -> Option<(T, HashSet<String>)> {
    let Names(names) = serde_json::from_slice(json).ok()?;
    Some((serde_json::from_slice(json).ok()?, names))
}

/// The member names of a JSON object, each given once.
struct Names(HashSet<String>);

impl<'de> Deserialize<'de> for Names {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visit;
        impl<'de> serde::de::Visitor<'de> for Visit {
            type Value = Names;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object with no member given twice")
            }
            // Only a map is visited: a list, a string, a number, a boolean
            // or null is the wrong type, by serde's default for the others.
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Names, A::Error> {
                let mut names = HashSet::new();
                while let Some(name) = map.next_key::<String>()? {
                    map.next_value::<serde::de::IgnoredAny>()?;
                    if !names.insert(name) {
                        return Err(serde::de::Error::custom("a member given twice"));
                    }
                }
                Ok(Names(names))
            }
        }
        d.deserialize_map(Visit)
    }
}

/// Whether `typ` names a JWT access token: `at+jwt`, or its media type
/// `application/at+jwt`, in any case (RFC 9068, section 2.1; RFC 7515,
/// section 4.1.9).
fn is_access_token_type(typ: &str) -> bool {
    let typ = typ.to_ascii_lowercase();
    typ == "at+jwt" || typ == "application/at+jwt"
}

/// Verifies `jws` with the one key of `set` that can: the key with its
/// `kid`, or, with no `kid`, the only key there is for its algorithm. A key
/// whose type, use or algorithm does not fit the token's algorithm does not
/// count, so the key decides the algorithm (RFC 8725, section 3.1). Nor
/// does an ML-DSA key whose `key_ops` leave out `verify`.
///
/// A key openidconnect reads is used by its check, whose EdDSA is
/// ed25519-dalek's plain `verify` (D32).
fn verify_with(set: &RemoteKeys, jws: &Jws<'_, RemoteAlgorithm>) -> Result<(), Refusal> {
    let named = |id: Option<&str>| jws.kid.as_deref().is_none_or(|kid| id == Some(kid));
    let input = jws.signing_input.as_bytes();
    let verified = match &jws.alg {
        RemoteAlgorithm::Core(alg) => only(
            set.core()
                .iter()
                .filter(|key| named(key.key_id().map(|id| id.as_str())) && fits(key, alg)),
        )?
        .verify_signature(alg, input, &jws.signature)
        .is_ok(),
        RemoteAlgorithm::MlDsa(alg) => only(
            set.ml_dsa()
                .iter()
                .filter(|key| named(key.kid()) && key.fits(*alg)),
        )?
        .verifies(input, &jws.signature),
    };
    verified.then_some(()).ok_or(Refusal::Signature)
}

/// The only key of `fit`: with none or several, no key is the token's.
fn only<K>(mut fit: impl Iterator<Item = K>) -> Result<K, Refusal> {
    match (fit.next(), fit.next()) {
        (Some(key), None) => Ok(key),
        _ => Err(Refusal::NoKey),
    }
}

/// Verifies the signature of one of janiform's own tokens. The key is the
/// one of the ring's copy with the token's `kid`, which must be there, and
/// the token's `alg` must be one that key accepts: the key decides the
/// algorithm, never the token (RFC 8725, section 3.1).
///
/// A token whose `alg` no key of janiform's could accept is refused before
/// the copy is asked for, so it never causes a reload. A `kid` the copy
/// lacks reloads it (`OwnKeys::refresh`) when `could_pass` says the token's
/// unverified claims could pass.
async fn verify_own(
    jws: &Jws<'_, String>,
    keys: &OwnKeys,
    clock: &Arc<dyn Clock>,
    could_pass: impl FnOnce() -> bool,
) -> Result<(), Refusal> {
    if !SigningAlgorithm::any_accepts(&jws.alg) {
        return Err(Refusal::Algorithm);
    }
    // Past its deadline the copy refuses every token (D28).
    let mut set = keys.fresh(clock).await.ok_or(Refusal::StaleKeys)?;
    let kid = jws.kid.as_deref().ok_or(Refusal::NoKey)?;
    if key_named(&set, kid).is_none() {
        if !could_pass() {
            return Err(Refusal::NoKey);
        }
        tracing::debug!("unknown signing key id; refreshing the key set");
        if !keys.refresh(kid, clock).await {
            return Err(Refusal::NoKey);
        }
        // The reload may have taken longer than the deadline (#304).
        set = keys.within_deadline(clock).ok_or(Refusal::StaleKeys)?;
    }
    let key = key_named(&set, kid).ok_or(Refusal::NoKey)?;
    if !key.algorithm().accepts(&jws.alg) {
        return Err(Refusal::Algorithm);
    }
    if !key.verifies(jws.signing_input.as_bytes(), &jws.signature) {
        return Err(Refusal::Signature);
    }
    Ok(())
}

/// Whether `key`, one openidconnect reads, may verify a signature made with
/// `alg`.
fn fits(key: &CoreJsonWebKey, alg: &CoreJwsSigningAlgorithm) -> bool {
    if key.key_use().is_some_and(|u| !u.allows_signature()) {
        return false;
    }
    if alg.key_type().as_ref() != Some(key.key_type()) {
        return false;
    }
    match key.signing_alg() {
        JsonWebKeyAlgorithm::Unspecified => true,
        JsonWebKeyAlgorithm::Algorithm(a) => a == alg,
        JsonWebKeyAlgorithm::Unsupported => false,
    }
}

#[cfg(test)]
mod tests {
    use http::{header, HeaderMap, HeaderValue};

    use super::{bearer_token, is_access_token_type, listed, object, Claims, Confirmation, Header};

    fn headers(values: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in values {
            h.append(header::AUTHORIZATION, HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn only_one_bearer_authorization_header_yields_a_token() {
        assert_eq!(bearer_token(&headers(&["Bearer abc"])), Some("abc"));
        assert_eq!(bearer_token(&headers(&["bearer abc"])), Some("abc"));
        assert_eq!(bearer_token(&headers(&["BEARER abc"])), Some("abc"));
        assert_eq!(bearer_token(&headers(&[])), None);
        assert_eq!(bearer_token(&headers(&["Bearer abc", "Bearer abc"])), None);
        assert_eq!(bearer_token(&headers(&["Basic abc"])), None);
        assert_eq!(bearer_token(&headers(&["DPoP abc"])), None);
        assert_eq!(bearer_token(&headers(&["Bearer"])), None);
        assert_eq!(bearer_token(&headers(&["Bearer "])), None);
        assert_eq!(bearer_token(&headers(&["Bearer  abc"])), Some("abc"));
        assert_eq!(bearer_token(&headers(&["Bearer    abc"])), Some("abc"));
        assert_eq!(bearer_token(&headers(&["Bearer\tabc"])), None);
        assert_eq!(bearer_token(&headers(&["Bearer \tabc"])), None);
        assert_eq!(bearer_token(&headers(&["Bearer abc "])), None);
        assert_eq!(bearer_token(&headers(&["Bearer   "])), None);
        assert_eq!(bearer_token(&headers(&["Bearer abc def"])), None);
        assert_eq!(bearer_token(&headers(&["Bearerabc"])), None);
        // b64token: these characters, then any `=`.
        let all = "Bearer AZaz09-._~+/==";
        assert_eq!(bearer_token(&headers(&[all])), Some("AZaz09-._~+/=="));
        for bad in [
            "Bearer ==",
            "Bearer a=b",
            "Bearer a,b",
            "Bearer \"a\"",
            "Bearer a;b",
        ] {
            assert_eq!(bearer_token(&headers(&[bad])), None, "{bad}");
        }
    }

    #[test]
    fn the_access_token_type_is_at_jwt_in_any_case() {
        for ok in [
            "at+jwt",
            "AT+JWT",
            "At+Jwt",
            "application/at+jwt",
            "Application/AT+JWT",
        ] {
            assert!(is_access_token_type(ok), "{ok}");
        }
        for bad in [
            "JWT",
            "jwt",
            "application/jwt",
            "",
            "at+jwt ",
            "x-at+jwt",
            "at+jwt;a=b",
        ] {
            assert!(!is_access_token_type(bad), "{bad}");
        }
    }

    #[test]
    fn only_a_json_object_is_read() {
        let ok = br#"{"iss":"i","sub":"s","aud":"a","exp":1}"#;
        assert!(object::<Claims>(ok).is_some());
        assert!(object::<Claims>(b" \n\t\r{}").is_some());
        // A member given twice, whether janiform reads it or not, and
        // however its name is escaped.
        for twice in [
            &br#"{"sub":"a","sub":"b"}"#[..],
            br#"{"jti":"a","jti":"b"}"#,
            br#"{"sub":"a","s\u0075b":"b"}"#,
        ] {
            assert!(
                object::<Claims>(twice).is_none(),
                "{:?}",
                String::from_utf8_lossy(twice)
            );
        }
        let (_, names) = object::<Header>(br#"{"alg":"EdDSA","crit":null}"#).unwrap();
        assert!(names.contains("crit"));
        for bad in [
            &br#"["i","s","a",1,null]"#[..],
            b" [\"i\"]",
            b"null",
            b"\"s\"",
            b"7",
            b"",
            b"   ",
            b"{} {}",
        ] {
            assert!(
                object::<Claims>(bad).is_none(),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn a_scope_claim_lists_the_scopes_it_names_whole() {
        use serde_json::json;
        fn grants(claim: Option<&serde_json::Value>, name: &str) -> bool {
            listed(claim).contains(&name)
        }
        for ok in ["mcp", "a mcp", "mcp b", "a mcp b", "mcp mcp", " mcp"] {
            assert!(grants(Some(&json!(ok)), "mcp"), "{ok}");
        }
        for bad in [
            json!(""),
            json!("mc"),
            json!("mcpx"),
            json!("xmcp"),
            json!("MCP"),
            json!("a\tmcp"),
            json!("a,mcp"),
            json!(["mcp"]),
            json!(null),
            json!(1),
        ] {
            assert!(!grants(Some(&bad), "mcp"), "{bad}");
        }
        assert!(!grants(None, "mcp"));
        assert_eq!(listed(Some(&json!("  a  b "))), ["a", "b"]);
        assert!(listed(Some(&json!(" "))).is_empty());
    }

    /// ADR-0026: only an object whose one member, given once, is a
    /// canonical `x5t#S256` names a certificate; every other value that is
    /// present, `null` included, is invalid and never absent.
    #[test]
    fn a_confirmation_is_exactly_one_canonical_thumbprint() {
        let read = |cnf: &str| {
            object::<Claims>(format!("{{\"cnf\":{cnf}}}").as_bytes())
                .expect("a confirmation of any shape is read")
                .0
                .cnf
        };
        let zero = "A".repeat(43);
        assert!(object::<Claims>(b"{}").unwrap().0.cnf == Confirmation::Absent);
        for ok in [
            format!(r#"{{"x5t#S256":"{zero}"}}"#),
            format!(r#"{{"x5t\u0023S256":"{zero}"}}"#),
        ] {
            assert!(read(&ok) == Confirmation::Leaf([0; 32]), "{ok}");
        }
        for bad in [
            "null".to_string(),
            "true".to_string(),
            "1".to_string(),
            "-1".to_string(),
            "1.5".to_string(),
            format!("\"{zero}\""),
            "[]".to_string(),
            format!(r#"[{{"x5t#S256":"{zero}"}}]"#),
            "{}".to_string(),
            r#"{"x5t#S256":null}"#.to_string(),
            format!(r#"{{"x5t#S256":["{zero}"]}}"#),
            format!(r#"{{"jkt":"{zero}"}}"#),
            format!(r#"{{"x5t#S256":"{zero}","jkt":"x"}}"#),
            format!(r#"{{"jkt":"x","x5t#S256":"{zero}"}}"#),
            format!(r#"{{"x5t#S256":"{zero}","x5t#S256":"{zero}"}}"#),
            format!(r#"{{"x5t#S256":"{zero}","x5t\u0023S256":"{zero}"}}"#),
            format!(r#"{{"x5t#S256":null,"x5t#S256":"{zero}"}}"#),
            // Padded, too short, and with a trailing bit set.
            format!(r#"{{"x5t#S256":"{zero}="}}"#),
            format!(r#"{{"x5t#S256":"{}"}}"#, "A".repeat(42)),
            format!(r#"{{"x5t#S256":"{}B"}}"#, "A".repeat(42)),
            format!(r#"{{"x5t#S256":"{}+"}}"#, "A".repeat(42)),
        ] {
            assert!(read(&bad) == Confirmation::Invalid, "{bad}");
        }
    }

    mod header_property {
        //! Property: a request's headers yield a token exactly when there is
        //! one `Authorization` header, made of the scheme `Bearer` in any
        //! case, one or more spaces and a `b64token`, with nothing before or
        //! after; the token is then that `b64token`. The model decides from
        //! the parts a header was generated from, not by parsing the value.
        //!
        //! Mutants checked by hand (ADR-0003): exactly one space required
        //! (fails on two); tabs taken as separators (fails on a tab); any
        //! non-whitespace run taken as the token (fails on `,`); the first
        //! of two headers taken (fails on two).

        use http::{header, HeaderMap, HeaderValue};
        use proptest::prelude::*;

        use super::super::bearer_token;

        #[derive(Debug, Clone)]
        struct Parts {
            lead: &'static str,
            scheme: &'static str,
            sep: String,
            token: String,
            trail: &'static str,
        }

        impl Parts {
            fn value(&self) -> String {
                format!(
                    "{}{}{}{}{}",
                    self.lead, self.scheme, self.sep, self.token, self.trail
                )
            }
        }

        // The token's characters cannot spell a scheme, so a token cannot be
        // mistaken for the scheme and its separator.
        const TOKEN_CHARS: &[char] = &[
            'a', 'Z', '0', '9', '-', '.', '_', '~', '+', '/', '=', ',', ';', '"', 'é', ' ', '\t',
        ];
        const B64: &str = "aZ09-._~+/";

        fn parts() -> impl Strategy<Value = Parts> {
            let lead = prop::sample::select(vec!["", "", "", " ", "\t"]);
            let scheme = prop::sample::select(vec![
                "Bearer", "Bearer", "bearer", "BEARER", "bEaReR", "Basic", "Bearerx", "Bear", "",
                "Bearer:", "Béarer",
            ]);
            let sep = prop::collection::vec(prop::sample::select(vec![' ', ' ', ' ', '\t']), 0..4)
                .prop_map(|v| v.into_iter().collect::<String>());
            let token = prop_oneof![
                // Mostly b64tokens, some with padding.
                3 => (prop::collection::vec(prop::sample::select(B64.chars().collect::<Vec<_>>()), 1..8),
                      0..3usize)
                    .prop_map(|(body, pad)| body.into_iter().collect::<String>() + &"=".repeat(pad)),
                2 => prop::collection::vec(prop::sample::select(TOKEN_CHARS.to_vec()), 0..8)
                    .prop_map(|v| v.into_iter().collect::<String>()),
            ];
            let trail = prop::sample::select(vec!["", "", "", " ", "\t"]);
            (lead, scheme, sep, token, trail).prop_map(|(lead, scheme, sep, token, trail)| {
                let (sep, token) = rebound(sep, token);
                Parts {
                    lead,
                    scheme,
                    sep,
                    token,
                    trail,
                }
            })
        }

        /// Moves the token's leading spaces and tabs into the separator, so
        /// the fields the model reads are the ones the rendered header has:
        /// `sep = " "`, `token = " a"` renders as `Bearer  a`, whose
        /// separator is two spaces and whose token is `a`.
        fn rebound(sep: String, token: String) -> (String, String) {
            let rest = token.trim_start_matches([' ', '\t']);
            let moved = &token[..token.len() - rest.len()];
            (sep + moved, rest.to_string())
        }

        /// Whether `t` is a `b64token`, by RFC 6750's grammar: one or more
        /// of the token characters, then only `=`.
        fn model_b64token(t: &str) -> bool {
            let chars: Vec<char> = t.chars().collect();
            let first_pad = chars.iter().position(|&c| c == '=').unwrap_or(chars.len());
            first_pad > 0
                && chars[..first_pad].iter().all(|c| {
                    c.is_ascii_uppercase()
                        || c.is_ascii_lowercase()
                        || c.is_ascii_digit()
                        || "-._~+/".contains(*c)
                })
                && chars[first_pad..].iter().all(|&c| c == '=')
        }

        fn model(all: &[Parts]) -> Option<String> {
            let [p] = all else { return None };
            let accepted = p.lead.is_empty()
                && p.scheme.to_lowercase() == "bearer"
                && !p.sep.is_empty()
                && p.sep.chars().all(|c| c == ' ')
                && model_b64token(&p.token)
                && p.trail.is_empty();
            accepted.then(|| p.token.clone())
        }

        #[test]
        fn a_space_generated_at_the_token_start_belongs_to_the_separator() {
            let (sep, token) = rebound(" ".to_string(), " a".to_string());
            let p = Parts {
                lead: "",
                scheme: "Bearer",
                sep,
                token,
                trail: "",
            };
            assert_eq!(p.value(), "Bearer  a");
            let mut headers = HeaderMap::new();
            headers.append(
                header::AUTHORIZATION,
                HeaderValue::from_bytes(p.value().as_bytes()).unwrap(),
            );
            assert_eq!(bearer_token(&headers), Some("a"));
            assert_eq!(model(std::slice::from_ref(&p)), Some("a".to_string()));
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(2048))]

            #[test]
            fn the_header_yields_a_token_exactly_as_the_grammar_says(
                all in prop::collection::vec(parts(), 0..3)
            ) {
                let mut headers = HeaderMap::new();
                for p in &all {
                    headers.append(
                        header::AUTHORIZATION,
                        HeaderValue::from_bytes(p.value().as_bytes()).unwrap(),
                    );
                }
                prop_assert_eq!(bearer_token(&headers).map(str::to_string), model(&all));
            }
        }
    }
}

/// D32: janiform's own tokens are verified with `verify_strict`. Each
/// small-order input below is accepted by openidconnect's check, the plain
/// `verify` an external authorization server's token still gets, and
/// refused on the own-token path, so the tests see that the switch matters
/// (RFC 8725, section 3.4).
#[cfg(test)]
mod strict {
    use std::sync::Arc;
    use std::time::{Duration, SystemTime};

    use base64::Engine as _;
    use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
    use curve25519_dalek::scalar::Scalar;
    use curve25519_dalek::traits::Identity as _;
    use openidconnect::core::{CoreJsonWebKey, CoreJwsSigningAlgorithm};
    use openidconnect::JsonWebKey as _;
    use serde_json::json;
    use sha2::{Digest as _, Sha512};

    use super::{max_remaining, parse, remote, verify_with, Bearer, Refusal};
    use crate::clock::{Clock, ManualClock};
    use crate::keys::{KeyState, PublicKey, SigningKey};
    use crate::own_keys::OwnKeys;
    use crate::remote_keys::RemoteKeys;
    use crate::resource::{check_resource, Challenges, ProtectedResource};
    use crate::scopes::{DefaultScopes, Scopes};

    const ISSUER: &str = "https://app.test/oauth";
    const RESOURCE: &str = "https://app.test/mcp";
    const T0: u64 = 2_000_000_000;

    /// The identity point (0, 1), encoded as RFC 8032, section 5.1.2
    /// encodes a point: `y` = 1 little-endian, with the sign bit of `x` = 0
    /// clear. It has order 1, so it is small-order: ed25519-dalek 3.0.0's
    /// `verify_strict` refuses it as a public key or as `R`
    /// (`src/verifying.rs`, line 380), and its plain `verify` does not.
    const IDENTITY: [u8; 32] = {
        let mut b = [0; 32];
        b[0] = 1;
        b
    };

    fn b64(bytes: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    /// The signing input of a token that passes every check but the
    /// signature: header, then claims, each base64url.
    fn signing_input(kid: &str) -> String {
        let header = json!({"alg": "EdDSA", "typ": "at+jwt", "kid": kid});
        let claims = json!({
            "iss": ISSUER,
            "sub": "user-1",
            "aud": RESOURCE,
            "exp": T0 + 30,
            "iat": T0,
            "jti": "jti-1",
            "client_id": "mcp-client",
        });
        format!(
            "{}.{}",
            b64(header.to_string().as_bytes()),
            b64(claims.to_string().as_bytes())
        )
    }

    /// The Ed25519 public key whose encoding is `x`.
    fn public(x: &[u8; 32]) -> PublicKey {
        PublicKey::ed25519(ed25519_dalek::VerifyingKey::from_bytes(x).unwrap())
    }

    /// `R ‖ S`, the 64-byte Ed25519 signature (RFC 8032, section 5.1.6).
    fn signature(r: &[u8; 32], s: &Scalar) -> Vec<u8> {
        [&r[..], &s.to_bytes()[..]].concat()
    }

    /// Whether openidconnect's check, ed25519-dalek's plain `verify`
    /// (openidconnect 4.1.0, `core/crypto.rs`, line 164), accepts it under
    /// `key` as it is published.
    fn plain(key: &PublicKey, input: &str, sig: &[u8]) -> bool {
        let key: CoreJsonWebKey = serde_json::from_value(key.jwk()).unwrap();
        key.verify_signature(&CoreJwsSigningAlgorithm::EdDsa, input.as_bytes(), sig)
            .is_ok()
    }

    /// The signature check an external authorization server's token gets,
    /// where that server publishes only `key`, on the token `input.sig`.
    fn external(key: &PublicKey, input: &str, sig: &[u8]) -> Result<(), Refusal> {
        let keys = RemoteKeys::of_body(&json!({ "keys": [key.jwk()] }).to_string());
        verify_with(&keys, &parse(&format!("{input}.{}", b64(sig)), remote)?)
    }

    /// Janiform's own validator, holding only `key`, on the token
    /// `input.sig`.
    async fn own(key: PublicKey, input: &str, sig: &[u8]) -> Result<(), Refusal> {
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(T0);
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(t0));
        let keys = Arc::new(OwnKeys::holding(vec![key], &clock));
        let checked = check_resource(RESOURCE).unwrap();
        let bearer = Bearer::own(
            ISSUER,
            keys,
            Vec::new(),
            Scopes::new([], DefaultScopes::None).unwrap(),
            max_remaining(Duration::from_secs(60)).unwrap(),
            &ProtectedResource::new(RESOURCE),
            Challenges::new(&checked.metadata_url, None),
        );
        let token = format!("{input}.{}", b64(sig));
        bearer.verify(&token, &clock).await.map(|_| ())
    }

    /// A small-order public key: the identity `A`. With `R` = [r]B and
    /// S = r, plain `verify`'s check [S]B = R + [k]A holds for any message,
    /// since [k]A is the identity. `R` is of prime order, so only the key
    /// is at fault.
    #[tokio::test]
    async fn a_small_order_public_key_is_refused_though_plain_verify_accepts_it() {
        assert_eq!(EdwardsPoint::identity().compress().to_bytes(), IDENTITY);
        let a = CompressedEdwardsY(IDENTITY).decompress().unwrap();
        assert!(a.is_small_order());
        let r = Scalar::from_bytes_mod_order([7; 32]);
        let big_r = EdwardsPoint::mul_base(&r);
        assert!(!big_r.is_small_order());
        let sig = signature(&big_r.compress().to_bytes(), &r);
        let key = public(&IDENTITY);
        let input = signing_input(key.kid());

        assert!(plain(&key, &input, &sig), "plain verify refuses it");
        assert_eq!(external(&key, &input, &sig), Ok(()));
        assert_eq!(own(key, &input, &sig).await, Err(Refusal::Signature));
    }

    /// A small-order `R`: the identity. With A = [a]B for a known `a`, and
    /// S = k·a where k = SHA-512(R ‖ A ‖ M) mod ℓ (RFC 8032, section
    /// 5.1.7), plain `verify`'s check [S]B = R + [k]A holds: both sides are
    /// [k·a]B. `A` is of prime order, so only `R` is at fault.
    #[tokio::test]
    async fn a_small_order_r_is_refused_though_plain_verify_accepts_it() {
        let a = Scalar::from_bytes_mod_order([9; 32]);
        let big_a = EdwardsPoint::mul_base(&a);
        assert!(!big_a.is_small_order());
        let a_bytes = big_a.compress().to_bytes();
        let key = public(&a_bytes);
        let input = signing_input(key.kid());
        let k = Scalar::from_bytes_mod_order_wide(
            &Sha512::new()
                .chain_update(IDENTITY)
                .chain_update(a_bytes)
                .chain_update(input.as_bytes())
                .finalize()
                .into(),
        );
        let sig = signature(&IDENTITY, &(k * a));

        assert!(plain(&key, &input, &sig), "plain verify refuses it");
        assert_eq!(external(&key, &input, &sig), Ok(()));
        assert_eq!(own(key, &input, &sig).await, Err(Refusal::Signature));
    }

    /// An ordinary token, signed by a ring key as the issuer signs, is
    /// still accepted.
    #[tokio::test]
    async fn an_ordinary_own_token_is_still_accepted() {
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(T0);
        let signer = SigningKey::new([3; 32], t0, KeyState::Current { since: t0 });
        let input = signing_input(signer.kid());
        let sig = signer.sign(input.as_bytes());
        let key = signer.public().clone();

        assert!(plain(&key, &input, &sig));
        assert_eq!(own(key.clone(), &input, &sig).await, Ok(()));
        // And one changed byte of it is refused.
        let mut bad = sig.clone();
        bad[40] ^= 1;
        assert_eq!(own(key, &input, &bad).await, Err(Refusal::Signature));
    }
}
