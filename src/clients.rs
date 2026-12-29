//! Pre-registered clients (ADR-0016, D15, D21): a value the host passes
//! when it wires janiform in, not a store. Confidential clients use
//! inline public keys or an exact workload identity (ADR-0025).

use std::collections::{HashMap, HashSet};

use base64::Engine as _;

use crate::SpiffeTrust;

/// The token endpoint method name of
/// draft-ietf-oauth-spiffe-client-auth-03, section 4 (ADR-0025).
pub(crate) const SPIFFE_JWT: &str = "spiffe_jwt";

#[derive(Clone)]
pub(crate) struct Workload {
    pub(crate) spiffe_id: String,
    pub(crate) trust: SpiffeTrust,
}

/// How a client authenticates at the token endpoint. Private, so that a
/// further method is a new constructor of [`Client`], an addition and not
/// a break (D21).
#[derive(Clone)]
enum Method {
    /// RFC 7523, section 2.2: a JWT signed with one of these keys.
    PrivateKeyJwt { jwks: String },
    /// A domain authority signs for the workload, not the client itself.
    JwtSvid(Workload),
    /// A public client: it identifies itself by its `client_id` and does
    /// not authenticate (`token_endpoint_auth_method` `none`; #25
    /// increment 3).
    Public,
}

/// One pre-registered client (ADR-0016). Built by a constructor, one per
/// authentication method, then narrowed with [`Client::scopes`],
/// [`Client::resources`] and [`Client::client_credentials`]. A client may
/// use only the method it was built with: there is no fallback from one
/// method to another (D21).
#[derive(Clone)]
pub struct Client {
    id: String,
    method: Method,
    scopes: Vec<String>,
    resources: Vec<String>,
    client_credentials: bool,
    redirect_uris: Vec<String>,
    refresh_token: bool,
    certificate_binding: bool,
}

impl Client {
    /// A public client (ADR-0016): it identifies itself by its `client_id`
    /// without authenticating (RFC 6749, section 2.2), and uses the
    /// authorization code grant with PKCE, plus refresh when enabled
    /// ([`Client::refresh_token`]), redirecting
    /// the browser only to one of `redirect_uris`, matched as a string,
    /// except the port of a loopback IP literal (D16). Each must be an
    /// absolute URI with no fragment, written exactly as it parses, or
    /// [`Clients::new`] refuses it.
    ///
    /// Like every client, it is allowed no scope and no resource until
    /// [`Client::scopes`] and [`Client::resources`] allow them (D37, at
    /// `/authorize` as at `/token`). It is never registered for client
    /// credentials: it has no key to authenticate with.
    pub fn public<I, S>(id: impl Into<String>, redirect_uris: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            id: id.into(),
            method: Method::Public,
            scopes: Vec::new(),
            resources: Vec::new(),
            client_credentials: false,
            redirect_uris: redirect_uris.into_iter().map(Into::into).collect(),
            refresh_token: false,
            certificate_binding: false,
        }
    }

    /// The redirect URIs of a confidential client that uses the
    /// authorization code grant (#25 increment 3), as for
    /// [`Client::public`]. A confidential client redeems its codes with its
    /// `private_key_jwt` assertion.
    ///
    /// The name is provisional: the design names no builder for a
    /// confidential client's redirect URIs.
    pub fn redirect_uris<I, S>(mut self, redirect_uris: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.redirect_uris = redirect_uris.into_iter().map(Into::into).collect();
        self
    }

    /// A confidential client that authenticates by `private_key_jwt`
    /// (RFC 7523): at the token endpoint it presents a JWT signed with the
    /// private half of one of `jwks`, a JSON Web Key Set (RFC 7517) of its
    /// public keys. Janiform holds only these public keys, never a secret
    /// that could authenticate as the client.
    ///
    /// Each key is an Ed25519 public key: `kty` `OKP`, `crv` `Ed25519` and
    /// a 32-byte `x` that encodes a point of the curve of more than small
    /// order, with no private member `d`; `use`, when present, is `sig`,
    /// and `alg`, when present, is `EdDSA`. In a set of more than one key,
    /// every key has a `kid`, and no two share one: an assertion names its
    /// key by `kid`, or with none uses the client's only key, so a key
    /// without one beside another could never verify. [`Clients::new`]
    /// checks the set.
    ///
    /// The client is allowed no scope, no resource and no grant until
    /// [`Client::scopes`], [`Client::resources`] and
    /// [`Client::client_credentials`] allow them.
    pub fn private_key_jwt(id: impl Into<String>, jwks: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            method: Method::PrivateKeyJwt { jwks: jwks.into() },
            scopes: Vec::new(),
            resources: Vec::new(),
            client_credentials: false,
            redirect_uris: Vec::new(),
            refresh_token: false,
            certificate_binding: false,
        }
    }

    /// A workload that authenticates only by JWT-SVID (ADR-0025).
    /// `spiffe_id` is the exact SPIFFE ID, not a prefix. The host supplies
    /// and refreshes the trust domain's keys through [`SpiffeTrust`].
    ///
    /// Enable [`Client::client_credentials`] explicitly and allow scopes
    /// and resources as for [`Client::private_key_jwt`]. This method does
    /// not support redirect URIs or refresh tokens.
    ///
    /// The workload sends the token request form of
    /// draft-ietf-oauth-spiffe-client-auth-03, section 3.2, over TLS: the
    /// SVID as `client_assertion`, with the `client_assertion_type`
    /// `urn:ietf:params:oauth:client-assertion-type:jwt-spiffe`. It also
    /// sends its `client_id`, unless `id` is the SPIFFE ID itself. Treat
    /// the entire form as secret: the SVID is reusable.
    pub fn jwt_svid(
        id: impl Into<String>,
        spiffe_id: impl Into<String>,
        trust: SpiffeTrust,
    ) -> Self {
        Self {
            id: id.into(),
            method: Method::JwtSvid(Workload {
                spiffe_id: spiffe_id.into(),
                trust,
            }),
            scopes: Vec::new(),
            resources: Vec::new(),
            client_credentials: false,
            redirect_uris: Vec::new(),
            refresh_token: false,
            certificate_binding: false,
        }
    }

    /// The scopes this client may be granted, each a declared one
    /// (ADR-0015), with every scope they imply: a client allowed `admin`,
    /// where `admin` implies `notes:read`, may ask for `notes:read`, and
    /// is granted the name it asked for. [`crate::Scopes::satisfies`]
    /// decides it. A request with no `scope` is granted the names of the
    /// declared default these satisfy (D9).
    pub fn scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// The resources this client may obtain tokens for, each one the
    /// authorization server issues for (RFC 8707, D7, D23).
    pub fn resources<I, S>(mut self, resources: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.resources = resources.into_iter().map(Into::into).collect();
        self
    }

    /// Registers this client for the client credentials grant (RFC 6749,
    /// section 4.4): it may obtain tokens for itself, as a service account,
    /// whose `sub` is its id (ADR-0017).
    pub fn client_credentials(mut self) -> Self {
        self.client_credentials = true;
        self
    }

    /// Registers this client for the refresh token grant (RFC 6749,
    /// section 6; #25 increment 5): a code it redeems answers a refresh
    /// token beside the access token, and each refresh rotates it (D11).
    /// Without it a client gets no refresh token (design page, check 8).
    ///
    /// The name is provisional: the design says "registered for the
    /// `refresh_token` grant" and names no builder.
    pub fn refresh_token(mut self) -> Self {
        self.refresh_token = true;
        self
    }

    /// Binds every access token this client is issued to the TLS client
    /// certificate its token request came over (RFC 8705, section 3;
    /// ADR-0026): the token carries the SHA-256 thumbprint of that leaf in
    /// `cnf`, and a resource accepts it only beside the same leaf. Off by
    /// default, and then a certificate on the connection changes nothing.
    ///
    /// The client still authenticates by its assertion. The certificate
    /// comes only from the [`crate::PeerLeaf`] the host put on the request;
    /// a token request without one is `invalid_request`. A refresh binds
    /// the new token to the leaf of the refresh request, so a renewed
    /// certificate needs no new sign-in.
    ///
    /// Only a [`Client::private_key_jwt`] client may be bound:
    /// [`Clients::new`] refuses any other. Upgrade every resource server
    /// that accepts this client's tokens first, since an older one ignores
    /// `cnf`.
    pub fn with_certificate_binding(mut self) -> Self {
        self.certificate_binding = true;
        self
    }

    /// The client id.
    pub fn id(&self) -> &str {
        &self.id
    }
}

/// Lists what a client may do, never its keys.
impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let method = match self.method {
            Method::PrivateKeyJwt { .. } => "private_key_jwt",
            Method::JwtSvid(_) => SPIFFE_JWT,
            Method::Public => "none",
        };
        f.debug_struct("Client")
            .field("id", &self.id)
            .field("method", &method)
            .field("scopes", &self.scopes)
            .field("resources", &self.resources)
            .field("client_credentials", &self.client_credentials)
            .field("refresh_token", &self.refresh_token)
            .field("certificate_binding", &self.certificate_binding)
            .field("redirect_uris", &self.redirect_uris)
            .finish()
    }
}

/// A client's registration was refused by [`Clients::new`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ClientError {
    /// A client id is empty.
    #[error("a client id is empty")]
    EmptyId,
    /// Two clients have the same id.
    #[error("client {id:?} is registered twice")]
    DuplicateId {
        /// The id given twice.
        id: String,
    },
    /// A client's key set could not verify an assertion: it is not a
    /// set of Ed25519 public keys of more than small order, or, though
    /// each key is valid, it gives a key id twice, or holds a key with no
    /// key id beside another key, which no assertion could choose. For
    /// JWT-SVID, the binding to the domain's keys is invalid, duplicated
    /// or used for an unsupported grant.
    #[error("client {id:?} has an invalid key set or binding: {reason}")]
    InvalidKeys {
        /// The client.
        id: String,
        /// Why its keys were refused.
        reason: String,
    },
    /// A client's redirect URI is not an absolute URI, or carries a
    /// fragment (RFC 6749, section 3.1.2), or is not written exactly as it
    /// parses. Janiform appends the code to a redirect URI's query, so
    /// behind a fragment the code would travel in the fragment (design
    /// invariant 26). Redirect URIs are matched exactly, so one the parser
    /// rewrites, such as one with trailing whitespace, could never match,
    /// and `https:host/cb`, which parses as `https://host/cb`, a browser
    /// resolves against the issuer instead.
    #[error(
        "client {id:?} has a redirect URI that is not absolute, has a fragment or is not written as it parses: {uri:?}"
    )]
    InvalidRedirectUri {
        /// The client.
        id: String,
        /// The redirect URI, as given.
        uri: String,
    },
    /// A client asks for certificate-bound tokens
    /// ([`Client::with_certificate_binding`]) but does not authenticate by
    /// `private_key_jwt`, the one method binding supports (ADR-0026).
    #[error("client {id:?} cannot have certificate-bound tokens: it does not use private_key_jwt")]
    CertificateBindingUnsupported {
        /// The client.
        id: String,
    },
}

/// One registered Ed25519 public key.
#[derive(Clone)]
pub(crate) struct ClientKey {
    pub(crate) kid: Option<String>,
    /// The public key, decoded once at registration.
    pub(crate) public: ed25519_dalek::VerifyingKey,
}

/// A client as the token endpoint reads it.
#[derive(Clone)]
pub(crate) struct Registered {
    pub(crate) keys: Vec<ClientKey>,
    pub(crate) jwt_svid: Option<Workload>,
    pub(crate) scopes: Vec<String>,
    pub(crate) resources: Vec<String>,
    pub(crate) client_credentials: bool,
    /// The registered redirect URIs (#25 increment 3).
    pub(crate) redirect_uris: Vec<String>,
    /// A public client: it identifies itself by its `client_id` without
    /// authenticating. It has the authorization code grant, plus refresh
    /// when enabled, and cannot use client credentials.
    pub(crate) public: bool,
    /// Registered for the refresh token grant (#25 increment 5): a code
    /// it redeems answers a refresh token (D11), or for a CIMD client,
    /// its document listed the grant (D74).
    pub(crate) refresh_token: bool,
}

/// The host's pre-registered clients (ADR-0016), checked.
#[derive(Clone, Default)]
pub struct Clients {
    by_id: HashMap<String, Registered>,
    /// The ids whose tokens are bound to a certificate (ADR-0026). Only a
    /// pre-registered client can be here, so it is not a field of
    /// [`Registered`], which also describes a CIMD client.
    certificate_bound: HashSet<String>,
}

impl std::fmt::Debug for Clients {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut ids: Vec<&str> = self.by_id.keys().map(String::as_str).collect();
        ids.sort_unstable();
        f.debug_struct("Clients").field("ids", &ids).finish()
    }
}

impl Clients {
    /// Checks and holds `clients`.
    ///
    /// # Errors
    ///
    /// [`ClientError::EmptyId`] for an empty id,
    /// [`ClientError::DuplicateId`] for an id given twice, and
    /// [`ClientError::InvalidKeys`] for a key set that is not JSON, holds no
    /// key, or holds a key that is not an Ed25519 public key as
    /// [`Client::private_key_jwt`] describes, a private member, a key id
    /// twice, or, beside another key, a key with no key id: a set no
    /// assertion could verify against is refused here, not at every
    /// request. Also [`ClientError::InvalidKeys`] for an invalid SPIFFE ID,
    /// a domain not configured in the supplied trust, a second registration
    /// of the same SPIFFE ID, or a JWT-SVID client with redirect URIs or
    /// the refresh token grant.
    /// [`ClientError::InvalidRedirectUri`] for a redirect URI that
    /// is not an absolute URI, carries a fragment (RFC 6749, section
    /// 3.1.2), or is not written exactly as it parses. Whether each client's scopes are declared and its resources
    /// configured is checked by
    /// [`Janiform::with_authorization_server`](crate::Janiform::with_authorization_server).
    /// [`ClientError::CertificateBindingUnsupported`] for
    /// [`Client::with_certificate_binding`] on a client that does not use
    /// `private_key_jwt`.
    pub fn new(clients: impl IntoIterator<Item = Client>) -> Result<Self, ClientError> {
        let mut by_id = HashMap::new();
        let mut workloads = HashSet::new();
        let mut certificate_bound = HashSet::new();
        for client in clients {
            if client.id.is_empty() {
                return Err(ClientError::EmptyId);
            }
            if by_id.contains_key(&client.id) {
                return Err(ClientError::DuplicateId { id: client.id });
            }
            // Named as the one method allowed, so that a further method is
            // refused until it is decided on.
            if client.certificate_binding && !matches!(client.method, Method::PrivateKeyJwt { .. })
            {
                return Err(ClientError::CertificateBindingUnsupported { id: client.id });
            }
            if let Some(uri) = client.redirect_uris.iter().find(|u| !redirect_uri_ok(u)) {
                return Err(ClientError::InvalidRedirectUri {
                    id: client.id,
                    uri: uri.clone(),
                });
            }
            let (keys, jwt_svid, public) = match client.method {
                Method::PrivateKeyJwt { jwks } => {
                    let keys = parse_keys(&jwks).map_err(|reason| ClientError::InvalidKeys {
                        id: client.id.clone(),
                        reason,
                    })?;
                    (keys, None, false)
                }
                Method::JwtSvid(binding) => {
                    let bad = |reason: &str| ClientError::InvalidKeys {
                        id: client.id.clone(),
                        reason: reason.into(),
                    };
                    if !binding.trust.accepts(&binding.spiffe_id) {
                        return Err(bad("invalid SPIFFE ID or unconfigured trust domain"));
                    }
                    if !workloads.insert(binding.spiffe_id.clone()) {
                        return Err(bad("SPIFFE ID already registered"));
                    }
                    if !client.redirect_uris.is_empty() || client.refresh_token {
                        return Err(bad("JWT-SVID supports only client credentials"));
                    }
                    (Vec::new(), Some(binding), false)
                }
                // A public client has no key: it cannot authenticate by an
                // assertion, so client credentials stays closed to it.
                Method::Public => (Vec::new(), None, true),
            };
            if client.certificate_binding {
                certificate_bound.insert(client.id.clone());
            }
            by_id.insert(
                client.id,
                Registered {
                    keys,
                    jwt_svid,
                    scopes: client.scopes,
                    resources: client.resources,
                    client_credentials: client.client_credentials,
                    redirect_uris: client.redirect_uris,
                    public,
                    refresh_token: client.refresh_token,
                },
            );
        }
        Ok(Self {
            by_id,
            certificate_bound,
        })
    }

    /// The registered client with this id.
    pub(crate) fn get(&self, id: &str) -> Option<&Registered> {
        self.by_id.get(id)
    }

    /// Whether the client with this id has certificate-bound tokens.
    pub(crate) fn is_certificate_bound(&self, id: &str) -> bool {
        self.certificate_bound.contains(id)
    }

    /// Whether any client has certificate-bound tokens.
    pub(crate) fn any_certificate_bound(&self) -> bool {
        !self.certificate_bound.is_empty()
    }

    /// Every client, by id.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&str, &Registered)> {
        self.by_id.iter().map(|(id, c)| (id.as_str(), c))
    }
}

/// Whether `uri` may be registered as a redirect URI: an absolute URI with
/// no fragment, not even an empty one (RFC 6749, section 3.1.2), that
/// reads back from the parser exactly as written. Matching at
/// `/authorize` is exact, so a URI the parser rewrites (whitespace it
/// drops, `https:host` it reads as `https://host`, a case or a default
/// port it normalises) would register as one string and be matched as
/// another. Which schemes and hosts a client may name is not decided here.
fn redirect_uri_ok(uri: &str) -> bool {
    openidconnect::url::Url::parse(uri).is_ok_and(|u| u.fragment().is_none() && u.as_str() == uri)
}

/// The Ed25519 public keys of a JSON Web Key Set (RFC 7517, section 5;
/// RFC 8037, section 2).
fn parse_keys(jwks: &str) -> Result<Vec<ClientKey>, String> {
    let set: serde_json::Value =
        serde_json::from_str(jwks).map_err(|_| "the key set is not JSON".to_string())?;
    let list = set
        .get("keys")
        .and_then(serde_json::Value::as_array)
        .ok_or("the key set has no \"keys\" list")?;
    if list.is_empty() {
        return Err("the key set holds no key".into());
    }
    let mut keys: Vec<ClientKey> = Vec::new();
    for jwk in list {
        let jwk = jwk.as_object().ok_or("a key is not a JSON object")?;
        let text = |name: &str| jwk.get(name).map(|v| v.as_str().ok_or(()));
        if jwk.contains_key("d") {
            return Err("a key carries the private member \"d\"".into());
        }
        if text("kty") != Some(Ok("OKP")) || text("crv") != Some(Ok("Ed25519")) {
            return Err("a key is not an OKP Ed25519 key".into());
        }
        if text("use").is_some_and(|u| u != Ok("sig")) {
            return Err("a key's \"use\" is not \"sig\"".into());
        }
        if text("alg").is_some_and(|a| a != Ok("EdDSA")) {
            return Err("a key's \"alg\" is not \"EdDSA\"".into());
        }
        let x: [u8; 32] = text("x")
            .and_then(Result::ok)
            .and_then(|x| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(x)
                    .ok()
            })
            .and_then(|x| x.try_into().ok())
            .ok_or("a key's \"x\" is not 32 bytes, base64url")?;
        // `verify_strict` refuses a small-order public key (D32), so such
        // a key could verify nothing.
        let public = ed25519_dalek::VerifyingKey::from_bytes(&x)
            .ok()
            .filter(|k| !k.is_weak())
            .ok_or("a key's \"x\" is not an Ed25519 point of more than small order")?;
        let kid = match text("kid") {
            None => None,
            Some(Ok(kid)) => Some(kid.to_string()),
            Some(Err(())) => return Err("a key's \"kid\" is not a string".into()),
        };
        if kid.is_some() && keys.iter().any(|k| k.kid == kid) {
            return Err("a key id is given twice".into());
        }
        keys.push(ClientKey { kid, public });
    }
    // An assertion with no `kid` needs the client's only key, and one with
    // a `kid` finds only a key that has it: beside another key, a key with
    // no `kid` is never chosen.
    if keys.len() > 1 && keys.iter().any(|k| k.kid.is_none()) {
        return Err("a key has no \"kid\" beside another key".into());
    }
    Ok(keys)
}
