//! The authorization server's signing keys (ADR-0014): the key ring and its
//! states, the host-supplied store that holds it (ADR-0012), and the lazy
//! rotation janiform runs on it.
//!
//! A key is Next (published, not signing; at most one), Current (published
//! and signing; exactly one in a ring that has keys) or Retired (published
//! until its retirement plus the access token lifetime). The ring carries a
//! generation, and every change is one compare-and-set on it.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use aws_lc_rs::signature::{
    KeyPair as _, PqdsaKeyPair, PqdsaSigningAlgorithm, PqdsaVerificationAlgorithm,
    VerificationAlgorithm as _, ML_DSA_65, ML_DSA_65_SIGNING, ML_DSA_87, ML_DSA_87_SIGNING,
};
use base64::Engine as _;
use openidconnect::core::{CoreEdDsaPrivateSigningKey, CoreJwsSigningAlgorithm};
use openidconnect::PrivateSigningKey as _;
use rand::TryRngCore as _;
use serde::{Deserialize, Serialize};
use sha2::Digest as _;

use crate::BoxFut;

pub(crate) mod contract;
mod rs256;
#[cfg(test)]
#[path = "../tests/common/rs256.rs"]
mod rs256_keys;

/// The fixed 16-byte PKCS#8 DER prefix of an Ed25519 private key (RFC 8410,
/// section 7); the 32-byte seed follows it.
const PKCS8_ED25519_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// A signature algorithm of janiform's own signing keys, which
/// [`AuthorizationServerConfig::with_signing_algorithm`] selects for new
/// ones (ADR-0027 D114). A key keeps the algorithm it was made with, and
/// decides the `alg` of its tokens, never the token (RFC 8725, section
/// 3.1). Another issuer's ML-DSA keys are told apart by it too (D119); the
/// rest of that issuer's algorithms are openidconnect's to name.
///
/// [`AuthorizationServerConfig::with_signing_algorithm`]: crate::AuthorizationServerConfig::with_signing_algorithm
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningAlgorithm {
    /// Ed25519 (RFC 8032). It does not protect against a quantum computer.
    /// A token's `Authorization` header is at least about 0.5 KB, more with
    /// its scopes, and older servers can check it.
    Ed25519,
    /// ML-DSA-65 (FIPS 204; RFC 9964), which protects against a quantum
    /// computer. The header is at least about 4.8 KB on every request, more
    /// with the token's scopes, and a server that checks the tokens must
    /// support ML-DSA.
    MlDsa65,
    /// ML-DSA-87 (FIPS 204; RFC 9964), as ML-DSA-65 with a larger margin.
    /// The header is at least about 6.6 KB, which some proxies refuse.
    MlDsa87,
    /// RS256, RSASSA-PKCS1-v1_5 with SHA-256 (RFC 7518, section 3.3), always
    /// with a 3,072-bit key. It does not protect against a quantum computer.
    /// The header is at least about 0.9 KB, more with the token's scopes,
    /// and nearly every server can check it.
    Rs256,
}

impl SigningAlgorithm {
    const ALL: [Self; 4] = [Self::Ed25519, Self::MlDsa65, Self::MlDsa87, Self::Rs256];

    /// The `alg` janiform writes, in a token's header and in the published
    /// key.
    pub(crate) fn name(self) -> &'static str {
        match self {
            SigningAlgorithm::Ed25519 => "EdDSA",
            SigningAlgorithm::MlDsa65 => "ML-DSA-65",
            SigningAlgorithm::MlDsa87 => "ML-DSA-87",
            SigningAlgorithm::Rs256 => "RS256",
        }
    }

    /// Whether a token signed by a key of this algorithm may have `alg` in
    /// its header. An Ed25519 key's may say `Ed25519`, the name RFC 9864
    /// gives the algorithm, as well as the `EdDSA` janiform writes. An
    /// ML-DSA key's says the one name its algorithm has, and an RSA key's
    /// `RS256` alone, though the same key could verify a PS256 signature.
    pub(crate) fn accepts(self, alg: &str) -> bool {
        match self {
            SigningAlgorithm::Ed25519 => matches!(alg, "EdDSA" | "Ed25519"),
            SigningAlgorithm::MlDsa65 | SigningAlgorithm::MlDsa87 | SigningAlgorithm::Rs256 => {
                alg == self.name()
            }
        }
    }

    /// The ML-DSA algorithm whose name is `alg`, if janiform knows it.
    pub(crate) fn ml_dsa(alg: &str) -> Option<Self> {
        [Self::MlDsa65, Self::MlDsa87]
            .into_iter()
            .find(|a| a.name() == alg)
    }

    /// Whether any algorithm janiform has keys for accepts `alg`.
    pub(crate) fn any_accepts(alg: &str) -> bool {
        Self::ALL.iter().any(|a| a.accepts(alg))
    }
}

/// The public half of a [`SigningKey`], with its key id: what is published,
/// and what janiform's own validator verifies with.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct PublicKey {
    /// The RFC 7638 thumbprint of the key.
    kid: String,
    material: PublicMaterial,
}

/// The public key itself, one variant for each [`SigningAlgorithm`].
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum PublicMaterial {
    Ed25519(ed25519_dalek::VerifyingKey),
    /// The 1,952 bytes FIPS 204 encodes the key in.
    MlDsa65(Box<[u8]>),
    /// The 2,592 bytes FIPS 204 encodes the key in.
    MlDsa87(Box<[u8]>),
    Rs256(rs256::Public),
}

impl PublicMaterial {
    /// The key of the ML-DSA `algorithm` that `public` encodes. `None` when
    /// `public` is not exactly as long as that algorithm's keys, and for an
    /// algorithm that isn't ML-DSA.
    pub(crate) fn ml_dsa(algorithm: SigningAlgorithm, public: Vec<u8>) -> Option<Self> {
        match (algorithm, public.len()) {
            (SigningAlgorithm::MlDsa65, 1952) => Some(PublicMaterial::MlDsa65(public.into())),
            (SigningAlgorithm::MlDsa87, 2592) => Some(PublicMaterial::MlDsa87(public.into())),
            _ => None,
        }
    }

    /// The one algorithm this key is used with.
    pub(crate) fn algorithm(&self) -> SigningAlgorithm {
        match self {
            PublicMaterial::Ed25519(_) => SigningAlgorithm::Ed25519,
            PublicMaterial::MlDsa65(_) => SigningAlgorithm::MlDsa65,
            PublicMaterial::MlDsa87(_) => SigningAlgorithm::MlDsa87,
            PublicMaterial::Rs256(_) => SigningAlgorithm::Rs256,
        }
    }

    /// Whether `signature` is this key's signature of `input`. Ed25519 is
    /// checked with `verify_strict` (D32), ML-DSA under the empty context
    /// string (RFC 9964, section 5), RSA with PKCS#1 v1.5 padding and
    /// SHA-256.
    pub(crate) fn verifies(&self, input: &[u8], signature: &[u8]) -> bool {
        match self {
            PublicMaterial::Ed25519(public) => verify_ed25519_strict(public, input, signature),
            PublicMaterial::MlDsa65(public) => verify_ml_dsa(&ML_DSA_65, public, input, signature),
            PublicMaterial::MlDsa87(public) => verify_ml_dsa(&ML_DSA_87, public, input, signature),
            PublicMaterial::Rs256(public) => public.verifies(input, signature),
        }
    }

    /// The RFC 7638 thumbprint: SHA-256 over the key's required members in
    /// lexicographic order, with no whitespace, base64url. They are `crv`,
    /// `kty` and `x` for Ed25519 (RFC 8037, section 2), `alg`, `kty` and
    /// `pub` for ML-DSA (RFC 9964, section 6), and `e`, `kty` and `n` for
    /// RSA (RFC 7638, section 3.2).
    fn thumbprint(&self) -> String {
        let canonical = match self {
            PublicMaterial::Ed25519(public) => {
                let x = b64url(public.as_bytes());
                format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#)
            }
            PublicMaterial::MlDsa65(public) | PublicMaterial::MlDsa87(public) => {
                let (alg, public) = (self.algorithm().name(), b64url(public));
                format!(r#"{{"alg":"{alg}","kty":"AKP","pub":"{public}"}}"#)
            }
            PublicMaterial::Rs256(public) => {
                let (e, n) = (b64url(&public.e), b64url(&public.n));
                format!(r#"{{"e":"{e}","kty":"RSA","n":"{n}"}}"#)
            }
        };
        b64url(&sha2::Sha256::digest(canonical))
    }
}

impl PublicKey {
    fn new(material: PublicMaterial) -> Self {
        Self {
            kid: material.thumbprint(),
            material,
        }
    }

    #[cfg(test)]
    pub(crate) fn ed25519(public: ed25519_dalek::VerifyingKey) -> Self {
        Self::new(PublicMaterial::Ed25519(public))
    }

    pub(crate) fn kid(&self) -> &str {
        &self.kid
    }

    /// The one algorithm this key is used with.
    pub(crate) fn algorithm(&self) -> SigningAlgorithm {
        self.material.algorithm()
    }

    /// Whether `signature` is this key's signature of `input`
    /// ([`PublicMaterial::verifies`]).
    pub(crate) fn verifies(&self, input: &[u8], signature: &[u8]) -> bool {
        self.material.verifies(input, signature)
    }

    /// The key as a published JWK, with `use` `sig`, `alg` and `kid`. An
    /// Ed25519 key (RFC 8037) has `kty` `OKP`, `crv` `Ed25519` and `x`, and
    /// never `d`; an ML-DSA key (RFC 9964) has `kty` `AKP` and `pub`, and
    /// never `priv`; an RSA key (RFC 7518, section 6.3) has `kty` `RSA`, `n`
    /// and `e`, and none of its private members.
    pub(crate) fn jwk(&self) -> serde_json::Value {
        match &self.material {
            PublicMaterial::Ed25519(public) => serde_json::json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "x": b64url(public.as_bytes()),
                "use": "sig",
                "alg": self.algorithm().name(),
                "kid": self.kid,
            }),
            PublicMaterial::MlDsa65(public) | PublicMaterial::MlDsa87(public) => {
                serde_json::json!({
                    "kty": "AKP",
                    "pub": b64url(public),
                    "use": "sig",
                    "alg": self.algorithm().name(),
                    "kid": self.kid,
                })
            }
            PublicMaterial::Rs256(public) => serde_json::json!({
                "kty": "RSA",
                "n": b64url(&public.n),
                "e": b64url(&public.e),
                "use": "sig",
                "alg": self.algorithm().name(),
                "kid": self.kid,
            }),
        }
    }
}

/// Whether `signature` is a valid Ed25519 signature of `signing_input`
/// under `public`, by ed25519-dalek's `verify_strict`, which refuses a
/// small-order public key or `R` (D32; RFC 8725, section 3.4). Janiform's
/// own tokens and client assertions are both verified here.
pub(crate) fn verify_ed25519_strict(
    public: &ed25519_dalek::VerifyingKey,
    signing_input: &[u8],
    signature: &[u8],
) -> bool {
    ed25519_dalek::Signature::from_slice(signature)
        .is_ok_and(|signature| public.verify_strict(signing_input, &signature).is_ok())
}

/// Whether `signature` is a valid ML-DSA signature of `input` under the
/// public key `public`, with the empty context string, the only one RFC
/// 9964 allows (section 5) and the one aws-lc-rs uses here. A signature of
/// another length is refused.
fn verify_ml_dsa(
    algorithm: &PqdsaVerificationAlgorithm,
    public: &[u8],
    input: &[u8],
    signature: &[u8],
) -> bool {
    algorithm.verify_sig(public, input, signature).is_ok()
}

/// Where a key stands in its ring (ADR-0014).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum KeyState {
    /// Published, not yet signing.
    Next,
    /// Published and signing, since `since` on the host clock.
    Current {
        /// When the key became Current.
        since: SystemTime,
    },
    /// Published, no longer signing, since `at` on the host clock; dropped
    /// at the first write of the ring once the access token lifetime has
    /// passed since then. Until that write it is still published.
    Retired {
        /// When the key was retired.
        at: SystemTime,
    },
}

/// The private half of a [`SigningKey`], in the form its algorithm keeps it
/// in, so the two cannot disagree. It has no `Debug`: nothing prints it.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum PrivateKey {
    /// RFC 8032's 32-byte private key.
    Ed25519([u8; 32]),
    /// FIPS 204's 32-byte seed, the one private form RFC 9964 allows
    /// (section 4).
    MlDsa65([u8; 32]),
    /// The same for ML-DSA-87.
    MlDsa87([u8; 32]),
    /// A PKCS#8 document (ADR-0027 D124).
    Rs256(Arc<rs256::Private>),
}

impl PrivateKey {
    /// A new key of `algorithm`. A seed comes from the operating system's
    /// random number generator (RFC 8725, section 3.5; ADR-0014), an RSA key
    /// from aws-lc-rs and its generator. The second is slow: outside a test
    /// it is called only by [`crate::key_maker`] and the store contract.
    pub(crate) fn generate(
        algorithm: SigningAlgorithm,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let mut seed = [0u8; 32];
        let form = match algorithm {
            SigningAlgorithm::Ed25519 => PrivateKey::Ed25519,
            SigningAlgorithm::MlDsa65 => PrivateKey::MlDsa65,
            SigningAlgorithm::MlDsa87 => PrivateKey::MlDsa87,
            SigningAlgorithm::Rs256 => {
                return Ok(PrivateKey::Rs256(Arc::new(rs256::Private::generate()?)))
            }
        };
        rand::rngs::OsRng.try_fill_bytes(&mut seed)?;
        Ok(form(seed))
    }

    /// The key of `algorithm` whose private form is `seed`. `None` for
    /// RS256, whose private form is not a seed.
    pub(crate) fn from_seed(algorithm: SigningAlgorithm, seed: [u8; 32]) -> Option<Self> {
        match algorithm {
            SigningAlgorithm::Ed25519 => Some(PrivateKey::Ed25519(seed)),
            SigningAlgorithm::MlDsa65 => Some(PrivateKey::MlDsa65(seed)),
            SigningAlgorithm::MlDsa87 => Some(PrivateKey::MlDsa87(seed)),
            SigningAlgorithm::Rs256 => None,
        }
    }

    /// The RS256 key `pkcs8` encodes. `None` when it does not encode an RSA
    /// key, or one of another size.
    pub(crate) fn from_pkcs8(pkcs8: &[u8]) -> Option<Self> {
        rs256::Private::from_pkcs8(pkcs8).map(|key| PrivateKey::Rs256(Arc::new(key)))
    }

    /// A fixed key of `algorithm`, for tests: the one `seed` makes, or for
    /// RS256 one of the 66 of `tests/common/rs256.rs`, by the seed's first
    /// byte.
    #[cfg(test)]
    pub(crate) fn fixed(algorithm: SigningAlgorithm, seed: [u8; 32]) -> Self {
        Self::from_seed(algorithm, seed).unwrap_or_else(|| {
            let i = usize::from(seed[0]) % rs256_keys::KEYS;
            Self::from_pkcs8(rs256_keys::pkcs8(i)).expect("a fixed key is a valid one")
        })
    }

    /// The public half this key derives.
    fn public(&self) -> PublicMaterial {
        match self {
            PrivateKey::Ed25519(seed) => {
                PublicMaterial::Ed25519(ed25519_dalek::SigningKey::from_bytes(seed).verifying_key())
            }
            PrivateKey::MlDsa65(seed) => {
                PublicMaterial::MlDsa65(ml_dsa_public(&ML_DSA_65_SIGNING, seed))
            }
            PrivateKey::MlDsa87(seed) => {
                PublicMaterial::MlDsa87(ml_dsa_public(&ML_DSA_87_SIGNING, seed))
            }
            PrivateKey::Rs256(key) => PublicMaterial::Rs256(key.public().clone()),
        }
    }

    /// The signature of `input` with this key.
    fn sign(&self, input: &[u8]) -> Vec<u8> {
        match self {
            PrivateKey::Ed25519(seed) => private_key(seed)
                .sign(&CoreJwsSigningAlgorithm::EdDsa, input)
                .expect("an Ed25519 key signs with EdDSA"),
            PrivateKey::MlDsa65(seed) => sign_ml_dsa(&ML_DSA_65_SIGNING, seed, input),
            PrivateKey::MlDsa87(seed) => sign_ml_dsa(&ML_DSA_87_SIGNING, seed, input),
            PrivateKey::Rs256(key) => key.sign(input),
        }
    }
}

/// One signing key of a [`KeyRing`]: its algorithm, its private half, when
/// it was made, and its state. Its `Debug` output never shows the private
/// half.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "StoredKey", into = "StoredKey")]
pub struct SigningKey {
    private: PrivateKey,
    created_at: SystemTime,
    state: KeyState,
    public: PublicKey,
}

/// A [`SigningKey`] as it is stored, its private half base64url (ADR-0027
/// D117, D124). An Ed25519 key has `seed` and no `alg`; an ML-DSA key has
/// `alg` and `ml_dsa_seed`; an RS256 key has `alg` and `rsa_pkcs8`, a PKCS#8
/// document. A version that knows Ed25519 alone ignores `alg`, so only the
/// missing `seed` keeps it from reading an ML-DSA seed as an Ed25519 one.
/// No error here quotes a value: one could be a private key.
#[derive(Serialize, Deserialize)]
struct StoredKey {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    alg: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    seed: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    ml_dsa_seed: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    rsa_pkcs8: Option<String>,
    created_at: SystemTime,
    state: KeyState,
}

/// A member that may be left out, and is a string where it is given: `null`
/// is refused, not read as absent.
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

impl TryFrom<StoredKey> for SigningKey {
    type Error = String;

    fn try_from(stored: StoredKey) -> Result<Self, String> {
        const UNKNOWN: &str = "a key's alg is not one this version of janiform stores";
        let seed = |text: String| -> Result<[u8; 32], String> {
            unb64url(&text)
                .ok_or("a key's seed is base64url")?
                .try_into()
                .map_err(|_| "a key's seed is 32 bytes".to_string())
        };
        let forms = (stored.seed, stored.ml_dsa_seed, stored.rsa_pkcs8);
        let private = match (stored.alg, forms) {
            (None, (Some(text), None, None)) => PrivateKey::Ed25519(seed(text)?),
            (Some(alg), (None, Some(text), None)) => {
                let algorithm = SigningAlgorithm::ml_dsa(&alg).ok_or(UNKNOWN)?;
                PrivateKey::from_seed(algorithm, seed(text)?).ok_or(UNKNOWN)?
            }
            (Some(alg), (None, None, Some(text))) => {
                if alg != SigningAlgorithm::Rs256.name() {
                    return Err(UNKNOWN.into());
                }
                let pkcs8 = unb64url(&text).ok_or("a key's rsa_pkcs8 is base64url")?;
                PrivateKey::from_pkcs8(&pkcs8)
                    .ok_or("a key's rsa_pkcs8 is an RSA key of 3,072 bits in PKCS#8")?
            }
            _ => {
                return Err("a key has seed alone, or alg and one of ml_dsa_seed and \
                            rsa_pkcs8"
                    .into())
            }
        };
        Ok(SigningKey::from_private(
            private,
            stored.created_at,
            stored.state,
        ))
    }
}

impl From<SigningKey> for StoredKey {
    fn from(key: SigningKey) -> Self {
        let alg = || Some(key.algorithm().name().to_string());
        let (alg, seed, ml_dsa_seed, rsa_pkcs8) = match &key.private {
            PrivateKey::Ed25519(seed) => (None, Some(b64url(seed)), None, None),
            PrivateKey::MlDsa65(seed) | PrivateKey::MlDsa87(seed) => {
                (alg(), None, Some(b64url(seed)), None)
            }
            PrivateKey::Rs256(key) => (alg(), None, None, Some(b64url(key.pkcs8()))),
        };
        StoredKey {
            alg,
            seed,
            ml_dsa_seed,
            rsa_pkcs8,
            created_at: key.created_at,
            state: key.state,
        }
    }
}

impl SigningKey {
    /// The Ed25519 key of `seed`.
    pub(crate) fn new(seed: [u8; 32], created_at: SystemTime, state: KeyState) -> Self {
        Self::from_private(PrivateKey::Ed25519(seed), created_at, state)
    }

    /// The key whose private half is `private`.
    pub(crate) fn from_private(
        private: PrivateKey,
        created_at: SystemTime,
        state: KeyState,
    ) -> Self {
        let public = PublicKey::new(private.public());
        Self {
            private,
            created_at,
            state,
            public,
        }
    }

    /// The key [`PrivateKey::fixed`] gives, for tests.
    #[cfg(test)]
    pub(crate) fn with_algorithm(
        algorithm: SigningAlgorithm,
        seed: [u8; 32],
        created_at: SystemTime,
        state: KeyState,
    ) -> Self {
        Self::from_private(PrivateKey::fixed(algorithm, seed), created_at, state)
    }

    /// The key id: the RFC 7638 thumbprint of the public key, base64url.
    pub fn kid(&self) -> &str {
        self.public.kid()
    }

    /// The algorithm the key signs with, which never changes: it may differ
    /// from the one the host selects for new keys (ADR-0027 D122).
    pub fn algorithm(&self) -> SigningAlgorithm {
        self.public.algorithm()
    }

    /// The key's state.
    pub fn state(&self) -> KeyState {
        self.state
    }

    /// When the key was made, on the host clock.
    pub fn created_at(&self) -> SystemTime {
        self.created_at
    }

    /// The public half, with the algorithm the key signs with.
    pub(crate) fn public(&self) -> &PublicKey {
        &self.public
    }

    /// The public half as a published JWK ([`PublicKey::jwk`]).
    pub(crate) fn public_jwk(&self) -> serde_json::Value {
        self.public.jwk()
    }

    /// The signature of `input` with this key, by its own algorithm.
    pub(crate) fn sign(&self, input: &[u8]) -> Vec<u8> {
        self.private.sign(input)
    }

    /// The private half, for an export that asks for it (ADR-0023 D101).
    pub(crate) fn private(&self) -> &PrivateKey {
        &self.private
    }
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field("kid", &self.kid())
            .field("state", &self.state)
            .field("created_at", &self.created_at)
            .field("private", &"<redacted>")
            .finish()
    }
}

/// The authorization server's signing keys, with the generation the
/// store's compare-and-set reads (ADR-0012, ADR-0014).
///
/// A ring with keys has exactly one Current key and at most one Next key,
/// with no key id twice; no other ring can be built or read back, so a
/// store cannot hand janiform one. [`KeyRing::default`] is the empty ring
/// of a store never written, generation 0. A host's store persists a ring
/// through its `Serialize` and `Deserialize` implementations, which carry
/// the private keys: the host protects them at rest. The store must keep
/// each field's name, as a JSON object does: which fields a key has depends
/// on its algorithm, so a form that keeps them by position does not read
/// back. Its `Debug` output never shows a private key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "StoredRing")]
pub struct KeyRing {
    generation: u64,
    keys: Vec<SigningKey>,
}

#[derive(Deserialize)]
struct StoredRing {
    generation: u64,
    keys: Vec<SigningKey>,
}

impl TryFrom<StoredRing> for KeyRing {
    type Error = String;

    fn try_from(stored: StoredRing) -> Result<Self, String> {
        KeyRing::checked(stored.generation, stored.keys)
    }
}

impl KeyRing {
    /// The ring, if its keys are a valid ring: none, or exactly one
    /// Current, at most one Next, and no key id twice.
    pub(crate) fn checked(generation: u64, keys: Vec<SigningKey>) -> Result<Self, String> {
        check_shape(keys.iter().map(|k| (k.kid(), k.state)))?;
        Ok(Self { generation, keys })
    }

    /// The generation the store compares on: 0 for a store never written,
    /// one more on every change janiform writes.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The keys, Next, Current and Retired, in no particular order.
    pub fn keys(&self) -> &[SigningKey] {
        &self.keys
    }

    /// The Current key, the one that signs, if the ring has keys.
    pub fn current(&self) -> Option<&SigningKey> {
        self.keys
            .iter()
            .find(|k| matches!(k.state, KeyState::Current { .. }))
    }

    /// The published key set (RFC 7517): the public half of every key in
    /// the ring, Next, Current and Retired.
    pub(crate) fn published(&self) -> serde_json::Value {
        let keys: Vec<_> = self.keys.iter().map(SigningKey::public_jwk).collect();
        serde_json::json!({ "keys": keys })
    }
}

/// Whether keys given as their ids and states form a valid ring: none, or
/// exactly one Current, at most one Next, and no key id twice. The rule
/// [`KeyRing::checked`] keeps, and an export's ring without its seeds is
/// held to (ADR-0023 D104, step 1).
pub(crate) fn check_shape<'a>(
    keys: impl Iterator<Item = (&'a str, KeyState)>,
) -> Result<(), String> {
    let mut current = 0;
    let mut next = 0;
    let mut seen: Vec<&str> = Vec::new();
    for (kid, state) in keys {
        match state {
            KeyState::Current { .. } => current += 1,
            KeyState::Next => next += 1,
            KeyState::Retired { .. } => {}
        }
        if seen.contains(&kid) {
            return Err("a ring holds each key once".into());
        }
        seen.push(kid);
    }
    if !seen.is_empty() && current != 1 {
        return Err("a ring with keys has exactly one Current key".into());
    }
    if next > 1 {
        return Err("a ring has at most one Next key".into());
    }
    Ok(())
}

/// The outcome of [`SigningKeyStore::replace`]: whether the stored ring
/// still had the expected generation, and so was replaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompareAndSet {
    /// The stored ring had the expected generation and was replaced.
    Replaced,
    /// The stored ring had another generation and is unchanged.
    Conflict,
}

/// A key store backend failed.
///
/// When a call returns this error, janiform logs a static message whose
/// `operation` field names the method. It does not log the error's
/// `Display`, its `Debug` or its sources: the backend's text is the host's
/// and may carry secrets.
#[derive(Debug, thiserror::Error)]
pub enum KeyStoreError {
    /// The backend reported an error.
    #[error("signing key store backend error: {0}")]
    Backend(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// Host-supplied storage for the authorization server's key ring
/// (ADR-0012). Every instance of the host shares one. A host's store is
/// held to [`crate::signing_key_store_contract`], which janiform runs
/// against [`MemorySigningKeyStore`], from a test of the host's own
/// (ADR-0003).
///
/// Methods return boxed futures so the trait is dyn-compatible and can be
/// held as `Arc<dyn SigningKeyStore>`.
pub trait SigningKeyStore: Send + Sync + 'static {
    /// A consistent snapshot of the ring. A store never written returns
    /// [`KeyRing::default`], the empty ring with generation 0. Janiform
    /// calls it before every signing, and to reload its own validator's
    /// copy of the ring.
    ///
    /// It should fail rather than hang. To sign, the token request waits for
    /// it with no timeout of janiform's, so a store that can stall bounds its
    /// own reads, as janiform's HTTP client bounds a provider's with
    /// `ProviderConfig::request_timeout`. To reload the validator's copy, or
    /// the key set `/jwks` serves, janiform runs it in a tokio task and gives
    /// it up after 15 seconds; a request that is dropped meanwhile does not
    /// stop it. Past the copy's deadline,
    /// other requests wait up to 5 seconds for that load, then are refused
    /// if the copy is still past it (D28). Within the deadline, they don't
    /// wait: they verify against the copy as it is, so a token whose key id
    /// the copy lacks is refused while it runs,
    /// a valid token signed by a new key included.
    fn load(&self) -> BoxFut<'_, Result<KeyRing, KeyStoreError>>;

    /// Stores `ring` only if the stored ring still has generation
    /// `expected_generation`, in one linearizable step, and says which way
    /// it went.
    fn replace(
        &self,
        expected_generation: u64,
        ring: KeyRing,
    ) -> BoxFut<'_, Result<CompareAndSet, KeyStoreError>>;

    /// Whether the database this store keeps its ring in also holds
    /// workspaces (ADR-0030), deleted ones included: a deleted workspace
    /// leaves its history and its spent name. An export carries none of
    /// it, so [`crate::Janiform::export`] asks this and refuses on a yes
    /// (ADR-0023).
    ///
    /// The default answer is no. A store that wraps another one must
    /// forward this call to it: otherwise the workspaces are left out of
    /// an export with no word.
    fn holds_workspaces(&self) -> BoxFut<'_, Result<bool, KeyStoreError>> {
        Box::pin(async { Ok(false) })
    }
}

/// An in-process key store for tests and examples. Its keys do not survive
/// a restart and are not shared between processes.
#[derive(Debug, Default)]
pub struct MemorySigningKeyStore {
    ring: Mutex<KeyRing>,
}

impl MemorySigningKeyStore {
    fn ring(&self) -> std::sync::MutexGuard<'_, KeyRing> {
        // A panic while holding the lock cannot leave the ring half-written:
        // every critical section is one clone, or one comparison and one
        // assignment.
        self.ring
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(test)]
impl MemorySigningKeyStore {
    /// Overwrites the stored ring, for tests that stand in for another
    /// writer.
    pub(crate) fn set(&self, ring: KeyRing) {
        *self.ring() = ring;
    }
}

impl SigningKeyStore for MemorySigningKeyStore {
    fn load(&self) -> BoxFut<'_, Result<KeyRing, KeyStoreError>> {
        let ring = self.ring().clone();
        Box::pin(async move { Ok(ring) })
    }

    fn replace(
        &self,
        expected_generation: u64,
        ring: KeyRing,
    ) -> BoxFut<'_, Result<CompareAndSet, KeyStoreError>> {
        let outcome = {
            let mut stored = self.ring();
            if stored.generation == expected_generation {
                *stored = ring;
                CompareAndSet::Replaced
            } else {
                CompareAndSet::Conflict
            }
        };
        Box::pin(async move { Ok(outcome) })
    }
}

/// What rotation reads of the configuration: its times (ADR-0014; defaults
/// D6) and the algorithm of a new key.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Rotation {
    /// How long a key is Current.
    pub(crate) period: Duration,
    /// How long a Next key is published before it becomes Current.
    pub(crate) lead: Duration,
    /// How long a Retired key stays published: the access token lifetime.
    pub(crate) retired_window: Duration,
    /// The host's choice for a new key, if it made one.
    pub(crate) algorithm: Option<SigningAlgorithm>,
}

impl Rotation {
    /// The algorithm of a key made for `ring`: the host's choice, or with
    /// none the Current key's, so that a new version writes no key an older
    /// one sharing the store cannot read. The first key of an empty ring is
    /// then ML-DSA-65 (ADR-0027 D115, D116).
    fn new_key_algorithm(&self, ring: &KeyRing) -> SigningAlgorithm {
        self.algorithm
            .or_else(|| ring.current().map(SigningKey::algorithm))
            .unwrap_or(SigningAlgorithm::MlDsa65)
    }
}

/// How long ago `then` was at `now`; zero when the clock has stepped back
/// before it.
fn age(then: SystemTime, now: SystemTime) -> Duration {
    now.duration_since(then).unwrap_or(Duration::ZERO)
}

/// The ring lazy rotation writes at `now`, or `None` when it has nothing to
/// change (ADR-0014). `make` makes a key of the algorithm it is given. It is
/// called only when a key is made, so a ring that needs no new key never
/// reads the random number generator, and its error is returned as the
/// plan's.
///
/// - An empty ring gains a Current key, with no publish lead.
/// - Retired keys whose window has passed are dropped.
/// - When the Current key has been Current for the rotation period and the
///   Next key has been published for the lead, Next becomes Current and
///   Current becomes Retired.
/// - Otherwise, when the Current key has been Current for the period less
///   the lead and there is no Next key, a Next key is made.
///
/// A key it makes has the algorithm [`Rotation::new_key_algorithm`] says; a
/// Next key is promoted whatever its algorithm (ADR-0027 D116). Both hold
/// for [`rotate_away`] and [`drop_compromised`] too.
pub(crate) fn plan<E>(
    ring: &KeyRing,
    now: SystemTime,
    r: &Rotation,
    make: impl FnOnce(SigningAlgorithm) -> Result<PrivateKey, E>,
) -> Result<Option<KeyRing>, E> {
    if ring.keys.is_empty() {
        let state = KeyState::Current { since: now };
        let first = SigningKey::from_private(make(r.new_key_algorithm(ring))?, now, state);
        return Ok(Some(next_generation(ring, vec![first])));
    }
    let mut keys = unexpired(ring, now, r);
    let mut changed = keys.len() != ring.keys.len();
    let since = match ring.current().map(|k| k.state) {
        Some(KeyState::Current { since }) => since,
        _ => unreachable!("a ring with keys has a Current key"),
    };
    let next = keys.iter().position(|k| k.state == KeyState::Next);
    let current_age = age(since, now);
    match next {
        Some(n) if current_age >= r.period && age(keys[n].created_at, now) >= r.lead => {
            retire_current(&mut keys, now);
            keys[n].state = KeyState::Current { since: now };
            changed = true;
        }
        None if current_age >= r.period.saturating_sub(r.lead) => {
            let private = make(r.new_key_algorithm(ring))?;
            keys.push(SigningKey::from_private(private, now, KeyState::Next));
            changed = true;
        }
        _ => {}
    }
    Ok(changed.then(|| next_generation(ring, keys)))
}

/// The ring after the host's routine immediate rotation away from the key
/// `from` (ADR-0014), or `None` when there is nothing left to do.
///
/// When `from` is still Current, the Next key becomes Current, or with no
/// Next key a new key from `make` does, and `from` is retired. When
/// `from` is no longer Current, or the ring no longer holds it, another
/// rotation has already moved off it and nothing is left to do. Expired
/// Retired keys are dropped in any write. As in [`plan`], `make` is called
/// only when a key is made, and its error is returned.
pub(crate) fn rotate_away<E>(
    ring: &KeyRing,
    from: &str,
    now: SystemTime,
    r: &Rotation,
    make: impl FnOnce(SigningAlgorithm) -> Result<PrivateKey, E>,
) -> Result<Option<KeyRing>, E> {
    let Some(held) = ring.keys.iter().find(|k| k.kid() == from) else {
        return Ok(None);
    };
    if !matches!(held.state, KeyState::Current { .. }) {
        return Ok(None);
    }
    let mut keys = unexpired(ring, now, r);
    retire_current(&mut keys, now);
    match keys.iter_mut().find(|k| k.state == KeyState::Next) {
        Some(next) => next.state = KeyState::Current { since: now },
        None => keys.push(SigningKey::from_private(
            make(r.new_key_algorithm(ring))?,
            now,
            KeyState::Current { since: now },
        )),
    }
    Ok(Some(next_generation(ring, keys)))
}

/// The ring after the host's compromise rotation (ADR-0014), or `None` when
/// there is nothing left to do.
///
/// `leaked` names every key in the ring the rotation first read, and those
/// written since that may have been begun before it (ADR-0027 D125). A
/// compromise of the store or of the signer yields every private key in the
/// ring, so none of them may sign or verify again, a Retired one included
/// (#291): each is dropped, whatever state it has reached since (a
/// concurrent rotation may have promoted the Next key or retired the Current
/// one), and when no Current key is left a new key from `make` becomes
/// Current, with no publish lead. Any other key is kept. Nothing is left to
/// do when the ring holds none of `leaked`. Expired Retired keys are dropped
/// in any write. As in [`plan`], `make` is called only when a key is made,
/// and its error is returned.
pub(crate) fn drop_compromised<E>(
    ring: &KeyRing,
    leaked: &[String],
    now: SystemTime,
    r: &Rotation,
    make: impl FnOnce(SigningAlgorithm) -> Result<PrivateKey, E>,
) -> Result<Option<KeyRing>, E> {
    let has_leaked = |k: &SigningKey| leaked.iter().any(|kid| kid == k.kid());
    if !ring.keys.iter().any(has_leaked) {
        return Ok(None);
    }
    let mut keys = unexpired(ring, now, r);
    keys.retain(|k| !has_leaked(k));
    if !keys
        .iter()
        .any(|k| matches!(k.state, KeyState::Current { .. }))
    {
        keys.push(SigningKey::from_private(
            make(r.new_key_algorithm(ring))?,
            now,
            KeyState::Current { since: now },
        ));
    }
    Ok(Some(next_generation(ring, keys)))
}

/// Retires the Current key of `keys` at `now`.
fn retire_current(keys: &mut [SigningKey], now: SystemTime) {
    for k in keys {
        if matches!(k.state, KeyState::Current { .. }) {
            k.state = KeyState::Retired { at: now };
        }
    }
}

/// The ring's keys without the Retired keys whose window has passed at
/// `now`.
fn unexpired(ring: &KeyRing, now: SystemTime, r: &Rotation) -> Vec<SigningKey> {
    ring.keys
        .iter()
        .filter(
            |k| !matches!(k.state, KeyState::Retired { at } if age(at, now) >= r.retired_window),
        )
        .cloned()
        .collect()
}

fn next_generation(ring: &KeyRing, keys: Vec<SigningKey>) -> KeyRing {
    KeyRing {
        generation: ring.generation + 1,
        keys,
    }
}

/// `seed` as an Ed25519 private key in PKCS#8 PEM: the fixed DER prefix,
/// then the seed, base64 in a `PRIVATE KEY` block (ADR-0014).
pub(crate) fn ed25519_pem(seed: &[u8; 32]) -> String {
    let mut der = PKCS8_ED25519_PREFIX.to_vec();
    der.extend_from_slice(seed);
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    format!("-----BEGIN PRIVATE KEY-----\n{b64}\n-----END PRIVATE KEY-----\n")
}

fn private_key(seed: &[u8; 32]) -> CoreEdDsaPrivateSigningKey {
    CoreEdDsaPrivateSigningKey::from_ed25519_pem(&ed25519_pem(seed), None)
        .expect("the PKCS#8 wrapper of a 32-byte seed is a valid Ed25519 key")
}

/// The ML-DSA key pair FIPS 204's key generation derives from `seed`.
fn ml_dsa_pair(algorithm: &'static PqdsaSigningAlgorithm, seed: &[u8; 32]) -> PqdsaKeyPair {
    PqdsaKeyPair::from_seed(algorithm, seed).expect("any 32 bytes are an ML-DSA seed")
}

fn ml_dsa_public(algorithm: &'static PqdsaSigningAlgorithm, seed: &[u8; 32]) -> Box<[u8]> {
    ml_dsa_pair(algorithm, seed).public_key().as_ref().into()
}

/// The ML-DSA signature of `input`, with the empty context string, as
/// [`verify_ml_dsa`] checks it.
fn sign_ml_dsa(
    algorithm: &'static PqdsaSigningAlgorithm,
    seed: &[u8; 32],
    input: &[u8],
) -> Vec<u8> {
    let mut signature = vec![0; algorithm.signature_len()];
    ml_dsa_pair(algorithm, seed)
        .sign(input, &mut signature)
        .expect("the buffer is as long as the algorithm's signatures");
    signature
}

fn b64url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn unb64url(text: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .ok()
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use super::{
        drop_compromised, ed25519_pem, plan, rotate_away, KeyRing, KeyState, PrivateKey, Rotation,
        SigningAlgorithm, SigningKey,
    };

    fn t0() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000)
    }

    #[test]
    fn the_pkcs8_wrapper_is_the_fixed_prefix_and_the_seed() {
        use base64::Engine as _;
        let seed = [7u8; 32];
        let pem = ed25519_pem(&seed);
        let b64 = pem
            .strip_prefix("-----BEGIN PRIVATE KEY-----\n")
            .and_then(|p| p.strip_suffix("\n-----END PRIVATE KEY-----\n"))
            .unwrap();
        let der = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap();
        assert_eq!(der.len(), 48);
        assert_eq!(&der[16..], &seed);
    }

    // RFC 8037, appendix A.1 and A.3: the Ed25519 key whose seed is
    // 9d61b19d…7f60 has x = 11qYAYKx…Nyo and thumbprint kPrK_qmx…Ec2s.
    #[test]
    fn the_key_id_is_the_rfc_7638_thumbprint_of_rfc_8037s_example() {
        let seed: [u8; 32] = [
            0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec,
            0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03,
            0x1c, 0xae, 0x7f, 0x60,
        ];
        let key = SigningKey::new(seed, t0(), KeyState::Next);
        assert_eq!(
            key.public_jwk()["x"],
            "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
        );
        assert_eq!(key.kid(), "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k");
    }

    const ML_DSA: [SigningAlgorithm; 2] = [SigningAlgorithm::MlDsa65, SigningAlgorithm::MlDsa87];

    fn unb64(text: &str) -> Vec<u8> {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(text)
            .unwrap()
    }

    /// RFC 9964, appendix A.1: for each parameter set, a JWK with its
    /// `priv` and a JWS it signed, copied from the RFC's text by a script
    /// that joins the folded lines and checks each `kid`.
    fn rfc_9964() -> Vec<(SigningAlgorithm, serde_json::Value, String)> {
        let examples: serde_json::Value =
            serde_json::from_str(include_str!("../tests/common/rfc9964.json")).unwrap();
        ML_DSA
            .into_iter()
            .zip(examples.as_array().unwrap())
            .map(|(algorithm, example)| {
                let jws = example["jws"].as_str().unwrap().to_string();
                (algorithm, example["jwk"].clone(), jws)
            })
            .collect()
    }

    /// The RFC's `priv` derives its `pub` and its `kid`.
    #[test]
    fn an_ml_dsa_key_is_the_one_rfc_9964s_example_derives_from_its_seed() {
        for (algorithm, jwk, _) in rfc_9964() {
            let seed: [u8; 32] = unb64(jwk["priv"].as_str().unwrap()).try_into().unwrap();
            let key = SigningKey::with_algorithm(algorithm, seed, t0(), KeyState::Next);
            let published = key.public_jwk();
            for member in ["kty", "alg", "pub", "kid"] {
                assert_eq!(published[member], jwk[member], "{algorithm:?} {member}");
            }
            assert_eq!(key.kid(), jwk["kid"], "{algorithm:?}");
        }
    }

    /// The RFC's signature is over its JWS's first two parts with the empty
    /// context string: a check under any other context refuses it.
    #[test]
    fn rfc_9964s_example_signature_verifies_under_the_empty_context() {
        for (algorithm, jwk, jws) in rfc_9964() {
            let seed: [u8; 32] = unb64(jwk["priv"].as_str().unwrap()).try_into().unwrap();
            let key = SigningKey::with_algorithm(algorithm, seed, t0(), KeyState::Next);
            let (input, signature) = jws.rsplit_once('.').unwrap();
            let signature = unb64(signature);
            assert!(
                key.public().verifies(input.as_bytes(), &signature),
                "{algorithm:?}: the RFC's signature is refused"
            );
            assert!(
                !key.public()
                    .verifies(format!("{input}A").as_bytes(), &signature),
                "{algorithm:?}: accepted over another input"
            );
        }
    }

    /// A signature janiform makes is one an ML-DSA verifier that knows only
    /// the published `pub`, and no context, accepts.
    #[test]
    fn an_ml_dsa_signature_verifies_outside_janiform_with_the_published_key() {
        use aws_lc_rs::signature::{UnparsedPublicKey, ML_DSA_65, ML_DSA_87};
        for (algorithm, theirs) in ML_DSA.into_iter().zip([&ML_DSA_65, &ML_DSA_87]) {
            let key = SigningKey::with_algorithm(algorithm, [7; 32], t0(), KeyState::Next);
            let public = unb64(key.public_jwk()["pub"].as_str().unwrap());
            let signature = key.sign(b"header.claims");
            assert!(
                UnparsedPublicKey::new(theirs, &public)
                    .verify(b"header.claims", &signature)
                    .is_ok(),
                "{algorithm:?}"
            );
        }
    }

    /// The published ML-DSA key has exactly RFC 9964's members, and its
    /// `kid` is the SHA-256, by `ring`, of the canonical JSON written out
    /// here.
    #[test]
    fn a_published_ml_dsa_key_has_rfc_9964s_members_and_thumbprint() {
        use base64::Engine as _;
        for (algorithm, alg, len) in [
            (SigningAlgorithm::MlDsa65, "ML-DSA-65", 1952),
            (SigningAlgorithm::MlDsa87, "ML-DSA-87", 2592),
        ] {
            let key = SigningKey::with_algorithm(algorithm, [7; 32], t0(), KeyState::Next);
            let jwk = key.public_jwk();
            let mut members: Vec<_> = jwk.as_object().unwrap().keys().cloned().collect();
            members.sort();
            assert_eq!(members, ["alg", "kid", "kty", "pub", "use"], "{alg}");
            assert_eq!(jwk["kty"], "AKP");
            assert_eq!(jwk["alg"], alg);
            assert_eq!(jwk["use"], "sig");
            let public = jwk["pub"].as_str().unwrap();
            assert_eq!(unb64(public).len(), len, "{alg}");
            let canonical = [
                r#"{"alg":""#,
                alg,
                r#"","kty":"AKP","pub":""#,
                public,
                r#""}"#,
            ]
            .concat();
            let hash = ring::digest::digest(&ring::digest::SHA256, canonical.as_bytes());
            let kid = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hash);
            assert_eq!(jwk["kid"], kid, "{alg}");
            assert_eq!(key.kid(), kid, "{alg}");
        }
    }

    /// One seed gives each algorithm whose private form is a seed a key of
    /// its own, with its own id, and RS256 none.
    #[test]
    fn one_seed_makes_another_key_under_each_algorithm() {
        let kids: std::collections::HashSet<String> = SigningAlgorithm::ALL
            .into_iter()
            .filter_map(|a| PrivateKey::from_seed(a, [7; 32]))
            .map(|private| SigningKey::from_private(private, t0(), KeyState::Next))
            .map(|k| k.kid().to_string())
            .collect();
        assert_eq!(kids.len(), 3);
        assert!(PrivateKey::from_seed(SigningAlgorithm::Rs256, [7; 32]).is_none());
    }

    /// The names each algorithm's key accepts, written out: an ML-DSA key
    /// and an RSA key each accept their own name alone.
    #[test]
    fn a_key_accepts_only_its_own_algorithms_names() {
        let names = [
            (SigningAlgorithm::Ed25519, &["EdDSA", "Ed25519"][..]),
            (SigningAlgorithm::MlDsa65, &["ML-DSA-65"][..]),
            (SigningAlgorithm::MlDsa87, &["ML-DSA-87"][..]),
            (SigningAlgorithm::Rs256, &["RS256"][..]),
        ];
        for alg in [
            "RS256",
            "rs256",
            "RS384",
            "RS512",
            "PS256",
            "RSA",
            "EdDSA",
            "Ed25519",
            "ML-DSA-65",
            "ML-DSA-87",
            "ML-DSA-44",
            "ml-dsa-65",
            "ML-DSA",
            "ES256",
            "HS256",
            "none",
            "",
        ] {
            for (algorithm, accepted) in names {
                assert_eq!(
                    algorithm.accepts(alg),
                    accepted.contains(&alg),
                    "{algorithm:?}, {alg:?}"
                );
            }
            assert_eq!(
                SigningAlgorithm::any_accepts(alg),
                names.iter().any(|(_, accepted)| accepted.contains(&alg)),
                "{alg:?}"
            );
        }
    }

    /// A signature that is short, long, empty, changed anywhere, or another
    /// algorithm's is refused, and none of them panics.
    #[test]
    fn a_wrong_length_or_corrupted_ml_dsa_signature_is_refused() {
        for (algorithm, len) in [
            (SigningAlgorithm::MlDsa65, 3309),
            (SigningAlgorithm::MlDsa87, 4627),
        ] {
            let key = SigningKey::with_algorithm(algorithm, [7; 32], t0(), KeyState::Next);
            let good = key.sign(b"input");
            assert_eq!(good.len(), len);
            assert!(key.public().verifies(b"input", &good), "control");
            for cut in [0, 1, 31, 64, 2420, len - 1] {
                assert!(
                    !key.public().verifies(b"input", &good[..cut]),
                    "{algorithm:?} cut to {cut}"
                );
            }
            for extra in [1, 1318] {
                let long = [&good[..], &vec![0; extra]].concat();
                assert!(
                    !key.public().verifies(b"input", &long),
                    "{algorithm:?} and {extra} bytes more"
                );
            }
            // The commitment hash, the response, and the hint with the
            // counts that end it, which a decoder reads as indices.
            for i in [0, 40, 48, len / 2, len - 100, len - 7, len - 1] {
                for change in [0x01, 0xff] {
                    let mut bad = good.clone();
                    bad[i] ^= change;
                    assert!(
                        !key.public().verifies(b"input", &bad),
                        "{algorithm:?} byte {i} ^ {change:#x}"
                    );
                }
            }
            for fill in [0x00, 0xff] {
                assert!(
                    !key.public().verifies(b"input", &vec![fill; len]),
                    "{algorithm:?} all {fill:#x}"
                );
            }
        }
        let [small, large] =
            ML_DSA.map(|a| SigningKey::with_algorithm(a, [7; 32], t0(), KeyState::Next));
        assert!(!small.public().verifies(b"input", &large.sign(b"input")));
        assert!(!large.public().verifies(b"input", &small.sign(b"input")));
        let ed25519 = SigningKey::new([7; 32], t0(), KeyState::Next);
        assert!(!small.public().verifies(b"input", &ed25519.sign(b"input")));
        assert!(!ed25519.public().verifies(b"input", &small.sign(b"input")));
    }

    #[test]
    fn no_ml_dsa_keys_debug_output_or_published_key_carries_the_seed() {
        use base64::Engine as _;
        let seed = [0xA5u8; 32];
        for algorithm in ML_DSA {
            let key = SigningKey::with_algorithm(
                algorithm,
                seed,
                t0(),
                KeyState::Current { since: t0() },
            );
            let ring = KeyRing::checked(1, vec![key.clone()]).unwrap();
            let shown = format!("{ring:?} {key:?} {}", ring.published());
            for enc in [
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(seed),
                base64::engine::general_purpose::STANDARD.encode(seed),
                "165, 165".to_string(),
                "\"priv\"".to_string(),
            ] {
                assert!(!shown.contains(&enc), "{algorithm:?}: {enc}");
            }
        }
    }

    #[test]
    fn no_debug_output_or_published_key_carries_the_seed() {
        let seed = [0xA5u8; 32];
        let key = SigningKey::new(seed, t0(), KeyState::Current { since: t0() });
        let ring = KeyRing::checked(1, vec![key.clone()]).unwrap();
        let shown = format!("{ring:?} {key:?}");
        use base64::Engine as _;
        for enc in [
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(seed),
            base64::engine::general_purpose::STANDARD.encode(seed),
            format!("{:?}", seed),
            "165, 165".to_string(),
        ] {
            assert!(!shown.contains(&enc), "{shown}");
        }
        let published = ring.published();
        let jwk = published["keys"][0].as_object().unwrap();
        let mut members: Vec<_> = jwk.keys().cloned().collect();
        members.sort();
        assert_eq!(members, ["alg", "crv", "kid", "kty", "use", "x"]);
        assert_eq!(jwk["kty"], "OKP");
        assert_eq!(jwk["crv"], "Ed25519");
        assert_eq!(jwk["use"], "sig");
        assert_eq!(jwk["alg"], "EdDSA");
    }

    /// The published key set holds the Next key beside the Current and
    /// Retired ones: it is published a lead before it signs, so a validator
    /// can hold it before the first token it signs (ADR-0014). A
    /// `published` that leaves Next keys out fails here.
    #[test]
    fn the_published_key_set_holds_the_next_current_and_retired_keys() {
        let k = |b: u8, state| SigningKey::new([b; 32], t0(), state);
        let keys = vec![
            k(1, KeyState::Current { since: t0() }),
            k(2, KeyState::Next),
            k(3, KeyState::Retired { at: t0() }),
        ];
        let kids: Vec<String> = keys.iter().map(|k| k.kid().to_string()).collect();
        let ring = KeyRing::checked(3, keys).unwrap();
        let published = ring.published();
        let mut got: Vec<&str> = published["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|j| j["kid"].as_str().unwrap())
            .collect();
        got.sort();
        let mut want: Vec<&str> = kids.iter().map(String::as_str).collect();
        want.sort();
        assert_eq!(got, want);
    }

    fn rotation() -> Rotation {
        Rotation {
            period: Duration::from_secs(600),
            lead: Duration::from_secs(100),
            retired_window: Duration::from_secs(60),
            algorithm: None,
        }
    }

    /// A generator that yields the key `seed` makes.
    fn given(seed: [u8; 32]) -> impl FnOnce(SigningAlgorithm) -> Result<PrivateKey, &'static str> {
        move |algorithm| Ok(PrivateKey::fixed(algorithm, seed))
    }

    /// A host rotation reads the generator only when it makes a key: a
    /// routine one that promotes the Next key, and a compromise one that
    /// finds an unleaked Current key, succeed with a generator that fails;
    /// with no Next key, or no Current key left, each returns its error.
    #[test]
    fn a_host_rotation_reads_the_generator_only_when_it_makes_a_key() {
        let failing = |_: SigningAlgorithm| Err::<PrivateKey, &str>("no randomness");
        let k = |b: u8, state| SigningKey::new([b; 32], t0(), state);
        let current = k(1, KeyState::Current { since: t0() });
        let next = k(2, KeyState::Next);
        let with_next = KeyRing::checked(1, vec![current.clone(), next.clone()]).unwrap();
        let promoted = rotate_away(&with_next, current.kid(), t0(), &rotation(), failing)
            .expect("a promotion read the generator")
            .unwrap();
        assert_eq!(promoted.current().unwrap().kid(), next.kid());
        let alone = KeyRing::checked(1, vec![current.clone()]).unwrap();
        assert_eq!(
            rotate_away(&alone, current.kid(), t0(), &rotation(), failing),
            Err("no randomness")
        );

        let leaked = vec![k(9, KeyState::Next).kid().to_string()];
        let mut with_leak = vec![current.clone(), k(9, KeyState::Next)];
        let ring = KeyRing::checked(1, with_leak.clone()).unwrap();
        let kept = drop_compromised(&ring, &leaked, t0(), &rotation(), failing)
            .expect("a compromise that kept a Current key read the generator")
            .unwrap();
        assert_eq!(kept.keys(), std::slice::from_ref(&current));
        with_leak.reverse();
        let all = vec![current.kid().to_string(), leaked[0].clone()];
        let ring = KeyRing::checked(1, with_leak).unwrap();
        assert_eq!(
            drop_compromised(&ring, &all, t0(), &rotation(), failing),
            Err("no randomness")
        );
    }

    /// A host rotation with nothing left to do makes no key, so it never
    /// reads the generator: with a generator that fails, a routine rotation
    /// off a key the ring no longer holds or that is no longer Current, and
    /// a compromise rotation that finds none of its leaked keys, each
    /// return `Ok(None)`.
    #[test]
    fn a_host_rotation_with_nothing_to_do_never_reads_the_generator() {
        let failing = |_: SigningAlgorithm| Err::<PrivateKey, &str>("no randomness");
        let k = |b: u8, state| SigningKey::new([b; 32], t0(), state);
        let retired = k(1, KeyState::Retired { at: t0() });
        let current = k(2, KeyState::Current { since: t0() });
        let ring = KeyRing::checked(5, vec![retired.clone(), current]).unwrap();
        let absent = k(7, KeyState::Next);
        assert_eq!(
            rotate_away(&ring, absent.kid(), t0(), &rotation(), failing),
            Ok(None)
        );
        assert_eq!(
            rotate_away(&ring, retired.kid(), t0(), &rotation(), failing),
            Ok(None)
        );
        let leaked = vec![absent.kid().to_string()];
        assert_eq!(
            drop_compromised(&ring, &leaked, t0(), &rotation(), failing),
            Ok(None)
        );
    }

    /// Lazy rotation reads the random number generator only when it makes a
    /// key: a ring that needs none plans nothing even when the generator
    /// fails, and a ring that needs one returns the generator's error.
    #[test]
    fn lazy_rotation_reads_the_generator_only_when_it_makes_a_key() {
        let failing = |_: SigningAlgorithm| Err::<PrivateKey, &str>("no randomness");
        let current = SigningKey::new([1; 32], t0(), KeyState::Current { since: t0() });
        let ring = KeyRing::checked(1, vec![current]).unwrap();
        assert_eq!(plan(&ring, t0(), &rotation(), failing), Ok(None));
        let due = t0() + Duration::from_secs(500);
        assert_eq!(plan(&ring, due, &rotation(), failing), Err("no randomness"));
        assert_eq!(
            plan(&KeyRing::default(), t0(), &rotation(), failing),
            Err("no randomness")
        );
    }

    /// Promotion makes no key, so it never reads the generator: with a
    /// generator that fails, a due promotion still plans Next to Current
    /// and Current to Retired.
    #[test]
    fn a_promotion_never_reads_the_generator() {
        let failing = |_: SigningAlgorithm| Err::<PrivateKey, &str>("no randomness");
        let current = SigningKey::new([1; 32], t0(), KeyState::Current { since: t0() });
        let next = SigningKey::new([2; 32], t0(), KeyState::Next);
        let ring = KeyRing::checked(1, vec![current.clone(), next.clone()]).unwrap();
        // The period has passed and the Next key has been published longer
        // than the lead.
        let due = t0() + rotation().period;
        let got = plan(&ring, due, &rotation(), failing)
            .expect("a promotion read the generator")
            .expect("a due promotion planned nothing");
        assert_eq!(got.current().unwrap().kid(), next.kid());
        let old = got
            .keys()
            .iter()
            .find(|k| k.kid() == current.kid())
            .unwrap();
        assert_eq!(old.state(), KeyState::Retired { at: due });
        assert_eq!(got.keys().len(), 2, "{got:?}");
    }

    /// A routine rotation away from a key that another rotation already
    /// retired, or that the ring no longer holds, changes nothing.
    #[test]
    fn a_routine_rotation_off_a_key_no_longer_current_does_nothing() {
        let k = |b: u8, state| SigningKey::new([b; 32], t0(), state);
        let retired = k(1, KeyState::Retired { at: t0() });
        let ring = KeyRing::checked(
            5,
            vec![retired.clone(), k(2, KeyState::Current { since: t0() })],
        )
        .unwrap();
        assert_eq!(
            rotate_away(&ring, retired.kid(), t0(), &rotation(), given([9; 32])),
            Ok(None)
        );
        let absent = k(7, KeyState::Next);
        assert_eq!(
            rotate_away(&ring, absent.kid(), t0(), &rotation(), given([9; 32])),
            Ok(None)
        );
    }

    /// A compromise rotation drops every key it was told leaked, whatever
    /// state it has reached: the old Current key, now Retired, and the old
    /// Next key, now Current; a new key becomes Current, and a key made
    /// after the leak is kept. With none of the leaked keys left, nothing
    /// is done.
    #[test]
    fn a_compromise_rotation_drops_every_leaked_key_whatever_its_state() {
        let k = |b: u8, state| SigningKey::new([b; 32], t0(), state);
        let (old, next) = (
            k(1, KeyState::Retired { at: t0() }),
            k(2, KeyState::Current { since: t0() }),
        );
        let later = k(3, KeyState::Next);
        let leaked = vec![old.kid().to_string(), next.kid().to_string()];
        let ring = KeyRing::checked(5, vec![old, next, later.clone()]).unwrap();
        let got = drop_compromised(&ring, &leaked, t0(), &rotation(), given([9; 32]))
            .unwrap()
            .unwrap();
        assert_eq!(got.generation(), 6);
        let fresh = SigningKey::new([9; 32], t0(), KeyState::Current { since: t0() });
        assert_eq!(got.keys().len(), 2, "{got:?}");
        assert_eq!(got.current().unwrap(), &fresh);
        assert!(got.keys().contains(&later));
        assert_eq!(
            drop_compromised(&got, &leaked, t0(), &rotation(), given([8; 32])),
            Ok(None)
        );
    }

    /// A compromise rotation that finds a Current key it was not told
    /// leaked (one another instance made and promoted after the leak)
    /// keeps it as the one Current key and makes none: the ring it writes
    /// never holds two Current keys.
    #[test]
    fn a_compromise_rotation_keeps_an_unleaked_current_key_and_makes_none() {
        let k = |b: u8, state| SigningKey::new([b; 32], t0(), state);
        let old = k(1, KeyState::Retired { at: t0() });
        let later = k(3, KeyState::Current { since: t0() });
        // The old Next key, also leaked, is no longer in the ring.
        let gone = k(2, KeyState::Next);
        let leaked = vec![old.kid().to_string(), gone.kid().to_string()];
        let ring = KeyRing::checked(5, vec![old, later.clone()]).unwrap();
        let got = drop_compromised(&ring, &leaked, t0(), &rotation(), given([9; 32]))
            .unwrap()
            .unwrap();
        assert_eq!(got.keys(), std::slice::from_ref(&later), "{got:?}");
        assert!(KeyRing::checked(got.generation(), got.keys().to_vec()).is_ok());
    }

    #[test]
    fn only_a_valid_ring_can_be_built_or_read_back() {
        let k = |b: u8, state| SigningKey::new([b; 32], t0(), state);
        let cur = |b| k(b, KeyState::Current { since: t0() });
        assert!(KeyRing::checked(0, vec![]).is_ok());
        assert!(KeyRing::checked(3, vec![cur(1), k(2, KeyState::Next)]).is_ok());
        assert!(KeyRing::checked(3, vec![k(2, KeyState::Next)]).is_err());
        assert!(KeyRing::checked(3, vec![cur(1), cur(2)]).is_err());
        assert!(
            KeyRing::checked(3, vec![cur(1), k(2, KeyState::Next), k(3, KeyState::Next)]).is_err()
        );
        assert!(KeyRing::checked(3, vec![cur(1), k(1, KeyState::Retired { at: t0() })]).is_err());

        let ring = KeyRing::checked(4, vec![cur(1), k(2, KeyState::Retired { at: t0() })]).unwrap();
        let json = serde_json::to_string(&ring).unwrap();
        let back: KeyRing = serde_json::from_str(&json).unwrap();
        assert_eq!(back, ring);
        // Two Current keys written by hand are refused on the way back in.
        let mut v: serde_json::Value = serde_json::from_str(&json).unwrap();
        v["keys"][1]["state"] = v["keys"][0]["state"].clone();
        assert!(serde_json::from_value::<KeyRing>(v).is_err());
    }
}
