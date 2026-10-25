//! RSA and P-256 signing keys for the bearer key selection tests
//! (ADR-0010), generated in the test, with their published forms.

#![allow(dead_code)] // each test binary uses a different part of this

use std::sync::OnceLock;

use base64::Engine as _;
use openidconnect::core::{CoreJwsSigningAlgorithm, CoreRsaPrivateSigningKey};
use openidconnect::{JsonWebKeyId, PrivateSigningKey};
use p256::ecdsa::signature::Signer as _;
use rsa::pkcs1::EncodeRsaPrivateKey as _;
use serde_json::{json, Value};

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// The random source RSA key generation takes, filled from `rand`.
struct Rng;

impl rsa::rand_core::RngCore for Rng {
    fn next_u32(&mut self) -> u32 {
        rand::random()
    }
    fn next_u64(&mut self) -> u64 {
        rand::random()
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        rand::fill(dest);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rsa::rand_core::Error> {
        rand::fill(dest);
        Ok(())
    }
}

impl rsa::rand_core::CryptoRng for Rng {}

/// One 2048-bit RSA key per test binary, as PKCS#1 PEM: generating one is
/// slow in a debug build.
fn rsa_pem() -> &'static str {
    static PEM: OnceLock<String> = OnceLock::new();
    PEM.get_or_init(|| {
        rsa::RsaPrivateKey::new(&mut Rng, 2048)
            .unwrap()
            .to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
            .unwrap()
            .to_string()
    })
}

/// An RSA signing key under key id `kid`.
pub struct RsaKey(CoreRsaPrivateSigningKey);

impl RsaKey {
    pub fn new(kid: &str) -> Self {
        Self(
            CoreRsaPrivateSigningKey::from_pem(rsa_pem(), Some(JsonWebKeyId::new(kid.into())))
                .unwrap(),
        )
    }

    /// The public JWK, with no `alg`.
    pub fn jwk(&self) -> Value {
        serde_json::to_value(self.0.as_verification_key()).unwrap()
    }

    /// RS256 over `input`.
    pub fn rs256(&self, input: &[u8]) -> Vec<u8> {
        self.0
            .sign(&CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256, input)
            .unwrap()
    }

    /// PS256 over `input`.
    pub fn ps256(&self, input: &[u8]) -> Vec<u8> {
        self.0
            .sign(&CoreJwsSigningAlgorithm::RsaSsaPssSha256, input)
            .unwrap()
    }
}

/// A fresh P-256 signing key under key id `kid`.
pub struct EcKey {
    key: p256::ecdsa::SigningKey,
    kid: String,
}

impl EcKey {
    pub fn new(kid: &str) -> Self {
        // A random scalar is a valid key unless it is zero or not below the
        // group order, which a random 256-bit value almost never is.
        let key = loop {
            let bytes: [u8; 32] = rand::random();
            if let Ok(key) = p256::ecdsa::SigningKey::from_bytes(&bytes.into()) {
                break key;
            }
        };
        Self {
            key,
            kid: kid.into(),
        }
    }

    /// The public JWK, with no `alg`.
    pub fn jwk(&self) -> Value {
        let point = self.key.verifying_key().to_encoded_point(false);
        json!({
            "kty": "EC",
            "crv": "P-256",
            "kid": self.kid,
            "x": b64(point.x().unwrap()),
            "y": b64(point.y().unwrap()),
        })
    }

    /// ES256 over `input`: `r` and `s`, 32 bytes each (RFC 7518, 3.4).
    pub fn es256(&self, input: &[u8]) -> Vec<u8> {
        let sig: p256::ecdsa::Signature = self.key.sign(input);
        sig.to_bytes().to_vec()
    }
}

/// One RSA key per test binary, under no key id; [`RsaKey::jwk`] callers
/// set the id they need.
pub fn shared_rsa() -> &'static RsaKey {
    static KEY: OnceLock<RsaKey> = OnceLock::new();
    KEY.get_or_init(|| RsaKey::new("rsa"))
}

/// Two P-256 keys per test binary.
pub fn shared_ec(i: usize) -> &'static EcKey {
    static KEYS: OnceLock<[EcKey; 2]> = OnceLock::new();
    &KEYS.get_or_init(|| [EcKey::new("ec"), EcKey::new("ec")])[i]
}

/// A compact JWS over `header` and `claims`, signed by `sign`.
pub fn compact(header: &Value, claims: &Value, sign: impl FnOnce(&[u8]) -> Vec<u8>) -> String {
    let input = format!(
        "{}.{}",
        b64(header.to_string().as_bytes()),
        b64(claims.to_string().as_bytes())
    );
    let sig = sign(input.as_bytes());
    format!("{input}.{}", b64(&sig))
}
