//! RS256 keys: RSASSA-PKCS1-v1_5 with SHA-256 (RFC 7518, section 3.3),
//! always 3,072 bits (ADR-0027 D123). `aws-lc-rs` makes, reads, signs with
//! and verifies with them. The `rsa` crate must not: RUSTSEC-2023-0071 is
//! about its private-key operations.

use aws_lc_rs::encoding::{AsDer as _, Pkcs8V1Der};
use aws_lc_rs::error::Unspecified;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPair, KeySize};
use aws_lc_rs::signature::{
    KeyPair as _, RsaPublicKeyComponents, RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_SHA256,
};

/// The bytes of a 3,072-bit modulus, and so of a signature.
const MODULUS_LEN: usize = 384;

/// An RSA private key: the PKCS#8 document it is kept as, and what that
/// document encodes, read once.
pub(crate) struct Private {
    pkcs8: Box<[u8]>,
    pair: KeyPair,
    public: Public,
}

impl PartialEq for Private {
    fn eq(&self, other: &Self) -> bool {
        self.pkcs8 == other.pkcs8
    }
}

impl Eq for Private {}

impl Private {
    /// A new key. It takes long enough, and varies enough, that it must not
    /// run on an async worker ([`crate::key_maker`]).
    pub(super) fn generate() -> Result<Self, Unspecified> {
        let pair = KeyPair::generate(KeySize::Rsa3072)?;
        let der: Pkcs8V1Der<'static> = pair.as_der()?;
        Self::new(der.as_ref(), pair).ok_or(Unspecified)
    }

    /// The key `pkcs8` encodes, if it is an RSA key of exactly 3,072 bits
    /// and nothing follows it.
    pub(super) fn from_pkcs8(pkcs8: &[u8]) -> Option<Self> {
        if !is_whole(pkcs8) {
            return None;
        }
        Self::new(pkcs8, KeyPair::from_pkcs8(pkcs8).ok()?)
    }

    fn new(pkcs8: &[u8], pair: KeyPair) -> Option<Self> {
        Some(Self {
            pkcs8: pkcs8.into(),
            public: Public::from_der(pair.public_key().as_ref())?,
            pair,
        })
    }

    /// The PKCS#8 document.
    pub(crate) fn pkcs8(&self) -> &[u8] {
        &self.pkcs8
    }

    pub(super) fn public(&self) -> &Public {
        &self.public
    }

    pub(super) fn sign(&self, input: &[u8]) -> Vec<u8> {
        let mut signature = vec![0; MODULUS_LEN];
        self.pair
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                input,
                &mut signature,
            )
            .expect("a 3,072-bit key signs a SHA-256 digest");
        signature
    }
}

/// Whether `der` is one DER sequence and nothing more, its length in two
/// bytes as a 3,072-bit key's is: aws-lc-rs ignores what follows a key.
fn is_whole(der: &[u8]) -> bool {
    matches!(der, [0x30, 0x82, hi, lo, body @ ..]
        if body.len() == usize::from(u16::from_be_bytes([*hi, *lo])))
}

/// An RSA public key: its modulus and exponent, big-endian with no leading
/// zero, as a JWK has them (RFC 7518, section 6.3.1).
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Public {
    pub(super) n: Box<[u8]>,
    pub(super) e: Box<[u8]>,
}

impl Public {
    /// The key an `RSAPublicKey` encodes (RFC 8017, appendix A.1.1), a
    /// sequence of the integers `n` and `e`, if its modulus is exactly 3,072
    /// bits. DER puts a zero before an integer whose top bit is set, so that
    /// modulus, and no shorter or longer one, is a zero and 384 bytes.
    fn from_der(der: &[u8]) -> Option<Self> {
        let [0x30, 0x82, _, _, 0x02, 0x82, 0x01, 0x81, 0x00, rest @ ..] = der else {
            return None;
        };
        let (n, rest) = rest.split_at_checked(MODULUS_LEN)?;
        let [0x02, len, e @ ..] = rest else {
            return None;
        };
        if e.len() != usize::from(*len) {
            return None;
        }
        Some(Self {
            n: n.into(),
            e: e.strip_prefix(&[0]).unwrap_or(e).into(),
        })
    }

    /// Whether `signature` is this key's signature of `input`, with PKCS#1
    /// v1.5 padding and SHA-256 alone. A signature of another length is
    /// refused.
    pub(super) fn verifies(&self, input: &[u8], signature: &[u8]) -> bool {
        RsaPublicKeyComponents {
            n: &self.n,
            e: &self.e,
        }
        .verify(&RSA_PKCS1_2048_8192_SHA256, input, signature)
        .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant, SystemTime};

    use base64::Engine as _;
    use serde_json::json;

    use super::super::{rs256_keys, PrivateKey, PublicKey, PublicMaterial, SigningKey};
    use super::{Private, Public};
    use crate::keys::{KeyRing, KeyState, SigningAlgorithm::Rs256};

    fn t0() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000)
    }

    fn unb64(text: &serde_json::Value) -> Vec<u8> {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(text.as_str().unwrap())
            .unwrap()
    }

    /// The fixture's key, whose `n`, `e` and `kid` were computed outside
    /// janiform with its PKCS#8 document.
    fn written_out() -> SigningKey {
        let pkcs8 = unb64(&rs256_keys::fixture()["key"]["rsa_pkcs8"]);
        let private = PrivateKey::from_pkcs8(&pkcs8).unwrap();
        SigningKey::from_private(private, t0(), KeyState::Current { since: t0() })
    }

    /// `ring`'s check of an RS256 signature, from the published key alone.
    fn ring_verifies(jwk: &serde_json::Value, input: &[u8], signature: &[u8]) -> bool {
        ring::signature::RsaPublicKeyComponents {
            n: unb64(&jwk["n"]),
            e: unb64(&jwk["e"]),
        }
        .verify(
            &ring::signature::RSA_PKCS1_2048_8192_SHA256,
            input,
            signature,
        )
        .is_ok()
    }

    /// The published key is exactly these members: none of `d`, `p`, `q`,
    /// `dp`, `dq` and `qi`.
    #[test]
    fn a_published_rsa_key_has_the_fixtures_members_and_no_other() {
        let key = &rs256_keys::fixture()["key"];
        let published = json!({
            "kty": "RSA", "n": key["n"], "e": key["e"], "use": "sig", "alg": "RS256",
            "kid": key["kid"],
        });
        let ring = KeyRing::checked(1, vec![written_out()]).unwrap();
        assert_eq!(ring.published(), json!({ "keys": [published] }));
        assert_eq!(written_out().kid(), key["kid"]);
    }

    /// RFC 7638, section 3.1: its example key and thumbprint.
    #[test]
    fn the_key_id_is_the_thumbprint_of_rfc_7638s_example() {
        let n = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1\
                 L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4\
                 QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbO\
                 pbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csF\
                 Cur-kEgU8awapJzKnqDKgw";
        let public = Public {
            n: unb64(&json!(n)).into(),
            e: [1, 0, 1].into(),
        };
        assert_eq!(
            PublicKey::new(PublicMaterial::Rs256(public)).kid(),
            "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
        );
    }

    /// A generated key is 3,072 bits with exponent 65,537, reads back from
    /// the document it is kept as, and both sign what `ring` verifies.
    #[test]
    fn a_generated_key_reads_back_and_signs_what_ring_verifies() {
        let made = PrivateKey::generate(Rs256).unwrap();
        let PrivateKey::Rs256(key) = &made else {
            panic!("an RS256 key");
        };
        assert!(key.public().n.len() == 384 && key.public().n[0] >= 0x80);
        assert_eq!(&*key.public().e, [1, 0, 1]);
        let back = PrivateKey::from_pkcs8(key.pkcs8()).unwrap();
        assert!(made == back);
        for private in [made, back] {
            let key = SigningKey::from_private(private, t0(), KeyState::Next);
            let signature = key.sign(b"header.claims");
            assert_eq!(signature.len(), 384);
            assert!(ring_verifies(
                &key.public_jwk(),
                b"header.claims",
                &signature
            ));
            assert!(key.public().verifies(b"header.claims", &signature));
            assert!(!key.public().verifies(b"header.claimz", &signature));
        }
    }

    /// A key of another size or kind, a document cut short, and one with
    /// anything after it, are refused.
    #[test]
    fn only_a_whole_3072_bit_rsa_key_is_read() {
        let good = unb64(&rs256_keys::fixture()["key"]["rsa_pkcs8"]);
        assert!(Private::from_pkcs8(&good).is_some(), "control");
        let refused = rs256_keys::fixture()["refused"].as_object().unwrap();
        assert_eq!(refused.len(), 5);
        for (what, pkcs8) in refused {
            assert!(Private::from_pkcs8(&unb64(pkcs8)).is_none(), "{what}");
        }
        for len in [0, 1, 4, 26, good.len() / 2, good.len() - 1] {
            assert!(Private::from_pkcs8(&good[..len]).is_none(), "cut to {len}");
        }
        let longer = [&good[..], &[0]].concat();
        assert!(Private::from_pkcs8(&longer).is_none(), "a byte after it");
    }

    /// `Debug` shows a key's id, state and times, and nothing else.
    #[test]
    fn a_keys_debug_output_is_its_id_state_and_times() {
        let key = written_out();
        let expected = format!(
            "SigningKey {{ kid: {:?}, state: {:?}, created_at: {:?}, private: \"<redacted>\" }}",
            key.kid(),
            key.state(),
            key.created_at()
        );
        assert_eq!(format!("{key:?}"), expected);
        let ring = KeyRing::checked(7, vec![key]).unwrap();
        assert_eq!(
            format!("{ring:?}"),
            format!("KeyRing {{ generation: 7, keys: [{expected}] }}")
        );
    }

    /// How long a key takes to generate, and to read from its document, sign
    /// and verify. Run with `--ignored --nocapture`, in each profile.
    #[test]
    #[ignore = "a measurement, not a check"]
    fn timings() {
        let profile = if cfg!(debug_assertions) {
            "dev"
        } else {
            "release"
        };
        let show = |what: &str, mut runs: Vec<Duration>| {
            runs.sort();
            let median = (runs[(runs.len() - 1) / 2] + runs[runs.len() / 2]) / 2;
            println!(
                "timing: {profile} {what}, {} runs: min {:?}, median {median:?}, max {:?}",
                runs.len(),
                runs[0],
                runs[runs.len() - 1]
            );
        };
        let time = |runs: usize, run: &dyn Fn()| -> Vec<Duration> {
            (0..runs)
                .map(|_| {
                    let started = Instant::now();
                    run();
                    started.elapsed()
                })
                .collect()
        };
        for _ in 0..3 {
            show(
                "generate",
                time(20, &|| drop(PrivateKey::generate(Rs256).unwrap())),
            );
        }
        let key = written_out();
        let PrivateKey::Rs256(private) = key.private() else {
            panic!("an RS256 key");
        };
        show(
            "read",
            time(200, &|| {
                drop(PrivateKey::from_pkcs8(private.pkcs8()).unwrap())
            }),
        );
        show("sign", time(200, &|| drop(key.sign(b"header.claims"))));
        let signature = key.sign(b"header.claims");
        show(
            "verify",
            time(200, &|| {
                assert!(key.public().verifies(b"header.claims", &signature))
            }),
        );
    }
}
