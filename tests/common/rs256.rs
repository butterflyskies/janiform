//! Fixed RSA keys for the RS256 tests (ADR-0027), so that no test but the
//! ones of the generation itself waits for one. `rs256.json` was made
//! outside janiform, with Python's standard library: a 3,072-bit key with
//! its published members and key id, keys janiform refuses, and twelve
//! primes of 1,536 bits.

#![allow(dead_code)] // each test binary uses a different part of this

use std::sync::OnceLock;

use base64::Engine as _;
use rsa::pkcs8::EncodePrivateKey as _;
use serde_json::Value;

/// How many keys [`pkcs8`] has: one for each two of the twelve primes.
pub const KEYS: usize = 66;

pub fn fixture() -> &'static Value {
    static FIXTURE: OnceLock<Value> = OnceLock::new();
    FIXTURE.get_or_init(|| serde_json::from_str(include_str!("rs256.json")).unwrap())
}

/// The fixture's one written-out key, in base64url PKCS#8.
pub fn written_out() -> &'static str {
    fixture()["key"]["rsa_pkcs8"].as_str().unwrap()
}

/// The PKCS#8 document of key `i`, each `i` below [`KEYS`] another key. Key
/// 0 has the modulus of the written-out one.
pub fn pkcs8(i: usize) -> &'static [u8] {
    static MADE: [OnceLock<Vec<u8>>; KEYS] = [const { OnceLock::new() }; KEYS];
    MADE[i].get_or_init(|| {
        let (p, q) = (0..12)
            .flat_map(|p| (p + 1..12).map(move |q| (p, q)))
            .nth(i)
            .unwrap();
        let prime = |i: usize| {
            let text = fixture()["primes"][i].as_str().unwrap();
            let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(text);
            rsa::BigUint::from_bytes_be(&bytes.unwrap())
        };
        let (p, q) = (prime(p), prime(q));
        let (p, q) = if p > q { (p, q) } else { (q, p) };
        rsa::RsaPrivateKey::from_p_q(p, q, 65_537u32.into())
            .unwrap()
            .to_pkcs8_der()
            .unwrap()
            .as_bytes()
            .to_vec()
    })
}
