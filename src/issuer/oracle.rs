//! The independent oracle for issued access tokens. It uses no JWT crate:
//! the compact JWS is split and decoded here, its header and claims parsed
//! with `serde_json`, and an EdDSA or RS256 signature verified with `ring`,
//! not the ed25519-dalek and `aws-lc-rs` code janiform signs with. An
//! ML-DSA one is verified with `aws-lc-rs`, the library janiform signs
//! with, since `ring` has no ML-DSA; what is independent there is the
//! reading of the token and of the published key. The rules are RFC 9068
//! section 2.1 for the header and section 2.2 for the claims, written out
//! below.

use aws_lc_rs::signature::{ML_DSA_65, ML_DSA_87};
use base64::Engine as _;
use ring::signature::{ED25519, RSA_PKCS1_2048_8192_SHA256};
use serde_json::{Map, Value};

/// The claims of `token` if it passes, or why it does not:
///
/// - it is three base64url segments, unpadded, whose first two are JSON
///   objects;
/// - RFC 9068 section 2.1: `typ` is `at+jwt`; `kid` is present and is
///   `expected_kid`, and names a published key;
/// - RFC 8725 section 3.1 and ADR-0027 D118: `alg` is the one that key is
///   published with, `EdDSA` for an `OKP` `Ed25519` key (RFC 8037),
///   `ML-DSA-65` or `ML-DSA-87` for an `AKP` key (RFC 9964), or `RS256` for
///   an `RSA` key (RFC 7518);
/// - the signature over `header.payload` verifies with that key's `x`, the
///   raw 32-byte public key, or its `pub`, 1,952 or 2,592 bytes (FIPS 204),
///   under the empty context string, or its `n`, 384 bytes, and `e`, 65,537;
/// - RFC 9068 section 2.2: `iss` is a string equal to `issuer`; `exp` and
///   `iat` are NumericDates, here integers, with `exp` after `iat`; `aud`
///   is present, and here one non-empty string (ADR-0013); `sub`,
///   `client_id` and `jti` are non-empty strings; `scope`, when present, is
///   a string.
pub(crate) fn verify(
    token: &str,
    jwks: &Value,
    issuer: &str,
    expected_kid: &str,
) -> Result<Map<String, Value>, String> {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let segments: Vec<&str> = token.split('.').collect();
    let [h, p, sig] = segments[..] else {
        return Err(format!("{} segments", segments.len()));
    };
    let object = |segment: &str, what: &str| -> Result<Map<String, Value>, String> {
        let bytes = b64.decode(segment).map_err(|e| format!("{what}: {e}"))?;
        match serde_json::from_slice(&bytes).map_err(|e| format!("{what}: {e}"))? {
            Value::Object(m) => Ok(m),
            other => Err(format!("{what} is not an object: {other}")),
        }
    };
    let header = object(h, "header")?;
    let alg = header.get("alg").and_then(Value::as_str).ok_or("no alg")?;
    if header.get("typ") != Some(&Value::from("at+jwt")) {
        return Err(format!("typ {:?}", header.get("typ")));
    }
    let kid = header.get("kid").and_then(Value::as_str).ok_or("no kid")?;
    if kid != expected_kid {
        return Err("kid is not the expected key's".into());
    }
    let jwk = jwks["keys"]
        .as_array()
        .ok_or("no key list")?
        .iter()
        .find(|k| k["kid"] == kid)
        .ok_or("kid not published")?;
    if jwk["alg"] != alg {
        return Err(format!("alg {alg}, the key's is {}", jwk["alg"]));
    }
    let public = |member: &str, len: usize| -> Result<Vec<u8>, String> {
        let text = jwk[member].as_str().ok_or(format!("no {member}"))?;
        let bytes = b64.decode(text).map_err(|e| format!("{member}: {e}"))?;
        if bytes.len() != len {
            return Err(format!("{member} is {} bytes", bytes.len()));
        }
        Ok(bytes)
    };
    let signature = b64.decode(sig).map_err(|e| format!("signature: {e}"))?;
    let input = &token.as_bytes()[..h.len() + 1 + p.len()];
    let ml_dsa = |algorithm, public: Vec<u8>| {
        aws_lc_rs::signature::UnparsedPublicKey::new(algorithm, &public)
            .verify(input, &signature)
            .is_ok()
    };
    let verifies = match (alg, jwk["kty"].as_str(), jwk["crv"].as_str()) {
        ("EdDSA", Some("OKP"), Some("Ed25519")) => {
            ring::signature::UnparsedPublicKey::new(&ED25519, public("x", 32)?)
                .verify(input, &signature)
                .is_ok()
        }
        ("ML-DSA-65", Some("AKP"), None) => ml_dsa(&ML_DSA_65, public("pub", 1952)?),
        ("ML-DSA-87", Some("AKP"), None) => ml_dsa(&ML_DSA_87, public("pub", 2592)?),
        ("RS256", Some("RSA"), None) => {
            let (n, e) = (public("n", 384)?, public("e", 3)?);
            if e != [1, 0, 1] {
                return Err("e is not 65,537".into());
            }
            ring::signature::RsaPublicKeyComponents { n, e }
                .verify(&RSA_PKCS1_2048_8192_SHA256, input, &signature)
                .is_ok()
        }
        (_, kty, crv) => return Err(format!("alg {alg} with kty {kty:?}, crv {crv:?}")),
    };
    if !verifies {
        return Err("signature does not verify".into());
    }
    let claims = object(p, "claims")?;
    let string = |name: &str| -> Result<&str, String> {
        match claims.get(name) {
            Some(Value::String(s)) if !s.is_empty() => Ok(s),
            other => Err(format!("{name}: {other:?}")),
        }
    };
    if string("iss")? != issuer {
        return Err("iss".into());
    }
    string("aud")?;
    string("sub")?;
    string("client_id")?;
    string("jti")?;
    let date = |name: &str| {
        claims
            .get(name)
            .and_then(Value::as_u64)
            .ok_or(name.to_string())
    };
    if date("exp")? <= date("iat")? {
        return Err("exp not after iat".into());
    }
    if claims.get("scope").is_some_and(|s| !s.is_string()) {
        return Err("scope".into());
    }
    Ok(claims)
}
