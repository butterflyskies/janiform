//! The independent oracle for issued access tokens. It uses no JWT crate:
//! the compact JWS is split and decoded here, its header and claims parsed
//! with `serde_json`, and the EdDSA signature verified with `ring`'s
//! Ed25519, not the ed25519-dalek code janiform signs with. The rules are
//! RFC 9068 section 2.1 for the header and section 2.2 for the claims,
//! written out below.

use base64::Engine as _;
use ring::signature::{UnparsedPublicKey, ED25519};
use serde_json::{Map, Value};

/// The claims of `token` if it passes, or why it does not:
///
/// - it is three base64url segments, unpadded, whose first two are JSON
///   objects;
/// - RFC 9068 section 2.1: `typ` is `at+jwt`; RFC 8725 and ADR-0014: `alg`
///   is `EdDSA`; `kid` is present and is `expected_kid`, and names a
///   published `OKP` `Ed25519` key;
/// - the signature over `header.payload` verifies with that key's `x`, the
///   raw 32-byte public key, by `ring`;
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
    if header.get("alg") != Some(&Value::from("EdDSA")) {
        return Err(format!("alg {:?}", header.get("alg")));
    }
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
    if jwk["kty"] != "OKP" || jwk["crv"] != "Ed25519" {
        return Err("not an Ed25519 key".into());
    }
    let x = b64
        .decode(jwk["x"].as_str().ok_or("no x")?)
        .map_err(|e| format!("x: {e}"))?;
    if x.len() != 32 {
        return Err(format!("x is {} bytes", x.len()));
    }
    let signature = b64.decode(sig).map_err(|e| format!("signature: {e}"))?;
    let signing_input = &token[..h.len() + 1 + p.len()];
    UnparsedPublicKey::new(&ED25519, &x)
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| "signature does not verify".to_string())?;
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
