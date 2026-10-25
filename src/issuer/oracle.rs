//! The independent oracle for issued access tokens. A second JOSE
//! implementation, `jsonwebtoken` 9.3.1, verifies the signature against the
//! published key set; its EdDSA runs on `ring`, not on the ed25519-dalek
//! code janiform signs with. The claim rules are not that crate's: they are
//! RFC 9068 section 2.2 (and 2.1 for the header), written out below, with
//! every one of the crate's own claim checks turned off.

use std::collections::HashSet;

use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde_json::{Map, Value};

/// The header and claims of `token` if it passes, or why it does not:
///
/// - RFC 9068 section 2.1: `typ` is `at+jwt`; RFC 8725 and ADR-0014: `alg`
///   is `EdDSA`; a `kid` names a published key, an `OKP` `Ed25519` key;
/// - the signature verifies with that key (by `jsonwebtoken`);
/// - RFC 9068 section 2.2: `iss` is a string equal to `issuer`; `exp` and
///   `iat` are NumericDates, here integers, with `exp` after `iat`; `aud`
///   is present, and here one non-empty string (ADR-0013); `sub`,
///   `client_id` and `jti` are non-empty strings; `scope`, when present, is
///   a string.
pub(crate) fn verify(
    token: &str,
    jwks: &Value,
    issuer: &str,
) -> Result<Map<String, Value>, String> {
    let header = decode_header(token).map_err(|e| format!("header: {e}"))?;
    if header.alg != Algorithm::EdDSA {
        return Err(format!("alg {:?}", header.alg));
    }
    if header.typ.as_deref() != Some("at+jwt") {
        return Err(format!("typ {:?}", header.typ));
    }
    let kid = header.kid.ok_or("no kid")?;
    let jwk = jwks["keys"]
        .as_array()
        .ok_or("no key list")?
        .iter()
        .find(|k| k["kid"] == kid.as_str())
        .ok_or("kid not published")?;
    if jwk["kty"] != "OKP" || jwk["crv"] != "Ed25519" {
        return Err("not an Ed25519 key".into());
    }
    let x = jwk["x"].as_str().ok_or("no x")?;
    let key = DecodingKey::from_ed_components(x).map_err(|e| format!("key: {e}"))?;
    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.validate_exp = false;
    validation.validate_nbf = false;
    validation.validate_aud = false;
    validation.required_spec_claims = HashSet::new();
    validation.leeway = 0;
    let data = decode::<Value>(token, &key, &validation).map_err(|e| format!("signature: {e}"))?;
    let claims = match data.claims {
        Value::Object(m) => m,
        other => return Err(format!("claims are not an object: {other}")),
    };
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
