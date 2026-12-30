//! Key selection for bearer tokens (ADR-0010): RSA and P-256 keys beside
//! the provider's Ed25519 ones, tokens with and without a `kid`, and a key
//! set that holds one `kid` twice. A token is verified only by the one key
//! that fits it: the key with its `kid`, or, with no `kid`, the only key of
//! its algorithm's type, whose `use` and `alg` (if given) allow it. Each
//! refusal runs beside an accepted token in the same test.
//!
//! Mutants checked by hand against these tests (ADR-0003):
//! - the first fitting key taken when several fit:
//!   `a_kid_held_twice_by_keys_of_one_type_is_refused` and
//!   `a_token_with_no_kid_is_refused_when_several_keys_fit` fail.
//!
//! A key's `alg` ignored in janiform's own key selection survives: the
//! signature check in openidconnect refuses a key whose `alg` does not match
//! too. `a_key_restricted_to_rs256_does_not_verify_ps256` pins the
//! behaviour, whichever of the two checks holds it.

mod common;

use std::time::Duration;

use common::bearer::{rs_for, Rs, RESOURCE, T0, USER};
use common::fake_idp::{By, FakeIdp, KIDS};
use common::keys::{compact, EcKey, RsaKey};
use http::StatusCode;
use serde_json::{json, Value};

const REFUSED: Result<janiform::Principal, StatusCode> = Err(StatusCode::UNAUTHORIZED);

/// The claims of a correct access token from `rs`'s provider.
fn claims(rs: &Rs) -> Value {
    json!({
        "iss": rs.idp.issuer,
        "sub": USER,
        "aud": RESOURCE,
        "exp": T0 + 600,
        "iat": T0,
        "jti": "jti-1",
        "client_id": "mcp-client",
    })
}

fn header(alg: &str, kid: Option<&str>) -> Value {
    let mut h = json!({ "alg": alg, "typ": "at+jwt" });
    if let Some(kid) = kid {
        h["kid"] = json!(kid);
    }
    h
}

/// A resource server whose provider publishes `jwks` beside its first
/// Ed25519 key, before discovery reads the key set.
async fn rs_publishing(jwks: Vec<Value>) -> Rs {
    let idp = FakeIdp::start().await;
    for jwk in jwks {
        idp.publish_jwk(jwk);
    }
    rs_for(idp, |p| p).await
}

#[tokio::test]
async fn rs256_ps256_and_es256_tokens_verify_with_their_keys() {
    let rsa = RsaKey::new("rsa");
    let ec = EcKey::new("ec");
    let rs = rs_publishing(vec![rsa.jwk(), ec.jwk()]).await;
    let c = claims(&rs);
    let rs256 = compact(&header("RS256", Some("rsa")), &c, |m| rsa.rs256(m));
    rs.accepted(rs.bearer(&rs256).await, USER);
    let ps256 = compact(&header("PS256", Some("rsa")), &c, |m| rsa.ps256(m));
    rs.accepted(rs.bearer(&ps256).await, USER);
    let es256 = compact(&header("ES256", Some("ec")), &c, |m| ec.es256(m));
    rs.accepted(rs.bearer(&es256).await, USER);
    // The Ed25519 key still verifies beside them.
    rs.accepted(rs.bearer(&rs.good()).await, USER);
}

/// A provider that signs with ML-DSA beside Ed25519 publishes an `AKP` key
/// (RFC 9964), which openidconnect cannot read. The set that holds one is
/// still read, at discovery and at a refetch: the provider's Ed25519 tokens
/// verify, and so does a token its ML-DSA key signed (ADR-0027 D119;
/// `tests/remote_ml_dsa.rs`).
#[tokio::test]
async fn an_akp_key_beside_an_ed25519_one_leaves_its_tokens_verifying() {
    use aws_lc_rs::signature::{PqdsaKeyPair, ML_DSA_65_SIGNING};
    use base64::Engine as _;
    let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    // RFC 9964, appendix A.1, without its `priv`.
    let examples: Value = serde_json::from_str(include_str!("common/rfc9964.json")).unwrap();
    let mut akp = examples[0]["jwk"].clone();
    akp.as_object_mut().unwrap().remove("priv");
    akp["use"] = json!("sig");
    let ml_dsa = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[0; 32]).unwrap();

    let rs = rs_publishing(vec![akp.clone()]).await;
    let c = claims(&rs);
    rs.accepted(rs.bearer(&rs.good()).await, USER);
    let input = format!(
        "{}.{}",
        b64(header("ML-DSA-65", akp["kid"].as_str())
            .to_string()
            .as_bytes()),
        b64(c.to_string().as_bytes())
    );
    let mut signature = vec![0; ML_DSA_65_SIGNING.signature_len()];
    ml_dsa.sign(input.as_bytes(), &mut signature).unwrap();
    let signed = format!("{input}.{}", b64(&signature));
    rs.accepted(rs.bearer(&signed).await, USER);

    // The next Ed25519 key is met by its unknown `kid`, in a set that still
    // holds the AKP key.
    rs.idp.rotate();
    let rotated = rs.idp.mint(&header("EdDSA", Some(KIDS[1])), &c, By::Key(1));
    rs.accepted(rs.bearer(&rotated).await, USER);
    assert_eq!(rs.idp.jwks_requests(), 2, "discovery, then one refetch");
}

#[tokio::test]
async fn a_token_is_refused_by_a_key_of_another_type_or_another_key() {
    let rsa = RsaKey::new("rsa");
    let ec = EcKey::new("ec");
    let other_ec = EcKey::new("ec");
    let rs = rs_publishing(vec![rsa.jwk(), ec.jwk()]).await;
    let c = claims(&rs);
    let es256 = compact(&header("ES256", Some("ec")), &c, |m| ec.es256(m));
    rs.accepted(rs.bearer(&es256).await, USER);
    // ES256 naming the RSA key: no key of the right type has that kid.
    let wrong_type = compact(&header("ES256", Some("rsa")), &c, |m| ec.es256(m));
    assert_eq!(
        rs.bearer(&wrong_type).await,
        REFUSED,
        "ES256 under an RSA kid"
    );
    // RS256 naming the EC key.
    let wrong_type = compact(&header("RS256", Some("ec")), &c, |m| rsa.rs256(m));
    assert_eq!(
        rs.bearer(&wrong_type).await,
        REFUSED,
        "RS256 under an EC kid"
    );
    // The published kid, signed by another P-256 key.
    let other = compact(&header("ES256", Some("ec")), &c, |m| other_ec.es256(m));
    assert_eq!(rs.bearer(&other).await, REFUSED, "another EC key");
    // An RS256 signature presented as PS256, and the reverse.
    let swapped = compact(&header("PS256", Some("rsa")), &c, |m| rsa.rs256(m));
    assert_eq!(
        rs.bearer(&swapped).await,
        REFUSED,
        "RS256 signature as PS256"
    );
    let swapped = compact(&header("RS256", Some("rsa")), &c, |m| rsa.ps256(m));
    assert_eq!(
        rs.bearer(&swapped).await,
        REFUSED,
        "PS256 signature as RS256"
    );
}

#[tokio::test]
async fn a_key_restricted_to_rs256_does_not_verify_ps256() {
    let rsa = RsaKey::new("rsa");
    let mut jwk = rsa.jwk();
    jwk["alg"] = json!("RS256");
    let rs = rs_publishing(vec![jwk]).await;
    let c = claims(&rs);
    let rs256 = compact(&header("RS256", Some("rsa")), &c, |m| rsa.rs256(m));
    rs.accepted(rs.bearer(&rs256).await, USER);
    let ps256 = compact(&header("PS256", Some("rsa")), &c, |m| rsa.ps256(m));
    assert_eq!(rs.bearer(&ps256).await, REFUSED);
}

#[tokio::test]
async fn a_key_for_encryption_does_not_verify() {
    let ec = EcKey::new("ec");
    let sig = EcKey::new("ec-sig");
    let mut enc = ec.jwk();
    enc["use"] = json!("enc");
    let mut signing = sig.jwk();
    signing["use"] = json!("sig");
    let rs = rs_publishing(vec![enc, signing]).await;
    let c = claims(&rs);
    let ok = compact(&header("ES256", Some("ec-sig")), &c, |m| sig.es256(m));
    rs.accepted(rs.bearer(&ok).await, USER);
    let token = compact(&header("ES256", Some("ec")), &c, |m| ec.es256(m));
    assert_eq!(rs.bearer(&token).await, REFUSED);
}

#[tokio::test]
async fn a_token_with_no_kid_verifies_with_the_only_key_of_its_type() {
    // One Ed25519 key, beside an RSA and an EC key: an EdDSA token with no
    // kid can only mean the Ed25519 key, and so on for each type.
    let rsa = RsaKey::new("rsa");
    let ec = EcKey::new("ec");
    let rs = rs_publishing(vec![rsa.jwk(), ec.jwk()]).await;
    let c = claims(&rs);
    let eddsa = rs.idp.mint(&header("EdDSA", None), &c, By::Signer);
    rs.accepted(rs.bearer(&eddsa).await, USER);
    let rs256 = compact(&header("RS256", None), &c, |m| rsa.rs256(m));
    rs.accepted(rs.bearer(&rs256).await, USER);
    let es256 = compact(&header("ES256", None), &c, |m| ec.es256(m));
    rs.accepted(rs.bearer(&es256).await, USER);
    // With no kid the signature must still be the key's own.
    let foreign = rs.idp.mint(&header("EdDSA", None), &c, By::Foreign);
    assert_eq!(rs.bearer(&foreign).await, REFUSED, "no kid, foreign key");
}

#[tokio::test]
async fn a_token_with_no_kid_is_refused_when_several_keys_fit() {
    // Two Ed25519 keys: a token with no kid does not say which, and is not
    // tried against each in turn. With its kid it verifies.
    let idp = FakeIdp::start().await;
    idp.publish(&[0, 1]);
    let rs = rs_for(idp, |p| p).await;
    let c = claims(&rs);
    let with_kid = rs.idp.mint(&header("EdDSA", Some(KIDS[0])), &c, By::Key(0));
    rs.accepted(rs.bearer(&with_kid).await, USER);
    let base = rs.idp.jwks_requests();
    for i in [0, 1] {
        let no_kid = rs.idp.mint(&header("EdDSA", None), &c, By::Key(i));
        assert_eq!(rs.bearer(&no_kid).await, REFUSED, "no kid, key {i}");
    }
    // A token with no kid never triggers a refetch (ADR-0008).
    assert_eq!(rs.idp.jwks_requests(), base);
}

#[tokio::test]
async fn a_kid_held_twice_by_keys_of_one_type_is_refused() {
    // The foreign key carries the first signing key's kid. Published beside
    // it, that kid names two Ed25519 keys, and a token naming it is refused
    // whichever of them signed it: the key set is ambiguous.
    let idp = FakeIdp::start().await;
    idp.publish_jwk(idp.foreign_public_jwk());
    let rs = rs_for(idp, |p| p).await;
    let c = claims(&rs);
    let base = rs.idp.jwks_requests();
    for by in [By::Signer, By::Foreign] {
        let token = rs.idp.mint(&rs.header(), &c, by.clone());
        assert_eq!(rs.bearer(&token).await, REFUSED, "{by:?}");
    }
    // The kid is held, so nothing is refetched.
    assert_eq!(rs.idp.jwks_requests(), base);
    // The control: the same token from a provider that publishes the kid
    // once.
    let single = rs_for(FakeIdp::start().await, |p| p).await;
    let token = single
        .idp
        .mint(&single.header(), &claims(&single), By::Signer);
    single.accepted(single.bearer(&token).await, USER);
}

/// The provider withdraws a key and no token ever names a `kid` the held set
/// lacks. The set's age brings the new one in all the same: the withdrawn
/// key verifies until the refresh age, 5 minutes, and not from it (D28).
#[tokio::test]
async fn a_withdrawn_key_stops_verifying_in_bounded_time() {
    let rs = rs_for(FakeIdp::start().await, |p| p).await;
    let mut c = claims(&rs);
    c["exp"] = json!(T0 + 100_000);
    let withdrawn = rs.idp.mint(&header("EdDSA", Some(KIDS[0])), &c, By::Key(0));
    let kept = rs.idp.mint(&header("EdDSA", Some(KIDS[1])), &c, By::Key(1));
    rs.idp.publish(&[1]);
    rs.clock.advance(Duration::from_secs(299));
    rs.accepted(rs.bearer(&withdrawn).await, USER);
    assert_eq!(rs.idp.jwks_requests(), 1, "discovery's alone");
    rs.clock.advance(Duration::from_secs(1));
    assert_eq!(rs.bearer(&withdrawn).await, REFUSED);
    // The same claims under the key still published are accepted.
    rs.accepted(rs.bearer(&kept).await, USER);
}

#[tokio::test]
async fn a_kid_held_by_keys_of_different_types_names_the_one_that_fits() {
    // The kid is held twice, by an RSA and an EC key, but only one key of
    // each type: the token's algorithm picks it.
    let rsa = RsaKey::new("shared");
    let ec = EcKey::new("shared");
    let rs = rs_publishing(vec![rsa.jwk(), ec.jwk()]).await;
    let c = claims(&rs);
    let rs256 = compact(&header("RS256", Some("shared")), &c, |m| rsa.rs256(m));
    rs.accepted(rs.bearer(&rs256).await, USER);
    let es256 = compact(&header("ES256", Some("shared")), &c, |m| ec.es256(m));
    rs.accepted(rs.bearer(&es256).await, USER);
    // An ES256 header over an RSA signature is still refused.
    let mixed = compact(&header("ES256", Some("shared")), &c, |m| rsa.rs256(m));
    assert_eq!(rs.bearer(&mixed).await, REFUSED);
}
