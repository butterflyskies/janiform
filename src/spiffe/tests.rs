//! JWT-SVID verification against host-fed trust (ADR-0025): the SPIFFE ID
//! grammar, what a snapshot may hold, rotation and freshness, and each check
//! of a credential. Tokens are signed by the `p256` and `rsa` crates, not by
//! the `ring` code that verifies them. Each refusal is asserted by its
//! reason, so a token refused for another cause fails the test.
//!
//! Recorded mutant (ADR-0003): accepting a snapshot at its deadline
//! (`now <= s.deadline`) failed `trust_follows_the_last_successful_update`.

use std::sync::OnceLock;
use std::time::{Duration, SystemTime};

use base64::Engine as _;
use proptest::prelude::*;
use serde_json::{json, Value};

use super::{
    parse_bundle, BundleSource, Refusal, SpiffeError, SpiffeTrust, MAX_BUNDLE_BYTES, MAX_KEYS,
    MAX_SVID_BYTES, MAX_TRUST_DOMAINS,
};

#[path = "../../tests/common/keys.rs"]
mod keys;

use keys::{compact, shared_ec, shared_rsa};

const DOMAIN: &str = "example.org";
const OTHER: &str = "other.example";
const ID: &str = "spiffe://example.org/jobs/indexer";
const OTHER_ID: &str = "spiffe://other.example/jobs/indexer";
const ISSUER: &str = "https://app.test/oauth";
const T0: u64 = 2_000_000_000;
const MAX_AGE: u64 = 600;
const MAX_REMAINING: u64 = 300;

fn at(secs: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
}

fn encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// `value` with `name` set, or removed when `to` is `None`.
fn with(mut value: Value, name: &str, to: Option<Value>) -> Value {
    let members = value.as_object_mut().unwrap();
    match to {
        Some(to) => members.insert(name.into(), to),
        None => members.remove(name),
    };
    value
}

/// A published key as a SPIFFE bundle lists it.
fn svid_key(jwk: Value, kid: &str) -> Value {
    let jwk = with(jwk, "use", Some(json!("jwt-svid")));
    with(jwk, "kid", Some(json!(kid)))
}

fn ec(i: usize, kid: &str) -> Value {
    svid_key(shared_ec(i).jwk(), kid)
}

fn rsa(kid: &str) -> Value {
    svid_key(shared_rsa().jwk(), kid)
}

fn bundle(keys: &[Value]) -> String {
    json!({ "keys": keys }).to_string()
}

fn trust() -> SpiffeTrust {
    SpiffeTrust::new(
        [DOMAIN.to_string(), OTHER.to_string()],
        Duration::from_secs(MAX_AGE),
        Duration::from_secs(MAX_REMAINING),
    )
    .unwrap()
}

/// Replaces the snapshot with `keys` for [`DOMAIN`] alone.
fn feed(trust: &SpiffeTrust, keys: &[Value], now: u64) {
    trust
        .replace([(DOMAIN.to_string(), bundle(keys))], at(now))
        .unwrap();
}

/// Trust holding the first P-256 key as `k0`, fed at [`T0`].
fn trusting_k0() -> SpiffeTrust {
    let trust = trust();
    feed(&trust, &[ec(0, "k0")], T0);
    trust
}

fn header(kid: &str) -> Value {
    json!({"alg": "ES256", "kid": kid, "typ": "JWT"})
}

fn claims(now: u64) -> Value {
    json!({"sub": ID, "aud": [ISSUER], "exp": now + 60, "iat": now})
}

/// A token signed by P-256 key `i`.
fn es256(i: usize, header: &Value, claims: &Value) -> String {
    compact(header, claims, |input| shared_ec(i).es256(input))
}

/// A token of exactly this header and payload text, signed by key 0.
fn raw(header: &str, payload: &str) -> String {
    let input = format!(
        "{}.{}",
        encode(header.as_bytes()),
        encode(payload.as_bytes())
    );
    let signature = shared_ec(0).es256(input.as_bytes());
    format!("{input}.{}", encode(&signature))
}

fn check(trust: &SpiffeTrust, token: &str, now: u64) -> Result<SystemTime, Refusal> {
    trust
        .check(ID, ISSUER, token, || at(now))
        .map(|(_, expiry)| expiry)
}

#[test]
fn only_a_canonical_workload_id_in_a_configured_domain_is_accepted() {
    let trust = trust();
    let longest = format!("spiffe://example.org/{}", "a".repeat(2048 - 21));
    assert_eq!(longest.len(), 2048);
    for ok in [
        ID,
        OTHER_ID,
        "spiffe://example.org/a",
        "spiffe://example.org/A.b-c_9/...",
        &longest,
    ] {
        assert!(trust.accepts(ok), "{ok}");
    }
    for bad in [
        "",
        "example.org/jobs",
        "spiffe://",
        "spiffe:///jobs",
        "spiffe://example.org",
        "spiffe://example.org/",
        "spiffe://example.org/jobs/",
        "spiffe://example.org//jobs",
        "spiffe://example.org/./jobs",
        "spiffe://example.org/jobs/..",
        "SPIFFE://example.org/jobs",
        "spiffe://Example.org/jobs",
        "spiffe://example.org:443/jobs",
        "spiffe://user@example.org/jobs",
        "spiffe://example.org/jobs?a=b",
        "spiffe://example.org/jobs#a",
        "spiffe://example.org/jo%62s",
        "spiffe://example.org/jöbs",
        "spiffe://example.org/jobs ",
        " spiffe://example.org/jobs",
        "https://example.org/jobs",
        "spiffe://unknown.example/jobs",
        "spiffe://sub.example.org/jobs",
        &format!("{longest}a"),
    ] {
        assert!(!trust.accepts(bad), "{bad}");
    }
}

#[test]
fn a_misconfigured_trust_is_refused() {
    let new = |domains: &[&str], age, remaining| {
        SpiffeTrust::new(
            domains.iter().map(ToString::to_string),
            Duration::from_secs(age),
            Duration::from_secs(remaining),
        )
        .map(|_| ())
    };
    assert_eq!(new(&[DOMAIN], 1, 1), Ok(()));
    assert_eq!(new(&["a".repeat(255).as_str()], 1, 1), Ok(()));
    assert_eq!(new(&[], 1, 1), Err(SpiffeError::NoTrustDomain));
    assert_eq!(new(&[DOMAIN], 0, 1), Err(SpiffeError::InvalidLimit));
    assert_eq!(new(&[DOMAIN], 1, 0), Err(SpiffeError::InvalidLimit));
    assert_eq!(
        new(&[DOMAIN, DOMAIN], 1, 1),
        Err(SpiffeError::DuplicateTrustDomain)
    );
    for bad in [
        "",
        "Example.org",
        "spiffe://example.org",
        "example.org/",
        "example.org:443",
        "a".repeat(256).as_str(),
    ] {
        assert_eq!(
            new(&[bad], 1, 1),
            Err(SpiffeError::InvalidTrustDomain),
            "{bad}"
        );
    }
    let names: Vec<String> = (0..=MAX_TRUST_DOMAINS).map(|i| format!("d{i}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    assert_eq!(new(&names[1..], 1, 1), Ok(()));
    assert_eq!(new(&names, 1, 1), Err(SpiffeError::TooManyTrustDomains));
}

#[test]
fn a_valid_svid_yields_its_expiry() {
    let trust = trusting_k0();
    let expiry = Some((at(T0), at(T0 + 60)));
    let plain = claims(T0);
    for (header, claims) in [
        (header("k0"), plain.clone()),
        (json!({"alg": "ES256"}), plain.clone()),
        (json!({"alg": "ES256", "typ": "JOSE"}), plain.clone()),
        // One audience, as a string.
        (
            header("k0"),
            with(plain.clone(), "aud", Some(json!(ISSUER))),
        ),
        // An issuer claim is not required, and not read.
        (
            header("k0"),
            with(plain.clone(), "iss", Some(json!("https://spire.test"))),
        ),
    ] {
        let token = es256(0, &header, &claims);
        assert_eq!(
            trust.verify(ID, ISSUER, &token, || at(T0)),
            expiry,
            "{header} {claims}"
        );
        // Presenting it again is allowed (ADR-0025, "Replay and issuance").
        assert_eq!(trust.verify(ID, ISSUER, &token, || at(T0)), expiry);
    }

    feed(&trust, &[rsa("r0")], T0);
    let header = json!({"alg": "RS256", "kid": "r0"});
    let token = compact(&header, &plain, |input| shared_rsa().rs256(input));
    assert_eq!(trust.verify(ID, ISSUER, &token, || at(T0)), expiry);
}

#[test]
fn time_bounds_are_exact() {
    let trust = trusting_k0();
    let dated = |name: &str, value: Value| {
        let token = es256(0, &header("k0"), &with(claims(T0), name, Some(value)));
        check(&trust, &token, T0)
    };
    assert_eq!(dated("exp", json!(T0 + 1)), Ok(at(T0 + 1)));
    assert_eq!(dated("exp", json!(T0)), Err(Refusal::Expired));
    assert_eq!(
        dated("exp", json!(T0 + MAX_REMAINING)),
        Ok(at(T0 + MAX_REMAINING))
    );
    assert_eq!(
        dated("exp", json!(T0 + MAX_REMAINING + 1)),
        Err(Refusal::Lifetime)
    );
    assert_eq!(dated("nbf", json!(T0)), Ok(at(T0 + 60)));
    assert_eq!(dated("nbf", json!(T0 + 1)), Err(Refusal::NotYetValid));
    for bad in [
        json!(null),
        json!("2000000001"),
        json!(-1),
        json!(1e300),
        json!([1]),
    ] {
        assert_eq!(dated("exp", bad.clone()), Err(Refusal::Expired), "{bad}");
        assert_eq!(
            dated("nbf", bad.clone()),
            Err(Refusal::NotYetValid),
            "{bad}"
        );
    }
    let token = es256(0, &header("k0"), &with(claims(T0), "exp", None));
    assert_eq!(check(&trust, &token, T0), Err(Refusal::Expired));
}

#[test]
fn the_subject_and_the_audience_match_exactly() {
    let trust = trusting_k0();
    let changed = |name: &str, to: Option<Value>| {
        check(
            &trust,
            &es256(0, &header("k0"), &with(claims(T0), name, to)),
            T0,
        )
    };
    for sub in [
        None,
        Some(json!(null)),
        Some(json!([ID])),
        Some(json!("spiffe://example.org/jobs")),
        Some(json!("spiffe://example.org/jobs/indexer/a")),
        Some(json!("spiffe://example.org/jobs/Indexer")),
        Some(json!(OTHER_ID)),
    ] {
        assert_eq!(
            changed("sub", sub.clone()),
            Err(Refusal::Subject),
            "{sub:?}"
        );
    }
    for aud in [
        None,
        Some(json!(null)),
        Some(json!([])),
        Some(json!([ISSUER, "https://app.test/mcp"])),
        Some(json!([ISSUER, ISSUER])),
        Some(json!([[ISSUER]])),
        Some(json!("https://app.test/oauth/")),
        Some(json!("https://app.test/oauth/token")),
        Some(json!("https://app.test/mcp")),
    ] {
        assert_eq!(
            changed("aud", aud.clone()),
            Err(Refusal::Audience),
            "{aud:?}"
        );
    }
}

#[test]
fn only_the_profile_s_header_is_accepted() {
    let trust = trusting_k0();
    let base = header("k0");
    for (name, value, refusal) in [
        ("alg", None, Refusal::Algorithm),
        ("alg", Some(json!("none")), Refusal::Algorithm),
        ("alg", Some(json!("HS256")), Refusal::Algorithm),
        ("alg", Some(json!("PS256")), Refusal::Algorithm),
        ("alg", Some(json!("es256")), Refusal::Algorithm),
        ("alg", Some(json!(null)), Refusal::Algorithm),
        // The key is a P-256 key, whatever the header says.
        ("alg", Some(json!("RS256")), Refusal::NoKey),
        ("typ", Some(json!("at+jwt")), Refusal::Header),
        ("typ", Some(json!("jwt")), Refusal::Header),
        ("typ", Some(json!(null)), Refusal::Header),
        ("kid", Some(json!(null)), Refusal::Header),
        ("kid", Some(json!("")), Refusal::Header),
        ("kid", Some(json!(7)), Refusal::Header),
        ("kid", Some(json!("k1")), Refusal::NoKey),
        ("crit", Some(json!([])), Refusal::Header),
        ("cty", Some(json!("JWT")), Refusal::Header),
        ("jwk", Some(shared_ec(0).jwk()), Refusal::Header),
        ("jku", Some(json!("https://keys.test")), Refusal::Header),
        ("x5c", Some(json!(null)), Refusal::Header),
    ] {
        let header = with(base.clone(), name, value);
        let token = es256(0, &header, &claims(T0));
        assert_eq!(check(&trust, &token, T0), Err(refusal), "{header}");
    }
}

#[test]
fn a_malformed_or_altered_token_is_refused() {
    let trust = trusting_k0();
    let good_header = header("k0").to_string();
    let good_claims = claims(T0).to_string();
    let good = raw(&good_header, &good_claims);
    assert!(check(&trust, &good, T0).is_ok());

    // The last character of a 64-byte signature has four unused bits, zero
    // when it is well formed; setting one spells the same bytes otherwise.
    let respelled = match good.as_bytes()[good.len() - 1] {
        b'A' => 'B',
        b'Q' => 'R',
        b'g' => 'h',
        b'w' => 'x',
        other => panic!("unexpected final character {other}"),
    };
    let respelled = format!("{}{respelled}", &good[..good.len() - 1]);
    let (input, _) = good.rsplit_once('.').unwrap();
    for bad in [
        String::new(),
        "..".into(),
        "a.b".into(),
        input.to_string(),
        format!("{good}.e30"),
        format!("{good}="),
        format!("{good} "),
        respelled,
        // A member given twice, in the header or the claims, however spelt.
        raw(r#"{"alg":"ES256","alg":"ES256"}"#, &good_claims),
        raw(
            &good_header,
            &good_claims.replacen('{', r#"{"jti":1,"jti":2,"#, 1),
        ),
        raw(
            &good_header,
            &good_claims.replacen('{', r#"{"s\u0075b":"a","#, 1),
        ),
        // Not objects.
        raw(r#"["ES256"]"#, &good_claims),
        raw(&good_header, "[]"),
        raw(&good_header, ""),
        // Valid but for its size.
        raw(
            &good_header,
            &good_claims.replacen(
                '{',
                &format!(r#"{{"pad":"{}","#, "a".repeat(MAX_SVID_BYTES)),
                1,
            ),
        ),
    ] {
        assert_eq!(check(&trust, &bad, T0), Err(Refusal::Malformed), "{bad}");
    }

    // The empty signature, a DER-length one, another token's and another
    // key's.
    let elsewhere = with(claims(T0), "jti", Some(json!("other")));
    let elsewhere = es256(0, &header("k0"), &elsewhere);
    let (_, foreign) = elsewhere.rsplit_once('.').unwrap();
    for bad in [
        format!("{input}."),
        format!("{input}.{}", encode(&[0x30; 70])),
        format!("{input}.{foreign}"),
        es256(1, &header("k0"), &claims(T0)),
    ] {
        assert_eq!(check(&trust, &bad, T0), Err(Refusal::Signature), "{bad}");
    }
}

#[test]
fn one_domain_s_key_never_signs_for_another() {
    let trust = trust();
    trust
        .replace(
            [
                (DOMAIN.to_string(), bundle(&[ec(0, "same")])),
                (OTHER.to_string(), bundle(&[ec(1, "same")])),
            ],
            at(T0),
        )
        .unwrap();
    let other_claims = with(claims(T0), "sub", Some(json!(OTHER_ID)));
    for header in [header("same"), json!({"alg": "ES256"})] {
        // Controls: each key signs for its own domain.
        assert!(check(&trust, &es256(0, &header, &claims(T0)), T0).is_ok());
        let own = es256(1, &header, &other_claims);
        assert!(trust.check(OTHER_ID, ISSUER, &own, || at(T0)).is_ok());

        let crossed = es256(1, &header, &claims(T0));
        assert_eq!(check(&trust, &crossed, T0), Err(Refusal::Signature));
    }
    // And an ID of no configured domain is refused before any key is read.
    let token = es256(0, &header("same"), &claims(T0));
    assert_eq!(
        trust.check("spiffe://unknown.example/a", ISSUER, &token, || at(T0)),
        Err(Refusal::Identity)
    );
}

#[test]
fn only_the_authenticated_jwt_stream_supplies_a_missing_key_purpose() {
    let trust = trust();
    // SPIRE's FetchJWTBundles map: a domain ID and StandardJWKS bytes.
    // No alg or use on this EC key, just kty, crv, kid, x and y.
    let key = shared_ec(0).jwk();
    let token = es256(0, &header("ec"), &claims(T0));
    let update = |key| {
        trust.replace_jwt_bundles(
            [("spiffe://example.org".into(), bundle(&[key]).into_bytes())],
            at(T0),
        )
    };
    update(key.clone()).unwrap();
    assert_eq!(check(&trust, &token, T0), Ok(at(T0 + 60)));
    // Exactly the same set is not evidence of purpose in a full bundle.
    feed(&trust, std::slice::from_ref(&key), T0);
    assert_eq!(check(&trust, &token, T0), Err(Refusal::NoKey));
    update(ec(0, "ec")).unwrap();
    assert!(check(&trust, &token, T0).is_ok());
    // A different explicit purpose never qualifies, even in that stream.
    update(with(key.clone(), "use", Some(json!("sig")))).unwrap();
    assert_eq!(check(&trust, &token, T0), Err(Refusal::NoKey));
    update(with(key, "kid", None)).unwrap();
    assert_eq!(check(&trust, &token, T0), Err(Refusal::NoKey));
}

#[test]
fn an_empty_jwt_stream_update_withdraws_trust_immediately() {
    let trust = trusting_k0();
    let reader = trust.clone();
    let token = es256(0, &header("k0"), &claims(T0));
    assert!(check(&reader, &token, T0).is_ok());

    // The host reports FetchJWTBundles PermissionDenied without waiting for expiry.
    trust.replace_jwt_bundles([], at(T0)).unwrap();
    assert_eq!(check(&reader, &token, T0), Err(Refusal::NoKey));
}

#[test]
fn a_jwt_stream_map_key_is_the_exact_domain_id_or_the_whole_update_fails() {
    let trust = trusting_k0();
    let token = es256(0, &header("k0"), &claims(T0));
    let entry = |domain: &str| (domain.to_string(), bundle(&[]).into_bytes());
    for bad in [
        DOMAIN,
        "spiffe://",
        "SPIFFE://example.org",
        "spiffe://Example.org",
        "spiffe://example.org/",
        ID,
        "spiffe://example.org:443",
        "spiffe://example.org?x",
    ] {
        assert_eq!(
            trust.replace_jwt_bundles([entry("spiffe://example.org"), entry(bad)], at(T0)),
            Err(SpiffeError::InvalidTrustDomain),
            "{bad}"
        );
        assert!(check(&trust, &token, T0).is_ok());
    }
    assert_eq!(
        trust.replace_jwt_bundles([entry("spiffe://unknown.test")], at(T0)),
        Err(SpiffeError::UnknownTrustDomain)
    );
    assert_eq!(
        trust.replace_jwt_bundles([("spiffe://example.org".into(), vec![0xff])], at(T0)),
        Err(SpiffeError::Malformed)
    );
    assert!(check(&trust, &token, T0).is_ok());
    trust
        .replace_jwt_bundles([entry("spiffe://other.example")], at(T0))
        .unwrap();
    assert_eq!(check(&trust, &token, T0), Err(Refusal::NoKey));
}

#[test]
fn a_refresh_during_the_clock_read_does_not_look_like_a_rollback() {
    let trust = trusting_k0();
    let old = es256(0, &header("k0"), &claims(T0));
    // The reader obtains T0. Before it returns to verification a refresh
    // arrives at T0+1. Only the next check should use the new snapshot.
    let current = trust.verify(ID, ISSUER, &old, || {
        feed(&trust, &[ec(1, "k1")], T0 + 1);
        at(T0)
    });
    assert_eq!(current, Some((at(T0), at(T0 + 60))));
    assert_eq!(check(&trust, &old, T0 + 1), Err(Refusal::NoKey));
    let new = es256(1, &header("k1"), &claims(T0));
    assert!(check(&trust, &new, T0 + 1).is_ok());
}

#[test]
fn rotation_honors_additions_and_removals() {
    let trust = trust();
    let reader = trust.clone();
    let old = es256(0, &header("k0"), &claims(T0));
    let new = es256(1, &header("k1"), &claims(T0));
    let unnamed = es256(1, &json!({"alg": "ES256"}), &claims(T0));
    assert_eq!(check(&reader, &old, T0), Err(Refusal::Stale), "no snapshot");

    feed(&trust, &[ec(0, "k0")], T0);
    assert!(check(&reader, &old, T0).is_ok());
    assert_eq!(check(&reader, &new, T0), Err(Refusal::NoKey));
    assert_eq!(check(&reader, &unnamed, T0), Err(Refusal::Signature));

    feed(&trust, &[ec(0, "k0"), ec(1, "k1")], T0);
    for token in [&old, &new, &unnamed] {
        assert!(check(&reader, token, T0).is_ok());
    }

    feed(&trust, &[ec(1, "k1")], T0);
    assert_eq!(check(&reader, &old, T0), Err(Refusal::NoKey));
    assert!(check(&reader, &new, T0).is_ok());

    // The domain is left out of a full update, then given no keys.
    trust
        .replace([(OTHER.to_string(), bundle(&[ec(1, "k1")]))], at(T0))
        .unwrap();
    assert_eq!(check(&reader, &new, T0), Err(Refusal::NoKey));
    feed(&trust, &[ec(1, "k1")], T0);
    assert!(check(&reader, &new, T0).is_ok());
    feed(&trust, &[], T0);
    assert_eq!(check(&reader, &new, T0), Err(Refusal::NoKey));
}

#[test]
fn a_snapshot_is_trusted_until_its_deadline_and_a_failed_update_does_not_renew_it() {
    let trust = trusting_k0();
    let live = |now: u64| check(&trust, &es256(0, &header("k0"), &claims(now)), now);
    let last = T0 + MAX_AGE - 1;
    assert!(live(last).is_ok());

    // The first domain of the update is good and the second is not: neither
    // the new key nor a new deadline is taken.
    let failed = trust.replace(
        [
            (DOMAIN.to_string(), bundle(&[ec(1, "k1")])),
            (OTHER.to_string(), "{}".to_string()),
        ],
        at(last),
    );
    assert_eq!(failed, Err(SpiffeError::Malformed));
    assert!(live(last).is_ok());
    assert_eq!(
        check(&trust, &es256(1, &header("k1"), &claims(last)), last),
        Err(Refusal::NoKey)
    );
    assert_eq!(live(T0 + MAX_AGE), Err(Refusal::Stale));

    feed(&trust, &[ec(0, "k0")], T0 + MAX_AGE);
    assert!(live(T0 + MAX_AGE).is_ok());
    // A clock set back does not stretch a snapshot's trust.
    assert_eq!(live(last), Err(Refusal::Stale));
}

#[test]
fn a_snapshot_names_each_configured_domain_at_most_once() {
    let trust = trusting_k0();
    let empty = || bundle(&[]);
    assert_eq!(
        trust.replace([("unknown.example".to_string(), empty())], at(T0)),
        Err(SpiffeError::UnknownTrustDomain)
    );
    assert_eq!(
        trust.replace(
            [(DOMAIN.to_string(), empty()), (DOMAIN.to_string(), empty())],
            at(T0)
        ),
        Err(SpiffeError::DuplicateTrustDomain)
    );
    let token = es256(0, &header("k0"), &claims(T0));
    assert!(check(&trust, &token, T0).is_ok(), "the snapshot stayed");
}

#[test]
fn a_deadline_past_the_clock_s_range_is_refused() {
    let forever = SpiffeTrust::new(
        [DOMAIN.to_string()],
        Duration::MAX,
        Duration::from_secs(MAX_REMAINING),
    )
    .unwrap();
    assert_eq!(
        forever.replace([(DOMAIN.to_string(), bundle(&[]))], at(T0)),
        Err(SpiffeError::InvalidLimit)
    );
}

/// An RSA key whose modulus is `len` bytes, the first of them `top`.
fn modulus(top: u8, len: usize) -> Value {
    let mut n = vec![0xff; len];
    n[0] = top;
    with(rsa("r0"), "n", Some(json!(encode(&n))))
}

#[test]
fn keys_outside_the_profile_are_ignored() {
    let count = |key: Value| {
        parse_bundle(bundle(&[key]).as_bytes(), BundleSource::Full).map(|keys| keys.len())
    };
    for (what, key) in [
        ("EC", ec(0, "k")),
        ("RSA", rsa("k")),
        ("2048 bits", modulus(0x80, 256)),
        ("alg", with(ec(0, "k"), "alg", Some(json!("ES256")))),
        (
            "key_ops",
            with(ec(0, "k"), "key_ops", Some(json!(["verify"]))),
        ),
    ] {
        assert_eq!(count(key), Some(1), "{what}");
    }
    for (what, key) in [
        ("no use", with(ec(0, "k"), "use", None)),
        ("sig", with(ec(0, "k"), "use", Some(json!("sig")))),
        (
            "x509-svid",
            with(ec(0, "k"), "use", Some(json!("x509-svid"))),
        ),
        ("no kid", with(ec(0, "k"), "kid", None)),
        ("P-384", with(ec(0, "k"), "crv", Some(json!("P-384")))),
        ("ES384", with(ec(0, "k"), "alg", Some(json!("ES384")))),
        ("PS256", with(rsa("k"), "alg", Some(json!("PS256")))),
        ("OKP", with(ec(0, "k"), "kty", Some(json!("OKP")))),
        ("sign", with(ec(0, "k"), "key_ops", Some(json!(["sign"])))),
        ("1024 bits", modulus(0xff, 128)),
        ("2047 bits", modulus(0x7f, 256)),
    ] {
        assert_eq!(count(key), Some(0), "{what}");
    }
}

#[test]
fn key_operations_must_be_distinct_strings_even_after_verify() {
    let token = es256(0, &header("k0"), &claims(T0));
    for source in [BundleSource::Full, BundleSource::FetchJwtBundles] {
        let trust = trust();
        let update = |index, ops| {
            let key = with(ec(index, "k0"), "key_ops", Some(ops));
            match source {
                BundleSource::Full => trust.replace([(DOMAIN.into(), bundle(&[key]))], at(T0)),
                BundleSource::FetchJwtBundles => trust.replace_jwt_bundles(
                    [(
                        "spiffe://example.org".into(),
                        bundle(&[with(key, "use", None)]).into_bytes(),
                    )],
                    at(T0),
                ),
            }
        };
        update(0, json!(["sign", "verify"])).unwrap();
        assert!(check(&trust, &token, T0).is_ok());
        for malformed in [
            json!(["verify", null]),
            json!(["verify", "verify"]),
            json!(["sign", "verify", "sign"]),
            json!(["sign", "sign"]),
        ] {
            // A different key under the same id would invalidate the token.
            assert_eq!(update(1, malformed), Err(SpiffeError::Malformed));
            assert!(
                check(&trust, &token, T0).is_ok(),
                "previous snapshot retained"
            );
        }
        update(0, json!(["sign"])).unwrap();
        assert_eq!(check(&trust, &token, T0), Err(Refusal::NoKey));
    }
}

#[test]
fn an_unsafe_or_ambiguous_key_set_is_refused_whole() {
    let one = ec(0, "k0").to_string();
    let twice = |member: &str| format!(r#"{{"keys":[{}]}}"#, one.replacen('{', member, 1));
    let mut sets = vec![
        ("empty", String::new()),
        ("not JSON", "keys".into()),
        ("a list", format!("[[{one}]]")),
        ("no keys", "{}".into()),
        ("keys is an object", r#"{"keys":{}}"#.into()),
        ("a key is a list", r#"{"keys":[[]]}"#.into()),
        ("keys twice", format!(r#"{{"keys":[],"keys":[{one}]}}"#)),
        ("hint twice", r#"{"keys":[],"a":1,"a":2}"#.into()),
        ("kid twice in a key", twice(r#"{"kid":"a","#)),
        ("trailing", format!("{} {{}}", bundle(&[]))),
        ("a kid shared", bundle(&[ec(0, "k"), ec(1, "k")])),
        (
            "a kid shared with a key outside the profile",
            bundle(&[ec(0, "k"), with(ec(1, "k"), "crv", Some(json!("P-384")))]),
        ),
        (
            "too large",
            format!("{}{}", bundle(&[]), " ".repeat(MAX_BUNDLE_BYTES)),
        ),
    ];
    for name in ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] {
        // Even in a key janiform would not use.
        let leaked = with(ec(0, "k0"), "use", Some(json!("sig")));
        sets.push((name, bundle(&[with(leaked, name, Some(json!("AQ")))])));
    }
    for (what, name, to) in [
        ("use is a number", "use", Some(json!(1))),
        ("kid is null", "kid", Some(json!(null))),
        ("kid is empty", "kid", Some(json!(""))),
        ("alg is null", "alg", Some(json!(null))),
        ("key_ops is a string", "key_ops", Some(json!("verify"))),
        ("no kty", "kty", None),
        ("no crv", "crv", None),
        ("no y", "y", None),
        ("a short x", "x", Some(json!(encode(&[1; 31])))),
        (
            "a padded x",
            "x",
            Some(json!(format!("{}=", encode(&[1; 32])))),
        ),
    ] {
        sets.push((what, bundle(&[with(ec(0, "k0"), name, to)])));
    }
    sets.push(("a leading zero in n", bundle(&[modulus(0, 257)])));
    for (name, value) in [("e", ""), ("e", "AAEAAQ"), ("n", "")] {
        let broken = with(rsa("r0"), name, Some(json!(value)));
        sets.push(("a broken RSA number", bundle(&[broken])));
    }

    let trust = trusting_k0();
    let token = es256(0, &header("k0"), &claims(T0));
    for (what, set) in sets {
        assert_eq!(
            trust.replace([(DOMAIN.to_string(), set)], at(T0)),
            Err(SpiffeError::Malformed),
            "{what}"
        );
        assert!(check(&trust, &token, T0).is_ok(), "{what}: not kept");
    }
}

#[test]
fn a_domain_s_usable_keys_are_bounded() {
    let keys: Vec<Value> = (0..=MAX_KEYS).map(|i| ec(0, &format!("k{i}"))).collect();
    let count = |keys: &[Value]| {
        parse_bundle(bundle(keys).as_bytes(), BundleSource::Full).map(|keys| keys.len())
    };
    assert_eq!(count(&keys[1..]), Some(MAX_KEYS));
    assert_eq!(count(&keys), None);
}

#[test]
fn debug_output_and_errors_carry_no_key_material() {
    let trust = trust();
    let secret = "sentinel-key-id";
    feed(&trust, &[ec(0, secret)], T0);
    let shown = format!("{trust:?}");
    assert!(shown.contains(DOMAIN), "{shown}");
    let x = shared_ec(0).jwk()["x"].as_str().unwrap().to_string();
    assert!(!shown.contains(secret) && !shown.contains(&x), "{shown}");

    let leaked = with(ec(0, secret), "d", Some(json!("sentinel-private")));
    let error = trust
        .replace([(DOMAIN.to_string(), bundle(&[leaked]))], at(T0))
        .unwrap_err();
    assert!(!format!("{error} {error:?}").contains("sentinel"));
}

#[derive(Debug, Clone)]
enum Op {
    /// A full update: for each domain, which of the two keys it has, as a
    /// bit set, or `None` when the update leaves it out.
    Replace([Option<u8>; 2]),
    /// An update whose second domain is malformed.
    Broken,
    Advance(u64),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        prop::array::uniform2(prop::option::of(0u8..4)).prop_map(Op::Replace),
        Just(Op::Broken),
        (1u64..40).prop_map(Op::Advance),
    ]
}

const MODEL_IDS: [&str; 2] = [ID, OTHER_ID];
const MODEL_AGE: u64 = 60;

/// `tokens()[domain][key]`, each valid for the whole of a model run.
fn tokens() -> &'static [[String; 2]; 2] {
    static TOKENS: OnceLock<[[String; 2]; 2]> = OnceLock::new();
    TOKENS.get_or_init(|| {
        MODEL_IDS.map(|id| {
            let claims = json!({"sub": id, "aud": ISSUER, "exp": T0 + 100_000});
            [0, 1].map(|key| es256(key, &header(&format!("k{key}")), &claims))
        })
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Property: a key authenticates its domain's workload exactly when the
    /// last successful update gave that domain the key, less than the
    /// maximum age ago. A registered client holds a clone from before the
    /// first update. Test its view, including clocks on either boundary,
    /// after every step, even a failed update.
    #[test]
    fn trust_follows_the_last_successful_update(ops in prop::collection::vec(op(), 1..16)) {
        let trust = SpiffeTrust::new(
            [DOMAIN.to_string(), OTHER.to_string()],
            Duration::from_secs(MODEL_AGE),
            Duration::from_secs(200_000),
        )
        .unwrap();
        let reader = trust.clone();
        let mut now = T0;
        let mut model: Option<(u64, [Option<u8>; 2])> = None;
        // Start with an empty read, then a live key and a failed refresh
        // just before expiry. Every sequence exercises the deadline.
        let start = [
            Op::Advance(0),
            Op::Replace([Some(1), None]),
            Op::Advance(MODEL_AGE - 1),
            Op::Broken,
        ];
        for op in start.into_iter().chain(ops) {
            match op {
                Op::Replace(held) => {
                    let bundles = [DOMAIN, OTHER].into_iter().zip(held).filter_map(|(name, held)| {
                        let held = held?;
                        let keys: Vec<Value> = (0..2)
                            .filter(|key| held & (1u8 << key) != 0)
                            .map(|key| ec(key, &format!("k{key}")))
                            .collect();
                        Some((name.to_string(), bundle(&keys)))
                    });
                    prop_assert_eq!(trust.replace(bundles, at(now)), Ok(()));
                    model = Some((now, held));
                }
                Op::Broken => {
                    let bundles = [
                        (DOMAIN.to_string(), bundle(&[ec(0, "k0"), ec(1, "k1")])),
                        (OTHER.to_string(), "[]".to_string()),
                    ];
                    prop_assert_eq!(
                        trust.replace(bundles, at(now)),
                        Err(SpiffeError::Malformed)
                    );
                }
                Op::Advance(secs) => now += secs,
            }
            for (domain, id) in MODEL_IDS.into_iter().enumerate() {
                for (key, token) in tokens()[domain].iter().enumerate() {
                    let verify = |when| reader.verify(id, ISSUER, token, || at(when));
                    let expected = model.is_some_and(|(since, held)| {
                        now - since < MODEL_AGE
                            && held[domain].is_some_and(|held| held & (1u8 << key) != 0)
                    });
                    prop_assert_eq!(verify(now), expected.then(|| (at(now), at(T0 + 100_000))));
                    if let Some((since, _)) = model {
                        prop_assert_eq!(verify(since - 1), None);
                        prop_assert_eq!(verify(since + MODEL_AGE), None);
                    }
                }
            }
        }
    }
}
