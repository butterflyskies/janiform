//! An RS256 signing key as a host meets it (ADR-0027 D123, D124): its stored
//! form, which an older janiform refuses, and its private key, which no log
//! line, `Debug` output or answer shows.
//!
//! Mutants (ADR-0003), in `scripts/mutants-authorize.sh`:
//! - a stored RSA key of any size read (`rs256-any-size`);
//! - one with bytes after it read (`rs256-trailing-bytes`);
//! - an `alg` other than `RS256` read with `rsa_pkcs8`
//!   (`rs256-stored-any-alg`), or a seed beside it ignored
//!   (`rs256-stored-two-halves`);
//! - an error that quotes the document (`rs256-error-quotes-document`);
//! - a key's `Debug` output that shows its private half
//!   (`rs256-debug-shows-key`).

mod common;

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use common::authorize::{whoami_with, Opts};
use common::refresh::{refresh, revoke, setup, tokens, web_grant, WEB};
use common::rs256::{fixture, written_out};
use common::token::{call, JWKS_PATH};
use common::trace::{install_all, CollectAll};
use janiform::{Actor, KeyRing, MemorySigningKeyStore, SigningAlgorithm, SigningKeyStore};
use rsa::pkcs8::DecodePrivateKey as _;
use rsa::traits::{PrivateKeyParts as _, PublicKeyParts as _};
use serde_json::{json, Value};

/// A stored ring whose Current key is the written-out RS256 one, beside an
/// ML-DSA-65 Next key and an Ed25519 Retired one.
fn stored() -> String {
    [
        r#"{"generation":9,"keys":[{"alg":"RS256","rsa_pkcs8":""#,
        written_out(),
        r#"","created_at":{"secs_since_epoch":1999990000,"nanos_since_epoch":5},"state":{"state":"current","since":{"secs_since_epoch":1999993600,"nanos_since_epoch":0}}},"#,
        r#"{"alg":"ML-DSA-65","ml_dsa_seed":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","created_at":{"secs_since_epoch":1999999000,"nanos_since_epoch":0},"state":{"state":"next"}},"#,
        r#"{"seed":"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM","created_at":{"secs_since_epoch":1999960000,"nanos_since_epoch":0},"state":{"state":"retired","at":{"secs_since_epoch":1999993600,"nanos_since_epoch":999999999}}}]}"#,
    ]
    .concat()
}

/// The stored form is `alg` and the PKCS#8 document alone. It reads back
/// under the key id computed outside janiform, and is written again byte
/// for byte.
#[test]
fn a_stored_rs256_key_is_its_alg_and_document_and_is_written_back_byte_for_byte() {
    let ring: KeyRing = serde_json::from_str(&stored()).unwrap();
    let key = ring.current().unwrap();
    assert_eq!(key.algorithm(), SigningAlgorithm::Rs256);
    assert_eq!(key.kid(), fixture()["key"]["kid"]);
    assert_eq!(serde_json::to_string(&ring).unwrap(), stored());
}

/// The reader of the stored form in a version that knows Ed25519 and ML-DSA
/// alone, kept here as it was, with what it reads left out of its answer.
mod before_rs256 {
    use std::time::SystemTime;

    use base64::Engine as _;
    use janiform::KeyState;
    use serde::Deserialize;

    #[derive(Debug, Deserialize)]
    pub struct StoredRing {
        #[allow(dead_code)] // read for its shape
        pub generation: u64,
        pub keys: Vec<SigningKey>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(try_from = "StoredKey")]
    pub struct SigningKey {
        pub algorithm: String,
        pub seed: [u8; 32],
    }

    #[derive(Deserialize)]
    #[allow(dead_code)] // its times are read for their shape
    struct StoredKey {
        #[serde(default, deserialize_with = "present")]
        alg: Option<String>,
        #[serde(default, deserialize_with = "present")]
        seed: Option<String>,
        #[serde(default, deserialize_with = "present")]
        ml_dsa_seed: Option<String>,
        created_at: SystemTime,
        state: KeyState,
    }

    fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
        String::deserialize(d).map(Some)
    }

    impl TryFrom<StoredKey> for SigningKey {
        type Error = String;

        fn try_from(stored: StoredKey) -> Result<Self, String> {
            let (algorithm, seed) = match (stored.alg, stored.seed, stored.ml_dsa_seed) {
                (None, Some(seed), None) => ("EdDSA".to_string(), seed),
                (Some(alg), None, Some(seed)) => {
                    let algorithm = ["ML-DSA-65", "ML-DSA-87"]
                        .into_iter()
                        .find(|a| *a == alg)
                        .ok_or("a key's alg is not one this version of janiform stores")?;
                    (algorithm.to_string(), seed)
                }
                _ => return Err("a key has seed alone, or alg and ml_dsa_seed".into()),
            };
            let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(&seed)
                .map_err(|_| "a key's seed is base64url".to_string())?;
            let seed: [u8; 32] = bytes
                .try_into()
                .map_err(|_| "a key's seed is 32 bytes".to_string())?;
            Ok(SigningKey { algorithm, seed })
        }
    }
}

/// A janiform from before RS256 fails to read a ring that holds such a key
/// in any state, and reads the ring again once it holds none.
#[test]
fn an_older_reader_refuses_a_ring_that_holds_an_rs256_key() {
    let ring: Value = serde_json::from_str(&stored()).unwrap();
    let states = [0, 1, 2].map(|i| ring["keys"][i]["state"].clone());
    let key = |i: usize, state: usize| {
        let mut key = ring["keys"][i].clone();
        key["state"] = states[state].clone();
        key
    };
    let as_written = |keys: Vec<Value>| {
        let ring: KeyRing =
            serde_json::from_value(json!({ "generation": 9, "keys": keys })).unwrap();
        serde_json::to_string(&ring).unwrap()
    };
    let read = |text: &str| serde_json::from_str::<before_rs256::StoredRing>(text);
    for (what, keys) in [
        ("Current", vec![key(0, 0)]),
        ("Next", vec![key(2, 0), key(0, 1)]),
        ("Retired", vec![key(2, 0), key(0, 2)]),
    ] {
        let err = read(&as_written(keys)).expect_err(what).to_string();
        let whole = "a key has seed alone, or alg and ml_dsa_seed";
        assert!(err.starts_with(whole), "{what}: {err}");
    }
    let old = read(&as_written(vec![key(1, 1), key(2, 0)])).expect("no RS256 key");
    let algorithms: Vec<_> = old.keys.iter().map(|k| k.algorithm.as_str()).collect();
    assert_eq!(algorithms, ["ML-DSA-65", "EdDSA"]);
    assert_eq!(old.keys[1].seed, [3; 32]);
}

/// An RS256 key is stored in its one form whole: under another `alg` or
/// none, beside a seed, as `null`, or when the document isn't a 3,072-bit
/// RSA key and nothing else, it is an error that shows nothing of it.
#[test]
fn a_stored_rs256_key_in_any_other_form_is_refused_without_showing_it() {
    let good = written_out();
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let seed = b64.encode([0xA5; 32]);
    let t = json!({ "secs_since_epoch": 2_000_000_000u64, "nanos_since_epoch": 0 });
    let read = |mut key: Value| {
        key["created_at"] = t.clone();
        key["state"] = json!({ "state": "current", "since": t });
        serde_json::from_value::<KeyRing>(json!({ "generation": 1, "keys": [key] }))
    };
    let control = json!({ "alg": "RS256", "rsa_pkcs8": good });
    assert!(read(control).is_ok(), "control");
    let mut longer = b64.decode(good).unwrap();
    longer.push(0);
    let mut bad = vec![
        json!({ "rsa_pkcs8": good }),
        json!({ "alg": null, "rsa_pkcs8": good }),
        json!({ "alg": "PS256", "rsa_pkcs8": good }),
        json!({ "alg": "rs256", "rsa_pkcs8": good }),
        json!({ "alg": "ML-DSA-65", "rsa_pkcs8": good }),
        json!({ "alg": good, "rsa_pkcs8": good }),
        json!({ "alg": "RS256" }),
        json!({ "alg": "RS256", "seed": seed }),
        json!({ "alg": "RS256", "ml_dsa_seed": seed }),
        json!({ "alg": "RS256", "ml_dsa_seed": good }),
        json!({ "alg": "RS256", "rsa_pkcs8": null }),
        json!({ "alg": "RS256", "rsa_pkcs8": seed }),
        json!({ "alg": "RS256", "rsa_pkcs8": good, "seed": seed }),
        json!({ "alg": "RS256", "rsa_pkcs8": good, "ml_dsa_seed": seed }),
        json!({ "alg": "RS256", "rsa_pkcs8": good, "seed": null }),
        json!({ "alg": "RS256", "rsa_pkcs8": good[..good.len() - 4] }),
        json!({ "alg": "RS256", "rsa_pkcs8": format!("{good}==") }),
        json!({ "alg": "RS256", "rsa_pkcs8": b64.encode(longer) }),
    ];
    for other in fixture()["refused"].as_object().unwrap().values() {
        bad.push(json!({ "alg": "RS256", "rsa_pkcs8": other }));
    }
    for bad in bad {
        let shown = match read(bad.clone()) {
            Ok(_) => panic!("read: {bad}"),
            Err(err) => format!("{err} {err:?}"),
        };
        for value in bad.as_object().unwrap().values().filter_map(Value::as_str) {
            if value.len() > 9 {
                assert!(!shown.contains(&value[..20]), "{shown}");
            }
        }
        assert!(!shown.contains(&good[40..60]), "{shown}");
    }
}

/// What must never be shown of the RSA keys `ring` holds: each one's
/// document as it is stored, and the start of `d` and of each prime in the
/// forms a careless line would print them in.
fn secrets(ring: &KeyRing) -> Vec<String> {
    let stored = serde_json::to_value(ring).unwrap();
    let keys = stored["keys"].as_array().unwrap();
    let texts = keys.iter().filter_map(|k| k["rsa_pkcs8"].as_str());
    let mut secrets = Vec::new();
    for text in texts {
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let key = rsa::RsaPrivateKey::from_pkcs8_der(&engine.decode(text).unwrap()).unwrap();
        assert_eq!(key.n().bits(), 3072);
        secrets.push(text.to_string());
        secrets.push(text[text.len() - 40..].to_string());
        for number in key.primes().iter().chain([key.d()]) {
            secrets.push(number.to_string()[..30].to_string());
            let start = &number.to_bytes_be()[..15];
            secrets.push(engine.encode(start));
            secrets.push(base64::engine::general_purpose::STANDARD.encode(start));
            let hex: String = start.iter().map(|b| format!("{b:02x}")).collect();
            secrets.push(hex.to_uppercase());
            secrets.push(hex);
            let list = format!("{start:?}");
            secrets.push(list.trim_matches(['[', ']']).to_string());
        }
    }
    secrets
}

/// Issuance, a refresh, a revocation, a routine and a compromise rotation,
/// each of which generates an RSA key, and the published key set: no event
/// of any target, no answer and no `Debug` output holds a part of the
/// private key of any ring there was.
#[tokio::test]
async fn no_log_line_answer_or_debug_output_shows_an_rsa_private_key() {
    let collect = CollectAll::default();
    let _guard = install_all(&collect);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let mut ring: Value = serde_json::from_str(&stored()).unwrap();
    let at = json!({ "secs_since_epoch": now.as_secs(), "nanos_since_epoch": 0 });
    ring["keys"] = json!([ring["keys"][0]]);
    ring["keys"][0]["state"]["since"] = at;
    let keys = Arc::new(MemorySigningKeyStore::default());
    let ring: KeyRing = serde_json::from_value(ring).unwrap();
    keys.replace(0, ring).await.unwrap();
    let mut s = setup(Opts {
        keys: Some(keys.clone()),
        ..Opts::default()
    })
    .await;

    let mut shown = String::new();
    let mut hidden = secrets(&keys.load().await.unwrap());
    for (seed, compromised) in [(1, false), (2, true)] {
        let live = web_grant(&mut s, seed).await;
        assert!(whoami_with(&s.h, &live.access).await.is_ok());
        let answer = refresh(&s.h.router, WEB, &live.refresh).await;
        shown += &answer.text();
        let next = tokens(&answer);
        shown += &revoke(&s.h.router, WEB, &next.access).await.text();
        let job = Actor::Host("key-rotation-job");
        let rotated = s.h.jf.rotate_signing_key(&job, compromised).await;
        shown += &format!("{:?}", rotated.unwrap());
        let ring = keys.load().await.unwrap();
        let current = ring.current().unwrap();
        assert_eq!(current.algorithm(), SigningAlgorithm::Rs256);
        shown += &format!("{ring:?} {ring:#?} {keys:?} {current:?}");
        let published = call(&s.h.router, "GET", JWKS_PATH).await.text();
        assert!(published.contains(current.kid()), "the new key is there");
        shown += &published;
        hidden.extend(secrets(&ring));
    }
    shown += &{
        let events = collect.0.lock().unwrap();
        assert!(
            events.iter().any(|e| e
                .get("message")
                .is_some_and(|m| m == "signing key ring rotated by the host")),
            "the rotations were logged"
        );
        format!("{events:?}")
    };
    assert_eq!(hidden.len() % 20, 0);
    assert!(hidden.len() >= 60, "three keys or more: {}", hidden.len());
    let held = serde_json::to_string(&keys.load().await.unwrap()).unwrap();
    assert!(
        hidden.iter().any(|secret| held.contains(secret)),
        "control: the stored form does hold them"
    );
    for secret in &hidden {
        assert!(!shown.contains(secret), "a private key was shown");
    }
}
