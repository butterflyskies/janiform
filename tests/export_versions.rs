//! The versions of an export's bytes (ADR-0023 D103; ADR-0027 D117, D126).
//! Version 3, the one written, can hold an RS256 key; version 2 names each
//! signing key's algorithm, with the seeds or without; version 1 is still
//! read, each of its keys as Ed25519. None is read with a later one's
//! members, and a reader of versions 1 and 2, or of 1 alone, refuses
//! version 3. In each, a key's state and a grant's are read only in the form
//! written.
//!
//! Mutants (ADR-0003), in `scripts/mutants-authorize.sh`:
//! - an RS256 key read from a version 1 or 2 export
//!   (`rs256-export-old-version`);
//! - a private half beside the one its algorithm has ignored
//!   (`rs256-export-two-halves`).
//!
//! Every test installs the event collector, so no callsite's interest is
//! cached as off.

mod common;

use std::sync::Arc;

use common::authorize::{host, whoami_with, Opts, Upstream, ALICE};
use common::export::{b64, memory_stores, rewrite, source, split, state, target, JOB};
use common::refresh::{clients, setup, web_grant};
use common::rs256::{fixture, pkcs8, written_out};
use common::trace::{install, Collect};
use janiform::{
    AuditMode, DecodeError, Export, ExportScope, ExportSection, KeyRing, MemorySigningKeyStore,
    SigningKeyStore,
};
use serde_json::{json, Value};

/// A version 1 export of a key ring with its seeds and nothing else, as
/// text. The seeds are RFC 8037's example (appendix A.1), Current, and 32
/// bytes of 1, Retired; the key ids and the digest were computed outside
/// janiform.
const VERSION_1: &str = concat!(
    r#"{"format":"janiform-export","version":1,"janiform":"0.1.0","exported_at":{"secs":2000000000,"nanos":0},"signing_key_seeds":true,"sections":{"signing_keys":2},"body_length":467,"body_sha256":"dtEq-t5kMaRL8I4ircYsLw5yBr6MvZ3C4gvqlQceZDA"}"#,
    "\n",
    r#"{"signing_keys":{"generation":6,"keys":["#,
    r#"{"kid":"UDDReOZl1ipXAfp9wYsm13sDBMK5og--QWdBjzuf6o4","created_at":{"secs":1999960000,"nanos":0},"state":{"retired":{"at":{"secs":1999993600,"nanos":999999999}}},"seed":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"},"#,
    r#"{"kid":"kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k","created_at":{"secs":1999990000,"nanos":5},"state":{"current":{"since":{"secs":1999993600,"nanos":0}}},"seed":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"}"#,
    "]}}",
);

/// The ring [`VERSION_1`] holds, as a store holds it.
const VERSION_1_STORED: &str = concat!(
    r#"{"generation":6,"keys":["#,
    r#"{"seed":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","created_at":{"secs_since_epoch":1999960000,"nanos_since_epoch":0},"state":{"state":"retired","at":{"secs_since_epoch":1999993600,"nanos_since_epoch":999999999}}},"#,
    r#"{"seed":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A","created_at":{"secs_since_epoch":1999990000,"nanos_since_epoch":5},"state":{"state":"current","since":{"secs_since_epoch":1999993600,"nanos_since_epoch":0}}}"#,
    "]}",
);

/// A version 2 export of a key ring with its seeds and nothing else: the
/// keys of [`VERSION_1`], and a Next key of RFC 9964's ML-DSA-65 example
/// (appendix A.1). The digest was computed outside janiform.
const VERSION_2: &str = concat!(
    r#"{"format":"janiform-export","version":2,"janiform":"0.1.0","exported_at":{"secs":2000000000,"nanos":0},"signing_key_seeds":true,"sections":{"signing_keys":3},"body_length":682,"body_sha256":"Vdty1CiAKvXr_39U55eLOCPsB4tlMdmNe4asxBuNDEg"}"#,
    "\n",
    r#"{"signing_keys":{"generation":6,"keys":["#,
    r#"{"kid":"Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM","alg":"ML-DSA-65","created_at":{"secs":1999999000,"nanos":0},"state":"next","seed":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},"#,
    r#"{"kid":"UDDReOZl1ipXAfp9wYsm13sDBMK5og--QWdBjzuf6o4","alg":"Ed25519","created_at":{"secs":1999960000,"nanos":0},"state":{"retired":{"at":{"secs":1999993600,"nanos":999999999}}},"seed":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"},"#,
    r#"{"kid":"kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k","alg":"Ed25519","created_at":{"secs":1999990000,"nanos":5},"state":{"current":{"since":{"secs":1999993600,"nanos":0}}},"seed":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"}"#,
    "]}}",
);

/// The part of the version 1 reader that met a header and a signing key,
/// kept here as it was.
mod version_1 {
    use serde::Deserialize;
    use serde_json::Value;

    const VERSION: u64 = 1;

    #[derive(Deserialize)]
    struct Leading {
        format: String,
        version: u64,
    }

    /// The header line's version, when this reader goes on to read it.
    pub fn accepts(bytes: &[u8]) -> Result<u64, String> {
        let newline = bytes.iter().position(|&b| b == b'\n').ok_or("header")?;
        let leading: Leading =
            serde_json::from_slice(&bytes[..newline]).map_err(|e| e.to_string())?;
        if leading.format != "janiform-export" {
            return Err("format".into());
        }
        if leading.version == 0 || leading.version > VERSION {
            return Err(format!("version {}", leading.version));
        }
        Ok(leading.version)
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)] // read for its shape
    pub struct KeyWire {
        kid: String,
        created_at: Value,
        state: Value,
        #[serde(default)]
        seed: Option<String>,
    }
}

/// The same part of the version 2 reader, kept here as it was.
mod version_2 {
    use serde::Deserialize;
    use serde_json::Value;

    const VERSION: u64 = 2;

    #[derive(Deserialize)]
    struct Leading {
        format: String,
        version: u64,
    }

    /// The header line's version, when this reader goes on to read it.
    pub fn accepts(bytes: &[u8]) -> Result<u64, String> {
        let newline = bytes.iter().position(|&b| b == b'\n').ok_or("header")?;
        let leading: Leading =
            serde_json::from_slice(&bytes[..newline]).map_err(|e| e.to_string())?;
        if leading.format != "janiform-export" {
            return Err("format".into());
        }
        if leading.version == 0 || leading.version > VERSION {
            return Err(format!("version {}", leading.version));
        }
        Ok(leading.version)
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)] // read for its shape
    pub struct KeyWire {
        kid: String,
        #[serde(default)]
        alg: Option<AlgorithmWire>,
        created_at: Value,
        state: Value,
        #[serde(default)]
        seed: Option<String>,
    }

    #[derive(Debug, Deserialize)]
    enum AlgorithmWire {
        Ed25519,
        #[serde(rename = "ML-DSA-65")]
        MlDsa65,
        #[serde(rename = "ML-DSA-87")]
        MlDsa87,
    }
}

/// `bytes` with another version in its header and nothing else changed.
fn renumbered(bytes: &[u8], version: u64) -> Vec<u8> {
    rewrite(bytes, |h, _| h["version"] = json!(version))
}

/// A ring of an ML-DSA-65 Current key, an ML-DSA-87 Next key and an Ed25519
/// Retired key, as a store holds it.
fn mixed_ring(now: u64) -> KeyRing {
    let at = |secs: u64| json!({ "secs_since_epoch": secs, "nanos_since_epoch": 7 });
    serde_json::from_value(json!({ "generation": 4, "keys": [
        { "alg": "ML-DSA-65", "ml_dsa_seed": b64(&[4; 32]), "created_at": at(now - 60),
          "state": { "state": "current", "since": at(now) } },
        { "alg": "ML-DSA-87", "ml_dsa_seed": b64(&[5; 32]), "created_at": at(now),
          "state": { "state": "next" } },
        { "seed": b64(&[6; 32]), "created_at": at(now - 3600),
          "state": { "state": "retired", "at": at(now) } },
    ] }))
    .unwrap()
}

/// The `alg` of each signing key in `bytes`, by its key id.
fn algs(bytes: &[u8]) -> Vec<(String, String)> {
    let body: Value = serde_json::from_slice(split(bytes).1).unwrap();
    let text = |v: &Value| v.as_str().expect("a string").to_string();
    let keys = body["signing_keys"]["keys"].as_array().unwrap();
    keys.iter()
        .map(|k| (text(&k["kid"]), text(&k["alg"])))
        .collect()
}

/// A version 1 export imports as the ring it held, byte for byte as a store
/// keeps it, and is written again as version 3.
#[tokio::test]
async fn a_version_1_export_is_read_as_ed25519() {
    let _guard = install(&Collect::default());
    assert_eq!(version_1::accepts(VERSION_1.as_bytes()), Ok(1));
    let export = Export::decode(VERSION_1.as_bytes()).unwrap();
    assert_eq!(export.contents().version, 1);

    let bytes = export.encode();
    assert_eq!(split(&bytes).0["version"], json!(3));
    for (_, alg) in algs(&bytes) {
        assert_eq!(alg, "Ed25519");
    }

    let src = source(AuditMode::DiagnosticOnly).await;
    for export in [export, Export::decode(&bytes).unwrap()] {
        let t = target(&src, memory_stores(), AuditMode::DiagnosticOnly).await;
        let imported = t.h.jf.import(&JOB, export).await.unwrap();
        assert_eq!(imported.written, [ExportSection::SigningKeys]);
        let ring = t.keys.load().await.unwrap();
        assert_eq!(serde_json::to_string(&ring).unwrap(), VERSION_1_STORED);
    }
}

/// A version 2 export is read whole, and is written again as version 3 with
/// nothing changed but the version.
#[test]
fn a_version_2_export_is_read_and_written_again_as_version_3() {
    let _guard = install(&Collect::default());
    let two = VERSION_2.as_bytes();
    assert_eq!(version_2::accepts(two), Ok(2));
    let export = Export::decode(two).unwrap();
    assert_eq!(export.contents().version, 2);
    let three = export.encode();
    assert_eq!(split(&three).0["version"], json!(3));
    assert_eq!(split(&three).1, split(two).1, "the body, byte for byte");
    let algorithms: Vec<_> = algs(&three).into_iter().map(|(_, alg)| alg).collect();
    assert_eq!(algorithms, ["ML-DSA-65", "Ed25519", "Ed25519"]);
}

/// A whole export of each older version, every section in it, still reads:
/// the source's own export with the later versions' changes taken out.
#[tokio::test]
async fn a_whole_export_of_each_older_version_imports_what_version_3_does() {
    let _guard = install(&Collect::default());
    let src = source(AuditMode::DiagnosticOnly).await;
    let scope = ExportScope::default()
        .with_signing_key_seeds()
        .with_sessions();
    let three = src.s.h.jf.export(&JOB, scope).await.unwrap().encode();
    let two = renumbered(&three, 2);
    let one = rewrite(&three, |h, b| {
        h["version"] = json!(1);
        for k in b["signing_keys"]["keys"].as_array_mut().unwrap() {
            assert_eq!(
                k.as_object_mut().unwrap().remove("alg"),
                Some(json!("Ed25519"))
            );
        }
    });
    let mut states = Vec::new();
    for bytes in [&one, &two, &three] {
        let t = target(&src, memory_stores(), AuditMode::DiagnosticOnly).await;
        t.h.jf
            .import(&JOB, Export::decode(bytes).unwrap())
            .await
            .unwrap();
        states.push(state(&t).await);
    }
    assert!(!states[0].is_empty());
    assert_eq!(states[0], states[2], "version 1");
    assert_eq!(states[1], states[2], "version 2");
    for older in [&one, &two] {
        assert_eq!(
            Export::decode(older).unwrap().encode(),
            three,
            "written again as version 3"
        );
    }
}

/// An export names each key's algorithm with its seeds or without. With
/// them the ring moves whole, and a token the source's ML-DSA key signed
/// verifies at the target. A reader of version 1 refuses both, for the
/// version, and would refuse each key for its `alg`.
#[tokio::test]
async fn an_ml_dsa_ring_is_exported_with_its_algorithms_and_moves_whole() {
    let _guard = install(&Collect::default());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let ring = mixed_ring(now);
    let keys = Arc::new(MemorySigningKeyStore::default());
    keys.replace(0, ring.clone()).await.unwrap();
    let mut s = setup(Opts {
        keys: Some(keys),
        ..Opts::default()
    })
    .await;
    let live = web_grant(&mut s, 1).await;
    let mut want: Vec<(String, String)> = ring
        .keys()
        .iter()
        .zip(["ML-DSA-65", "ML-DSA-87", "Ed25519"])
        .map(|(k, alg)| (k.kid().to_string(), alg.to_string()))
        .collect();
    want.sort();

    for seeds in [false, true] {
        let mut scope = ExportScope::default();
        if seeds {
            scope = scope.with_signing_key_seeds();
        }
        let bytes = s.h.jf.export(&JOB, scope).await.unwrap().encode();
        assert_eq!(algs(&bytes), want, "seeds: {seeds}");
        let export = Export::decode(&bytes).unwrap();
        assert_eq!(export.encode(), bytes, "seeds: {seeds}");
        assert_eq!(
            version_1::accepts(&bytes),
            Err("version 3".into()),
            "seeds: {seeds}"
        );
        let body: Value = serde_json::from_slice(split(&bytes).1).unwrap();
        for key in body["signing_keys"]["keys"].as_array().unwrap() {
            assert_eq!(key.get("seed").is_some(), seeds);
            let err = serde_json::from_value::<version_1::KeyWire>(key.clone())
                .expect_err("version 1's key has no alg");
            assert!(err.to_string().contains("unknown field `alg`"), "{err}");
        }

        let moved = Arc::new(MemorySigningKeyStore::default());
        let to = host(
            Upstream::Fake(&s.idp),
            Opts {
                clients: Some(clients()),
                clock: Some(s.h.clock.clone()),
                keys: Some(moved.clone()),
                ..Opts::default()
            },
        )
        .await;
        to.jf.import(&JOB, export).await.unwrap();
        let held = moved.load().await.unwrap();
        if seeds {
            let sorted = |ring: &KeyRing| {
                let mut keys = ring.keys().to_vec();
                keys.sort_by(|a, b| a.kid().cmp(b.kid()));
                (ring.generation(), keys)
            };
            assert_eq!(sorted(&held), sorted(&ring));
            let sub = whoami_with(&to, &live.access).await.map(|(sub, _)| sub);
            assert_eq!(sub, Ok(ALICE.to_string()));
        } else {
            assert_eq!(held, KeyRing::default());
        }
    }
}

/// Each version's keys are read strictly: `alg` in version 1, given or
/// `null`, and none, `null` or an unknown one in versions 2 and 3, are
/// malformed. A key whose `alg` is not the one its id was made under is not
/// valid.
#[test]
fn no_version_is_read_with_anothers_members() {
    let _guard = install(&Collect::default());
    let three = Export::decode(VERSION_1.as_bytes()).unwrap().encode();
    let alg = |bytes: &[u8], alg: Option<Value>| {
        rewrite(bytes, |_, b| {
            let key = b["signing_keys"]["keys"][1].as_object_mut().unwrap();
            match alg {
                Some(alg) => key.insert("alg".into(), alg),
                None => key.remove("alg"),
            };
        })
    };
    let malformed = DecodeError::Malformed {
        part: "signing_keys",
    };
    let invalid = DecodeError::Invalid {
        section: ExportSection::SigningKeys,
    };
    let one = VERSION_1.as_bytes();
    let ed25519 = Some(json!("Ed25519"));
    assert!(Export::decode(&alg(one, None)).is_ok(), "control");
    for (what, given) in [("given", ed25519.clone()), ("null", Some(Value::Null))] {
        let err = Export::decode(&alg(one, given)).expect_err(what);
        assert_eq!(err, malformed, "version 1, alg {what}");
    }
    for version in [2, 3] {
        let bytes = renumbered(&three, version);
        let read = |given: Option<Value>| Export::decode(&alg(&bytes, given)).err();
        assert_eq!(read(ed25519.clone()), None, "control: version {version}");
        for (what, given, want) in [
            ("no alg", None, &malformed),
            ("a null alg", Some(Value::Null), &malformed),
            (
                "an object for alg",
                Some(json!({ "Ed25519": null })),
                &malformed,
            ),
            ("an unknown alg", Some(json!("ML-DSA-44")), &malformed),
            (
                "a JWS name janiform does not write here",
                Some(json!("EdDSA")),
                &malformed,
            ),
            (
                "another algorithm's alg",
                Some(json!("ML-DSA-65")),
                &invalid,
            ),
        ] {
            assert_eq!(
                read(given).as_ref(),
                Some(want),
                "version {version}, {what}"
            );
        }
        // Under the other version's number, each whole export is refused too.
        for (bytes, as_version) in [(one, version), (&bytes[..], 1)] {
            let err = Export::decode(&renumbered(bytes, as_version)).unwrap_err();
            assert_eq!(err, malformed, "version {version} and 1, as {as_version}");
        }
    }
}

/// A ring of an RS256 Current key, the written-out one, an ML-DSA-65 Next
/// key and an RS256 Retired key, as a store holds it.
fn rsa_ring(now: u64) -> KeyRing {
    let at = |secs: u64| json!({ "secs_since_epoch": secs, "nanos_since_epoch": 7 });
    serde_json::from_value(json!({ "generation": 4, "keys": [
        { "alg": "RS256", "rsa_pkcs8": written_out(), "created_at": at(now - 60),
          "state": { "state": "current", "since": at(now) } },
        { "alg": "ML-DSA-65", "ml_dsa_seed": b64(&[5; 32]), "created_at": at(now),
          "state": { "state": "next" } },
        { "alg": "RS256", "rsa_pkcs8": b64(pkcs8(1)), "created_at": at(now - 3600),
          "state": { "state": "retired", "at": at(now) } },
    ] }))
    .unwrap()
}

/// An RS256 key moves with its PKCS#8 document where the private keys are
/// asked for, and a token it signed verifies at the target; without them the
/// export holds no part of it. A reader of version 2 refuses both, for the
/// version, and would refuse the key for its `alg`.
#[tokio::test]
async fn an_rs256_ring_moves_whole_and_an_older_reader_refuses_it() {
    let _guard = install(&Collect::default());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let ring = rsa_ring(now);
    let keys = Arc::new(MemorySigningKeyStore::default());
    keys.replace(0, ring.clone()).await.unwrap();
    let mut s = setup(Opts {
        keys: Some(keys),
        ..Opts::default()
    })
    .await;
    let live = web_grant(&mut s, 1).await;
    let documents = [written_out().to_string(), b64(pkcs8(1))];
    for private in [false, true] {
        let mut scope = ExportScope::default();
        if private {
            scope = scope.with_signing_key_seeds();
        }
        let bytes = s.h.jf.export(&JOB, scope).await.unwrap().encode();
        assert_eq!(split(&bytes).0["signing_key_seeds"], json!(private));
        let text = std::str::from_utf8(&bytes).unwrap();
        for document in &documents {
            assert_eq!(text.contains(document.as_str()), private);
            assert_eq!(text.contains(&document[100..160]), private);
        }
        let export = Export::decode(&bytes).unwrap();
        assert_eq!(export.encode(), bytes, "private: {private}");
        for held in documents.iter().map(|d| &d[100..160]) {
            assert!(!format!("{export:?}").contains(held));
        }

        assert_eq!(version_2::accepts(&bytes), Err("version 3".into()));
        let body: Value = serde_json::from_slice(split(&bytes).1).unwrap();
        for key in body["signing_keys"]["keys"].as_array().unwrap() {
            let rsa = key["alg"] == "RS256";
            assert_eq!(key.get("rsa_pkcs8").is_some(), private && rsa);
            assert_eq!(key.get("seed").is_some(), private && !rsa);
            let read = serde_json::from_value::<version_2::KeyWire>(key.clone());
            assert_eq!(read.is_ok(), !rsa, "{read:?}");
        }

        let moved = Arc::new(MemorySigningKeyStore::default());
        let to = host(
            Upstream::Fake(&s.idp),
            Opts {
                clients: Some(clients()),
                clock: Some(s.h.clock.clone()),
                keys: Some(moved.clone()),
                ..Opts::default()
            },
        )
        .await;
        to.jf.import(&JOB, export).await.unwrap();
        let held = moved.load().await.unwrap();
        if private {
            let sorted = |ring: &KeyRing| {
                let mut keys = ring.keys().to_vec();
                keys.sort_by(|a, b| a.kid().cmp(b.kid()));
                (ring.generation(), keys)
            };
            assert_eq!(sorted(&held), sorted(&ring));
            let sub = whoami_with(&to, &live.access).await.map(|(sub, _)| sub);
            assert_eq!(sub, Ok(ALICE.to_string()));
        } else {
            assert_eq!(held, KeyRing::default());
        }
    }
}

/// An RS256 key is read from version 3 alone, with its document or without.
/// There it is held to its one form: a seed in the document's place or
/// beside it, a document on another algorithm's key, `null` for one, and
/// text that isn't base64url are malformed; a document that isn't a 3,072-bit
/// RSA key's, or is another key's, or is on some keys alone, is not valid.
#[test]
fn an_rs256_key_is_read_from_version_3_in_its_one_form() {
    let _guard = install(&Collect::default());
    let ed25519 = Export::decode(VERSION_1.as_bytes()).unwrap().encode();
    let rsa = |key: Value, seeds: bool| {
        rewrite(&ed25519, |h, b| {
            h["signing_key_seeds"] = json!(seeds);
            let keys = b["signing_keys"]["keys"].as_array_mut().unwrap();
            let was = keys[1].as_object_mut().unwrap();
            was.remove("seed");
            was.extend(key.as_object().unwrap().clone());
            if !seeds {
                keys[0].as_object_mut().unwrap().remove("seed");
            }
        })
    };
    let kid = fixture()["key"]["kid"].clone();
    let document = written_out();
    let seed = b64(&[7; 32]);
    let malformed = DecodeError::Malformed {
        part: "signing_keys",
    };
    let invalid = DecodeError::Invalid {
        section: ExportSection::SigningKeys,
    };
    let whole = rsa(
        json!({ "kid": kid, "alg": "RS256", "rsa_pkcs8": document }),
        true,
    );
    let bare = rsa(json!({ "kid": kid, "alg": "RS256" }), false);
    for (what, bytes) in [("with its document", &whole), ("without", &bare)] {
        assert_eq!(Export::decode(bytes).err(), None, "control: {what}");
        for version in [1, 2] {
            let mut old = renumbered(bytes, version);
            if version == 1 {
                old = rewrite(&old, |_, b| {
                    let first = b["signing_keys"]["keys"][0].as_object_mut().unwrap();
                    first.remove("alg");
                });
            }
            let err = Export::decode(&old).err();
            assert_eq!(err, Some(malformed.clone()), "version {version}, {what}");
        }
    }
    // Version 1 names no algorithm, so there the document alone gives it away.
    let unnamed = rewrite(&whole, |h, b| {
        h["version"] = json!(1);
        for key in b["signing_keys"]["keys"].as_array_mut().unwrap() {
            key.as_object_mut().unwrap().remove("alg");
        }
    });
    assert_eq!(Export::decode(&unnamed).err(), Some(malformed.clone()));

    let mut bad = vec![
        (
            json!({ "kid": kid, "alg": "RS256", "seed": seed }),
            &malformed,
        ),
        (
            json!({ "kid": kid, "alg": "RS256", "rsa_pkcs8": document, "seed": seed }),
            &malformed,
        ),
        (
            json!({ "alg": "Ed25519", "rsa_pkcs8": document }),
            &malformed,
        ),
        (
            json!({ "alg": "ML-DSA-65", "rsa_pkcs8": document }),
            &malformed,
        ),
        (
            json!({ "kid": kid, "alg": "RS256", "rsa_pkcs8": null }),
            &malformed,
        ),
        (
            json!({ "kid": kid, "alg": "RS256", "rsa_pkcs8": "+/+/" }),
            &malformed,
        ),
        (json!({ "kid": kid, "alg": "RS256" }), &invalid),
        (json!({ "alg": "RS256", "rsa_pkcs8": document }), &invalid),
        (
            json!({ "kid": kid, "alg": "RS256", "rsa_pkcs8": b64(pkcs8(1)) }),
            &invalid,
        ),
    ];
    for other in fixture()["refused"].as_object().unwrap().values() {
        let key = json!({ "kid": kid, "alg": "RS256", "rsa_pkcs8": other });
        bad.push((key, &invalid));
    }
    for (i, (key, want)) in bad.into_iter().enumerate() {
        let err = Export::decode(&rsa(key, true)).unwrap_err();
        assert_eq!(err, *want, "case {i}");
    }
    let unasked = rsa(
        json!({ "kid": kid, "alg": "RS256", "rsa_pkcs8": document }),
        false,
    );
    assert_eq!(Export::decode(&unasked).err(), Some(invalid), "unasked");
}

/// A key's state is read in the one form an export writes it, in every
/// version: `next` as a string, and a state with fields as a map of its
/// name alone to those fields alone.
#[tokio::test]
async fn a_key_s_state_is_read_only_as_it_is_written() {
    let _guard = install(&Collect::default());
    let three = Export::decode(VERSION_1.as_bytes()).unwrap().encode();
    let two = renumbered(&three, 2);
    let malformed = DecodeError::Malformed {
        part: "signing_keys",
    };
    let at = json!({ "secs": 1_999_993_600, "nanos": 0 });
    for (version, bytes) in [(1, VERSION_1.as_bytes()), (2, &two), (3, &three)] {
        let with = |state: Value| {
            rewrite(bytes, |h, b| {
                assert_eq!(h["version"], json!(version));
                let was = &mut b["signing_keys"]["keys"][0]["state"];
                assert!(was["retired"].is_object());
                *was = state;
            })
        };
        for state in [json!("next"), json!({ "retired": { "at": at } })] {
            assert!(
                Export::decode(&with(state.clone())).is_ok(),
                "control: version {version}, {state}"
            );
        }
        for state in [
            json!({ "next": null }),
            json!({ "next": {} }),
            json!("retired"),
            json!({ "retired": null }),
            json!({ "retired": { "at": at, "x": 1 } }),
            json!({ "retired": { "at": at }, "x": 1 }),
            json!({}),
            Value::Null,
        ] {
            assert_eq!(
                Export::decode(&with(state.clone())).err(),
                Some(malformed.clone()),
                "version {version}, {state}"
            );
        }
    }
}

/// A grant's state is read only as a string, in every version.
#[tokio::test]
async fn a_grant_s_state_is_read_only_as_it_is_written() {
    let _guard = install(&Collect::default());
    let src = source(AuditMode::DiagnosticOnly).await;
    let three = src.s.h.jf.export(&JOB, ExportScope::default()).await;
    let three = three.unwrap().encode();
    let two = renumbered(&three, 2);
    let one = rewrite(&three, |h, b| {
        h["version"] = json!(1);
        for k in b["signing_keys"]["keys"].as_array_mut().unwrap() {
            k.as_object_mut().unwrap().remove("alg").unwrap();
        }
    });
    let malformed = DecodeError::Malformed { part: "grants" };
    for (version, bytes) in [(1, &one), (2, &two), (3, &three)] {
        let with = |state: Value| {
            rewrite(bytes, |_, b| {
                let was = &mut b["grants"]["grants"][0]["state"];
                assert!(was.is_string());
                *was = state;
            })
        };
        for name in ["pending", "active", "revoked"] {
            assert!(
                Export::decode(&with(json!(name))).is_ok(),
                "control: version {version}, {name}"
            );
            assert_eq!(
                Export::decode(&with(json!({ name: null }))).err(),
                Some(malformed.clone()),
                "version {version}, {name}"
            );
        }
    }
}
