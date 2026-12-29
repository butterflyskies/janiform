//! The two versions of an export's bytes (ADR-0023 D103; ADR-0027 D117).
//! Version 2 names each signing key's algorithm, with the seeds or without;
//! version 1 is still read, each of its keys as Ed25519; neither is read
//! with the other's members; and a reader of version 1 refuses version 2.
//! In both, a key's state and a grant's are read only in the form written.
//!
//! Every test installs the event collector, so no callsite's interest is
//! cached as off.

mod common;

use std::sync::Arc;

use common::authorize::{host, whoami_with, Opts, Upstream, ALICE};
use common::export::{b64, memory_stores, rewrite, source, split, state, target, JOB};
use common::refresh::{clients, setup, web_grant};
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
/// keeps it, and is written again as version 2.
#[tokio::test]
async fn a_version_1_export_is_read_as_ed25519() {
    let _guard = install(&Collect::default());
    assert_eq!(version_1::accepts(VERSION_1.as_bytes()), Ok(1));
    let export = Export::decode(VERSION_1.as_bytes()).unwrap();
    assert_eq!(export.contents().version, 1);

    let bytes = export.encode();
    assert_eq!(split(&bytes).0["version"], json!(2));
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

/// A whole export of version 1, every section in it, still reads: the
/// source's own export with version 2's one change taken out.
#[tokio::test]
async fn a_whole_version_1_export_imports_what_version_2_does() {
    let _guard = install(&Collect::default());
    let src = source(AuditMode::DiagnosticOnly).await;
    let scope = ExportScope::default()
        .with_signing_key_seeds()
        .with_sessions();
    let two = src.s.h.jf.export(&JOB, scope).await.unwrap().encode();
    let one = rewrite(&two, |h, b| {
        h["version"] = json!(1);
        for k in b["signing_keys"]["keys"].as_array_mut().unwrap() {
            assert_eq!(
                k.as_object_mut().unwrap().remove("alg"),
                Some(json!("Ed25519"))
            );
        }
    });
    let mut states = Vec::new();
    for bytes in [&one, &two] {
        let t = target(&src, memory_stores(), AuditMode::DiagnosticOnly).await;
        t.h.jf
            .import(&JOB, Export::decode(bytes).unwrap())
            .await
            .unwrap();
        states.push(state(&t).await);
    }
    assert!(!states[0].is_empty());
    assert_eq!(states[0], states[1]);
    assert_eq!(
        Export::decode(&one).unwrap().encode(),
        two,
        "written again as version 2"
    );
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
            Err("version 2".into()),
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
/// `null`, and none, `null` or an unknown one in version 2, are malformed.
/// A key whose `alg` is not the one its id was made under is not valid.
#[tokio::test]
async fn neither_version_is_read_with_the_others_members() {
    let _guard = install(&Collect::default());
    let two = Export::decode(VERSION_1.as_bytes()).unwrap().encode();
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
    assert!(
        Export::decode(&alg(&two, ed25519.clone())).is_ok(),
        "control"
    );
    for (what, bytes, want) in [
        ("version 1 with alg", alg(one, ed25519), &malformed),
        (
            "version 1 with a null alg",
            alg(one, Some(Value::Null)),
            &malformed,
        ),
        ("version 2 without alg", alg(&two, None), &malformed),
        (
            "version 2 with a null alg",
            alg(&two, Some(Value::Null)),
            &malformed,
        ),
        (
            "version 2 with an object for alg",
            alg(&two, Some(json!({ "Ed25519": null }))),
            &malformed,
        ),
        (
            "an unknown alg",
            alg(&two, Some(json!("ML-DSA-44"))),
            &malformed,
        ),
        (
            "a JWS name janiform does not write here",
            alg(&two, Some(json!("EdDSA"))),
            &malformed,
        ),
        (
            "another algorithm's alg",
            alg(&two, Some(json!("ML-DSA-65"))),
            &invalid,
        ),
    ] {
        assert_eq!(Export::decode(&bytes).expect_err(what), *want, "{what}");
    }
    // Under the other version's number, each whole export is refused too.
    let renumbered =
        |bytes: &[u8], version: u64| rewrite(bytes, |h, _| h["version"] = json!(version));
    assert_eq!(
        Export::decode(&renumbered(one, 2)).unwrap_err(),
        malformed,
        "version 1's body as version 2"
    );
    assert_eq!(
        Export::decode(&renumbered(&two, 1)).unwrap_err(),
        malformed,
        "version 2's body as version 1"
    );
}

/// A key's state is read in the one form an export writes it, in either
/// version: `next` as a string, and a state with fields as a map of its
/// name alone to those fields alone.
#[tokio::test]
async fn a_key_s_state_is_read_only_as_it_is_written() {
    let _guard = install(&Collect::default());
    let two = Export::decode(VERSION_1.as_bytes()).unwrap().encode();
    let malformed = DecodeError::Malformed {
        part: "signing_keys",
    };
    let at = json!({ "secs": 1_999_993_600, "nanos": 0 });
    for (version, bytes) in [(1, VERSION_1.as_bytes()), (2, two.as_slice())] {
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

/// A grant's state is read only as a string, in either version.
#[tokio::test]
async fn a_grant_s_state_is_read_only_as_it_is_written() {
    let _guard = install(&Collect::default());
    let src = source(AuditMode::DiagnosticOnly).await;
    let two = src.s.h.jf.export(&JOB, ExportScope::default()).await;
    let two = two.unwrap().encode();
    let one = rewrite(&two, |h, b| {
        h["version"] = json!(1);
        for k in b["signing_keys"]["keys"].as_array_mut().unwrap() {
            k.as_object_mut().unwrap().remove("alg").unwrap();
        }
    });
    let malformed = DecodeError::Malformed { part: "grants" };
    for (version, bytes) in [(1, &one), (2, &two)] {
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
