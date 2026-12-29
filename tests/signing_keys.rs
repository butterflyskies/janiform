//! The key store contract of `MemorySigningKeyStore` (ADR-0012), a key
//! ring's stored form, and the authorization server's settings and their
//! defaults (D6, D28). Issuance and rotation are tested inside the crate
//! (`src/issuer.rs`), since no public function issues a token (D26).

use std::sync::Arc;
use std::time::Duration;

use janiform::{
    Actor, AuditMode, AuthorizationServerConfig, CompareAndSet, Config, ConfigError, DefaultScopes,
    Janiform, KeyRing, KeyState, MemorySessionStore, MemorySigningKeyStore, ProviderConfig, Scopes,
    SigningAlgorithm, SigningKeyError, SigningKeyStore, StaleRevocations,
};

/// A stored ring written out by hand: generation 4, one Current key with
/// seed bytes 1 and one Retired key with seed bytes 2.
fn stored_ring() -> serde_json::Value {
    use base64::Engine as _;
    let seed = |b: u8| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([b; 32]);
    let t = serde_json::json!({ "secs_since_epoch": 2_000_000_000u64, "nanos_since_epoch": 0 });
    serde_json::json!({
        "generation": 4,
        "keys": [
            { "seed": seed(1), "created_at": t, "state": { "state": "current", "since": t } },
            { "seed": seed(2), "created_at": t, "state": { "state": "retired", "at": t } },
        ],
    })
}

#[tokio::test]
async fn a_store_never_written_holds_the_empty_ring_at_generation_zero() {
    let store = MemorySigningKeyStore::default();
    let ring = store.load().await.unwrap();
    assert_eq!(ring.generation(), 0);
    assert!(ring.keys().is_empty());
    assert_eq!(ring, KeyRing::default());
}

#[tokio::test]
async fn replace_writes_only_over_the_expected_generation() {
    let store = MemorySigningKeyStore::default();
    let ring: KeyRing = serde_json::from_value(stored_ring()).unwrap();
    assert_eq!(
        store.replace(3, ring.clone()).await.unwrap(),
        CompareAndSet::Conflict
    );
    assert_eq!(store.load().await.unwrap(), KeyRing::default());
    assert_eq!(
        store.replace(0, ring.clone()).await.unwrap(),
        CompareAndSet::Replaced
    );
    assert_eq!(store.load().await.unwrap(), ring);
    // The stored ring is now at generation 4: 0 no longer matches.
    assert_eq!(
        store.replace(0, KeyRing::default()).await.unwrap(),
        CompareAndSet::Conflict
    );
    assert_eq!(store.load().await.unwrap(), ring);
}

#[test]
fn a_ring_reads_back_from_its_stored_form_and_refuses_an_invalid_one() {
    let ring: KeyRing = serde_json::from_value(stored_ring()).unwrap();
    assert_eq!(ring.generation(), 4);
    let states: Vec<_> = ring.keys().iter().map(|k| k.state()).collect();
    assert!(matches!(states[0], KeyState::Current { .. }));
    assert!(matches!(states[1], KeyState::Retired { .. }));
    assert_ne!(ring.keys()[0].kid(), ring.keys()[1].kid());
    let back: KeyRing = serde_json::from_value(serde_json::to_value(&ring).unwrap()).unwrap();
    assert_eq!(back, ring);

    let mut no_current = stored_ring();
    no_current["keys"][0]["state"] = no_current["keys"][1]["state"].clone();
    assert!(serde_json::from_value::<KeyRing>(no_current).is_err());
    let mut short_seed = stored_ring();
    short_seed["keys"][0]["seed"] = serde_json::json!("AAAA");
    assert!(serde_json::from_value::<KeyRing>(short_seed).is_err());
}

/// The stored form of an Ed25519 ring, as text: a host's store may already
/// hold it, and every instance sharing the store reads it, so it reads back
/// and is written again byte for byte.
#[test]
fn a_stored_ed25519_ring_is_written_back_byte_for_byte() {
    let stored = concat!(
        r#"{"generation":4,"keys":["#,
        r#"{"seed":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","created_at":{"secs_since_epoch":1999990000,"nanos_since_epoch":5},"state":{"state":"current","since":{"secs_since_epoch":1999993600,"nanos_since_epoch":0}}},"#,
        r#"{"seed":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI","created_at":{"secs_since_epoch":1999999000,"nanos_since_epoch":0},"state":{"state":"next"}},"#,
        r#"{"seed":"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM","created_at":{"secs_since_epoch":1999960000,"nanos_since_epoch":0},"state":{"state":"retired","at":{"secs_since_epoch":1999993600,"nanos_since_epoch":999999999}}}"#,
        "]}",
    );
    let ring: KeyRing = serde_json::from_str(stored).unwrap();
    assert_eq!(ring.generation(), 4);
    assert_eq!(ring.keys().len(), 3);
    assert_eq!(serde_json::to_string(&ring).unwrap(), stored);
}

/// A stored ring with a key of each algorithm, as text: an ML-DSA key names
/// its `alg`, and its seed, 32 bytes base64url, under a member of its own.
/// The seeds are RFC 9964's, all zero, so the key ids are its examples'
/// (appendix A.1), and the ring reads back and is written again byte for
/// byte.
const MIXED: &str = concat!(
    r#"{"generation":9,"keys":["#,
    r#"{"alg":"ML-DSA-65","ml_dsa_seed":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","created_at":{"secs_since_epoch":1999990000,"nanos_since_epoch":5},"state":{"state":"current","since":{"secs_since_epoch":1999993600,"nanos_since_epoch":0}}},"#,
    r#"{"alg":"ML-DSA-87","ml_dsa_seed":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","created_at":{"secs_since_epoch":1999999000,"nanos_since_epoch":0},"state":{"state":"next"}},"#,
    r#"{"seed":"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM","created_at":{"secs_since_epoch":1999960000,"nanos_since_epoch":0},"state":{"state":"retired","at":{"secs_since_epoch":1999993600,"nanos_since_epoch":999999999}}}"#,
    "]}",
);

/// A host reads what signs now, and what waits or still verifies, from the
/// ring its store holds, whatever it selects for new keys.
#[tokio::test]
async fn a_host_reads_the_algorithm_of_each_key_and_of_the_current_one() {
    let keys = Arc::new(MemorySigningKeyStore::default());
    let ring: KeyRing = serde_json::from_str(MIXED).unwrap();
    keys.replace(0, ring).await.unwrap();
    let jf = janiform()
        .with_authorization_server(
            AuthorizationServerConfig::new("https://app.test/oauth", ["https://app.test/mcp"])
                .with_signing_algorithm(SigningAlgorithm::Ed25519),
            Scopes::new([], DefaultScopes::None).unwrap(),
            janiform::Clients::new([]).unwrap(),
            Arc::new(janiform::MemoryGrantStore::default()),
            keys.clone(),
        )
        .unwrap();
    let ring = keys.load().await.unwrap();
    let algorithms: Vec<_> = ring.keys().iter().map(|k| k.algorithm()).collect();
    assert_eq!(
        algorithms,
        [
            SigningAlgorithm::MlDsa65,
            SigningAlgorithm::MlDsa87,
            SigningAlgorithm::Ed25519
        ]
    );
    let current = || async { keys.load().await.unwrap().current().map(|k| k.algorithm()) };
    assert_eq!(current().await, Some(SigningAlgorithm::MlDsa65));
    // The Next key first, then one of the selected algorithm.
    for expected in [SigningAlgorithm::MlDsa87, SigningAlgorithm::Ed25519] {
        let _ = jf
            .rotate_signing_key(&Actor::Host("key-rotation-job"), false)
            .await
            .unwrap();
        assert_eq!(current().await, Some(expected));
    }
    assert!(KeyRing::default().current().is_none());
}

#[test]
fn a_stored_ml_dsa_key_names_its_algorithm_and_is_written_back_byte_for_byte() {
    let ring: KeyRing = serde_json::from_str(MIXED).unwrap();
    let kids: Vec<_> = ring.keys().iter().map(|k| k.kid()).collect();
    assert_eq!(kids[0], "Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM");
    assert_eq!(kids[1], "tRn1JNIkgMsABVQBlXeDHxAIcclh-2IX0UdDEzPt5XU");
    assert_eq!(serde_json::to_string(&ring).unwrap(), MIXED);
}

/// The reader of the stored form in a version that knows Ed25519 alone,
/// kept here as it was.
mod before_ml_dsa {
    use std::time::SystemTime;

    use base64::Engine as _;
    use janiform::KeyState;
    use serde::Deserialize;

    #[derive(Debug, Deserialize)]
    pub struct StoredRing {
        pub generation: u64,
        pub keys: Vec<SigningKey>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(try_from = "StoredKey")]
    pub struct SigningKey {
        pub seed: [u8; 32],
        pub created_at: SystemTime,
        pub state: KeyState,
    }

    #[derive(Deserialize)]
    struct StoredKey {
        seed: String,
        created_at: SystemTime,
        state: KeyState,
    }

    impl TryFrom<StoredKey> for SigningKey {
        type Error = String;

        fn try_from(stored: StoredKey) -> Result<Self, String> {
            let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(&stored.seed)
                .map_err(|_| "a key's seed is base64url".to_string())?;
            let seed: [u8; 32] = bytes
                .try_into()
                .map_err(|_| "a key's seed is 32 bytes".to_string())?;
            Ok(SigningKey {
                seed,
                created_at: stored.created_at,
                state: stored.state,
            })
        }
    }
}

/// An instance that knows Ed25519 alone fails to read a ring with an ML-DSA
/// key in any state, where reading its seed as an Ed25519 one would publish
/// and sign with a key no other instance has. Once no ML-DSA key is left it
/// reads the ring again.
#[test]
fn an_older_reader_refuses_a_ring_that_holds_an_ml_dsa_key() {
    let ring: serde_json::Value = serde_json::from_str(MIXED).unwrap();
    let ml_dsa = ring["keys"][0].clone();
    let current = |mut key: serde_json::Value| {
        key["state"] = ml_dsa["state"].clone();
        key
    };
    let ed25519 = current(ring["keys"][2].clone());
    let as_written = |keys: Vec<serde_json::Value>| {
        let ring = serde_json::json!({ "generation": 9, "keys": keys });
        let ring: KeyRing = serde_json::from_value(ring).unwrap();
        serde_json::to_string(&ring).unwrap()
    };
    let read = |text: &str| serde_json::from_str::<before_ml_dsa::StoredRing>(text);

    let mut retired = ml_dsa.clone();
    retired["state"] = ring["keys"][2]["state"].clone();
    for (what, keys) in [
        ("Current", vec![ml_dsa.clone()]),
        ("Next", vec![ed25519.clone(), ring["keys"][1].clone()]),
        ("Retired", vec![ed25519.clone(), retired]),
    ] {
        let err = read(&as_written(keys)).expect_err(what).to_string();
        assert!(err.starts_with("missing field `seed`"), "{what}: {err}");
    }

    let old = read(&as_written(vec![ed25519])).expect("an Ed25519 ring");
    assert_eq!((old.generation, old.keys.len()), (9, 1));
    assert_eq!(old.keys[0].seed, [3; 32]);
    assert!(matches!(old.keys[0].state, KeyState::Current { .. }));
    let made = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_999_960_000);
    assert_eq!(old.keys[0].created_at, made);
}

/// A stored key is one of the two forms whole. An `alg` this version does
/// not know, either form's seed under the other's member, both seeds or
/// neither, and a member that is `null` are errors, and none of them shows
/// a seed.
#[test]
fn a_stored_key_of_neither_form_is_refused_without_showing_a_seed() {
    use base64::Engine as _;
    let seed = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0xA5; 32]);
    let t = serde_json::json!({ "secs_since_epoch": 2_000_000_000u64, "nanos_since_epoch": 0 });
    let read = |members: serde_json::Value| {
        let mut key = serde_json::json!({
            "created_at": t, "state": { "state": "current", "since": t },
        });
        for (name, value) in members.as_object().unwrap() {
            key[name] = value.clone();
        }
        serde_json::from_value::<KeyRing>(serde_json::json!({ "generation": 1, "keys": [key] }))
    };
    for ok in [
        serde_json::json!({ "seed": seed }),
        serde_json::json!({ "alg": "ML-DSA-65", "ml_dsa_seed": seed }),
        serde_json::json!({ "alg": "ML-DSA-87", "ml_dsa_seed": seed }),
    ] {
        assert!(read(ok).is_ok(), "control");
    }
    let short = &seed[..42];
    for bad in [
        serde_json::json!({ "alg": "ML-DSA-44", "ml_dsa_seed": seed }),
        serde_json::json!({ "alg": "ml-dsa-65", "ml_dsa_seed": seed }),
        serde_json::json!({ "alg": seed, "ml_dsa_seed": seed }),
        serde_json::json!({ "alg": "EdDSA", "ml_dsa_seed": seed }),
        serde_json::json!({ "alg": "Ed25519", "ml_dsa_seed": seed }),
        serde_json::json!({ "alg": "EdDSA", "seed": seed }),
        serde_json::json!({ "alg": "ML-DSA-65", "seed": seed }),
        serde_json::json!({ "alg": null, "seed": seed }),
        serde_json::json!({ "seed": seed, "ml_dsa_seed": seed }),
        serde_json::json!({ "seed": seed, "ml_dsa_seed": null }),
        serde_json::json!({ "alg": "ML-DSA-65", "seed": seed, "ml_dsa_seed": seed }),
        serde_json::json!({ "alg": "ML-DSA-65", "seed": null, "ml_dsa_seed": seed }),
        serde_json::json!({ "ml_dsa_seed": seed }),
        serde_json::json!({ "alg": "ML-DSA-65" }),
        serde_json::json!({}),
        serde_json::json!({ "alg": "ML-DSA-65", "ml_dsa_seed": short }),
        serde_json::json!({ "alg": "ML-DSA-65", "ml_dsa_seed": format!("{seed}AAAA") }),
        serde_json::json!({ "alg": "ML-DSA-65", "ml_dsa_seed": format!("{seed}=") }),
    ] {
        let err = read(bad.clone()).expect_err(&bad.to_string());
        for shown in [err.to_string(), format!("{err:?}")] {
            assert!(!shown.contains(short), "{bad}: {shown}");
        }
    }
}

#[test]
fn a_rings_debug_output_never_shows_a_seed() {
    use base64::Engine as _;
    let ring: KeyRing = serde_json::from_value(stored_ring()).unwrap();
    let shown = format!("{ring:?}");
    for b in [1u8, 2] {
        let seed = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([b; 32]);
        assert!(!shown.contains(&seed), "{shown}");
    }
    assert!(shown.contains("<redacted>"), "{shown}");
}

#[test]
fn the_authorization_server_settings_have_their_decided_defaults() {
    let c = AuthorizationServerConfig::new("https://app.test/oauth", ["https://app.test/mcp"]);
    assert_eq!(c.access_token_ttl(), Duration::from_secs(300));
    assert_eq!(c.key_rotation_period(), Duration::from_secs(6 * 3600));
    assert_eq!(c.key_publish_lead(), Duration::from_secs(3600));
    assert_eq!(c.key_ring_deadline(), Duration::from_secs(300));
    assert_eq!(c.signing_algorithm(), None);
    let c = c.with_signing_algorithm(SigningAlgorithm::MlDsa65);
    assert_eq!(c.signing_algorithm(), Some(SigningAlgorithm::MlDsa65));
    let c = c
        .with_access_token_ttl(Duration::from_secs(60))
        .with_key_ring_deadline(Duration::from_secs(120));
    assert_eq!(c.access_token_ttl(), Duration::from_secs(60));
    assert_eq!(c.key_ring_deadline(), Duration::from_secs(120));
}

fn janiform() -> Janiform {
    Janiform::new(
        Config {
            provider: ProviderConfig::new(
                "https://idp.test",
                "app",
                "https://app.test/auth/callback",
            ),
            session_ttl: Duration::from_secs(3600),
        },
        Arc::new(MemorySessionStore::default()),
        AuditMode::DiagnosticOnly,
    )
    .unwrap()
}

#[test]
fn with_authorization_server_refuses_a_zero_key_ring_deadline() {
    let got = janiform().with_authorization_server(
        AuthorizationServerConfig::new("https://app.test/oauth", ["https://app.test/mcp"])
            .with_key_ring_deadline(Duration::ZERO),
        Scopes::new([], DefaultScopes::None).unwrap(),
        janiform::Clients::new([]).unwrap(),
        Arc::new(janiform::MemoryGrantStore::default()),
        Arc::new(MemorySigningKeyStore::default()),
    );
    assert_eq!(
        got.err(),
        Some(ConfigError::ZeroDuration {
            setting: "key_ring_deadline"
        })
    );
}

/// Either choice for a stale revocation list is accepted at start-up
/// (#71, Decision 1).
#[test]
fn with_authorization_server_accepts_either_stale_revocations_choice() {
    let server = |stale| {
        janiform().with_authorization_server(
            AuthorizationServerConfig::new("https://app.test/oauth", ["https://app.test/mcp"])
                .with_stale_revocations(stale),
            Scopes::new([], DefaultScopes::None).unwrap(),
            janiform::Clients::new([]).unwrap(),
            Arc::new(janiform::MemoryGrantStore::default()),
            Arc::new(MemorySigningKeyStore::default()),
        )
    };
    assert!(server(StaleRevocations::FailClosed).is_ok());
    assert!(server(StaleRevocations::FallBackToExp).is_ok());
}

#[tokio::test]
async fn rotating_without_an_authorization_server_is_an_error() {
    assert!(matches!(
        janiform()
            .rotate_signing_key(&Actor::Host("key-rotation-job"), false)
            .await,
        Err(SigningKeyError::NotConfigured)
    ));
}

#[tokio::test]
async fn rotating_an_empty_store_leaves_it_empty() {
    let keys = Arc::new(MemorySigningKeyStore::default());
    let jf = janiform()
        .with_authorization_server(
            AuthorizationServerConfig::new("https://app.test/oauth", ["https://app.test/mcp"]),
            Scopes::new([], DefaultScopes::None).unwrap(),
            janiform::Clients::new([]).unwrap(),
            Arc::new(janiform::MemoryGrantStore::default()),
            keys.clone(),
        )
        .unwrap();
    let _ = jf
        .rotate_signing_key(&Actor::Host("key-rotation-job"), true)
        .await
        .unwrap();
    assert_eq!(keys.load().await.unwrap(), KeyRing::default());
}

/// A redirect URL that does not parse is not an issuer on another origin:
/// the error says which setting is wrong.
#[test]
fn a_malformed_redirect_url_is_not_reported_as_an_origin_mismatch() {
    let got = Janiform::new(
        Config {
            provider: ProviderConfig::new("https://idp.test", "app", "not a url"),
            session_ttl: Duration::from_secs(3600),
        },
        Arc::new(MemorySessionStore::default()),
        AuditMode::DiagnosticOnly,
    )
    .unwrap()
    .with_authorization_server(
        AuthorizationServerConfig::new("https://app.test/oauth", ["https://app.test/mcp"]),
        Scopes::new([], DefaultScopes::None).unwrap(),
        janiform::Clients::new([]).unwrap(),
        Arc::new(janiform::MemoryGrantStore::default()),
        Arc::new(MemorySigningKeyStore::default()),
    );
    let err = got.err();
    assert_ne!(err, Some(ConfigError::IssuerOrigin));
    assert!(
        matches!(err, Some(ConfigError::InvalidRedirectUrl { .. })),
        "{err:?}"
    );
}
