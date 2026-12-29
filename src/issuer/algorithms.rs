//! Own tokens under each signature algorithm (ADR-0027): an ML-DSA key
//! signs a token the bearer path accepts and `/revoke` recognizes, and the
//! key decides the `alg`, never the token (D118).
//!
//! Each token here is signed over the very header it carries, so a header
//! that names another algorithm comes with a signature that verifies: the
//! key's own `alg` check alone refuses it.

use std::sync::Arc;

use base64::Engine as _;
use http::StatusCode;
use serde_json::json;

use super::harness::{
    current_key, host, parts, sign, t0, user, Host, Settings, RESOURCES, UPSTREAM,
};
use super::round_trip::revocable;
use crate::bearer::Refusal;
use crate::clock::ManualClock;
use crate::keys::{KeyRing, KeyState, MemorySigningKeyStore, SigningAlgorithm, SigningKey};

use SigningAlgorithm::{Ed25519, MlDsa65, MlDsa87};

/// Each algorithm, with the `alg` names its key's tokens may have, the
/// first of them the one janiform writes.
const NAMES: [(SigningAlgorithm, &[&str]); 3] = [
    (Ed25519, &["EdDSA", "Ed25519"]),
    (MlDsa65, &["ML-DSA-65"]),
    (MlDsa87, &["ML-DSA-87"]),
];

/// A store holding a Current key of `current` and a Next key of `next`.
fn store(current: SigningAlgorithm, next: SigningAlgorithm) -> Arc<MemorySigningKeyStore> {
    let store = Arc::new(MemorySigningKeyStore::default());
    let keys = vec![
        SigningKey::with_algorithm(current, [1; 32], t0(), KeyState::Current { since: t0() }),
        SigningKey::with_algorithm(next, [2; 32], t0(), KeyState::Next),
    ];
    store.set(KeyRing::checked(1, keys).unwrap());
    store
}

async fn instance(store: Arc<MemorySigningKeyStore>) -> Host {
    let clock = Arc::new(ManualClock::new(t0()));
    host(store, clock, Settings::default()).await
}

/// A token of Alice's for the second resource, which asks for no scope.
async fn issued(h: &Host) -> String {
    h.issue(&user("user-7f3a", "desktop-mcp", RESOURCES[1], &[]))
        .await
}

/// A key of any algorithm signs tokens that name it, open their resource,
/// and are recognized by `/revoke`.
#[tokio::test]
async fn a_key_of_each_algorithm_signs_tokens_its_validator_accepts() {
    for (algorithm, names) in NAMES {
        let store = store(algorithm, Ed25519);
        let h = instance(store.clone()).await;
        let token = issued(&h).await;
        let (header, _) = parts(&token);
        let kid = current_key(&*store).await.kid().to_string();
        assert_eq!(
            header,
            json!({ "alg": names[0], "typ": "at+jwt", "kid": kid }),
            "{algorithm:?}"
        );
        assert_eq!(
            h.send(1, &token).await,
            Ok(("user-7f3a".into(), UPSTREAM.into())),
            "{algorithm:?}"
        );
        assert!(revocable(&h, &token).await, "{algorithm:?}");
    }
}

/// A token whose `alg` is another algorithm's is refused as `algorithm`,
/// whichever of the two keys signed it, with a key of the other algorithm
/// in the ring beside it. `/revoke` does not recognize it either. The same
/// claims signed the same way under the key's own names pass both.
#[tokio::test]
async fn an_alg_of_another_algorithm_than_its_keys_is_refused() {
    for (algorithm, own) in NAMES {
        for (other, _) in NAMES {
            let store = store(algorithm, other);
            let h = instance(store.clone()).await;
            let (header, claims) = parts(&issued(&h).await);
            let key = current_key(&*store).await;
            for alg in NAMES.iter().flat_map(|(_, names)| names.iter()) {
                let mut header = header.clone();
                header["alg"] = json!(alg);
                let token = sign(&header, &claims, &key);
                let what = format!("a key of {algorithm:?} beside {other:?}, alg {alg}");
                let expected = (!own.contains(alg)).then_some(Refusal::Algorithm);
                assert_eq!(h.refusal(1, &token).await, expected, "{what}");
                assert_eq!(
                    revocable(&h, &token).await,
                    expected.is_none(),
                    "/revoke: {what}"
                );
            }
        }
    }
}

/// A token signed by the ring's other key, named by the Current key's
/// `kid`, is refused by its signature: the key is the one the `kid` names.
#[tokio::test]
async fn a_token_signed_by_the_rings_key_of_another_algorithm_is_refused() {
    for (algorithm, other) in [(Ed25519, MlDsa65), (MlDsa65, Ed25519), (MlDsa65, MlDsa87)] {
        let h = instance(store(algorithm, other)).await;
        let (header, claims) = parts(&issued(&h).await);
        let next = SigningKey::with_algorithm(other, [2; 32], t0(), KeyState::Next);
        let token = sign(&header, &claims, &next);
        assert_eq!(
            h.refusal(1, &token).await,
            Some(Refusal::Signature),
            "{algorithm:?} named, {other:?} signed"
        );
    }
}

/// A token whose ML-DSA signature is short, long, empty or changed is
/// refused as `signature` on the bearer path.
#[tokio::test]
async fn an_ml_dsa_token_with_a_damaged_signature_is_refused() {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    for algorithm in [MlDsa65, MlDsa87] {
        let h = instance(store(algorithm, Ed25519)).await;
        let token = issued(&h).await;
        assert_eq!(h.refusal(1, &token).await, None, "control");
        let (input, signature) = token.rsplit_once('.').unwrap();
        let good = b64.decode(signature).unwrap();
        let mut flipped = good.clone();
        flipped[0] ^= 1;
        for (what, signature) in [
            ("empty", Vec::new()),
            ("an Ed25519 signature's length", good[..64].to_vec()),
            ("a byte short", good[..good.len() - 1].to_vec()),
            ("a byte long", [&good[..], &[0]].concat()),
            ("a bit flipped", flipped),
        ] {
            let bad = format!("{input}.{}", b64.encode(signature));
            assert_eq!(
                h.refusal(1, &bad).await,
                Some(Refusal::Signature),
                "{algorithm:?}: {what}"
            );
            assert_eq!(h.send(1, &bad).await, Err(StatusCode::UNAUTHORIZED));
            assert!(!revocable(&h, &bad).await, "{algorithm:?}: {what}");
        }
    }
}
