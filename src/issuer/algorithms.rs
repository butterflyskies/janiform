//! Own tokens under each signature algorithm (ADR-0027): a key of each
//! signs a token the bearer path accepts and `/revoke` recognizes, and the
//! key decides the `alg`, never the token (D118). What only an RSA key
//! brings is in `rs256.rs`.
//!
//! Each token here is signed over the very header it carries, so a header
//! that names another algorithm comes with a signature that verifies: the
//! key's own `alg` check alone refuses it.
//!
//! And the algorithm of a new key, through the clock's rotation and the
//! host's (D116): the one the host selects, which may take two rotations to
//! reach the Current key, or with no selection the Current key's own. The
//! ring model (`ring_model.rs`) runs the same rule over random steps.
//!
//! Mutants (ADR-0003), in `scripts/mutants-authorize.sh`:
//! - the key's own `alg` check removed (`rt-own-alg-per-key`);
//! - with nothing selected, a new key ML-DSA-65 whatever the Current key is
//!   (`new-alg-unset-ml-dsa-65`);
//! - the selection ignored (`new-alg-selection-ignored`).

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use http::StatusCode;
use serde_json::json;

use super::harness::{
    current_key, host, host_selecting, parts, refresh_once, sign, t0, user, Host, Settings,
    RESOURCES, UPSTREAM,
};
use super::round_trip::revocable;
use crate::bearer::Refusal;
use crate::clock::ManualClock;
use crate::keys::{
    KeyRing, KeyState, MemorySigningKeyStore, SigningAlgorithm, SigningKey, SigningKeyStore as _,
};
use crate::Actor;

use SigningAlgorithm::{Ed25519, MlDsa65, MlDsa87, Rs256};

/// Each algorithm, with the `alg` names its key's tokens may have, the
/// first of them the one janiform writes.
const NAMES: [(SigningAlgorithm, &[&str]); 4] = [
    (Ed25519, &["EdDSA", "Ed25519"]),
    (MlDsa65, &["ML-DSA-65"]),
    (MlDsa87, &["ML-DSA-87"]),
    (Rs256, &["RS256"]),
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

/// The rotation period and publish lead of [`Settings::default`].
const PERIOD: Duration = Duration::from_secs(6 * 3600);
const LEAD: Duration = Duration::from_secs(3600);

/// Which rotation runs.
#[derive(Debug, Clone, Copy, PartialEq)]
enum By {
    Clock,
    Host,
}

/// A store and its clock, and an instance on them, started again whenever
/// the host selects another algorithm.
struct Deployment {
    store: Arc<MemorySigningKeyStore>,
    clock: Arc<ManualClock>,
    h: Host,
}

impl Deployment {
    async fn new(store: Arc<MemorySigningKeyStore>, algorithm: Option<SigningAlgorithm>) -> Self {
        let clock = Arc::new(ManualClock::new(t0()));
        let h = Self::instance(&store, &clock, algorithm).await;
        Self { store, clock, h }
    }

    async fn instance(
        store: &Arc<MemorySigningKeyStore>,
        clock: &Arc<ManualClock>,
        algorithm: Option<SigningAlgorithm>,
    ) -> Host {
        host_selecting(algorithm, store.clone(), clock.clone(), Settings::default()).await
    }

    async fn select(&mut self, algorithm: Option<SigningAlgorithm>) {
        self.h = Self::instance(&self.store, &self.clock, algorithm).await;
    }

    /// Issues a token, which lets the clock's rotation run, and returns the
    /// algorithm that signed it, once the token has been accepted.
    async fn sign(&self) -> SigningAlgorithm {
        refresh_once(&self.h.jf, &self.h.clock).await;
        let token = issued(&self.h).await;
        assert_eq!(self.h.refusal(1, &token).await, None);
        let alg = parts(&token).0["alg"].clone();
        let (signer, _) = NAMES
            .into_iter()
            .find(|(_, names)| alg == names[0])
            .expect("an algorithm janiform writes");
        assert_eq!(signer, current_key(&*self.store).await.algorithm());
        signer
    }

    /// Moves the clock to where a Next key is made, and has one made.
    async fn make_next(&self) {
        self.clock.advance(PERIOD - LEAD);
        self.sign().await;
        assert!(self.next().await.is_some(), "a Next key is due");
    }

    /// The Next key's id and algorithm.
    async fn next(&self) -> Option<(String, SigningAlgorithm)> {
        let ring = self.store.load().await.unwrap();
        let next = ring.keys().iter().find(|k| k.state() == KeyState::Next)?;
        Some((next.kid().to_string(), next.algorithm()))
    }

    /// One rotation, whole: by the clock, on to where the Current key's
    /// period ends, its Next key made on the way when there is none; by the
    /// host, one call.
    async fn rotate(&self, by: By) {
        let before = current_key(&*self.store).await.kid().to_string();
        match by {
            By::Clock => {
                if self.next().await.is_none() {
                    self.make_next().await;
                }
                self.clock.advance(LEAD);
                self.sign().await;
            }
            By::Host => self.rotate_by_host(false).await,
        }
        assert_ne!(current_key(&*self.store).await.kid(), before, "{by:?}");
    }

    async fn rotate_by_host(&self, compromised: bool) {
        let _ = self
            .h
            .jf
            .rotate_signing_key(&Actor::Host("key-rotation-job"), compromised)
            .await
            .unwrap();
    }
}

const PAIRS: [(SigningAlgorithm, SigningAlgorithm); 10] = [
    (Rs256, Ed25519),
    (Ed25519, Rs256),
    (Rs256, MlDsa65),
    (MlDsa65, Rs256),
    (Ed25519, MlDsa65),
    (MlDsa65, Ed25519),
    (Ed25519, MlDsa87),
    (MlDsa87, Ed25519),
    (MlDsa65, MlDsa87),
    (MlDsa87, MlDsa65),
];

/// A Next key made before the host selects another algorithm keeps its own:
/// the first rotation promotes it, and the second reaches the selected one.
/// The two run one after the other, by the clock and by the host.
#[tokio::test]
async fn a_change_of_algorithm_reaches_the_current_key_at_the_second_rotation() {
    for (from, to) in PAIRS {
        for by in [By::Clock, By::Host] {
            let what = format!("{from:?} to {to:?} by {by:?}");
            let mut d = Deployment::new(Arc::default(), Some(from)).await;
            assert_eq!(d.sign().await, from, "{what}: the first key");
            d.make_next().await;
            let (waiting, algorithm) = d.next().await.unwrap();
            assert_eq!(algorithm, from, "{what}: the waiting Next key");

            d.select(Some(to)).await;
            assert_eq!(d.sign().await, from, "{what}: the selection signs nothing");
            assert_eq!(d.next().await, Some((waiting.clone(), from)), "{what}");

            d.rotate(by).await;
            assert_eq!(current_key(&*d.store).await.kid(), waiting, "{what}");
            assert_eq!(d.sign().await, from, "{what}: after one rotation");

            d.rotate(by).await;
            assert_eq!(d.sign().await, to, "{what}: after two rotations");
        }
    }
}

/// With no Next key waiting, the first rotation after the selection reaches
/// the new algorithm.
#[tokio::test]
async fn a_change_of_algorithm_with_no_next_key_waiting_takes_one_rotation() {
    for (from, to) in PAIRS {
        for by in [By::Clock, By::Host] {
            let mut d = Deployment::new(Arc::default(), Some(from)).await;
            assert_eq!(d.sign().await, from);
            d.select(Some(to)).await;
            assert_eq!(d.sign().await, from);
            d.rotate(by).await;
            assert_eq!(d.sign().await, to, "{from:?} to {to:?} by {by:?}");
        }
    }
}

/// A compromise rotation drops the Next key with the Current one, so the
/// key it makes has the selected algorithm at once.
#[tokio::test]
async fn a_compromise_rotation_reaches_the_selected_algorithm_at_once() {
    for (from, to) in PAIRS {
        let mut d = Deployment::new(Arc::default(), Some(from)).await;
        d.sign().await;
        d.make_next().await;
        d.select(Some(to)).await;
        d.rotate_by_host(true).await;
        assert_eq!(d.next().await, None);
        assert_eq!(d.sign().await, to, "{from:?} to {to:?}");
    }
}

/// With nothing selected, a ring keeps its Current key's algorithm through
/// a rotation by the clock, by the host and after a compromise, twice each.
#[tokio::test]
async fn with_no_selection_a_ring_keeps_its_current_keys_algorithm() {
    for (algorithm, _) in NAMES {
        let d = Deployment::new(Arc::default(), Some(algorithm)).await;
        d.sign().await;
        for rotation in ["clock", "host", "compromise"] {
            let store = Arc::new(MemorySigningKeyStore::default());
            store.set(d.store.load().await.unwrap());
            let unset = Deployment::new(store, None).await;
            for round in 1..=2 {
                match rotation {
                    "clock" => unset.rotate(By::Clock).await,
                    "host" => unset.rotate(By::Host).await,
                    _ => {
                        let before = current_key(&*unset.store).await.kid().to_string();
                        unset.rotate_by_host(true).await;
                        assert_ne!(current_key(&*unset.store).await.kid(), before);
                    }
                }
                let what = format!("{algorithm:?}, {rotation}, round {round}");
                assert_eq!(unset.sign().await, algorithm, "{what}");
            }
        }
    }
}

/// With nothing selected, the first key of an empty store is ML-DSA-65
/// (D115); with Ed25519 selected it is one an older instance on the same
/// store can read.
#[tokio::test]
async fn with_no_selection_the_first_key_is_ml_dsa_65() {
    let d = Deployment::new(Arc::default(), None).await;
    assert_eq!(d.sign().await, MlDsa65);
    let d = Deployment::new(Arc::default(), Some(Ed25519)).await;
    assert_eq!(d.sign().await, Ed25519);
}

/// With nothing selected, a ring whose Next key has another algorithm
/// promotes it, and new keys then follow that one.
#[tokio::test]
async fn with_no_selection_new_keys_follow_a_promoted_next_key() {
    for by in [By::Clock, By::Host] {
        let d = Deployment::new(store(Ed25519, MlDsa65), None).await;
        assert_eq!(d.sign().await, Ed25519);
        if by == By::Clock {
            d.clock.advance(PERIOD - LEAD);
        }
        for round in 1..=2 {
            d.rotate(by).await;
            assert_eq!(d.sign().await, MlDsa65, "{by:?}, round {round}");
        }
    }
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
    for (algorithm, other) in [
        (Ed25519, MlDsa65),
        (MlDsa65, Ed25519),
        (MlDsa65, MlDsa87),
        (Rs256, Ed25519),
        (Ed25519, Rs256),
        (Rs256, MlDsa65),
        (Rs256, Rs256),
    ] {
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
