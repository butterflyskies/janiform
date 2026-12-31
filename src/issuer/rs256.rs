//! What an RSA signing key adds to the issuer (ADR-0027 D123 to D125): it
//! takes time to make, off the async worker, while requests wait, are
//! cancelled, or rotate the ring; and a token is refused under any other
//! signature made with the same key.
//!
//! Mutants (ADR-0003), in `scripts/mutants-authorize.sh`:
//! - a rotation dated before its key was made (`rs256-rotation-date`);
//! - a compromise rotation that takes a key begun before it
//!   (`rs256-compromise-old-key`), keeps one that an earlier call wrote
//!   meanwhile (`rs256-compromise-live-writer`), or leaves an empty ring to
//!   such a call (`rs256-compromise-empty-ring`);
//! - a Next key dated before it was made (`rs256-lead-from-making`);
//! - a caller that starts a generation of its own while one runs
//!   (`rs256-no-sharing`);
//! - a key that took longer than the signing budget signed with at once
//!   (`rs256-budget-doubled`);
//! - an RS256 key that accepts `PS256` too (`rs256-accepts-ps256`), or a
//!   PSS signature as an RS256 one (`rs256-verifies-pss`).

use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use aws_lc_rs::signature::{self as aws, RsaSignatureEncoding};
use base64::Engine as _;
use serde_json::json;

use super::harness::{
    client, current_key, host_selecting, parts, t0, user, Host, Settings, RESOURCES, UPSTREAM,
};
use super::ring_model::{server_selecting, TestStore};
use super::round_trip::revocable;
use super::{AuthorizationServer, SigningKeyError, SIGNING_BUDGET};
use crate::bearer::Refusal;
use crate::clock::{Clock, ManualClock};
use crate::key_maker::KeyMaker;
use crate::keys::{
    KeyRing, KeyState, MemorySigningKeyStore, PrivateKey, SigningAlgorithm, SigningKey,
    SigningKeyStore as _,
};
use crate::Actor;

use SigningAlgorithm::{Ed25519, MlDsa65, MlDsa87, Rs256};

/// The rotation period less the publish lead of
/// [`server_selecting`]: when a Next key is due.
const NEXT_DUE: Duration = Duration::from_secs(500);

/// An instance that selects RS256, whose generations each wait for a word
/// before they end: the first with fixed key 0, the next 1, and so on.
struct Slow {
    server: AuthorizationServer,
    store: Arc<TestStore>,
    clock: Arc<ManualClock>,
    dyn_clock: Arc<dyn Clock>,
    gate: Arc<Gate>,
}

/// The generations begun, and which of them may end.
#[derive(Default)]
struct Gate {
    counts: Mutex<(usize, HashSet<usize>)>,
    changed: Condvar,
}

impl Gate {
    fn begun(&self) -> usize {
        self.counts.lock().unwrap().0
    }

    /// Lets generation `i` end, begun yet or not.
    fn release(&self, i: usize) {
        self.counts.lock().unwrap().1.insert(i);
        self.changed.notify_all();
    }

    async fn until_begun(&self, n: usize) {
        while self.begun() < n {
            tokio::task::yield_now().await;
        }
    }

    fn generate(&self) -> Result<PrivateKey, String> {
        let mut counts = self.counts.lock().unwrap();
        let i = counts.0;
        counts.0 += 1;
        // The limit only ends a test that would otherwise hang.
        let limit = Duration::from_secs(20);
        let held = self
            .changed
            .wait_timeout_while(counts, limit, |(_, released)| !released.contains(&i));
        if held.unwrap().1.timed_out() {
            return Err("held too long".into());
        }
        Ok(PrivateKey::fixed(Rs256, [i as u8; 32]))
    }
}

/// The id of fixed key `i`.
fn kid(i: u8) -> String {
    let key = SigningKey::with_algorithm(Rs256, [i; 32], t0(), KeyState::Next);
    key.kid().to_string()
}

impl Slow {
    fn new() -> Self {
        let store = Arc::new(TestStore::default());
        let clock = Arc::new(ManualClock::new(t0()));
        let gate = Arc::new(Gate::default());
        let held = gate.clone();
        let mut server = server_selecting(Some(Rs256), store.clone());
        server.maker = KeyMaker::generating(move || held.generate());
        Self {
            server,
            store,
            dyn_clock: clock.clone(),
            clock,
            gate,
        }
    }

    /// An instance whose ring holds one Ed25519 key, Current since [`t0`].
    fn with_current() -> Self {
        let s = Self::new();
        let current = SigningKey::new([1; 32], t0(), KeyState::Current { since: t0() });
        let ring = KeyRing::checked(1, vec![current]).unwrap();
        s.store.inner.set(ring);
        s
    }

    /// Asks for the ring to sign with, and is dropped while its key is made.
    async fn cancelled_signing(&self) {
        tokio::select! {
            biased;
            _ = self.server.signing_ring(&self.dyn_clock) => panic!("the generation is held"),
            _ = std::future::ready(()) => {}
        }
        self.gate.until_begun(1).await;
    }

    async fn stored(&self) -> KeyRing {
        self.store.inner.load().await.unwrap()
    }
}

/// Two requests that find the ring empty wait for one generation, and one
/// writes its key: the other's compare-and-set conflicts and it signs with
/// the ring that won. On this one-threaded runtime the word that ends the
/// generation is only sent because neither holds the thread.
#[tokio::test]
async fn two_requests_on_one_empty_handle_share_one_generation() {
    let s = Slow::new();
    s.store.yield_in_load.store(true, Ordering::SeqCst);
    let (a, b, _) = tokio::join!(
        s.server.signing_ring(&s.dyn_clock),
        s.server.signing_ring(&s.dyn_clock),
        async { s.gate.release(0) },
    );
    let stored = s.stored().await;
    assert_eq!(stored.generation(), 1);
    assert_eq!(stored.current().unwrap().kid(), kid(0));
    assert_eq!(a.unwrap().0, stored);
    assert_eq!(b.unwrap().0, stored);
    assert_eq!(s.gate.begun(), 1);
    assert_eq!(s.store.conflicts.load(Ordering::SeqCst), 1);
}

/// A request that gives up while its key is made writes nothing, and the
/// next one signs with that key: a client whose own limit is shorter than a
/// generation still gets a ring made by asking again.
#[tokio::test]
async fn the_request_after_a_cancelled_one_signs_with_the_key_it_began() {
    let s = Slow::new();
    s.cancelled_signing().await;
    assert_eq!(s.stored().await, KeyRing::default());
    s.gate.release(0);
    let (ring, _) = s.server.signing_ring(&s.dyn_clock).await.unwrap();
    assert_eq!(ring.current().unwrap().kid(), kid(0));
    assert_eq!(s.gate.begun(), 1);
}

/// A key begun before a compromise rotation was in the process that may
/// have leaked, though no store ever held it: the rotation makes another. A
/// routine rotation takes it.
#[tokio::test]
async fn a_compromise_rotation_takes_no_key_begun_before_it() {
    for (compromised, taken) in [(false, 0), (true, 1)] {
        let s = Slow::with_current();
        s.clock.advance(NEXT_DUE);
        s.cancelled_signing().await;
        for i in 0..=taken {
            s.gate.release(i.into());
        }
        let ring = s.server.rotate(compromised, &s.dyn_clock).await.unwrap();
        let ring = ring.unwrap();
        assert_eq!(ring.current().unwrap().kid(), kid(taken), "{compromised}");
    }
}

/// A call that began its key before a compromise rotation, and still waits
/// for it when the rotation starts, may write it first or last. Either way
/// that key is in no ring once the rotation has answered: written first, it
/// is dropped for a key begun later still, and written last it conflicts.
/// The earlier call is a routine rotation, a signer that makes a Next key,
/// and the first signer of an empty ring, whose key the rotation's first
/// read cannot have shown it.
#[tokio::test]
async fn a_compromise_rotation_outlasts_a_live_call_that_began_a_key_before_it() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Earlier {
        Rotation,
        Next,
        First,
    }
    for earlier in [Earlier::Rotation, Earlier::Next, Earlier::First] {
        for earlier_writes_first in [true, false] {
            let what = format!("{earlier:?}, writes first: {earlier_writes_first}");
            let s = match earlier {
                Earlier::First => Slow::new(),
                _ => Slow::with_current(),
            };
            if earlier == Earlier::Next {
                s.clock.advance(NEXT_DUE);
            }
            let written = s.stored().await.generation();
            let order = if earlier_writes_first { [0, 1] } else { [1, 0] };
            let (_, ring, _) = tokio::join!(
                async {
                    match earlier {
                        Earlier::Rotation => {
                            let ring = s.server.rotate(false, &s.dyn_clock).await;
                            ring.unwrap().unwrap()
                        }
                        _ => s.server.signing_ring(&s.dyn_clock).await.unwrap().0,
                    }
                },
                async {
                    s.gate.until_begun(1).await;
                    s.server.rotate(true, &s.dyn_clock).await.unwrap().unwrap()
                },
                async {
                    s.gate.until_begun(2).await;
                    s.gate.release(order[0]);
                    while s.stored().await.generation() == written {
                        tokio::task::yield_now().await;
                    }
                    s.gate.release(order[1]);
                    s.gate.release(2);
                }
            );
            let kept = if earlier_writes_first { 2 } else { 1 };
            for ring in [&ring, &s.stored().await] {
                assert_eq!(ring.current().unwrap().kid(), kid(kept), "{what}");
                assert!(ring.keys().iter().all(|k| k.kid() != kid(0)), "{what}");
            }
        }
    }
}

/// Where the guarantee ends (D125): it is the called handle's alone. Another
/// handle whose cancelled caller left a key behind still has it after the
/// rotation, reads the new ring, and publishes that key as its Next one. No
/// write conflicts, so nothing in the ring could have shown it.
#[tokio::test]
async fn a_compromise_rotation_does_not_reach_another_handles_unwritten_key() {
    let b = Slow::with_current();
    b.clock.advance(NEXT_DUE);
    b.cancelled_signing().await;
    let a = server_selecting(Some(Ed25519), b.store.clone());
    let rotated = a.rotate(true, &b.dyn_clock).await.unwrap().unwrap();
    assert_eq!(rotated.keys().len(), 1);
    let new = rotated.current().unwrap().kid();

    b.clock.advance(NEXT_DUE);
    b.gate.release(0);
    let (ring, _) = b.server.signing_ring(&b.dyn_clock).await.unwrap();
    assert_eq!(ring.current().unwrap().kid(), new);
    let next = ring.keys().iter().find(|k| k.state() == KeyState::Next);
    assert_eq!(next.unwrap().kid(), kid(0), "begun before the rotation");
    assert_eq!(b.gate.begun(), 1);
    assert_eq!(b.store.conflicts.load(Ordering::SeqCst), 0);
}

/// An empty ring on a handle that never began a key has nothing to rotate
/// away from, compromised or not, and is left as it is.
#[tokio::test]
async fn a_rotation_of_an_empty_ring_with_no_key_begun_writes_nothing() {
    for compromised in [false, true] {
        let s = Slow::new();
        let got = s.server.rotate(compromised, &s.dyn_clock).await.unwrap();
        assert!(got.is_none(), "{compromised}");
        assert_eq!(s.stored().await, KeyRing::default());
        assert_eq!(s.gate.begun(), 0);
    }
}

/// A Next key is published for the whole lead before it signs, counted from
/// when it was made: the time its making took is no part of the lead.
#[tokio::test]
async fn a_next_key_is_published_for_the_lead_after_it_is_made() {
    let lead = Duration::from_secs(100);
    let store = Arc::new(TestStore::default());
    let clock = Arc::new(ManualClock::new(t0()));
    let current = SigningKey::new([1; 32], t0(), KeyState::Current { since: t0() });
    let old = current.kid().to_string();
    store.inner.set(KeyRing::checked(1, vec![current]).unwrap());
    let s = taking(lead, store, &clock);
    let dyn_clock: Arc<dyn Clock> = clock.clone();
    clock.advance(NEXT_DUE);

    let (ring, _) = s.signing_ring(&dyn_clock).await.unwrap();
    assert_eq!(ring.current().unwrap().kid(), old, "once it is made");
    let next = ring.keys().iter().find(|k| k.kid() == kid(0)).unwrap();
    assert_eq!(next.state(), KeyState::Next);
    assert_eq!(next.created_at(), t0() + NEXT_DUE + lead);

    let nano = Duration::from_nanos(1);
    clock.advance(lead - nano);
    let (ring, _) = s.signing_ring(&dyn_clock).await.unwrap();
    assert_eq!(ring.current().unwrap().kid(), old, "just before its lead");
    clock.advance(nano);
    let (ring, _) = s.signing_ring(&dyn_clock).await.unwrap();
    assert_eq!(ring.current().unwrap().kid(), kid(0), "at its lead");
}

/// An instance whose RSA generations each move the clock on by `by`.
fn taking(by: Duration, store: Arc<TestStore>, clock: &Arc<ManualClock>) -> AuthorizationServer {
    let (clock, made) = (clock.clone(), AtomicUsize::new(0));
    let mut server = server_selecting(Some(Rs256), store);
    server.maker = KeyMaker::generating(move || {
        clock.advance(by);
        let i = made.fetch_add(1, Ordering::SeqCst);
        Ok(PrivateKey::fixed(Rs256, [i as u8; 32]))
    });
    server
}

/// The time a key takes counts towards the signing budget: at exactly the
/// budget the signer signs from the ring it read, and past it the signer
/// reads again, and finds the key it wrote.
#[tokio::test]
async fn a_key_that_takes_longer_than_the_budget_is_written_and_read_again() {
    let over = SIGNING_BUDGET + Duration::from_nanos(1);
    for (by, loads, read_at) in [(SIGNING_BUDGET, 1, t0()), (over, 2, t0() + over)] {
        let store = Arc::new(TestStore::default());
        let clock = Arc::new(ManualClock::new(t0()));
        let s = taking(by, store.clone(), &clock);
        let dyn_clock: Arc<dyn Clock> = clock;
        let (ring, now) = s.signing_ring(&dyn_clock).await.unwrap();
        assert_eq!(ring.current().unwrap().kid(), kid(0), "{by:?}");
        assert_eq!(ring.generation(), 1, "one key was made");
        assert_eq!(store.loads.load(Ordering::SeqCst), loads, "{by:?}");
        assert_eq!(now, read_at, "{by:?}");
    }
}

/// The old key signs until the ring is written, so its retirement counts
/// from after the new key is made: a token another instance signed with it
/// meanwhile expires inside the window it stays published for.
#[tokio::test]
async fn a_rotation_is_dated_when_its_key_has_been_made() {
    let by = Duration::from_secs(7);
    for compromised in [false, true] {
        let store = Arc::new(TestStore::default());
        let clock = Arc::new(ManualClock::new(t0()));
        let current = SigningKey::new([1; 32], t0(), KeyState::Current { since: t0() });
        store.inner.set(KeyRing::checked(1, vec![current]).unwrap());
        let s = taking(by, store, &clock);
        let dyn_clock: Arc<dyn Clock> = clock;
        let ring = s.rotate(compromised, &dyn_clock).await.unwrap().unwrap();
        let since = t0() + by;
        assert_eq!(
            ring.current().unwrap().state(),
            KeyState::Current { since },
            "{compromised}"
        );
        let retired: Vec<_> = ring
            .keys()
            .iter()
            .filter(|k| k.algorithm() == Ed25519)
            .map(SigningKey::state)
            .collect();
        let expected = (!compromised).then_some(KeyState::Retired { at: since });
        assert_eq!(retired, Vec::from_iter(expected));
    }
}

/// A generation that fails fails the request or the rotation that needed
/// it, and nothing is written.
#[tokio::test]
async fn a_failed_generation_signs_and_writes_nothing() {
    let store = Arc::new(TestStore::default());
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(t0()));
    let mut s = server_selecting(Some(Rs256), store.clone());
    s.maker = KeyMaker::generating(|| Err("no randomness".into()));
    let got = s.signing_ring(&clock).await;
    assert!(matches!(got, Err(SigningKeyError::Random(_))), "{got:?}");
    assert_eq!(store.inner.load().await.unwrap(), KeyRing::default());
    let current = SigningKey::new([1; 32], t0(), KeyState::Current { since: t0() });
    let ring = KeyRing::checked(1, vec![current]).unwrap();
    store.inner.set(ring.clone());
    for compromised in [false, true] {
        let got = s.rotate(compromised, &clock).await;
        assert!(matches!(got, Err(SigningKeyError::Random(_))), "{got:?}");
        assert_eq!(store.inner.load().await.unwrap(), ring);
    }
}

async fn instance(
    algorithm: SigningAlgorithm,
    store: Arc<MemorySigningKeyStore>,
) -> (Host, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new(t0()));
    let h = host_selecting(Some(algorithm), store, clock.clone(), Settings::default()).await;
    (h, clock)
}

/// Two host rotations one after the other, with no time between them: three
/// RSA keys are published, and the tokens of all three are accepted and
/// recognized by `/revoke` until the first two keys' tokens expire.
#[tokio::test]
async fn tokens_of_every_key_outlive_two_rotations_in_a_row() {
    let store = Arc::new(MemorySigningKeyStore::default());
    let (h, clock) = instance(Rs256, store.clone()).await;
    let mut tokens = Vec::new();
    for round in 0..3 {
        if round > 0 {
            let job = Actor::Host("key-rotation-job");
            let _ = h.jf.rotate_signing_key(&job, false).await.unwrap();
        }
        let request = user("user-7f3a", "desktop-mcp", RESOURCES[1], &[]);
        let token = h.issue(&request).await;
        assert_eq!(parts(&token).0["alg"], "RS256");
        tokens.push(token);
        for token in &tokens {
            let sent = h.send(1, token).await;
            assert_eq!(sent, Ok(("user-7f3a".into(), UPSTREAM.into())));
            assert!(revocable(&h, token).await);
        }
    }
    let kids: std::collections::HashSet<_> = tokens
        .iter()
        .map(|t| parts(t).0["kid"].to_string())
        .collect();
    assert_eq!(kids.len(), 3);
    let published = h.published_keys().await;
    for key in published["keys"].as_array().unwrap() {
        assert_eq!(key["kty"], "RSA");
        assert!(kids.contains(&key["kid"].to_string()));
    }
    assert_eq!(published["keys"].as_array().unwrap().len(), 3);
    clock.advance(Duration::from_secs(Settings::default().ttl));
    for token in &tokens {
        assert_eq!(h.refusal(1, token).await, Some(Refusal::Expired));
    }
}

/// Every token here has the claims and the `kid` of a good one. Under the
/// key's own `alg` anything but its own PKCS#1 v1.5 signature with SHA-256
/// is refused by the signature. Under another `alg` it is refused for that,
/// though the signature is one that algorithm would accept: PS256 with the
/// same key, HS256 keyed with the public key in each form a careless
/// verifier might hand to HMAC, and `none` with no signature.
#[tokio::test]
async fn only_an_rs256_signature_by_the_named_key_is_accepted() {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let store = Arc::new(MemorySigningKeyStore::default());
    let (h, _) = instance(Rs256, store.clone()).await;
    let request = user("user-7f3a", "desktop-mcp", RESOURCES[1], &[]);
    let good = h.issue(&request).await;
    let (header, claims) = parts(&good);
    let key = current_key(&*store).await;
    let PrivateKey::Rs256(private) = key.private() else {
        panic!("an RS256 key");
    };
    let pair = aws_lc_rs::rsa::KeyPair::from_pkcs8(private.pkcs8()).unwrap();
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let rsa = |encoding: RsaSignatureEncoding| {
        let (pair, rng) = (&pair, &rng);
        move |input: &[u8]| {
            let mut signature = vec![0; pair.public_modulus_len()];
            pair.sign(&encoding, rng, input, &mut signature).unwrap();
            signature
        }
    };
    let token = |alg: &str, sign: &dyn Fn(&[u8]) -> Vec<u8>| {
        let mut header = header.clone();
        header["alg"] = json!(alg);
        let parts = [&header, &claims].map(|part| b64.encode(part.to_string()));
        let input = parts.join(".");
        let signature = b64.encode(sign(input.as_bytes()));
        format!("{input}.{signature}")
    };

    let ours = rsa(aws::RSA_PKCS1_SHA256);
    let mut refused = Vec::new();
    for (alg, encoding) in [
        ("PS256", aws::RSA_PSS_SHA256),
        ("RS384", aws::RSA_PKCS1_SHA384),
        ("RS512", aws::RSA_PKCS1_SHA512),
    ] {
        let sign = rsa(encoding);
        refused.push((alg.into(), token(alg, &sign), Refusal::Algorithm));
        let what = format!("{alg}'s signature as RS256");
        refused.push((what, token("RS256", &sign), Refusal::Signature));
        let what = format!("RS256's signature as {alg}");
        refused.push((what, token(alg, &ours), Refusal::Algorithm));
    }
    let jwk = key.public_jwk();
    let n = b64.decode(jwk["n"].as_str().unwrap()).unwrap();
    use aws_lc_rs::encoding::{AsDer as _, PublicKeyX509Der};
    use aws_lc_rs::signature::KeyPair as _;
    let spki: PublicKeyX509Der<'_> = pair.public_key().as_der().unwrap();
    let pem = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        base64::engine::general_purpose::STANDARD
            .encode(spki.as_ref())
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
    );
    for (form, secret) in [
        ("the modulus", n),
        ("the PKCS#1 key", pair.public_key().as_ref().to_vec()),
        ("the SPKI", spki.as_ref().to_vec()),
        ("the PEM", pem.into_bytes()),
        ("the JWK", jwk.to_string().into_bytes()),
    ] {
        let secret = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &secret);
        let hmac = |input: &[u8]| ring::hmac::sign(&secret, input).as_ref().to_vec();
        let what = format!("HS256 keyed with {form}");
        refused.push((what, token("HS256", &hmac), Refusal::Algorithm));
        let what = format!("an HMAC keyed with {form} as RS256");
        refused.push((what, token("RS256", &hmac), Refusal::Signature));
    }
    let empty = |_: &[u8]| Vec::new();
    for alg in ["none", "None", "", "rs256"] {
        for (what, sign) in [
            ("no signature", &empty as &dyn Fn(&[u8]) -> _),
            ("ours", &ours),
        ] {
            let what = format!("alg {alg:?} with {what}");
            refused.push((what, token(alg, sign), Refusal::Algorithm));
        }
    }
    let changed = |change: &dyn Fn(&mut Vec<u8>)| {
        token("RS256", &|input: &[u8]| {
            let mut signature = ours(input);
            change(&mut signature);
            signature
        })
    };
    for (what, bad) in [
        ("empty", changed(&Vec::clear)),
        ("one byte", changed(&|s| s.truncate(1))),
        ("a byte short", changed(&|s| s.truncate(383))),
        (
            "a byte short at the front",
            changed(&|s| {
                s.remove(0);
            }),
        ),
        ("a byte long", changed(&|s| s.push(0))),
        ("a zero before it", changed(&|s| s.insert(0, 0))),
        ("twice", changed(&|s| s.extend_from_within(..))),
        ("all zero", changed(&|s| s.fill(0))),
        ("all ones", changed(&|s| s.fill(0xff))),
        ("a bit in the first byte", changed(&|s| s[0] ^= 1)),
        ("a bit in the middle", changed(&|s| s[192] ^= 0x10)),
        ("a bit in the last byte", changed(&|s| s[383] ^= 1)),
    ] {
        refused.push((what.into(), bad, Refusal::Signature));
    }
    let other = SigningKey::with_algorithm(Rs256, [0; 32], t0(), KeyState::Next);
    let foreign = token("RS256", &|input| other.sign(input));
    refused.push(("another RSA key".into(), foreign, Refusal::Signature));

    let control = token("RS256", &ours);
    assert_eq!(h.refusal(1, &control).await, None, "control");
    assert!(revocable(&h, &control).await, "control");
    for (what, token, refusal) in refused {
        assert_eq!(h.refusal(1, &token).await, Some(refusal), "{what}");
        assert!(!revocable(&h, &token).await, "/revoke: {what}");
    }
}

/// The sizes the settings table gives, for one client's token with a scope
/// of 10 bytes: how much longer the whole `Authorization` line is than an
/// Ed25519 token's, which is 484 bytes in the host guide's measurement and
/// 493 in ADR-0027's. `--nocapture` prints this token's own.
#[tokio::test]
async fn the_authorization_line_grows_by_what_the_settings_table_says() {
    let mut lines = Vec::new();
    for algorithm in [Ed25519, Rs256, MlDsa65, MlDsa87] {
        let (h, _) = instance(algorithm, Arc::default()).await;
        let request = client("nightly-indexer", RESOURCES[0], &["notes:read"]);
        let token = h.issue(&request).await;
        let line = "Authorization: Bearer ".len() + token.len() + 2;
        println!("{algorithm:?}: {line} bytes");
        lines.push(line);
    }
    let more: Vec<_> = lines.iter().map(|line| line - lines[0]).collect();
    assert_eq!(more, [0, 426, 4_331, 6_089]);
}
