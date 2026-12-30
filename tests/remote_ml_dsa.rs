//! Another issuer's ML-DSA keys and tokens at a separate resource server
//! (ADR-0027 D118, D119): the keys are read at discovery and at an
//! unknown-`kid` refetch, the key decides the algorithm, and upstream
//! sign-in still refuses an ID token signed with one.
//!
//! Every token here is signed over the very header it carries, so a header
//! that names another algorithm comes with a signature its key made. Each
//! refusal is checked beside a token that is accepted: a bearer token's by
//! the reason janiform logs, and an ID token's by its status, since its log
//! says only that the answer does not parse. There, the ES256 sign-in that
//! succeeds is what shows the algorithm was the cause.
//!
//! Mutants (ADR-0003), in `scripts/mutants-authorize.sh`:
//! - a key verifies whatever ML-DSA algorithm the token names
//!   (`remote-alg-per-key`):
//!   `a_token_whose_alg_is_not_its_keys_is_refused_in_every_direction`;
//! - a `pub` of any length is a key (`remote-pub-any-length`), and an `AKP`
//!   key's `kty` is not read (`remote-any-kty`):
//!   `an_akp_key_that_is_not_well_formed_is_skipped`;
//! - a key's `use` ignored (`remote-use-ignored`):
//!   `an_ml_dsa_key_for_another_use_does_not_verify`;
//! - its `key_ops` ignored (`remote-key-ops-ignored`):
//!   `an_ml_dsa_key_whose_key_ops_leave_out_verify_does_not_verify`;
//! - a `key_ops` of null read as absent (`remote-key-ops-null`), or one that
//!   gives an operation twice read as if it did not (`remote-key-ops-twice`):
//!   `an_akp_key_that_is_not_well_formed_is_skipped`;
//! - a list of a key's values read as the key (`remote-key-from-list`):
//!   `an_akp_key_that_is_not_well_formed_is_skipped` and
//!   `a_list_beside_a_key_is_not_a_second_key_at_discovery_or_at_a_refetch`;
//! - the first of several keys that fit is taken (`remote-first-of-several`):
//!   `a_token_with_no_kid_verifies_when_one_key_fits_its_alg`;
//! - discovery (`remote-discovery-core-only`) or a refetch
//!   (`remote-refetch-core-only`) keeps only the keys openidconnect reads:
//!   `one_published_set_serves_both_kinds_of_token_at_discovery_and_at_a_refetch`.
//!
//! `ML-DSA-65` cannot be added to the ID token list by a mutant:
//! `ASYMMETRIC_ALGS` is of openidconnect's type, which has no such value.

mod common;

use std::sync::Arc;

use base64::Engine as _;
use common::bearer::{rs_for, Rs, USER};
use common::fake_idp::{By, FakeIdp, APP_SECRET, CLIENT_ID, KIDS, REDIRECT_URL};
use common::keys::{compact, EcKey, MlDsaKey};
use common::trace::{install_all, CollectAll, Event};
use common::{app_with, App, Browser};
use http::StatusCode;
use janiform::{ProviderConfig, DEFAULT_JWKS_REFETCH_INTERVAL};
use serde_json::{json, Value};

const REFUSED: &str = "bearer token refused";
const ALGS: [&str; 2] = ["ML-DSA-65", "ML-DSA-87"];

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn header(alg: &str, kid: Option<&str>) -> Value {
    let mut h = json!({ "alg": alg, "typ": "at+jwt" });
    if let Some(kid) = kid {
        h["kid"] = json!(kid);
    }
    h
}

/// A resource server, and what janiform logs.
struct Reader {
    rs: Rs,
    events: CollectAll,
    _guard: tracing::subscriber::DefaultGuard,
}

/// A reader of a provider that publishes `jwks` beside its first Ed25519
/// key, before discovery reads the key set.
async fn reader(jwks: Vec<Value>) -> Reader {
    let events = CollectAll::default();
    let guard = install_all(&events);
    let idp = FakeIdp::start().await;
    for jwk in jwks {
        idp.publish_jwk(jwk);
    }
    Reader {
        rs: rs_for(idp, |p| p).await,
        events,
        _guard: guard,
    }
}

impl Reader {
    /// A correct token but for its header, signed by `key`.
    fn token(&self, header: &Value, key: &MlDsaKey) -> String {
        compact(header, &self.rs.claims(), |m| key.sign(m))
    }

    /// A correct token of `key`'s.
    fn good(&self, key: &MlDsaKey) -> String {
        self.token(&header(key.alg(), Some(key.kid())), key)
    }

    #[track_caller]
    fn is_user(&self, got: Result<janiform::Principal, StatusCode>, what: &str) {
        assert_eq!(got, Ok(self.rs.expected(USER)), "{what}");
    }

    /// Sends `token`, which is refused; the reason logged for it.
    async fn refusal(&self, token: &str) -> String {
        let before = self.events.with_message(REFUSED).len();
        assert_eq!(
            self.rs.bearer(token).await,
            Err(StatusCode::UNAUTHORIZED),
            "a token that should be refused"
        );
        let refused = self.events.with_message(REFUSED);
        assert_eq!(refused.len(), before + 1, "one refusal logged");
        refused[before]["reason"].clone()
    }

    /// How many times the key set has been read, discovery's included.
    fn reads(&self) -> usize {
        self.rs.idp.jwks_requests()
    }
}

/// One published set with an Ed25519 key and an ML-DSA one, read once at
/// discovery, and its successor read once at a refetch: both keys' tokens
/// are accepted from each.
#[tokio::test]
async fn one_published_set_serves_both_kinds_of_token_at_discovery_and_at_a_refetch() {
    for alg in ALGS {
        let first = MlDsaKey::new(alg, "pq-1");
        let second = MlDsaKey::new(alg, "pq-2");
        let r = reader(vec![first.jwk()]).await;
        r.is_user(r.rs.bearer(&r.good(&first)).await, alg);
        r.is_user(r.rs.bearer(&r.rs.good()).await, "Ed25519");
        assert_eq!(r.reads(), 1, "discovery reads the set once");

        r.rs.idp.rotate();
        r.rs.idp.publish_jwk(second.jwk());
        r.is_user(r.rs.bearer(&r.good(&second)).await, alg);
        assert_eq!(r.reads(), 2, "and the refetch once");
        r.is_user(r.rs.bearer(&r.good(&first)).await, alg);
        for i in [0, 1] {
            let token =
                r.rs.idp
                    .mint(&header("EdDSA", Some(KIDS[i])), &r.rs.claims(), By::Key(i));
            r.is_user(r.rs.bearer(&token).await, KIDS[i]);
        }
        assert_eq!(r.reads(), 2);
    }
}

/// One login at `app`; the callback's status.
async fn login(idp: &FakeIdp, app: &App) -> StatusCode {
    let mut b = Browser::default();
    let authorize = b.start_login(app).await;
    let callback = idp.sign_in(&authorize).await;
    b.get(app, &callback).await.status()
}

/// The provider whose ML-DSA key the bearer validator accepts signs an ID
/// token with it. Upstream sign-in, which reads the same published set,
/// refuses it for its algorithm: the same claims under an ES256 key of that
/// set sign in. So it is before and after a refetch of the set.
#[tokio::test]
async fn an_id_token_signed_with_a_published_ml_dsa_key_is_refused_for_its_algorithm() {
    for alg in ALGS {
        let pq = Arc::new(MlDsaKey::new(alg, "pq"));
        let ec = Arc::new(EcKey::new("ec"));
        let r = reader(vec![pq.jwk(), ec.jwk()]).await;
        r.is_user(r.rs.bearer(&r.good(&pq)).await, "as an access token");
        let idp = &r.rs.idp;
        let app = app_with(
            ProviderConfig::new(&idp.issuer, CLIENT_ID, REDIRECT_URL).with_secret(APP_SECRET),
        )
        .await;

        for read in ["at discovery", "at a refetch"] {
            if read == "at a refetch" {
                idp.rotate();
                idp.sign_id_tokens_with_the_signer();
                let before = r.reads();
                assert_eq!(login(idp, &app).await, StatusCode::SEE_OTHER, "{read}");
                assert_eq!(r.reads(), before + 1, "the set is read again");
            }
            let key = ec.clone();
            idp.sign_id_tokens(json!({ "alg": "ES256", "kid": "ec" }), move |m| {
                key.es256(m)
            });
            assert_eq!(login(idp, &app).await, StatusCode::SEE_OTHER, "{read}");

            let before = r.reads();
            let key = pq.clone();
            idp.sign_id_tokens(json!({ "alg": alg, "kid": "pq" }), move |m| key.sign(m));
            assert_eq!(login(idp, &app).await, StatusCode::BAD_GATEWAY, "{read}");
            assert_eq!(r.reads(), before, "nothing is fetched for it");
            let last = |message: &str| -> Event {
                let events = r.events.with_message(message);
                events.last().expect(message).clone()
            };
            // openidconnect has no name for the algorithm, so it cannot read
            // the token that carries it.
            let error = last("token exchange failed")["error"].clone();
            assert!(
                error.starts_with("the provider's token answer does not parse: Data error"),
                "{read}: {error}"
            );
            let audited = r
                .events
                .0
                .lock()
                .unwrap()
                .iter()
                .rfind(|e| e["target"] == "janiform::audit")
                .cloned()
                .unwrap();
            assert_eq!(audited["reason"], "token_exchange", "{read}");
        }
    }
}

#[tokio::test]
async fn a_token_with_no_kid_verifies_when_one_key_fits_its_alg() {
    let ml65 = MlDsaKey::new("ML-DSA-65", "a");
    let ml87 = MlDsaKey::new("ML-DSA-87", "b");
    // Each alone, beside the Ed25519 key.
    for key in [&ml65, &ml87] {
        let r = reader(vec![key.jwk()]).await;
        let token = r.token(&header(key.alg(), None), key);
        r.is_user(r.rs.bearer(&token).await, key.alg());
        // The key must still have signed it.
        let other = MlDsaKey::new(key.alg(), key.kid());
        let foreign = r.token(&header(key.alg(), None), &other);
        assert_eq!(r.refusal(&foreign).await, "signature");
        assert_eq!(r.reads(), 1);
    }
    // One of each: the token's `alg` tells them apart.
    let r = reader(vec![ml65.jwk(), ml87.jwk()]).await;
    for key in [&ml65, &ml87] {
        let token = r.token(&header(key.alg(), None), key);
        r.is_user(r.rs.bearer(&token).await, key.alg());
    }
    // Two of one algorithm: neither is tried.
    for alg in ALGS {
        let keys = [MlDsaKey::new(alg, "a"), MlDsaKey::new(alg, "b")];
        let r = reader(keys.iter().map(MlDsaKey::jwk).collect()).await;
        for key in &keys {
            r.is_user(r.rs.bearer(&r.good(key)).await, alg);
            let token = r.token(&header(alg, None), key);
            assert_eq!(r.refusal(&token).await, "no_key", "{alg}");
        }
        assert_eq!(r.reads(), 1, "a token with no kid is never fetched for");
    }
}

/// The key decides the algorithm (D118). The token names its key, whose
/// signature over that very header is good, and another algorithm.
#[tokio::test]
async fn a_token_whose_alg_is_not_its_keys_is_refused_in_every_direction() {
    let ml65 = MlDsaKey::new("ML-DSA-65", "ml-65");
    let ml87 = MlDsaKey::new("ML-DSA-87", "ml-87");
    let r = reader(vec![ml65.jwk(), ml87.jwk()]).await;
    let c = r.rs.claims();
    let sign = |alg: &str, signer: &str| match signer {
        "EdDSA" => {
            let h = header(alg, Some(KIDS[0]));
            r.rs.idp.mint(&h, &c, By::Key(0))
        }
        "ML-DSA-65" => r.token(&header(alg, Some("ml-65")), &ml65),
        _ => r.token(&header(alg, Some("ml-87")), &ml87),
    };
    let all = ["EdDSA", "ML-DSA-65", "ML-DSA-87"];
    for signer in all {
        r.is_user(r.rs.bearer(&sign(signer, signer)).await, signer);
        for alg in all.into_iter().filter(|alg| *alg != signer) {
            let token = sign(alg, signer);
            assert_eq!(r.refusal(&token).await, "no_key", "{alg} from {signer}");
        }
        for alg in ["ES256", "RS256", "PS256"] {
            let token = sign(alg, signer);
            assert_eq!(r.refusal(&token).await, "no_key", "{alg} from {signer}");
        }
        for alg in ["ML-DSA-44", "ml-dsa-65", "ML-DSA", "HS256", "none", ""] {
            let token = sign(alg, signer);
            assert_eq!(r.refusal(&token).await, "algorithm", "{alg} from {signer}");
        }
    }
    assert_eq!(r.reads(), 1, "a held kid is never fetched for");
}

/// One `kid` held by a key of each algorithm names the one that fits, and
/// one held by two of the same algorithm names none.
#[tokio::test]
async fn a_shared_kid_names_the_key_that_fits() {
    let ml65 = MlDsaKey::new("ML-DSA-65", KIDS[0]);
    let ml87 = MlDsaKey::new("ML-DSA-87", KIDS[0]);
    let twin = MlDsaKey::new("ML-DSA-87", KIDS[0]);
    let r = reader(vec![ml65.jwk(), ml87.jwk()]).await;
    r.is_user(r.rs.bearer(&r.rs.good()).await, "Ed25519");
    r.is_user(r.rs.bearer(&r.good(&ml65)).await, "ML-DSA-65");
    r.is_user(r.rs.bearer(&r.good(&ml87)).await, "ML-DSA-87");
    let r = reader(vec![ml65.jwk(), ml87.jwk(), twin.jwk()]).await;
    r.is_user(r.rs.bearer(&r.good(&ml65)).await, "ML-DSA-65");
    for key in [&ml87, &twin] {
        assert_eq!(r.refusal(&r.good(key)).await, "no_key");
    }
    assert_eq!(r.reads(), 1);
}

/// `jwk` with `member` replaced by `value`, or removed.
fn edited(jwk: &Value, member: &str, value: Option<Value>) -> Value {
    let mut jwk = jwk.clone();
    let members = jwk.as_object_mut().unwrap();
    match value {
        Some(value) => members.insert(member.into(), value),
        None => members.remove(member),
    };
    jwk
}

/// The values of `key`'s members, with no names, in the order janiform
/// declares the ones it reads: without the last, `key_ops`, and with it.
fn positional(key: &MlDsaKey) -> [Value; 2] {
    let (alg, public, kid) = (key.alg(), b64(key.public()), key.kid());
    [
        json!(["AKP", alg, public, kid, "sig"]),
        json!(["AKP", alg, public, kid, "sig", ["verify"]]),
    ]
}

/// An `AKP` key that isn't one janiform can use is left out, as a key
/// openidconnect can't read is: the set's good keys verify, the bad one is
/// not a second key for a token with no `kid`, and its own `kid` is unknown.
#[tokio::test]
async fn an_akp_key_that_is_not_well_formed_is_skipped() {
    for alg in ALGS {
        let good = MlDsaKey::new(alg, "good");
        let bad = MlDsaKey::new(alg, "bad");
        let smaller = MlDsaKey::new("ML-DSA-44", "bad");
        let (jwk, public) = (bad.jwk(), bad.public());
        let standard = base64::engine::general_purpose::STANDARD.encode(public);
        let other = MlDsaKey::new(ALGS[usize::from(alg == ALGS[0])], "bad");
        let long = [public, &[0]].concat();
        let edits = [
            ("no kty", "kty", None),
            ("kty OKP", "kty", Some(json!("OKP"))),
            ("kty in lower case", "kty", Some(json!("akp"))),
            ("no alg", "alg", None),
            ("alg null", "alg", Some(json!(null))),
            ("alg a list", "alg", Some(json!([alg]))),
            ("alg ML-DSA-44", "alg", Some(json!("ML-DSA-44"))),
            ("alg EdDSA", "alg", Some(json!("EdDSA"))),
            ("alg in lower case", "alg", Some(json!(alg.to_lowercase()))),
            ("no pub", "pub", None),
            ("pub empty", "pub", Some(json!(""))),
            ("pub a number", "pub", Some(json!(7))),
            ("pub a byte short", "pub", Some(json!(b64(&public[1..])))),
            ("pub a byte long", "pub", Some(json!(b64(&long)))),
            (
                "pub of the other algorithm",
                "pub",
                Some(json!(b64(other.public()))),
            ),
            ("pub with a space", "pub", Some(json!(b64(public) + " "))),
            (
                "pub padded",
                "pub",
                Some(json!(b64(public) + &"=".repeat(3 - public.len() % 3))),
            ),
            ("pub in the standard alphabet", "pub", Some(json!(standard))),
            ("kid a number", "kid", Some(json!(7))),
            ("use a number", "use", Some(json!(7))),
            ("key_ops null", "key_ops", Some(json!(null))),
            ("key_ops a string", "key_ops", Some(json!("verify"))),
            ("key_ops a number", "key_ops", Some(json!(7))),
            (
                "key_ops an object",
                "key_ops",
                Some(json!({ "verify": true })),
            ),
            (
                "key_ops with a number",
                "key_ops",
                Some(json!(["verify", 7])),
            ),
            (
                "key_ops with null",
                "key_ops",
                Some(json!(["verify", null])),
            ),
            (
                "key_ops with verify twice",
                "key_ops",
                Some(json!(["verify", "verify"])),
            ),
            (
                "key_ops with sign twice",
                "key_ops",
                Some(json!(["verify", "sign", "sign"])),
            ),
            (
                "key_ops with sign twice and no verify",
                "key_ops",
                Some(json!(["sign", "sign"])),
            ),
        ];
        let edits = edits.map(|(what, member, value)| (what, edited(&jwk, member, value)));
        let [five, six] = positional(&bad);
        let whole = [
            ("an ML-DSA-44 key", smaller.jwk()),
            ("a string", json!("AKP")),
            ("null", json!(null)),
            ("a list of its members' values", five),
            ("a list of its members' values, key_ops too", six),
        ];
        for (what, bad_jwk) in edits.into_iter().chain(whole) {
            let what = format!("{alg}, {what}");
            let r = reader(vec![bad_jwk, good.jwk()]).await;
            r.is_user(r.rs.bearer(&r.good(&good)).await, &what);
            r.is_user(r.rs.bearer(&r.rs.good()).await, &what);
            let no_kid = r.token(&header(alg, None), &good);
            r.is_user(r.rs.bearer(&no_kid).await, &what);
            assert_eq!(r.reads(), 1, "{what}");
            assert_eq!(r.refusal(&r.good(&bad)).await, "no_key", "{what}");
            assert_eq!(r.reads(), 2, "{what}: an unknown kid is fetched for");
        }
        // The control: unedited, it verifies, and makes a token with no
        // `kid` ambiguous.
        let r = reader(vec![jwk, good.jwk()]).await;
        r.is_user(r.rs.bearer(&r.good(&bad)).await, alg);
        let no_kid = r.token(&header(alg, None), &good);
        assert_eq!(r.refusal(&no_kid).await, "no_key");
    }
}

/// A key is a JSON object (RFC 7517, section 4). A list that holds a key's
/// values in order is none, in the set read at discovery and in the one a
/// refetch reads, so it never makes a token with no `kid` ambiguous.
#[tokio::test]
async fn a_list_beside_a_key_is_not_a_second_key_at_discovery_or_at_a_refetch() {
    for alg in ALGS {
        let good = MlDsaKey::new(alg, "good");
        let [five, six] = positional(&MlDsaKey::new(alg, "list"));
        let r = reader(vec![five, good.jwk(), six]).await;
        let no_kid = r.token(&header(alg, None), &good);
        r.is_user(r.rs.bearer(&no_kid).await, alg);
        assert_eq!(r.reads(), 1, "{alg}");

        r.rs.idp.rotate();
        let rotated =
            r.rs.idp
                .mint(&header("EdDSA", Some(KIDS[1])), &r.rs.claims(), By::Key(1));
        r.is_user(r.rs.bearer(&rotated).await, "the refetched set");
        assert_eq!(r.reads(), 2, "{alg}");
        r.is_user(r.rs.bearer(&no_kid).await, alg);
        assert_eq!(r.reads(), 2, "{alg}");
    }
}

/// A key's `use`, where given, must allow signatures. One that doesn't is a
/// key of the set all the same: its `kid` is known, so nothing is fetched.
#[tokio::test]
async fn an_ml_dsa_key_for_another_use_does_not_verify() {
    let good = MlDsaKey::new("ML-DSA-65", "good");
    let other = MlDsaKey::new("ML-DSA-65", "other");
    for allowed in [json!("sig"), json!(null)] {
        let r = reader(vec![edited(&other.jwk(), "use", Some(allowed))]).await;
        r.is_user(r.rs.bearer(&r.good(&other)).await, "allowed");
    }
    for key_use in ["enc", "SIG", ""] {
        let jwk = edited(&other.jwk(), "use", Some(json!(key_use)));
        let r = reader(vec![jwk, good.jwk()]).await;
        r.is_user(r.rs.bearer(&r.good(&good)).await, key_use);
        let no_kid = r.token(&header("ML-DSA-65", None), &good);
        r.is_user(r.rs.bearer(&no_kid).await, key_use);
        assert_eq!(r.refusal(&r.good(&other)).await, "no_key", "{key_use:?}");
        assert_eq!(r.reads(), 1, "{key_use:?}");
    }
}

/// A key's `key_ops`, where given, must hold `verify` (RFC 7517, section
/// 4.3), and its `use` must allow signatures as well: neither stands in for
/// the other. A key that either rules out is still a key of the set.
#[tokio::test]
async fn an_ml_dsa_key_whose_key_ops_leave_out_verify_does_not_verify() {
    for alg in ALGS {
        let good = MlDsaKey::new(alg, "good");
        let other = MlDsaKey::new(alg, "other");
        let jwk = |key_use: Option<&str>, ops: Value| {
            let jwk = edited(&other.jwk(), "use", key_use.map(|u| json!(u)));
            edited(&jwk, "key_ops", Some(ops))
        };
        let (verify, sign) = (json!(["verify"]), json!(["sign"]));
        let both = json!(["sign", "verify"]);
        for allowed in [
            jwk(None, verify.clone()),
            jwk(None, both.clone()),
            jwk(Some("sig"), verify.clone()),
            jwk(Some("sig"), both),
        ] {
            let what = format!("{alg}, {} {}", allowed["use"], allowed["key_ops"]);
            let r = reader(vec![allowed]).await;
            r.is_user(r.rs.bearer(&r.good(&other)).await, &what);
            let no_kid = r.token(&header(alg, None), &other);
            r.is_user(r.rs.bearer(&no_kid).await, &what);
            assert_eq!(r.reads(), 1, "{what}");
        }
        for ruled_out in [
            jwk(None, sign.clone()),
            jwk(None, json!([])),
            jwk(Some("sig"), sign),
            jwk(Some("enc"), verify),
        ] {
            let what = format!("{alg}, {} {}", ruled_out["use"], ruled_out["key_ops"]);
            let r = reader(vec![ruled_out.clone(), good.jwk()]).await;
            r.is_user(r.rs.bearer(&r.good(&good)).await, &what);
            let no_kid = r.token(&header(alg, None), &good);
            r.is_user(r.rs.bearer(&no_kid).await, &what);
            assert_eq!(r.refusal(&r.good(&other)).await, "no_key", "{what}");
            assert_eq!(r.reads(), 1, "{what}");

            let alone = reader(vec![ruled_out]).await;
            let no_kid = alone.token(&header(alg, None), &other);
            assert_eq!(alone.refusal(&no_kid).await, "no_key", "{what}");
            assert_eq!(alone.reads(), 1, "{what}");
        }
    }
}

#[tokio::test]
async fn a_signature_of_another_length_or_with_a_changed_byte_is_refused() {
    for alg in ALGS {
        let key = MlDsaKey::new(alg, "pq");
        let r = reader(vec![key.jwk()]).await;
        let good = r.good(&key);
        r.is_user(r.rs.bearer(&good).await, alg);
        let (input, signature) = good.rsplit_once('.').unwrap();
        let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(signature)
            .unwrap();
        let len = signature.len();
        let other = MlDsaKey::new(ALGS[usize::from(alg == ALGS[0])], "pq");
        let changed = |at: usize| {
            let mut bytes = signature.clone();
            bytes[at] ^= 1;
            bytes
        };
        for (what, bytes) in [
            ("empty", Vec::new()),
            ("one byte", vec![0]),
            ("as long as Ed25519's", signature[..64].to_vec()),
            ("a byte short", signature[..len - 1].to_vec()),
            ("a byte long", [&signature[..], &[0]].concat()),
            ("twice", signature.repeat(2)),
            ("the other algorithm's", other.sign(input.as_bytes())),
            ("all zero", vec![0; len]),
            ("its first byte changed", changed(0)),
            ("a middle byte changed", changed(len / 2)),
            ("its last byte changed", changed(len - 1)),
            ("over other bytes", key.sign(b"other")),
        ] {
            let token = format!("{input}.{}", b64(&bytes));
            assert_eq!(r.refusal(&token).await, "signature", "{alg}, {what}");
        }
        r.is_user(r.rs.bearer(&good).await, alg);
    }
}

/// ADR-0008's rules hold for an ML-DSA token as for any other.
#[tokio::test]
async fn an_ml_dsa_token_is_fetched_for_only_as_any_other_is() {
    let held = MlDsaKey::new("ML-DSA-65", "held");
    let new = MlDsaKey::new("ML-DSA-65", "new");
    let r = reader(vec![held.jwk()]).await;
    r.rs.idp.publish_jwk(new.jwk());
    // Not without a `kid`, and not for claims that could not pass.
    let no_kid = r.token(&header("ML-DSA-65", None), &new);
    assert_eq!(r.refusal(&no_kid).await, "signature");
    let mut claims = r.rs.claims();
    claims["aud"] = json!("https://other.test/mcp");
    let elsewhere = compact(&header("ML-DSA-65", Some("new")), &claims, |m| new.sign(m));
    assert_eq!(r.refusal(&elsewhere).await, "no_key");
    assert_eq!(r.reads(), 1);
    // A fetch that fails keeps the set, and spends the interval.
    r.rs.idp.fail_jwks(true);
    assert_eq!(r.refusal(&r.good(&new)).await, "no_key");
    assert_eq!(r.reads(), 2);
    r.rs.idp.fail_jwks(false);
    r.is_user(r.rs.bearer(&r.good(&held)).await, "the set is kept");
    assert_eq!(r.refusal(&r.good(&new)).await, "no_key");
    assert_eq!(r.reads(), 2, "inside the interval");
    r.rs.clock.advance(DEFAULT_JWKS_REFETCH_INTERVAL);
    r.is_user(r.rs.bearer(&r.good(&new)).await, "the refetched set");
    assert_eq!(r.reads(), 3);
    // The fetched set replaces the one held.
    r.rs.idp.serve_only(vec![held.jwk()]);
    r.rs.clock.advance(DEFAULT_JWKS_REFETCH_INTERVAL);
    let unknown = MlDsaKey::new("ML-DSA-65", "unknown");
    assert_eq!(r.refusal(&r.good(&unknown)).await, "no_key");
    assert_eq!(r.reads(), 4);
    r.is_user(r.rs.bearer(&r.good(&held)).await, "still published");
    assert_eq!(r.refusal(&r.good(&new)).await, "no_key", "withdrawn");
}
