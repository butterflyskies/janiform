//! Model-based test of signing key refresh at the callback (ADR-0008),
//! against the controlled provider.
//!
//! Random sequences of logins (with a good token, a bad issuer or nonce, or
//! a key id under an algorithm its key cannot verify), changes to which key
//! signs and which keys are published, key set requests that fail or
//! succeed, and clock moves forward and back. After every step the
//! callback's status and the provider's key set request count are compared
//! with a plain model: the keys published, the keys the app holds, and the
//! time of the last fetch attempt. Callbacks here run one at a time; the
//! lock and the stamp before the fetch are pinned by the deterministic
//! cases in `tests/oidc_jwks_refresh.rs`.
//!
//! Invariants, each with the mutant (in `src/jwks.rs`) seen to fail this
//! test:
//! - a token verifies exactly while the held set has its signing key; a
//!   fetch replaces the held set with the published one. Mutant: merge the
//!   fetched keys into the held set.
//! - a fetch happens only for a header key id the held set lacks, not for a
//!   known id whose key cannot verify the token. Mutant: decide on the
//!   `NoMatchingKey` error instead of the header key id.
//! - a fetch happens only for a token whose unverified claims could pass.
//!   Mutant: skip the precheck.
//! - at most one attempt per interval on the host clock, ending exactly at
//!   the interval. Mutants: ignore the stamp; `>` for `>=`.
//! - a failed attempt stamps the interval and leaves the held set as it
//!   was. Mutants: clear the stamp when the fetch fails; store an empty set
//!   when it fails.
//! - a clock that steps back past the stamp counts as elapsed. Mutant:
//!   count it as not elapsed.
//!
//! Not visible here: removing only the known-kid check before the lock is
//! covered by the re-check under it, and changes neither status nor fetch
//! count.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::fake_idp::{FakeIdp, Mode, APP_SECRET, CLIENT_ID, KEYS, REDIRECT_URL};
use common::{app_with, App, Browser};
use http::StatusCode;
use janiform::{Clock, ProviderConfig, DEFAULT_JWKS_REFETCH_INTERVAL};
use proptest::prelude::*;

/// The model's interval, in seconds: the default.
const INTERVAL: i64 = 60;

/// How far ahead of its start the clock may run, in seconds. The provider
/// stamps tokens with the real time and lets them live five minutes, so the
/// model keeps every token unexpired by staying inside that.
const AHEAD: i64 = 240;

/// The key the `WrongKeyType` token names (the provider's first key).
const NAMED_BY_WRONG_KEY_TYPE: usize = 0;

#[derive(Debug, Clone)]
enum Step {
    /// One login whose token the provider makes in this mode.
    Login(Mode),
    /// The provider signs with this key from now on.
    SignWith(usize),
    /// The provider publishes the keys whose bits are set.
    Publish(u8),
    /// Key set requests answer 500 while set.
    FailFetches(bool),
    /// Moves the clock forward by this many seconds.
    Advance(i64),
    /// Moves the clock back by this many seconds.
    Rewind(i64),
}

fn step() -> impl Strategy<Value = Step> {
    let mode = prop_oneof![
        6 => Just(Mode::Good),
        1 => Just(Mode::WrongIssuer),
        1 => Just(Mode::WrongNonce),
        1 => Just(Mode::WrongKeyType),
    ];
    prop_oneof![
        6 => mode.prop_map(Step::Login),
        2 => (0..KEYS).prop_map(Step::SignWith),
        2 => (0..(1u8 << KEYS)).prop_map(Step::Publish),
        1 => any::<bool>().prop_map(Step::FailFetches),
        // Around the interval: just short of it, exactly it, and past it.
        2 => prop_oneof![Just(1), Just(30), Just(59), Just(60), Just(61)].prop_map(Step::Advance),
        1 => prop_oneof![Just(1), Just(30)].prop_map(Step::Rewind),
    ]
}

/// What the model knows. Key sets are bit masks over the provider's keys.
struct Model {
    published: u8,
    signer: usize,
    held: u8,
    failing: bool,
    /// Seconds since the app started; may go negative.
    now: i64,
    last_attempt: Option<i64>,
    fetches: usize,
}

impl Model {
    fn new() -> Self {
        // Discovery fetched the provider's first key and stamped nothing.
        Model {
            published: 1,
            signer: 0,
            held: 1,
            failing: false,
            now: 0,
            last_attempt: None,
            fetches: 0,
        }
    }

    fn holds(&self, key: usize) -> bool {
        self.held & (1 << key) != 0
    }

    /// One login: the status the callback must answer, after updating the
    /// model's fetch state.
    fn login(&mut self, mode: Mode) -> StatusCode {
        // The key id in the token's header, and whether a held key with
        // that id can verify it.
        let (named, verifiable) = match mode {
            Mode::WrongKeyType => (NAMED_BY_WRONG_KEY_TYPE, false),
            _ => (self.signer, true),
        };
        let claims_pass = matches!(mode, Mode::Good | Mode::WrongKeyType);
        if !self.holds(named) && claims_pass && self.may_attempt() {
            self.last_attempt = Some(self.now);
            self.fetches += 1;
            if !self.failing {
                self.held = self.published;
            }
        }
        if mode == Mode::Good && verifiable && self.holds(named) {
            StatusCode::SEE_OTHER
        } else {
            StatusCode::BAD_REQUEST
        }
    }

    fn may_attempt(&self) -> bool {
        match self.last_attempt {
            None => true,
            Some(at) => self.now < at || self.now - at >= INTERVAL,
        }
    }
}

fn mask(keys: u8) -> Vec<usize> {
    (0..KEYS).filter(|k| keys & (1 << k) != 0).collect()
}

async fn login(idp: &FakeIdp, app: &App) -> StatusCode {
    let mut b = Browser::default();
    let authorize = b.start_login(app).await;
    let callback = idp.sign_in(&authorize).await;
    b.get(app, &callback).await.status()
}

async fn run(steps: Vec<Step>) -> Result<(), TestCaseError> {
    let idp = FakeIdp::start().await;
    let app =
        app_with(ProviderConfig::new(&idp.issuer, CLIENT_ID, REDIRECT_URL).with_secret(APP_SECRET))
            .await;
    let app = Arc::new(app);
    let base = idp.jwks_requests();
    let start = app.clock.now();
    let mut model = Model::new();
    prop_assert_eq!(DEFAULT_JWKS_REFETCH_INTERVAL.as_secs() as i64, INTERVAL);

    for step in steps {
        match step.clone() {
            Step::Login(mode) => {
                idp.set_mode(mode);
                let got = login(&idp, &app).await;
                let want = model.login(mode);
                prop_assert_eq!(got, want, "status after {:?}", step);
            }
            Step::SignWith(key) => {
                idp.sign_with(key);
                model.signer = key;
            }
            Step::Publish(keys) => {
                idp.publish(&mask(keys));
                model.published = keys;
            }
            Step::FailFetches(fail) => {
                idp.fail_jwks(fail);
                model.failing = fail;
            }
            Step::Advance(secs) => {
                if model.now + secs > AHEAD {
                    continue;
                }
                model.now += secs;
            }
            Step::Rewind(secs) => model.now -= secs,
        }
        let offset = Duration::from_secs(model.now.unsigned_abs());
        app.clock.set(if model.now >= 0 {
            start + offset
        } else {
            start - offset
        });
        prop_assert_eq!(
            idp.jwks_requests() - base,
            model.fetches,
            "key set requests after {:?}",
            step
        );
    }
    Ok(())
}

proptest! {
    // Each case starts the controlled provider and an app in-process, and a
    // login takes a few milliseconds, so this stays well under a second
    // per case.
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn key_refresh_matches_the_model(steps in proptest::collection::vec(step(), 1..24)) {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(run(steps))?;
    }
}
