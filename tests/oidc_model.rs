//! Model-based test of the whole lifecycle against a real provider (Dex).
//!
//! Random sequences of logins, protected requests, logouts, clock moves,
//! callback replays and cross-browser callbacks across three browsers and two users, each step checked
//! against a plain model. Invariants:
//! - a login always succeeds and the caller is then that user;
//! - the caller is the user it signed in as: the subject the handler sees is
//!   the one Dex assigns that user, computed by the test, not learned from
//!   the code under test;
//! - a browser is signed in exactly while it holds a session that is neither
//!   logged out nor past `expires_at`;
//! - a replayed callback (the same URL and login cookie) is rejected and
//!   signs nobody in;
//! - a callback from another browser's login is rejected (login CSRF);
//! - logout ends the session for good, even for a copy of the cookie.

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::dex::{subject, Dex, USERS};
use common::{app, Browser, SESSION_TTL};
use http::StatusCode;
use janiform::{LOGIN_COOKIE, SESSION_COOKIE};
use proptest::prelude::*;

const BROWSERS: usize = 3;

/// Set once a failing case has shown Dex's output, whether the case returned
/// an error or panicked (Dex's `Drop` claims it too): proptest shrinks a
/// failure through many more failing cases, and one report is enough.
static DEX_OUTPUT_SHOWN: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone)]
enum Step {
    Login {
        browser: usize,
        user: usize,
    },
    Whoami(usize),
    Logout(usize),
    /// Moves the clock forward by this many minutes.
    Advance(u64),
    /// Replays the browser's last callback with its login cookie.
    Replay(usize),
    /// Login CSRF: `attacker` signs in as `user` and the victim browser is
    /// sent the attacker's callback URL.
    Csrf {
        attacker: usize,
        victim: usize,
        user: usize,
    },
}

fn step() -> impl Strategy<Value = Step> {
    let b = 0..BROWSERS;
    prop_oneof![
        2 => (b.clone(), 0..USERS.len()).prop_map(|(browser, user)| Step::Login { browser, user }),
        3 => b.clone().prop_map(Step::Whoami),
        1 => b.clone().prop_map(Step::Logout),
        // Up to 90 minutes, either side of the one-hour session lifetime.
        1 => (0..=90u64).prop_map(Step::Advance),
        1 => b.clone().prop_map(Step::Replay),
        1 => (b.clone(), b, 0..USERS.len())
            .prop_map(|(attacker, victim, user)| Step::Csrf { attacker, victim, user }),
    ]
}

/// What the model knows about one browser.
#[derive(Default, Clone)]
struct Model {
    /// The user it signed in as and the minute its session expires, while it
    /// holds a session cookie.
    session: Option<(usize, u64)>,
    /// The last callback and the login cookie it was sent with.
    last_callback: Option<(String, String)>,
}

async fn run(dex: &Dex, steps: Vec<Step>) -> Result<(), TestCaseError> {
    let app = app(dex).await;
    let mut browsers = vec![Browser::default(); BROWSERS];
    let mut model = vec![Model::default(); BROWSERS];
    let mut now = 0u64; // minutes since the app started
    let ttl = SESSION_TTL.as_secs() / 60;

    for step in steps {
        match step {
            Step::Login { browser, user } => {
                let b = &mut browsers[browser];
                let authorize = b.start_login(&app).await;
                let callback = dex.sign_in(&authorize, USERS[user]).await;
                let login_cookie = b.cookies[LOGIN_COOKIE].clone();
                let status = b.get(&app, &callback).await.status();
                prop_assert_eq!(status, StatusCode::SEE_OTHER, "login {:?}", step);
                model[browser].session = Some((user, now + ttl));
                model[browser].last_callback = Some((callback, login_cookie));
            }
            Step::Whoami(browser) => {
                let got = browsers[browser].whoami(&app).await;
                match model[browser].session {
                    Some((user, expires)) if now < expires => {
                        prop_assert_eq!(got, Ok(subject(USERS[user])), "browser {}", browser);
                    }
                    _ => prop_assert_eq!(got, Err(StatusCode::UNAUTHORIZED), "browser {}", browser),
                }
            }
            Step::Logout(browser) => {
                let held = browsers[browser].cookies.get(SESSION_COOKIE).cloned();
                let status = browsers[browser].logout(&app).await;
                prop_assert_eq!(status, StatusCode::SEE_OTHER);
                prop_assert!(!browsers[browser].cookies.contains_key(SESSION_COOKIE));
                model[browser].session = None;
                // A copy of the cookie taken before logout is worthless now.
                if let Some(cookie) = held {
                    let mut thief = Browser::default();
                    thief.cookies.insert(SESSION_COOKIE.to_string(), cookie);
                    prop_assert_eq!(thief.whoami(&app).await, Err(StatusCode::UNAUTHORIZED));
                }
            }
            Step::Advance(minutes) => {
                now += minutes;
                app.clock.advance(Duration::from_secs(minutes * 60));
            }
            Step::Replay(browser) => {
                let Some((callback, login_cookie)) = model[browser].last_callback.clone() else {
                    continue;
                };
                // Someone holding the captured callback and login cookie.
                let mut replayer = Browser::default();
                replayer
                    .cookies
                    .insert(LOGIN_COOKIE.to_string(), login_cookie);
                let status = replayer.get(&app, &callback).await.status();
                prop_assert_eq!(status, StatusCode::BAD_REQUEST, "replay was accepted");
                prop_assert_eq!(
                    replayer.whoami(&app).await.ok(),
                    None,
                    "a replay signed someone in"
                );
            }
            Step::Csrf {
                attacker,
                victim,
                user,
            } => {
                if attacker == victim {
                    continue;
                }
                let authorize = browsers[attacker].start_login(&app).await;
                let callback = dex.sign_in(&authorize, USERS[user]).await;
                let status = browsers[victim].get(&app, &callback).await.status();
                prop_assert_eq!(
                    status,
                    StatusCode::BAD_REQUEST,
                    "victim accepted a foreign callback"
                );
                // The victim's own session, if any, is untouched (checked by
                // later Whoami steps against the unchanged model).
            }
        }
    }
    Ok(())
}

proptest! {
    // Each case starts an app and runs real logins through Dex, so keep the
    // case count modest; the small state space is covered quickly.
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn lifecycle_matches_the_model(steps in proptest::collection::vec(step(), 1..14)) {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let mut dex = Dex::start().await;
            dex.report_once_via(&DEX_OUTPUT_SHOWN);
            let result = run(&dex, steps).await;
            // A failed case returns, not panics, so Dex's `Drop` would show
            // nothing: show its output here. A case that panics is shown by
            // `Drop`; either way only the first failing case claims the flag.
            if result.is_err() {
                let report = dex.take_output_report(
                    "a model case failed (Dex output for later failing cases, \
                     shrinking included, is suppressed)",
                );
                if !DEX_OUTPUT_SHOWN.swap(true, Ordering::Relaxed) {
                    eprintln!("{report}");
                }
            }
            result
        })?;
    }
}
