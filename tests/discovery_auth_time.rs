//! What janiform logs at discovery about the upstream provider's
//! `auth_time` when the host requires freshness (D52): the provider's
//! `claims_supported` may not be exhaustive (OpenID Connect Discovery
//! 1.0, section 3), so discovery never fails for it, and a list without
//! `auth_time` is a warning that compatibility is unconfirmed; no list is
//! an `info` line; a list with it, or no requirement, logs nothing. Every
//! sign-in still refuses a missing or stale `auth_time`
//! (`tests/authorize_upstream.rs`).
//!
//! Every test here installs a subscriber, so `tracing`'s per-callsite
//! interest is never cached as "off".
//!
//! Mutants (`scripts/mutants-authorize.sh`, not yet run): the warning
//! logged at `info` (`d52-warn-level`), or never (`d52-no-warning`).

mod common;

use std::time::Duration;

use common::authorize::{host, Opts, Upstream};
use common::fake_idp::FakeIdp;
use common::trace::{install_all, CollectAll};

const UNLISTED: &str = "the provider's claims_supported does not list auth_time: with a maximum authentication age every sign-in needs a signed auth_time, so compatibility is unconfirmed, and sign-ins without one are refused as stale (D52)";
const NO_LIST: &str = "the provider's discovery document has no claims_supported: whether its ID tokens carry auth_time, which a maximum authentication age needs, is unconfirmed (D52)";

/// The events of each message a host built on a provider with `claims`
/// logs, with `max_auth_age`: the warning's, then the `info` line's.
async fn logged(
    claims: Option<&[&str]>,
    max_auth_age: Option<Duration>,
) -> (Vec<common::trace::Event>, Vec<common::trace::Event>) {
    let events = CollectAll::default();
    let _guard = install_all(&events);
    let idp = FakeIdp::start().await;
    idp.set_claims_supported(claims);
    // Building the host discovers the provider (`Janiform::routes`).
    let _h = host(
        Upstream::Fake(&idp),
        Opts {
            max_auth_age,
            ..Opts::default()
        },
    )
    .await;
    (events.with_message(UNLISTED), events.with_message(NO_LIST))
}

const MAX_AGE: Option<Duration> = Some(Duration::from_secs(300));

#[tokio::test]
async fn a_claims_supported_without_auth_time_is_a_warning_and_discovery_succeeds() {
    let (warned, info) = logged(Some(&["sub", "iss", "email"]), MAX_AGE).await;
    assert_eq!(warned.len(), 1, "{warned:?}");
    let e = &warned[0];
    assert_eq!(e.get("level").map(String::as_str), Some("WARN"), "{e:?}");
    assert_eq!(
        e.get("max_auth_age_secs").map(String::as_str),
        Some("300"),
        "{e:?}"
    );
    assert!(info.is_empty(), "{info:?}");
}

#[tokio::test]
async fn no_claims_supported_is_an_info_line() {
    let (warned, info) = logged(None, MAX_AGE).await;
    assert!(warned.is_empty(), "{warned:?}");
    assert_eq!(info.len(), 1, "{info:?}");
    assert_eq!(info[0].get("level").map(String::as_str), Some("INFO"));
}

#[tokio::test]
async fn a_claims_supported_with_auth_time_logs_nothing() {
    let (warned, info) = logged(Some(&["sub", "auth_time"]), MAX_AGE).await;
    assert!(warned.is_empty() && info.is_empty(), "{warned:?} {info:?}");
}

#[tokio::test]
async fn without_a_freshness_requirement_nothing_is_logged() {
    let (warned, info) = logged(Some(&["sub"]), None).await;
    assert!(warned.is_empty() && info.is_empty(), "{warned:?} {info:?}");
    let (warned, info) = logged(None, None).await;
    assert!(warned.is_empty() && info.is_empty(), "{warned:?} {info:?}");
}
