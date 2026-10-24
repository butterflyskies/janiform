//! What bearer mode logs (ADR-0010): a refusal's reason at `debug`, and
//! never the token or a key id read from it.
//!
//! The one test here installs a subscriber, so `tracing`'s per-callsite
//! interest is never cached as "off" by a test that runs without one.

mod common;

use common::bearer::{rs, USER};
use common::fake_idp::KIDS;
use common::trace::{install_all, CollectAll};
use http::StatusCode;
use serde_json::json;

#[tokio::test]
async fn no_log_line_carries_the_token_or_its_key_id() {
    let events = CollectAll::default();
    let _guard = install_all(&events);
    let rs = rs().await;
    let good = rs.good();
    rs.accepted(rs.bearer(&good).await, USER);
    let bad = rs.with(|_, c| c["aud"] = json!("x"));
    assert_eq!(rs.bearer(&bad).await, Err(StatusCode::UNAUTHORIZED));
    // A rotation, so a refetch is logged too.
    rs.idp.rotate();
    let rotated = rs.good();
    rs.accepted(rs.bearer(&rotated).await, USER);
    assert_eq!(events.with_message("signing key set refetched").len(), 1);
    let all = events.0.lock().unwrap();
    let refused: Vec<_> = all
        .iter()
        .filter(|e| {
            e.get("message")
                .is_some_and(|m| m == "bearer token refused")
        })
        .collect();
    assert_eq!(refused.len(), 1, "one refusal logged");
    assert_eq!(refused[0]["reason"], "audience");
    for e in all.iter() {
        for v in e.values() {
            for secret in [&good, &bad, &rotated] {
                assert!(!v.contains(secret.as_str()), "token in {e:?}");
            }
            assert!(!v.contains(KIDS[1]), "key id in {e:?}");
        }
    }
}
