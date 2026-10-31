//! The issuance limit with an instance whose clock is an hour behind the
//! others' (D35, janiform#43): its token requests are refused, 503 tagged
//! `issuance_clock`, and move nothing, so the correctly clocked instance's
//! issuance stays at its bound however the two interleave; the refused
//! instance logs one `warn` per 60 s of real time (its monotonic reading,
//! not its wall clock, which is the one in dispute), naming the skew; and
//! it is served once its clock is fixed.
//!
//! The one test here installs a `tracing` subscriber, as every test of a
//! file that reads events must (`tests/audit_trace.rs`).

mod common;

use std::sync::Arc;
use std::time::Duration;

use http::StatusCode;
use janiform::{AuditMode, GrantStore, ManualClock, MemoryGrantStore};

use common::token::{assertion, form, known, post_token, router_with_limit, t0, Limit, T0};
use common::trace::{install_all, CollectAll};

const WARNING: &str = "issuance clock disputed: this instance's clock is more than 60 s behind the grant store's, so token requests answer 503 (D35)";

/// Each second for 30 s, the correct instance asks three times for client
/// `indexer` and the instance an hour behind once for `reporter`. Every
/// request of the one behind is 503 `issuance_clock` with a `Retry-After`
/// of at most 60. The correct one's tokens are exactly its bound: its
/// share holds 2 and regains one every 2 s, so 2 + 14 = 16 over 0 to 29 s.
/// One warning in those 30 s of the clock behind; another once 60 s have
/// passed on it; none when its wall clock is stepped back, though it is
/// still refused. Fixed, the instance behind is served.
#[tokio::test]
async fn an_instance_an_hour_behind_is_refused_and_moves_nothing_for_the_others() {
    let events = CollectAll::default();
    let _guard = install_all(&events);
    let k = known();
    let (a, b) = (&k[0], &k[1]);
    let limit = Limit {
        rate: 1,
        capacity: 4,
        share: (1, 2),
    };
    let grants: Arc<dyn GrantStore> = Arc::new(MemoryGrantStore::default());
    let good_clock = Arc::new(ManualClock::new(t0()));
    let bad_clock = Arc::new(ManualClock::new(t0() - Duration::from_secs(3600)));
    let good = router_with_limit(
        &k,
        AuditMode::DiagnosticOnly,
        good_clock.clone(),
        grants.clone(),
        limit,
    )
    .await;
    let bad = router_with_limit(
        &k,
        AuditMode::DiagnosticOnly,
        bad_clock.clone(),
        grants,
        limit,
    )
    .await;
    let mut served = 0;
    for i in 0..30u64 {
        good_clock.set(t0() + Duration::from_secs(i));
        for j in 0..3 {
            let f = form(
                &assertion(a, &format!("g{i}-{j}"), T0 + i),
                a.resources[0],
                None,
            );
            if post_token(&good, &f, &[]).await.status == StatusCode::OK {
                served += 1;
            }
        }
        // Real time passes on the clock behind: its wall time and its
        // monotonic reading move together.
        if i > 0 {
            bad_clock.advance(Duration::from_secs(1));
        }
        let f = form(
            &assertion(b, &format!("b{i}"), T0 - 3600 + i),
            b.resources[0],
            None,
        );
        let got = post_token(&bad, &f, &[]).await;
        assert_eq!(
            got.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "second {i}: {}",
            got.text()
        );
        let retry: u64 = got.header("retry-after").unwrap().parse().unwrap();
        assert!((1..=60).contains(&retry), "second {i}: {retry}");
    }
    assert_eq!(served, 16, "the correct instance's tokens, at its bound");
    let warnings = events.with_message(WARNING);
    assert_eq!(warnings.len(), 1, "one warning per 60 s");
    assert_eq!(
        warnings[0].get("behind_secs").map(String::as_str),
        Some("3600")
    );

    // 60 s on, on the clock behind (the correct one still charging): it
    // is still refused, and warns again.
    good_clock.set(t0() + Duration::from_secs(89));
    let f = form(&assertion(a, "g89", T0 + 89), a.resources[0], None);
    assert_eq!(post_token(&good, &f, &[]).await.status, StatusCode::OK);
    bad_clock.advance(Duration::from_secs(60));
    let f = form(&assertion(b, "b89", T0 - 3600 + 89), b.resources[0], None);
    assert_eq!(
        post_token(&bad, &f, &[]).await.status,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(events.with_message(WARNING).len(), 2, "again after 60 s");

    // Its wall clock stepped back 59 s, with no real time passing: still
    // refused, and no warning, though on the wall clock the last one is
    // now in the future.
    bad_clock.set(t0() - Duration::from_secs(3600) + Duration::from_secs(30));
    let f = form(&assertion(b, "back", T0 - 3600 + 30), b.resources[0], None);
    assert_eq!(
        post_token(&bad, &f, &[]).await.status,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        events.with_message(WARNING).len(),
        2,
        "no warning for a clock stepped back"
    );

    // Its clock fixed, the instance behind is served.
    bad_clock.set(t0() + Duration::from_secs(90));
    let f = form(&assertion(b, "fixed", T0 + 90), b.resources[0], None);
    let got = post_token(&bad, &f, &[]).await;
    assert_eq!(got.status, StatusCode::OK, "fixed: {}", got.text());
}
