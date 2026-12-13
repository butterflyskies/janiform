//! The revocation list's bound through the issuing endpoint (#25
//! increment 5; D12a, "The bound follows"; invariant 46): with a small
//! issuance limit, two service accounts take every token `/token` will
//! give them, and each token is revoked by `/revoke` (its `jti`) and by
//! `revoke_subject` (its subject). At every second the store holds at
//! most 3 × (`I` × `T` + `B`) live entries.
//!
//! The unit test beside the list (`the_list_never_holds_more_than_the_bound`
//! in `src/revocations.rs`) drives the bucket and the store directly, so
//! it fails only when the list or the store keeps a dead entry. This one
//! fails when an issuing path at `/token` skips its charge, which the
//! bound rests on: the clients ask for many more tokens a second than the
//! limit allows. The count read is the store's live entries, which is
//! what every instance's list is filled from.

mod common;

use std::time::Duration;

use common::refresh::post_revoke;
use common::token::{
    assertion, form, host_with_limit, known, post_token, Limit, ASSERTION_TYPE, ISSUER, MCP, T0,
};
use http::StatusCode;
use janiform::{Clock, IssuerId, SubjectId};

/// Rate 4 a second, capacity 8, a share of one half for each client.
const LIMIT: Limit = Limit {
    rate: 4,
    capacity: 8,
    share: (1, 2),
};
/// A short access token lifetime, so the window `T` is short.
const TTL: u64 = 60;
/// `T`, the access token lifetime + 60 s.
const T: u64 = TTL + 60;
/// 3 × (`I` × `T` + `B`).
const BOUND: usize = 3 * (LIMIT.rate as usize * T as usize + LIMIT.capacity as usize);
/// How many tokens each client asks for each second: far more than its
/// share allows, so a path that skips its charge overflows the bound.
const ASKED: usize = 40;

/// Every token the bucket allows, each revoked two ways, keeps the store's
/// live entries within the bound at every second, while `/revoke` is
/// charged to the same share as `/token` (D12a): a revocation refused with
/// 503 is tried again the next second.
#[tokio::test]
async fn the_revocation_list_stays_within_the_bound_through_token() {
    // Invariant 46 (tier 1), through the issuing endpoint.
    let k = known();
    let h = host_with_limit(&k, TTL, LIMIT).await;
    // `indexer` and `reporter`, both allowed client credentials at MCP.
    let clients = [&k[0], &k[1]];
    let mut pending: Vec<(usize, String)> = Vec::new();
    let mut issued = 0usize;
    let mut revoked = 0usize;
    let mut most = 0usize;
    let mut jti = 0u64;
    for second in 0..300u64 {
        let now = T0 + second;
        // Revocations refused last second first, then new tokens.
        let mut still = Vec::new();
        for (c, token) in pending.drain(..) {
            jti += 1;
            let a = post_revoke(
                &h.router,
                &[
                    ("token".into(), token.clone()),
                    ("client_assertion_type".into(), ASSERTION_TYPE.into()),
                    (
                        "client_assertion".into(),
                        assertion(clients[c], &format!("r{jti}"), now),
                    ),
                ],
                &[],
            )
            .await;
            match a.status {
                StatusCode::OK => revoked += 1,
                StatusCode::SERVICE_UNAVAILABLE => still.push((c, token)),
                other => panic!("second {second}: /revoke answered {other}: {}", a.text()),
            }
        }
        pending = still;
        for (c, client) in clients.iter().enumerate() {
            for _ in 0..ASKED {
                jti += 1;
                let a = post_token(
                    &h.router,
                    &form(&assertion(client, &format!("t{jti}"), now), MCP, None),
                    &[],
                )
                .await;
                if a.status == StatusCode::SERVICE_UNAVAILABLE {
                    break;
                }
                assert_eq!(a.status, StatusCode::OK, "second {second}: {}", a.text());
                issued += 1;
                let token = a.json()["access_token"].as_str().unwrap().to_string();
                h.jf.revoke_subject(
                    &janiform::Actor::Host("deprovisioning-job"),
                    &IssuerId::new(ISSUER),
                    &SubjectId::new(client.id),
                )
                .await
                .unwrap();
                pending.push((c, token));
            }
        }
        let held = h
            .grants
            .revocations_since(None, h.clock.now())
            .await
            .unwrap()
            .entries
            .len();
        assert!(
            held <= BOUND,
            "second {second}: {held} live entries over the bound {BOUND}"
        );
        most = most.max(held);
        h.clock.advance(Duration::from_secs(1));
    }
    assert!(issued > 300, "the bucket was exercised: {issued} tokens");
    assert!(revoked > 300, "the tokens were revoked: {revoked}");
    assert!(most > 100, "entries were written: at most {most} held");
}
