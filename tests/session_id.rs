//! The session id is a bearer secret (ADR-0005): 32 random bytes in the
//! cookie, and never in `Debug` output.
//!
//! What these cannot see is where the bits come from: a counter in some of
//! them, or a seeded generator that is not a CSPRNG, would pass.

mod common;

use base64::Engine as _;
use common::fake_idp::{FakeIdp, APP_SECRET, CLIENT_ID, REDIRECT_URL};
use common::{app_with, Browser};
use http::StatusCode;
use janiform::{IssuerId, Principal, ProviderConfig, SessionId, SubjectId, SESSION_COOKIE};

/// Every bit of the id differs between some two of 64 sessions of one
/// person, so no bit of it is fixed. A random bit is the same in all 64
/// once in 2^63.
#[tokio::test]
async fn a_session_id_is_32_bytes_and_every_bit_of_it_varies() {
    let idp = FakeIdp::start().await;
    let app =
        app_with(ProviderConfig::new(&idp.issuer, CLIENT_ID, REDIRECT_URL).with_secret(APP_SECRET))
            .await;
    let (mut ones, mut zeros) = ([0u8; 32], [0u8; 32]);
    for _ in 0..64 {
        let mut b = Browser::default();
        let authorize = b.start_login(&app).await;
        let callback = idp.sign_in(&authorize).await;
        assert_eq!(b.get(&app, &callback).await.status(), StatusCode::SEE_OTHER);
        let id: [u8; 32] = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&b.cookies[SESSION_COOKIE])
            .expect("base64url without padding")
            .try_into()
            .expect("32 bytes");
        for (i, byte) in id.into_iter().enumerate() {
            ones[i] |= byte;
            zeros[i] |= !byte;
        }
    }
    assert_eq!((ones, zeros), ([0xff; 32], [0xff; 32]));
}

#[test]
fn debug_output_never_shows_the_session_id() {
    let id = SessionId::new("not-for-logs");
    let who = Principal {
        subject: SubjectId::new("alice"),
        issuer: IssuerId::new("https://idp.test"),
        session: Some(id.clone()),
    };
    assert_eq!(format!("{id:?}"), "SessionId(<redacted>)");
    let shown = format!("{who:?}");
    assert!(shown.contains("alice"), "{shown}");
    assert!(!shown.contains("not-for-logs"), "{shown}");
}
