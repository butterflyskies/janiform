//! A host's configured provider changes and its stores stay (#318): what
//! the old provider vouched for no longer works, and each answer is one a
//! browser or a client can act on. A session is no session, so the person
//! logs in with the new provider; a code or a refresh token is
//! `invalid_grant`, so the client starts a new authorization.
//!
//! Two hosts stand for one host before and after the change: they share the
//! session, grant and key stores and the clock, and differ in the provider
//! alone. Each refusal has a control: the same thing works at the host it
//! came from. The session at the principal layer is in
//! `tests/principal_layer.rs`.

mod common;

use std::sync::Arc;

use common::authorize::{
    code_for, host, is_consent_route, location, redeem_form, split, verifier, AsHost, Browser,
    Opts, Req, Upstream,
};
use common::fake_idp::FakeIdp;
use common::refresh::{clients, refresh, refused, setup, tokens, web_grant, Setup, WEB, WEB_CB};
use common::token::post_token;
use janiform::{MemorySigningKeyStore, SigningKeyStore};

/// The host before the change, with ALICE's session, and the host after it.
async fn changed() -> (Setup, FakeIdp, AsHost) {
    let keys: Arc<dyn SigningKeyStore> = Arc::new(MemorySigningKeyStore::default());
    let before = setup(Opts {
        keys: Some(keys.clone()),
        ..Opts::default()
    })
    .await;
    let idp = FakeIdp::start().await;
    let after = host(
        Upstream::Fake(&idp),
        Opts {
            clients: Some(clients()),
            keys: Some(keys),
            grants: Some(before.h.grants.clone()),
            sessions: Some(before.h.sessions.clone()),
            clock: Some(before.h.clock.clone()),
            ..Opts::default()
        },
    )
    .await;
    assert_ne!(before.h.upstream, after.upstream);
    (before, idp, after)
}

/// `/authorize` treats the old provider's session as none: it sends the
/// browser where it sends one that never logged in, not to the consent
/// page.
#[tokio::test]
async fn a_session_of_the_old_provider_is_sent_to_log_in() {
    let (mut before, _idp, after) = changed().await;
    let path = Req::new(WEB, WEB_CB, &verifier(1))
        .scope("notes:read")
        .path();
    let to = |a| location(&a).expect("a redirect from /authorize");

    let old = to(before.b.clone().get(&after.router, &path).await);
    let none = to(Browser::default().get(&after.router, &path).await);
    assert!(!is_consent_route(&old), "sent to {old}");
    assert_eq!(split(&old).0, split(&none).0);

    let control = to(before.b.get(&before.h.router, &path).await);
    assert!(is_consent_route(&control), "sent to {control}");
}

/// A code issued before the change is `invalid_grant` after it.
#[tokio::test]
async fn a_code_of_the_old_provider_is_invalid_grant() {
    let (mut before, _idp, after) = changed().await;
    let mut form = Vec::new();
    for seed in [1, 2] {
        let v = verifier(seed);
        let req = Req::new(WEB, WEB_CB, &v).scope("notes:read");
        let code = code_for(&before.h, &mut before.b, &req).await;
        form.push(redeem_form(WEB, &code, Some(WEB_CB), Some(&v), None));
    }
    refused(
        &post_token(&after.router, &form[0], &[]).await,
        400,
        "invalid_grant",
    );
    tokens(&post_token(&before.h.router, &form[1], &[]).await);
}

/// A refresh token issued before the change is `invalid_grant` after it,
/// and is not spent: put the old provider back and it still refreshes.
#[tokio::test]
async fn a_refresh_token_of_the_old_provider_is_invalid_grant_and_unspent() {
    let (mut before, _idp, after) = changed().await;
    let t = web_grant(&mut before, 1).await;
    refused(
        &refresh(&after.router, WEB, &t.refresh).await,
        400,
        "invalid_grant",
    );
    tokens(&refresh(&before.h.router, WEB, &t.refresh).await);
}
