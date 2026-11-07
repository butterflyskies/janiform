//! A refresh after the host narrows a client's allowance or the scope
//! declaration (#25 increment 5; D76, proposed; invariant 50): refresh
//! step 5 checks invariant 6 against the configuration of the instance
//! that answers, so the scope narrows silently, to nothing if nothing is
//! left, a resource the client may no longer have, or the server no
//! longer issues for, is `invalid_target`, a client no longer registered
//! is `invalid_client`, one no longer registered for the refresh grant is
//! `unauthorized_client`, and a wider configuration never widens a grant.
//!
//! Each case is two instances over one grant store and one key store: the
//! first, configured as before, makes the grant; the second, configured
//! as the host now is, answers the refresh.

mod common;

use std::sync::Arc;

use common::authorize::{host, whoami_with, AsHost, Opts, Upstream};
use common::refresh::{
    clients, clients_with, grant_of, refresh, refresh_form, refused, setup, tokens, Setup, WEB,
    WEB_CB,
};
use common::token::{post_token, FILES, MCP};
use janiform::{
    Client, Clients, DefaultScopes, GrantStore, MemoryGrantStore, MemorySigningKeyStore, Scope,
    Scopes, SigningKeyStore,
};

/// The first instance, and a grant of `web` for `notes:read
/// calendar:read` made through it.
async fn first() -> (
    Setup,
    Arc<dyn GrantStore>,
    Arc<dyn SigningKeyStore>,
    common::refresh::Tokens,
) {
    let grants: Arc<dyn GrantStore> = Arc::new(MemoryGrantStore::default());
    let keys: Arc<dyn SigningKeyStore> = Arc::new(MemorySigningKeyStore::default());
    let mut s = setup(Opts {
        grants: Some(grants.clone()),
        keys: Some(keys.clone()),
        clients: Some(clients()),
        ..Opts::default()
    })
    .await;
    let t = grant_of(&mut s, WEB, WEB_CB, 1, "notes:read calendar:read").await;
    assert_eq!(t.scope, "notes:read calendar:read");
    (s, grants, keys, t)
}

/// The second instance, over the same stores, with `clients` and
/// `scopes`.
async fn second(
    s: &Setup,
    grants: &Arc<dyn GrantStore>,
    keys: &Arc<dyn SigningKeyStore>,
    clients: Clients,
    scopes: Option<Scopes>,
) -> AsHost {
    host(
        Upstream::Fake(&s.idp),
        Opts {
            grants: Some(grants.clone()),
            keys: Some(keys.clone()),
            clients: Some(clients),
            scopes,
            ..Opts::default()
        },
    )
    .await
}

/// A client no longer allowed `calendar:read` refreshes to `notes:read`
/// alone, with no error, and the token opens the resource.
#[tokio::test]
async fn a_narrowed_client_refreshes_to_the_scope_it_may_still_have() {
    // Invariant 50 (D76); invariant 6.
    let (s, grants, keys, t) = first().await;
    let now = second(
        &s,
        &grants,
        &keys,
        Clients::new(clients_with(&["notes:read"], &[MCP], true)).unwrap(),
        None,
    )
    .await;
    let got = tokens(&refresh(&now.router, WEB, &t.refresh).await);
    assert_eq!(got.scope, "notes:read");
    assert!(whoami_with(&now, &got.access).await.is_ok());
}

/// A declaration that no longer declares `calendar:read` narrows the
/// refreshed scope the same way.
#[tokio::test]
async fn a_narrowed_declaration_refreshes_to_the_names_still_declared() {
    // Invariant 50 (D76); invariant 6.
    let (s, grants, keys, t) = first().await;
    let scopes = Scopes::new(
        [
            Scope::new("notes:read", "Read your notes").advertised(),
            Scope::new("notes:write", "Create and change your notes").implies(["notes:read"]),
            Scope::new("admin", "Everything").implies(["notes:write"]),
        ],
        DefaultScopes::Some(vec!["notes:read".into()]),
    )
    .unwrap();
    // No client may be allowed a name the declaration lacks.
    let mut narrowed = clients_with(&["notes:read"], &[MCP], true);
    narrowed.retain(|c| c.id() != common::refresh::DESKTOP);
    let now = second(
        &s,
        &grants,
        &keys,
        Clients::new(narrowed).unwrap(),
        Some(scopes),
    )
    .await;
    let got = tokens(&refresh(&now.router, WEB, &t.refresh).await);
    assert_eq!(got.scope, "notes:read");
}

/// A client no longer allowed the grant's resource gets
/// `invalid_target`, and the token is not spent: the first instance still
/// refreshes it.
#[tokio::test]
async fn a_client_no_longer_allowed_the_resource_gets_invalid_target() {
    // Invariant 50 (D76).
    let (s, grants, keys, t) = first().await;
    let now = second(
        &s,
        &grants,
        &keys,
        Clients::new(clients_with(
            &["notes:read", "calendar:read"],
            &[FILES],
            true,
        ))
        .unwrap(),
        None,
    )
    .await;
    refused(
        &refresh(&now.router, WEB, &t.refresh).await,
        400,
        "invalid_target",
    );
    tokens(&refresh(&s.h.router, WEB, &t.refresh).await);
}

/// A second instance that no longer issues for the grant's resource gets
/// `invalid_target`, and the token is not spent: the first instance still
/// refreshes it. A client there may be allowed only what that instance
/// issues for (`with_authorization_server` refuses anything else), so
/// `web` is allowed the files resource alone.
#[tokio::test]
async fn a_resource_the_server_no_longer_issues_for_gets_invalid_target() {
    // Invariant 50 (D76).
    let (s, grants, keys, t) = first().await;
    // `web` alone, allowed only the files resource: the other clients
    // are allowed the MCP resource, which this instance does not issue for.
    let mut allowed = clients_with(&["notes:read", "calendar:read"], &[FILES], true);
    allowed.retain(|c| c.id() == WEB);
    let now = host(
        Upstream::Fake(&s.idp),
        Opts {
            grants: Some(grants.clone()),
            keys: Some(keys.clone()),
            clients: Some(Clients::new(allowed).unwrap()),
            resources: Some(vec![FILES]),
            ..Opts::default()
        },
    )
    .await;
    refused(
        &refresh(&now.router, WEB, &t.refresh).await,
        400,
        "invalid_target",
    );
    tokens(&refresh(&s.h.router, WEB, &t.refresh).await);
}

/// A client the host no longer registers gets `invalid_client` at step 1.
#[tokio::test]
async fn a_client_no_longer_registered_gets_invalid_client() {
    // Invariant 50 (D76).
    let (s, grants, keys, t) = first().await;
    let now = second(
        &s,
        &grants,
        &keys,
        Clients::new(clients_with(&[], &[], false)).unwrap(),
        None,
    )
    .await;
    refused(
        &refresh(&now.router, WEB, &t.refresh).await,
        401,
        "invalid_client",
    );
}

/// A pre-registered client still registered, but no longer for the
/// refresh grant, gets `unauthorized_client` at step 1 (RFC 6749,
/// section 5.2), and the token is not spent: the first instance still
/// refreshes it.
#[tokio::test]
async fn a_client_no_longer_registered_for_the_refresh_grant_gets_unauthorized_client() {
    // Invariant 50 (D76).
    let (s, grants, keys, t) = first().await;
    let mut registered = clients_with(&[], &[], false);
    registered.push(
        Client::public(WEB, [WEB_CB])
            .scopes(["notes:read", "calendar:read"])
            .resources([MCP]),
    );
    let now = second(&s, &grants, &keys, Clients::new(registered).unwrap(), None).await;
    refused(
        &refresh(&now.router, WEB, &t.refresh).await,
        400,
        "unauthorized_client",
    );
    tokens(&refresh(&s.h.router, WEB, &t.refresh).await);
}

/// A client allowed none of its grant's scope now refreshes to an empty
/// scope: D76 narrows with no error, so the refresh is issued, with
/// `scope` empty and a new refresh token. This pins what is built; D76
/// does not say whether a scope narrowed to nothing should be refused.
#[tokio::test]
async fn a_refresh_whose_scope_narrows_to_nothing_is_issued_with_an_empty_scope() {
    // Invariant 50 (D76); invariant 6.
    let (s, grants, keys, t) = first().await;
    let now = second(
        &s,
        &grants,
        &keys,
        Clients::new(clients_with(&[], &[MCP], true)).unwrap(),
        None,
    )
    .await;
    let got = tokens(&refresh(&now.router, WEB, &t.refresh).await);
    assert_eq!(got.scope, "");
    assert_ne!(got.refresh, t.refresh);
}

/// A wider configuration never widens a grant: allowed `admin` now, the
/// client asking for it at a refresh is `invalid_scope`, and with no
/// scope asked it gets the grant's scope, no more.
#[tokio::test]
async fn a_widened_client_never_widens_its_grant() {
    // Invariant 50 (D76); invariant 6.
    let (s, grants, keys, t) = first().await;
    let now = second(
        &s,
        &grants,
        &keys,
        Clients::new(clients_with(
            &["notes:read", "calendar:read", "admin"],
            &[MCP, FILES],
            true,
        ))
        .unwrap(),
        None,
    )
    .await;
    let wider = post_token(
        &now.router,
        &refresh_form(WEB, &t.refresh, Some("notes:read admin"), None),
        &[],
    )
    .await;
    refused(&wider, 400, "invalid_scope");
    let got = tokens(&refresh(&now.router, WEB, &t.refresh).await);
    assert_eq!(got.scope, "notes:read calendar:read");
}
