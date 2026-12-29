//! An app guards an edit with two scopes. A broad permit makes a missed
//! forbid observable: omitting the required set must never produce Allow.

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;

use common::policy::{caller, folder, janiform};
use janiform::{
    Action, CheckError, Decision, DefaultScopes, Facts, MemoryPolicyStore, Policies, Scope, Scopes,
};

const SCHEMA: &str = r#"
namespace Notes { entity Folder; }
action edit appliesTo {
    principal: [Janiform::Principal],
    resource: [Notes::Folder],
    context: { scopes: Set<String> },
};
"#;
const POLICY: &str = r#"
permit(principal, action, resource);
forbid(principal, action == Action::"edit", resource is Notes::Folder)
unless { context.scopes.containsAll(["notes:read", "notes:write"]) };
"#;
const READ: &str = "notes:read";
const WRITE: &str = "notes:write";
const ADMIN: &str = "admin";

fn declaration(chain: bool) -> Scopes {
    let write = Scope::new(WRITE, "Write notes");
    let admin = Scope::new(ADMIN, "Manage notes");
    let (write, admin) = if chain {
        (write.implies([READ]), admin.implies([WRITE]))
    } else {
        (write, admin.implies([READ, WRITE]))
    };
    Scopes::new(
        [Scope::new(READ, "Read notes"), write, admin],
        DefaultScopes::None,
    )
    .unwrap()
}

fn names(bits: u8) -> Vec<&'static str> {
    [READ, WRITE, ADMIN]
        .into_iter()
        .enumerate()
        .filter_map(|(i, name)| (bits & (1 << i) != 0).then_some(name))
        .collect()
}

// Independently tabulated closures, indexed by literal grants:
// read = 1, write = 2, admin = 4.
fn model(chain: bool, mask: u8) -> BTreeSet<String> {
    let closed = if chain {
        [0, 1, 3, 3, 7, 7, 7, 7]
    } else {
        [0, 1, 2, 3, 7, 7, 7, 7]
    };
    names(closed[mask as usize])
        .into_iter()
        .map(str::to_owned)
        .collect()
}

fn facts(grants: &BTreeSet<String>) -> Facts {
    Facts::new().context("scopes", grants)
}

#[tokio::test]
async fn the_required_scope_set_distinguishes_no_grants_from_missing_context() {
    let jf = janiform(Arc::new(MemoryPolicyStore::new(
        Policies::parse(POLICY, SCHEMA).unwrap(),
    )));
    let who = caller("reader").await;
    assert_eq!(who.scopes(), None, "a session is not a bearer");
    let action = Action::new("edit");
    let note = folder("inbox");
    assert!(matches!(
        jf.check(&who, &action, &note, &Facts::new()).await,
        Err(CheckError::InvalidRequest(_))
    ));
    assert_eq!(
        jf.check(&who, &action, &note, &facts(&BTreeSet::new()))
            .await
            .unwrap()
            .decision,
        Decision::Deny
    );
}

#[tokio::test]
async fn verified_grants_agree_with_policy_and_scope_check() {
    use common::token::{
        assertion, clients, form, known, post_token, refresh_once, t0, ISSUER, MCP, REDIRECT, T0,
        UPSTREAM,
    };
    use http::{Request, StatusCode};
    use janiform::{
        AuditMode, AuthorizationServerConfig, Config, Janiform, ManualClock, MemoryGrantStore,
        MemorySessionStore, MemorySigningKeyStore, ProtectedResource, ProviderConfig,
        VerifiedPrincipal,
    };
    use tower::{Layer, ServiceExt};

    let mut client = known().remove(0);
    client.scopes = &[READ, WRITE, ADMIN];
    for chain in [false, true] {
        let declaration = declaration(chain);
        let jf = Janiform::new(
            Config {
                provider: ProviderConfig::new(UPSTREAM, "app", REDIRECT),
                session_ttl: common::SESSION_TTL,
            },
            Arc::new(MemorySessionStore::default()),
            AuditMode::DiagnosticOnly,
        )
        .unwrap()
        .with_policies(Arc::new(MemoryPolicyStore::new(
            Policies::parse(POLICY, SCHEMA).unwrap(),
        )))
        .with_clock(Arc::new(ManualClock::new(t0())))
        .with_authorization_server(
            AuthorizationServerConfig::new(ISSUER, [MCP]),
            declaration.clone(),
            clients(std::slice::from_ref(&client)),
            Arc::new(MemoryGrantStore::default()),
            Arc::new(MemorySigningKeyStore::default()),
        )
        .unwrap();
        refresh_once(&jf).await;
        let router = jf.compose(axum::Router::new()).unwrap();
        // No resource-wide scope requirement: the app decides in Cedar.
        let rs = jf
            .resource_server(&ProtectedResource::new(MCP))
            .await
            .unwrap();
        let attached = tower::service_fn(|req: Request<()>| async move {
            Ok::<_, std::convert::Infallible>(req.extensions().get::<VerifiedPrincipal>().cloned())
        });
        for mask in 0..8 {
            let literal = names(mask);
            let scope = literal.join(" ");
            let request = form(
                &assertion(&client, &format!("case-{mask}"), T0),
                MCP,
                (mask != 0).then_some(scope.as_str()),
            );
            let got = post_token(&router, &request, &[]).await;
            assert_eq!(got.status, StatusCode::OK, "chain={chain}, mask={mask}");
            let body = got.json();
            let scope_names: BTreeSet<_> = body["scope"]
                .as_str()
                .unwrap_or("")
                .split_whitespace()
                .collect();
            assert_eq!(scope_names, literal.iter().copied().collect());
            let token = body["access_token"].as_str().unwrap();
            let req = Request::get("/mcp")
                .header("authorization", format!("Bearer {token}"))
                .body(())
                .unwrap();
            let who = rs
                .layer()
                .layer(attached)
                .oneshot(req)
                .await
                .unwrap()
                .expect("valid bearer");
            let expected = model(chain, mask);
            let allow = expected.contains(READ) && expected.contains(WRITE);
            assert_eq!(declaration.satisfies(&literal, &[READ, WRITE]), allow);
            let grants = who
                .scopes()
                .expect("a verified bearer has a scope set even if empty");
            assert_eq!(grants, &expected, "chain={chain}, mask={mask}");
            let decision = jf
                .check(&who, &Action::new("edit"), &folder("inbox"), &facts(grants))
                .await
                .unwrap()
                .decision;
            assert_eq!(
                decision,
                if allow {
                    Decision::Allow
                } else {
                    Decision::Deny
                },
                "chain={chain}, mask={mask}"
            );
        }
    }
}
