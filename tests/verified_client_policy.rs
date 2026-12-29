//! A policy that decides on the client a caller's token was issued to
//! (ADR-0017, amended). An app is its own authorization server, and a
//! person uses it directly, by session, and through agents that hold tokens
//! for them. Each token here comes from the real code flow, or from another
//! issuer the app also trusts.

mod common;

use std::convert::Infallible;
use std::sync::Arc;

use axum::body::Body;
use common::authorize::{
    code_for, host, redeem_form, session, verifier, AsHost, Browser, Opts, Req, Upstream, ALICE,
};
use common::bearer::{rs, T0};
use common::fake_idp::FakeIdp;
use common::policy::folder;
use common::token::{header, jwks, post_token, sign, ClientKey, ASSERTION_TYPE, ISSUER, MCP};
use http::{header::COOKIE, Request};
use janiform::{
    Action, CheckError, Client, Clients, Clock, Decision, Facts, MemoryPolicyStore, Policies,
    ProtectedResource, VerifiedPrincipal, SESSION_COOKIE,
};
use serde_json::json;
use tower::{Layer, ServiceExt};

const SCHEMA: &str = r#"
namespace Notes { entity Folder; }
action read, delete, sync appliesTo {
    principal: [Janiform::Principal],
    resource: [Notes::Folder],
    context: { client_issuer: String, client_id: String },
};
"#;

/// Anyone may read and delete, but the Slack agent may not delete; and only
/// the Slack agent may sync. Each names both halves of the client.
const POLICY: &str = r#"
permit(principal, action in [Action::"read", Action::"delete"], resource);
forbid(principal, action == Action::"delete", resource)
when { context.client_issuer == "https://app.test/oauth" && context.client_id == "slack-agent" };
permit(principal, action == Action::"sync", resource)
when { context.client_issuer == "https://app.test/oauth" && context.client_id == "slack-agent" };
"#;

const SLACK: &str = "slack-agent";
const CALENDAR: &str = "calendar-agent";

/// Both agents are confidential: each proves its id with its key.
fn key(client: &str) -> ClientKey {
    match client {
        SLACK => ClientKey::new(21, Some("s1")),
        CALENDAR => ClientKey::new(22, Some("c1")),
        other => panic!("no key for {other}"),
    }
}

fn callback(client: &str) -> String {
    format!("https://{client}.test/cb")
}

struct App {
    _idp: FakeIdp,
    h: AsHost,
    /// The cookie of alice's session.
    session: String,
}

async fn app(policy: &str) -> App {
    let idp = FakeIdp::start().await;
    let agents = [SLACK, CALENDAR].map(|id| {
        Client::private_key_jwt(id, jwks(&[&key(id)]))
            .redirect_uris([callback(id)])
            .scopes(["notes:read"])
            .resources([MCP])
    });
    let h = host(
        Upstream::Fake(&idp),
        Opts {
            clients: Some(Clients::new(agents).unwrap()),
            policies: Some(Arc::new(MemoryPolicyStore::new(
                Policies::parse(policy, SCHEMA).unwrap(),
            ))),
            ..Opts::default()
        },
    )
    .await;
    let session = session(&h, ALICE, None).await;
    App {
        _idp: idp,
        h,
        session,
    }
}

impl App {
    /// Alice, by her session's cookie.
    async fn direct(&self) -> VerifiedPrincipal {
        let req = Request::get("/")
            .header(COOKIE, format!("{SESSION_COOKIE}={}", self.session))
            .body(Body::empty())
            .unwrap();
        attached(self.h.jf.layer(), req).await
    }

    /// Alice, through `client`: she signs in and consents, and the client
    /// redeems the code with its assertion and calls with the token.
    async fn through(&self, client: &str) -> VerifiedPrincipal {
        let v = verifier(1);
        let cb = callback(client);
        let mut b = Browser::with_session(&self.session);
        let req = Req::new(client, &cb, &v).scope("notes:read");
        let code = code_for(&self.h, &mut b, &req).await;
        let now = self
            .h
            .clock
            .now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let k = key(client);
        let assertion = sign(
            &header(&k),
            &json!({
                "iss": client, "sub": client, "aud": ISSUER,
                "exp": now + 60, "iat": now, "jti": format!("{client}-1"),
            }),
            &k,
        );
        let mut form = redeem_form(client, &code, Some(&cb), Some(&v), None);
        form.push(("client_assertion_type".into(), ASSERTION_TYPE.into()));
        form.push(("client_assertion".into(), assertion));
        let answer = post_token(&self.h.router, &form, &[]).await;
        assert_eq!(answer.status, 200, "{}", answer.text());
        let body = answer.json();
        let token = body["access_token"].as_str().unwrap();
        let rs = self
            .h
            .jf
            .resource_server(&ProtectedResource::new(MCP))
            .await
            .unwrap();
        let req = Request::get("/")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        attached(rs.layer(), req).await
    }

    async fn check(
        &self,
        who: &VerifiedPrincipal,
        action: &str,
        facts: &Facts,
    ) -> Result<Decision, CheckError> {
        self.h
            .jf
            .check(who, &Action::new(action), &folder("inbox"), facts)
            .await
            .map(|c| c.decision)
    }

    /// The decision with the caller's client passed.
    async fn decide(&self, who: &VerifiedPrincipal, action: &str) -> Decision {
        self.check(who, action, &facts(who)).await.unwrap()
    }
}

/// The caller `layer` attaches to `req`.
async fn attached(layer: janiform::PrincipalLayer, req: Request<Body>) -> VerifiedPrincipal {
    let service = tower::service_fn(|req: Request<Body>| async move {
        Ok::<_, Infallible>(req.extensions().get::<VerifiedPrincipal>().cloned())
    });
    layer
        .layer(service)
        .oneshot(req)
        .await
        .unwrap()
        .expect("the request authenticates")
}

/// The client facts, as `VerifiedPrincipal`'s documentation has a host pass
/// them: an empty id for a session.
fn facts(who: &VerifiedPrincipal) -> Facts {
    let (issuer, id) = match who.client() {
        Some(client) => (client.issuer().as_str(), client.id().as_str()),
        None => ("", ""),
    };
    Facts::new()
        .context("client_issuer", issuer)
        .context("client_id", id)
}

/// One person, one principal, three ways in. The policy refuses the delete
/// through the one agent it names.
#[tokio::test]
async fn a_policy_tells_a_person_from_an_agent_acting_for_them() {
    let app = app(POLICY).await;
    let direct = app.direct().await;
    let slack = app.through(SLACK).await;
    let calendar = app.through(CALENDAR).await;
    for agent in [&slack, &calendar] {
        assert_eq!(agent.subject, direct.subject);
        assert_eq!(agent.issuer, direct.issuer);
        assert_eq!(app.decide(agent, "read").await, Decision::Allow);
    }
    assert_eq!(app.decide(&direct, "read").await, Decision::Allow);

    assert_eq!(app.decide(&direct, "delete").await, Decision::Allow);
    assert_eq!(app.decide(&slack, "delete").await, Decision::Deny);
    assert_eq!(app.decide(&calendar, "delete").await, Decision::Allow);

    assert_eq!(app.decide(&direct, "sync").await, Decision::Deny);
    assert_eq!(app.decide(&slack, "sync").await, Decision::Allow);
    assert_eq!(app.decide(&calendar, "sync").await, Decision::Deny);
}

/// Another issuer the app trusts has its own client called `slack-agent`.
/// A policy that names the pair keeps it out; one that trusts the bare id
/// lets it in, which is why the client carries its issuer.
#[tokio::test]
async fn a_client_of_another_issuer_with_the_same_id_is_another_client() {
    let app = app(POLICY).await;
    let ours = app.through(SLACK).await;
    let other = rs().await;
    let token = other.with(|_, c| {
        assert_eq!(c["iat"], json!(T0));
        c["client_id"] = json!(SLACK);
    });
    let theirs = other.caller(&token).await.expect("a valid token");
    assert_eq!(app.decide(&ours, "sync").await, Decision::Allow);
    assert_eq!(app.decide(&theirs, "sync").await, Decision::Deny);

    let bare = self::app(
        r#"permit(principal, action == Action::"sync", resource)
           when { context.client_id == "slack-agent" };"#,
    )
    .await;
    assert_eq!(bare.decide(&theirs, "sync").await, Decision::Allow);
}

/// The schema requires both fields, so a check that forgets the client, or
/// half of it, fails. It never gets what the person gets.
#[tokio::test]
async fn a_check_that_forgets_the_client_fails() {
    let app = app(POLICY).await;
    let slack = app.through(SLACK).await;
    assert_eq!(app.decide(&slack, "delete").await, Decision::Deny);
    for forgot in [
        Facts::new(),
        Facts::new().context("client_id", SLACK),
        Facts::new().context("client_issuer", ISSUER),
    ] {
        let got = app.check(&slack, "delete", &forgot).await;
        assert!(
            matches!(got, Err(CheckError::InvalidRequest(_))),
            "{forgot:?}: {got:?}"
        );
    }
}

/// An action for sessions alone. The guard is a `forbid … unless`, so the
/// broad permit does not let an agent through; the same condition on a
/// permit does nothing beside it.
#[tokio::test]
async fn a_session_only_action_needs_a_forbid() {
    const BROAD: &str = "permit(principal, action, resource);";
    let guarded = app(&format!(
        r#"{BROAD}
           forbid(principal, action == Action::"delete", resource)
           unless {{ context.client_id == "" }};"#
    ))
    .await;
    let (direct, slack) = (guarded.direct().await, guarded.through(SLACK).await);
    // The same person both ways, so only the way in differs.
    assert_eq!(slack.subject, direct.subject);
    assert_eq!(slack.issuer, direct.issuer);
    assert_eq!(guarded.decide(&direct, "delete").await, Decision::Allow);
    assert_eq!(guarded.decide(&slack, "delete").await, Decision::Deny);
    assert_eq!(guarded.decide(&slack, "read").await, Decision::Allow);

    let bypassed = app(&format!(
        r#"{BROAD}
           permit(principal, action == Action::"delete", resource)
           when {{ context.client_id == "" }};"#
    ))
    .await;
    let slack = bypassed.through(SLACK).await;
    assert_eq!(bypassed.decide(&slack, "delete").await, Decision::Allow);
}
