//! Case 15: one host, end to end. A user signs in through the controlled
//! provider; a protected handler asks `check` whether the caller may edit a
//! note and enforces the answer: 200 on Allow, 403 on Deny. The host
//! chooses fail-closed audit delivery, so an Allow whose audit record was
//! not acknowledged is refused, and so is a check that ends in an error.
//! Enforcement is shown by the host's operation counter, not by the
//! returned value.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::SystemTime;

use axum::extract::{Path, State};
use axum::routing::post;
use axum::Router;
use common::audit::{required, Decide, Sink};
use common::fake_idp::{FakeIdp, APP_SECRET, CLIENT_ID, REDIRECT_URL, SUBJECT};
use common::policy::{policies, BrokenStore};
use common::{App, Browser, Store, SESSION_TTL};
use http::{Method, StatusCode};
use janiform::{
    Action, AuditMode, AuditPoint, Config, Decision, Facts, IssuerId, Janiform, ManualClock,
    MemoryPolicyStore, OnFail, PolicyStore, Principal, ProviderConfig, Resource, SessionId,
    SubjectId,
};

const OWNER_EDITS: &str = r#"
permit(principal, action == Action::"edit", resource is Notes::Note)
when { resource.owner == principal };
"#;

/// The host: janiform, its own record of who owns each note, and how many
/// edits it has performed.
struct Host {
    jf: Janiform,
    issuer: String,
    edits: AtomicUsize,
}

impl Host {
    /// The host's own record of a note's owner: `mine` belongs to the
    /// signed-in user, anything else to someone else.
    fn owner(&self, note: &str) -> Principal {
        let subject = if note == "mine" {
            SUBJECT
        } else {
            "someone-else"
        };
        Principal {
            subject: SubjectId::new(subject),
            issuer: IssuerId::new(&self.issuer),
            // A stored owner has no session; entity_of ignores it.
            session: SessionId::new(""),
        }
    }
}

/// The protected handler.
async fn edit(
    State(host): State<Arc<Host>>,
    who: Principal,
    Path(note): Path<String>,
) -> StatusCode {
    let facts = Facts::new()
        .attr("owner", Facts::entity_of(&host.owner(&note)))
        .attr("level", 1);
    let checked = host
        .jf
        .check(
            &who,
            &Action::new("edit"),
            &Resource::new("Notes::Note", note),
            &facts,
        )
        .await;
    match checked {
        Ok(c) => match (c.decision, c.audit) {
            (Decision::Allow, None | Some(Ok(()))) => {
                host.edits.fetch_add(1, Ordering::SeqCst);
                StatusCode::OK
            }
            // Fail-closed audit delivery: no unaudited edit.
            (Decision::Allow, Some(Err(_))) => StatusCode::SERVICE_UNAVAILABLE,
            (Decision::Deny, _) => StatusCode::FORBIDDEN,
        },
        Err(_) => StatusCode::SERVICE_UNAVAILABLE,
    }
}

async fn setup(sink: &Arc<Sink>, store: Arc<dyn PolicyStore>) -> (FakeIdp, App, Arc<Host>) {
    let idp = FakeIdp::start().await;
    let provider =
        ProviderConfig::new(&idp.issuer, CLIENT_ID, REDIRECT_URL).with_secret(APP_SECRET);
    let sessions = Arc::new(Store::default());
    let clock = Arc::new(ManualClock::new(SystemTime::now()));
    let audit: AuditMode = required(sink, &Decide::new(OnFail::Proceed));
    let jf = Janiform::new(
        Config {
            provider,
            session_ttl: SESSION_TTL,
        },
        sessions.clone(),
        audit,
    )
    .unwrap()
    .with_clock(clock.clone())
    .with_policies(store);
    let routes = jf.routes().await.unwrap();
    let layer = jf.layer();
    let host = Arc::new(Host {
        jf,
        issuer: idp.issuer.clone(),
        edits: AtomicUsize::new(0),
    });
    let router = Router::new()
        .route("/notes/{note}/edit", post(edit))
        .with_state(host.clone())
        .nest("/auth", routes)
        .layer(layer);
    let app = App {
        router,
        store: sessions,
        clock,
    };
    (idp, app, host)
}

fn owner_edits() -> Arc<dyn PolicyStore> {
    Arc::new(MemoryPolicyStore::new(policies(OWNER_EDITS)))
}

async fn sign_in(idp: &FakeIdp, app: &App) -> Browser {
    let mut b = Browser::default();
    let authorize = b.start_login(app).await;
    let callback = idp.sign_in(&authorize).await;
    assert_eq!(b.get(app, &callback).await.status(), StatusCode::SEE_OTHER);
    b
}

async fn edit_note(b: &mut Browser, app: &App, note: &str) -> StatusCode {
    b.send(app, Method::POST, &format!("/notes/{note}/edit"))
        .await
        .status()
}

#[tokio::test]
async fn case_15_allow_edits_and_deny_does_not() {
    let sink = Sink::acking();
    let (idp, app, host) = setup(&sink, owner_edits()).await;
    let mut b = sign_in(&idp, &app).await;

    assert_eq!(edit_note(&mut b, &app, "mine").await, StatusCode::OK);
    assert_eq!(host.edits.load(Ordering::SeqCst), 1);
    assert_eq!(
        edit_note(&mut b, &app, "theirs").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(host.edits.load(Ordering::SeqCst), 1);
    let mut stranger = Browser::default();
    assert_eq!(
        edit_note(&mut stranger, &app, "mine").await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(host.edits.load(Ordering::SeqCst), 1);
    let checks = sink
        .records()
        .iter()
        .filter(|r| r.point == AuditPoint::Check)
        .count();
    assert_eq!(checks, 2);
}

#[tokio::test]
async fn case_15_an_allow_whose_audit_write_failed_is_not_performed() {
    let sink = Sink::failing_at(&[AuditPoint::Check]);
    let (idp, app, host) = setup(&sink, owner_edits()).await;
    let mut b = sign_in(&idp, &app).await;
    assert_eq!(
        edit_note(&mut b, &app, "mine").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(host.edits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn case_15_a_check_error_is_not_performed() {
    let sink = Sink::acking();
    let (idp, app, host) = setup(&sink, Arc::new(BrokenStore)).await;
    let mut b = sign_in(&idp, &app).await;
    assert_eq!(
        edit_note(&mut b, &app, "mine").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(host.edits.load(Ordering::SeqCst), 0);
}
