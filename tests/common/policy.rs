//! A host's Cedar schema and policies for the check tests.

#![allow(dead_code)] // each test binary uses a different part of this

use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use http::{header, Request};
use janiform::{
    Action, AuditMode, BoxFut, Config, Decision, Facts, IssuerId, Janiform, ManualClock,
    MemoryPolicyStore, MemorySessionStore, Policies, PolicyStore, PolicyStoreError, Principal,
    ProviderConfig, Resource, SessionDigest, SessionId, SessionRecord, SessionStore, SubjectId,
    VerifiedPrincipal, SESSION_COOKIE,
};
use tower::{Layer, ServiceExt};

/// Notes owned by a principal, with a numeric level, and folders, which
/// have no attributes; `read` and `edit` act on both and carry an optional
/// `tenant` in the context.
pub const SCHEMA: &str = r#"
namespace Notes {
    entity Note = { owner: Janiform::Principal, level: Long };
    entity Folder;
}
action read, edit appliesTo {
    principal: [Janiform::Principal],
    resource: [Notes::Note, Notes::Folder],
    context: { tenant?: String },
};
"#;

/// Parses `src` against [`SCHEMA`], panicking if it does not validate.
pub fn policies(src: &str) -> Policies {
    Policies::parse(src, SCHEMA).expect("test policies validate")
}

pub const ISSUER: &str = "https://idp.test";

/// The session id of every caller [`caller_of`] signs in.
pub const CALLER_SESSION: &str = "s-caller";

/// The person `subject` of [`ISSUER`], as the host names one: not signed
/// in, so not a caller.
pub fn person(subject: &str) -> Principal {
    person_of(ISSUER, subject)
}

/// The person `subject` of `issuer`, as the host names one.
pub fn person_of(issuer: &str, subject: &str) -> Principal {
    Principal {
        subject: SubjectId::new(subject),
        issuer: IssuerId::new(issuer),
        session: None,
    }
}

/// `subject` of [`ISSUER`], signed in; see [`caller_of`].
pub async fn caller(subject: &str) -> VerifiedPrincipal {
    caller_of(ISSUER, subject).await
}

/// `subject` of `issuer`, signed in, as a handler receives a caller: a live
/// session for them is stored, and a request carrying its cookie passes
/// through the principal layer of a janiform whose provider is `issuer`,
/// which attaches the caller.
pub async fn caller_of(issuer: &str, subject: &str) -> VerifiedPrincipal {
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let id = SessionId::new(CALLER_SESSION);
    let sessions = Arc::new(MemorySessionStore::default());
    sessions
        .save(
            SessionRecord {
                digest: SessionDigest::of(&id),
                subject: SubjectId::new(subject),
                issuer: IssuerId::new(issuer),
                expires_at: t0 + Duration::from_secs(3600),
                auth_time: None,
            },
            t0,
        )
        .await
        .expect("the memory store saves");
    let jf = janiform_on(issuer, sessions, AuditMode::DiagnosticOnly)
        .with_clock(Arc::new(ManualClock::new(t0)));
    let attached = tower::service_fn(|req: Request<()>| async move {
        Ok::<_, Infallible>(req.extensions().get::<VerifiedPrincipal>().cloned())
    });
    let req = Request::builder()
        .header(header::COOKIE, format!("{SESSION_COOKIE}={CALLER_SESSION}"))
        .body(())
        .expect("a valid request");
    jf.layer()
        .layer(attached)
        .oneshot(req)
        .await
        .unwrap_or_else(|never| match never {})
        .expect("a live session's cookie authenticates")
}

pub fn read() -> Action {
    Action::new("read")
}

pub fn note(id: &str) -> Resource {
    Resource::new("Notes::Note", id)
}

/// A folder: a resource whose type has no attributes, so it needs no facts.
pub fn folder(id: &str) -> Resource {
    Resource::new("Notes::Folder", id)
}

/// A janiform handle with `audit` and the given policy store. Checks never
/// talk to the provider, so it is a placeholder.
pub fn janiform_audited(store: Option<Arc<dyn PolicyStore>>, audit: AuditMode) -> Janiform {
    let sessions = Arc::new(MemorySessionStore::default());
    let jf = janiform_on("https://idp.invalid", sessions, audit);
    match store {
        Some(store) => jf.with_policies(store),
        None => jf,
    }
}

/// A janiform handle on `sessions` with `audit`, for the provider `issuer`,
/// which it never talks to: only a session from `issuer` authenticates.
fn janiform_on(issuer: &str, sessions: Arc<MemorySessionStore>, audit: AuditMode) -> Janiform {
    Janiform::new(
        Config {
            provider: ProviderConfig::new(issuer, "client", "https://app.invalid/auth/callback"),
            session_ttl: Duration::from_secs(3600),
        },
        sessions,
        audit,
    )
    .unwrap()
}

/// A janiform handle with diagnostic-only audit, checking against `store`.
pub fn janiform(store: Arc<dyn PolicyStore>) -> Janiform {
    janiform_audited(Some(store), AuditMode::DiagnosticOnly)
}

/// A janiform handle checking against a memory store holding `src`.
pub fn janiform_with(src: &str) -> (Janiform, Arc<MemoryPolicyStore>) {
    let store = Arc::new(MemoryPolicyStore::new(policies(src)));
    (janiform(store.clone()), store)
}

/// The decision for `who` reading folder `id`, with no facts.
pub async fn decide(jf: &Janiform, who: &VerifiedPrincipal, id: &str) -> Decision {
    jf.check(who, &read(), &folder(id), &Facts::new())
        .await
        .expect("check completes")
        .decision
}

/// A policy store that always fails.
pub struct BrokenStore;

#[derive(Debug, thiserror::Error)]
#[error("the test policy store is down")]
struct Down;

impl PolicyStore for BrokenStore {
    fn current(&self) -> BoxFut<'_, Result<Arc<Policies>, PolicyStoreError>> {
        Box::pin(async { Err(PolicyStoreError::Backend(Box::new(Down))) })
    }

    fn replace(&self, _policies: Policies) -> BoxFut<'_, Result<(), PolicyStoreError>> {
        Box::pin(async { Err(PolicyStoreError::Backend(Box::new(Down))) })
    }
}
