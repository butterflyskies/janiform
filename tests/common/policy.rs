//! A host's Cedar schema and policies for the check tests.

#![allow(dead_code)] // each test binary uses a different part of this

use std::sync::Arc;
use std::time::Duration;

use janiform::{
    Action, AuditMode, BoxFut, Config, Decision, Facts, IssuerId, Janiform, MemoryPolicyStore,
    MemorySessionStore, Policies, PolicyStore, PolicyStoreError, Principal, ProviderConfig,
    Resource, SessionId, SubjectId,
};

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

/// A verified caller of [`ISSUER`] with session `s-<subject>`.
pub fn caller(subject: &str) -> Principal {
    caller_of(ISSUER, subject)
}

pub fn caller_of(issuer: &str, subject: &str) -> Principal {
    Principal {
        subject: SubjectId::new(subject),
        issuer: IssuerId::new(issuer),
        session: Some(SessionId::new(format!("s-{subject}"))),
    }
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
    let jf = Janiform::new(
        Config {
            provider: ProviderConfig::new(
                "https://idp.invalid",
                "client",
                "https://app.invalid/auth/callback",
            ),
            session_ttl: Duration::from_secs(3600),
        },
        Arc::new(MemorySessionStore::default()),
        audit,
    )
    .unwrap();
    match store {
        Some(store) => jf.with_policies(store),
        None => jf,
    }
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
pub async fn decide(jf: &Janiform, who: &Principal, id: &str) -> Decision {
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
