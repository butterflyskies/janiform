//! The host-supplied traits must stay dyn-compatible: janiform holds them
//! as `Arc<dyn Trait>`. This file failing to compile is the failure.

use std::sync::Arc;

use janiform::{
    AuditError, AuditPoint, AuditRecord, AuditSink, BoxFut, Clock, GrantStore, MemoryGrantStore,
    MemoryPolicyStore, MemorySessionStore, MemorySigningKeyStore, OnAuditFailure, OnFail, Policies,
    PolicyStore, PolicyStoreError, SessionStore, SigningKeyStore, SystemClock,
};

struct NullSink;

impl AuditSink for NullSink {
    fn write(&self, _rec: AuditRecord) -> BoxFut<'_, Result<(), AuditError>> {
        Box::pin(async { Ok(()) })
    }
}

struct NoPolicies;

impl PolicyStore for NoPolicies {
    fn current(&self) -> BoxFut<'_, Result<Arc<Policies>, PolicyStoreError>> {
        Box::pin(async { Err(PolicyStoreError::Empty) })
    }

    fn replace(&self, _policies: Policies) -> BoxFut<'_, Result<(), PolicyStoreError>> {
        Box::pin(async { Err(PolicyStoreError::Backend("read-only".into())) })
    }
}

struct AlwaysProceed;

impl OnAuditFailure for AlwaysProceed {
    fn decide(&self, _at: AuditPoint, _err: &AuditError) -> OnFail {
        OnFail::Proceed
    }
}

#[test]
fn host_traits_are_dyn_compatible() {
    let _store: Arc<dyn SessionStore> = Arc::new(MemorySessionStore::default());
    let _sink: Arc<dyn AuditSink> = Arc::new(NullSink);
    let _on_fail: Arc<dyn OnAuditFailure> = Arc::new(AlwaysProceed);
    let _clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let policies = Policies::parse(
        "",
        "entity Doc; action read appliesTo { principal: [Janiform::Principal], resource: [Doc] };",
    )
    .unwrap();
    let _policies: Arc<dyn PolicyStore> = Arc::new(MemoryPolicyStore::new(policies));
    let _host_policies: Arc<dyn PolicyStore> = Arc::new(NoPolicies);
    let _keys: Arc<dyn SigningKeyStore> = Arc::new(MemorySigningKeyStore::default());
    let _grants: Arc<dyn GrantStore> = Arc::new(MemoryGrantStore::default());
}
