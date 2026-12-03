//! The host-supplied traits must stay dyn-compatible: janiform holds them
//! as `Arc<dyn Trait>`. This file failing to compile is the failure.

use std::sync::Arc;

use std::time::Duration;

use janiform::{
    AuditError, AuditPoint, AuditRecord, AuditSink, BoxFut, Clock, GrantStore, MemoryGrantStore,
    MemoryPendingStore, MemoryPolicyStore, MemorySessionStore, MemorySigningKeyStore,
    OnAuditFailure, OnFail, PendingBind, PendingKey, PendingMark, PendingPrincipal, PendingPut,
    PendingRow, PendingStore, PendingStoreError, PendingTake, Policies, PolicyStore,
    PolicyStoreError, SessionStore, SigningKeyStore, SystemClock,
};

/// A host-written pending store, with the trait's signatures written out:
/// every call names its row by a [`PendingKey`], never a bearer value, and
/// none is handed a clock reading (ADR-0024, Q2 and Q4).
struct NoPending;

impl PendingStore for NoPending {
    fn put(
        &self,
        _key: PendingKey,
        _row: PendingRow,
        _lifetime: Duration,
    ) -> BoxFut<'_, Result<PendingPut, PendingStoreError>> {
        Box::pin(async { Ok(PendingPut::AtCapacity) })
    }

    fn take(&self, _key: PendingKey) -> BoxFut<'_, Result<PendingTake, PendingStoreError>> {
        Box::pin(async { Ok(PendingTake::Unknown) })
    }

    fn bind(
        &self,
        _key: PendingKey,
        _who: PendingPrincipal,
    ) -> BoxFut<'_, Result<PendingBind, PendingStoreError>> {
        Box::pin(async { Ok(PendingBind::Gone) })
    }

    fn mark_stale(&self, _key: PendingKey) -> BoxFut<'_, Result<PendingMark, PendingStoreError>> {
        Box::pin(async { Ok(PendingMark::Gone) })
    }

    fn unmark_stale(&self, _key: PendingKey) -> BoxFut<'_, Result<(), PendingStoreError>> {
        Box::pin(async { Ok(()) })
    }

    fn remove(&self, _key: PendingKey) -> BoxFut<'_, Result<(), PendingStoreError>> {
        Box::pin(async { Ok(()) })
    }
}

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
    let _pending: Arc<dyn PendingStore> = Arc::new(MemoryPendingStore::new(Arc::new(SystemClock)));
    let _host_pending: Arc<dyn PendingStore> = Arc::new(NoPending);
}
