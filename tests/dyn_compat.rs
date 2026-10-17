//! The host-supplied traits must stay dyn-compatible: janiform holds them
//! as `Arc<dyn Trait>`. This file failing to compile is the failure.

use std::sync::Arc;

use janiform::{
    AuditError, AuditPoint, AuditRecord, AuditSink, BoxFut, Clock, MemorySessionStore,
    OnAuditFailure, OnFail, SessionStore, SystemClock,
};

struct NullSink;

impl AuditSink for NullSink {
    fn write(&self, _rec: AuditRecord) -> BoxFut<'_, Result<(), AuditError>> {
        Box::pin(async { Ok(()) })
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
}
