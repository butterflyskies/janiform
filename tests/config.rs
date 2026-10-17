use std::sync::Arc;
use std::time::Duration;

use janiform::{
    AuditError, AuditMode, AuditPoint, AuditRecord, AuditSink, BoxFut, Config, ConfigError,
    Janiform, MemorySessionStore, OnAuditFailure, OnFail, ProviderConfig,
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

fn config(session_ttl: Duration) -> Config {
    Config {
        provider: ProviderConfig::new("https://idp.test", "app", "https://app.test/callback"),
        session_ttl,
    }
}

fn build(cfg: Config, audit: AuditMode) -> Result<Janiform, ConfigError> {
    Janiform::new(cfg, Arc::new(MemorySessionStore::default()), audit)
}

#[test]
fn diagnostic_only_is_accepted() {
    assert!(build(config(Duration::from_secs(3600)), AuditMode::DiagnosticOnly).is_ok());
}

#[test]
fn required_audit_is_rejected_until_increment_2() {
    let audit = AuditMode::Required {
        sink: Arc::new(NullSink),
        on_fail: Arc::new(AlwaysProceed),
    };
    let err = build(config(Duration::from_secs(3600)), audit)
        .err()
        .expect("Required audit must be rejected");
    assert_eq!(err, ConfigError::AuditModeUnsupported);
}

#[test]
fn zero_session_ttl_is_rejected() {
    let err = build(config(Duration::ZERO), AuditMode::DiagnosticOnly)
        .err()
        .expect("zero session_ttl must be rejected");
    assert_eq!(err, ConfigError::ZeroSessionTtl);
}

#[test]
fn provider_debug_redacts_the_secret() {
    let p = ProviderConfig::new("https://idp.test", "app", "https://app.test/callback")
        .with_secret("not-for-logs");
    let shown = format!("{p:?}");
    assert!(!shown.contains("not-for-logs"), "{shown}");
    assert!(shown.contains("<redacted>"), "{shown}");
}
