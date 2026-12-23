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
fn required_audit_is_accepted() {
    let audit = AuditMode::Required {
        sink: Arc::new(NullSink),
        on_fail: Arc::new(AlwaysProceed),
    };
    assert!(build(config(Duration::from_secs(3600)), audit).is_ok());
}

#[test]
fn zero_session_ttl_is_rejected() {
    let err = build(config(Duration::ZERO), AuditMode::DiagnosticOnly)
        .err()
        .expect("zero session_ttl must be rejected");
    assert_eq!(err, ConfigError::ZeroSessionTtl);
}

#[test]
fn a_session_ttl_below_one_second_is_rejected() {
    // The browser would be told `Max-Age=0`, or keep the cookie of a
    // session that is over (#233).
    let second = Duration::from_secs(1);
    for d in [
        Duration::from_nanos(1),
        Duration::from_millis(500),
        second - Duration::from_nanos(1),
    ] {
        let err = build(config(d), AuditMode::DiagnosticOnly)
            .err()
            .expect("a session_ttl below one second must be rejected");
        assert_eq!(err, ConfigError::SessionTtlBelowOneSecond, "{d:?}");
    }
    assert!(build(config(second), AuditMode::DiagnosticOnly).is_ok());
}

#[test]
fn a_session_ttl_over_the_limit_is_rejected() {
    // 2^52 s is the most; it is added to a clock when a session is made
    // (#84), and anything longer was accepted before.
    let most = Duration::from_secs(1 << 52);
    for d in [most + Duration::from_nanos(1), Duration::MAX] {
        let err = build(config(d), AuditMode::DiagnosticOnly)
            .err()
            .expect("a session_ttl over the limit must be rejected");
        assert_eq!(
            err,
            ConfigError::DurationTooLong {
                setting: "session_ttl"
            }
        );
    }
    assert!(build(config(most), AuditMode::DiagnosticOnly).is_ok());
}

#[test]
fn provider_debug_redacts_the_secret() {
    let p = ProviderConfig::new("https://idp.test", "app", "https://app.test/callback")
        .with_secret("not-for-logs");
    let shown = format!("{p:?}");
    assert!(!shown.contains("not-for-logs"), "{shown}");
    assert!(shown.contains("<redacted>"), "{shown}");
}

#[test]
fn the_jwks_refetch_interval_defaults_to_a_minute_and_can_be_set() {
    let p = ProviderConfig::new("https://idp.test", "app", "https://app.test/callback");
    assert_eq!(p.jwks_refetch_interval, Duration::from_secs(60));
    assert_eq!(
        p.jwks_refetch_interval,
        janiform::DEFAULT_JWKS_REFETCH_INTERVAL
    );
    let p = p.with_jwks_refetch_interval(Duration::from_secs(5));
    assert_eq!(p.jwks_refetch_interval, Duration::from_secs(5));
}
