# Changelog

Changes to janiform's public API, newest first. Each release lists what it
adds, and under **Breaks** what a host that built against the previous
release has to change.

## Unreleased

### Added
- `AuditMode::Required` is accepted by `Janiform::new()`. Every login,
  callback and logout outcome is written to the host's `AuditSink` as an
  `AuditRecord`, and a failed write goes to the host's `OnAuditFailure`,
  whose `Proceed` or `Reject(status)` holds. See ADR-0006.
- On a host `Reject`, the `janiform::audit` tracing event for login and
  callback reports `outcome = "rejected"`, `reason = "audit_write"`, so the
  tracing stream and the sink agree about what the browser got.

### Breaks
- `ConfigError::AuditModeUnsupported` is removed. `Janiform::new()` no
  longer refuses `AuditMode::Required`, so a host that matched on this
  variant drops that arm.
