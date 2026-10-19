# Changelog

Changes to janiform's public API, newest first. Each release lists what it
adds, and under **Breaks** what a host that built against the previous
release has to change.

## Unreleased

### Added
- `Janiform::check(&principal, &action, &resource, &facts)` evaluates the
  host's Cedar policies and returns `Checked` with `Decision::Allow` or
  `Decision::Deny`; the host enforces it. Any policy evaluation error makes
  the decision `Deny`. `CheckError` reports a check that could not be
  decided: `NotConfigured`, `PolicyStore`, `InvalidRequest`. Each check
  emits one `janiform::audit` event (`point = "check"`). See ADR-0007.
- `AuditPoint::Check`, and `decision`, `action` and `resource` on
  `AuditRecord`. With `AuditMode::Required`, each check writes one record
  and returns the write's result in `Checked.audit` without consulting
  `OnAuditFailure`; a check that ends in a `CheckError` writes one `Error`
  record. See ADR-0007.
- `Policies::parse(policy_src, schema_src)` parses Cedar policies and a
  schema and validates them strictly; `PolicyError` says what was refused.
  The host schema refers to `Janiform::Principal` and declares nothing in
  the `Janiform` namespace, which is reserved for janiform. Every action
  that names principal types includes `Janiform::Principal`, and at least
  one action applies to it; a schema that breaks either is refused.
- `PolicyStore` (with `PolicyStoreError`), read once per check, and
  `MemoryPolicyStore`, whose `replace` puts a new `Policies` in force from
  the next check on, gated by optional `Probe`s (`ReplaceError`).
  `Janiform::with_policies` attaches a store.
- `Action`, `Resource`, `Facts`, `FactValue` and `EntityRef` describe a
  check. `Facts::entity_of(&principal)` names a principal the way the check
  does.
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
