# Changelog

Changes to janiform's public API, newest first. Each release lists what it
adds, and under **Breaks** what a host that built against the previous
release has to change.

## Unreleased

### Added
- `require_principal()` returns `RequirePrincipalLayer` (its service is
  `RequirePrincipalService`), a layer a host puts on a whole subtree,
  inside `Janiform::layer()`. It refuses a request that carries no
  `Principal` with the extractor's own 401 and passes every other request
  through, so a nested service or handler that never asks for a principal
  is not served to anyone. `PrincipalLayer` still never rejects. Add it
  with `route_layer` as the last call on the assembled subtree: a route
  added after it, or the subtree's fallback, is not guarded. Placed
  outside `layer()`, it refuses every request. See ADR-0009.
- The callback refetches the provider's signing keys when an ID token's
  header names a key id the cached set lacks and its unverified claims
  could pass, so a key rotation at the provider no longer needs a restart.
  The fetched set replaces the cached one. Fetches run one at a time, at
  most once per `ProviderConfig::jwks_refetch_interval` on the host clock
  (default `DEFAULT_JWKS_REFETCH_INTERVAL`, 60 s; set with
  `ProviderConfig::with_jwks_refetch_interval`), and each emits a
  `tracing` info event, "signing key set refetched", with its outcome and
  key counts. Refusals keep the `id_token_invalid` tag. See ADR-0008.
- `Janiform::check(&principal, &action, &resource, &facts)` evaluates the
  host's Cedar policies and returns `Checked` with `Decision::Allow` or
  `Decision::Deny`; the host enforces it. Any policy evaluation error makes
  the decision `Deny`. `CheckError` reports a check that could not be
  decided: `NotConfigured`, `PolicyStore`, `InvalidRequest`, and
  `AuditUnacknowledged` for an Allow whose required audit record was not
  acknowledged. Each check emits one `janiform::audit` event
  (`point = "check"`). See ADR-0007.
- `AuditPoint::Check`, and `decision`, `action` and `resource` on
  `AuditRecord`. With `AuditMode::Required`, each check writes one record
  and waits for the sink, without consulting `OnAuditFailure`. An Allow
  the sink did not acknowledge is returned as
  `CheckError::AuditUnacknowledged { decision, error }`, so a host that
  reads only the decision fails closed; a Deny is returned with the
  write's result in `Checked.audit`. A check that ends in any other
  `CheckError` writes one `Error` record; for `AuditUnacknowledged` the
  only record is the `Ok` Allow the sink did not acknowledge. See ADR-0007.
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
