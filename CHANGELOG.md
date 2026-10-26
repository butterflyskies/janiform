# Changelog

Changes to janiform's public API, newest first. Each release lists what it
adds, and under **Breaks** what a host that built against the previous
release has to change.

## Unreleased

### Added
- `Janiform::resource_server(&ProtectedResource)` builds a resource
  server: its bearer-mode `PrincipalLayer` (`layer()`), a router serving
  its protected resource metadata (RFC 9728) with `GET` at
  `/.well-known/oauth-protected-resource/<resource path>`, or at
  `/.well-known/oauth-protected-resource` alone only for a resource named
  by a bare origin (`metadata()`, merged at the root, outside
  `require_principal()`), and that metadata's URL (`metadata_url()`). The
  metadata routers of several path resources on one origin merge into one
  router. The document names the resource verbatim and
  `ProviderConfig::issuer_url` as its authorization server.
  `ProtectedResource::new(uri).with_scope(scope)` requires one scope of
  every token, listed in `scopes_supported`; a scope that is not one scope
  token, or is `offline_access`, fails with `OidcError::InvalidScope`.
  `RESOURCE_METADATA_PATH` is the well-known path. See ADR-0011.
- Under a bearer layer, `require_principal()` and the `Principal`
  extractor answer with `WWW-Authenticate: Bearer
  resource_metadata="<metadata URL>"`, plus `scope="<scope>"` when one is
  required: 401 when the request has no bearer token, 401 with
  `error="invalid_token"` when its token is refused, and 403 with
  `error="insufficient_scope"` when a valid token's `scope` claim lacks
  the required scope. Cookie mode still answers a bare 401. See ADR-0011.
- `Janiform::resource_server(&ProtectedResource::new(resource))` discovers
  the provider, and its `layer()` is a `PrincipalLayer` for a resource
  server, such as an MCP endpoint. It attaches a `Principal` when the request's one `Authorization: Bearer`
  header (one or more spaces before the token) carries a JWT access token whose header names an asymmetric
  algorithm and `typ` `at+jwt` (or `application/at+jwt`, in any case),
  whose signature verifies against the provider's published keys
  (refetched on an unknown key id, as at the callback), whose `iss` is
  `ProviderConfig::issuer_url`, whose `aud` contains `resource` verbatim,
  which is before `exp` and not before `nbf` on the host clock, and which
  names a `sub`. The principal is that `sub` and the configured issuer,
  with `session: None`. An ID token, a token in the query string, another
  scheme and the session cookie are not accepted, the `Authorization`
  header is removed before the inner service runs, and the layer never
  rejects: the extractor and `require_principal()` answer 401. A
  `resource` that is not an absolute URI, or has a fragment, fails with
  `OidcError::InvalidUrl { field: "resource", .. }`. See ADR-0010.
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
- No public type is `#[non_exhaustive]` any more: `AuditPoint`,
  `AuditOutcome`, `AuditRecord`, `ProviderConfig`, `FactValue`, `Checked`
  and every error enum. A host's `match` on them can be exhaustive, and a
  wildcard arm that now covers nothing draws an `unreachable_patterns`
  warning. From now on, a new variant or field on these types is a
  breaking change and is listed here.
- The `Principal` extractor's rejection is `PrincipalRejection`, not
  `StatusCode`, so that it can carry the bearer challenge. A host that
  extracts `Result<Principal, StatusCode>` takes
  `Result<Principal, PrincipalRejection>` and reads `status()`. See
  ADR-0011.
- `bearer_layer(resource)` is removed: build
  `resource_server(&ProtectedResource::new(resource))` and mount its
  `layer()`, merging its `metadata()` so the URL its challenges name is
  served. See ADR-0011.
- `resource_server` refuses a resource URI
  that is not an `https` URL with a host (or an `http` one whose host is
  `localhost`, in `127.0.0.0/8` or `[::1]`), that has a query or user
  information, whose host holds `"` or `\`, or whose path has a
  segment that begins with `:` or `*`, with `OidcError::InvalidUrl {
  field: "resource", .. }`, since no metadata URL that a challenge and a
  route can carry can be derived from it. See ADR-0011.
- `Principal.session` is `Option<SessionId>`: `Some` for a principal from
  a session, `None` for one from a bearer access token, which has no
  session. A host that reads `principal.session`, or builds a `Principal`
  with a struct literal, wraps or unwraps the `Option`. See ADR-0010.
- A bearer access token must carry every claim RFC 9068, section 2.2,
  requires: `iss`, `exp`, `aud`, `sub`, `client_id`, `iat` and `jti`. A
  token missing `iat`, `jti` or `client_id`, or carrying an empty `jti`
  or `client_id`, is refused. `iat` is checked only as a NumericDate,
  never against the host clock. `jti` is required but not tracked:
  janiform keeps no replay store. A provider whose access tokens omit
  one of these claims must add it. See ADR-0010.
- `ConfigError::AuditModeUnsupported` is removed. `Janiform::new()` no
  longer refuses `AuditMode::Required`, so a host that matched on this
  variant drops that arm.
