# ADR-0001: The principal layer never rejects and is not an audit point

## Status
Accepted

Note (janiform#243): the layer now attaches a `VerifiedPrincipal`, which
holds the `Principal` and which only janiform's authentication makes, and
the extractor is `VerifiedPrincipal`; `Principal` is no longer an
extractor. Where this ADR names the `Principal` extractor or extension,
read `VerifiedPrincipal`. The decision is unchanged.

## Context
Janiform puts a tower layer in front of the host's router. On every request the
layer reads the session cookie, loads the session from the host's store, and
checks that the session has not expired. The layer has to do something when
that fails: the cookie is missing, ambiguous, unknown, revoked or expired, or
the store errors.

A router usually serves both public and protected routes: the login and
callback routes themselves, health checks, static assets, landing pages. One
layer wraps all of them. If the layer answered 401 whenever no session
resolved, every public route would need to be carved out of it, and a
forgotten carve-out would fail closed somewhere nobody expected, or fail open
when someone widened the carve-outs to make it work.

Audit raises a related question. In required-audit mode
(`AuditMode::Required`) the host's audit sink must acknowledge a record
before the request goes on. An early draft also made the layer an audit point
(`AuditPoint::Layer`), so a record would have been written for every request
that carried a session. Required audit is there to record decisions and
changes of state: someone logged in, a session was created or ended, a policy
check allowed or denied an action. A layer that attaches a principal from a
session that already exists makes no decision and changes no state.

## Decision
- The layer never rejects. It attaches a `Principal` when the cookie
  resolves to a live session, and attaches nothing otherwise. Missing,
  ambiguous, unknown, revoked and expired sessions, and store errors, all
  look the same downstream: there is no principal.
- Access is enforced where it is needed. A handler that requires a caller
  takes `Principal` as an extractor, and the extractor answers 401 when none
  is attached. A host may also enforce access itself, for example with a
  route-scoped guard.
- The layer is not an audit point. `AuditPoint` has `Login`, `Callback`,
  `Logout` and `Check`. Each audit point follows the failure contract of its
  own operation: at login, callback and logout the host's `OnAuditFailure`
  decides whether a failed write rejects that operation; a policy check
  returns the write's result to its caller with the decision instead
  (ADR-0007).
- The layer owns the `Principal` extension. It removes any `Principal`
  already on the request before it resolves, so a value some earlier layer
  attached can never reach a handler unless this lookup authenticated it.

## Alternatives considered
- **A rejecting layer (401 in middleware).** This needs an allowlist of public
  routes, and it fails badly in both directions when the allowlist drifts
  from the router. It also makes the layer's position in the stack
  significant to security, which makes it harder to reason about.
- **Auditing every request at the layer.** In required mode this would put an
  acknowledged write on the hot path of every authenticated request, and an
  audit-sink outage would take down all authenticated reads, not just the
  operations that change state. The records would mostly repeat "a session
  that already existed was used" without recording any decision.
- **Distinct downstream signals for each failure reason** (expired versus
  revoked, for example). This tells a probing client which case it hit, and
  it widens the public API before any handler needs the information. The
  reasons are logged at `debug`/`warn` through `tracing` for operators.

## Consequences
- Public and protected routes share one router and one layer with no
  allowlist.
- A protected handler that forgets the `Principal` extractor is unprotected.
  The type system cannot catch that, so tests should hit protected routes
  without a session. ADR-0009 adds `require_principal()`, a layer a host
  puts on a whole subtree inside this one, so that nothing in the subtree
  is served without a principal, whether or not its handlers ask for one.
  This layer still never rejects.
- Audit volume grows with logins, logouts and policy decisions, not with
  traffic.
- The failure contract stays local: a failed audit write can only block the
  operation it records.
