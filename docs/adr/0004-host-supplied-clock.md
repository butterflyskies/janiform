# ADR-0004: Session expiry is judged against a host-supplied clock

## Status
Accepted

## Context
A session record carries `expires_at`, the first instant at which the
session is invalid. The principal layer decides on every request whether the
session is still live. The first version of the layer read
`SystemTime::now()` directly, which caused two problems:

- **The boundary could not be tested.** No test could put a request exactly
  at `expires_at`, so it was impossible to tell `now < expires_at` (correct:
  dead at the instant) from `now <= expires_at` (live for one extra instant).
  A mutation that flipped the comparison survived the test suite.
- **Expiry over time could not be tested quickly.** "The session expires, and
  then the user can sign in again" needs time to pass. With the real clock
  the test has to sleep, or set expiries a few milliseconds ahead and hope
  the scheduler cooperates.

## Decision
- A `Clock` trait (`fn now(&self) -> SystemTime`) is the only source of time
  for expiry decisions.
- `Janiform` holds an `Arc<dyn Clock>`. It defaults to `SystemClock`, which
  calls `SystemTime::now()`, and `Janiform::with_clock` replaces it. Hosts
  that do nothing get the real clock.
- `ManualClock` is a public clock that moves only when `set` or `advance` is
  called. Hosts can use it in their own tests too.
- Audit timestamps (`AuditRecord::at`) are not expiry decisions, so they
  still use the system time.

## Alternatives considered
- **A `now` parameter on every call.** The layer is a tower service with no
  natural place to pass it, and every host would have to supply one.
- **A global or thread-local test clock.** Tests running in parallel would
  interfere with each other, and a production build could pick up a
  test-only override.
- **A clock behind a cargo feature.** This makes the type of a public API
  depend on features, and tests could no longer exercise the shipped code
  path.

## Consequences
- Expiry tests are deterministic and do not sleep. A boundary test fails
  under the `<=` mutant.
- One more `Arc` clone per request. This is negligible next to the session
  store lookup.
- Time-dependent parts added later (the OIDC login lifetime, session
  creation, ID token expiry) are to read the same clock, so that login,
  expiry and re-login can be tested on one timeline.
