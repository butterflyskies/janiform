# ADR-0006: Required audit delivery at login, callback and logout

## Status
Accepted

## Context
`AuditMode::Required` lets a host demand that every audit point be written
to its own `AuditSink` and acknowledged, and lets it decide through
`OnAuditFailure` what happens to a request whose write fails: `Proceed`, or
`Reject(status)`. This ADR covers the audit points at the login, callback
and logout routes (ADR-0001); the principal layer is not an audit point. A
policy check is one as well, and ADR-0007 records what a failed write
does there, without `OnAuditFailure`.

Each route changes state: login adds a pending login, the callback creates a
session, logout revokes one. Where the write sits relative to that change
decides what a failed or slow write can do:

- A write after the state change cannot stop the change, so `Reject` would
  only alter the status code while the session or pending login stays.
- A write before the state change lets `Reject` stop it, but at logout it
  would also let a slow or failing sink keep a session alive that the user
  asked to end.

## Decision
- **One record per outcome.** Every outcome that emits a `janiform::audit`
  `tracing` event (ok, rejected, error) also writes one `AuditRecord`. The
  `tracing` events are emitted in both audit modes, at the same points as in
  `DiagnosticOnly`; only a host `Reject` changes what the event reports.
- **The record.** `point`, `outcome`, `reason` (the stable tag the `tracing`
  event carries), and `subject` and `issuer` when the request is tied to a
  verified caller. It never carries the session id, which is a bearer
  secret. `at` is read from the clock janiform was given (ADR-0004).
- **Login:** record the pending login, then write. On `Reject`, the pending
  entry is removed and the response has the host's status and no login
  cookie, so the browser cannot complete a login whose start was not
  audited. Removal is awaited; a failed removal leaves an orphan to expire.
  A request canceled while its write is pending can also hold a slot until
  the store's next call after expiry (ADR-0024 Q3); no drop guard can await
  a store call. A failed pending write sends no browser on and records
  `Error`/`pending_store`.
- **Callback:** verify the ID token, then write, then save the session. On
  `Reject`, no session is saved and no session cookie is set. If the save
  fails, a second record (`Error`, `session_store`) is written, so a log
  that holds the ok record also shows that the login did not complete. It
  is written after every save failure: when the first write was
  acknowledged, and also when it failed and the host chose `Proceed`. In
  that second case `OnAuditFailure` is asked twice for one callback, and
  its answer to the second write decides the response.
- **Logout:** revoke the session, then await the write, then answer. The
  session is invalid while the write runs, whatever the sink does.
- **What `Reject` changes.** The host's status replaces janiform's, both on
  requests janiform was completing and on requests it had already refused.
  A cookie janiform's own response clears is still cleared: the session
  cookie at a completed logout. A rejected callback whose take answered,
  with a login or with `Expired` or `Unknown`, clears the login cookie,
  including after a token exchange or session store error: that login can
  no longer finish. A failed
  pending-store take instead keeps the cookie, even on audit Reject:
  a retry can finish if the take did not commit (ADR-0024 Q3). So does a
  callback refused before the take, with no `state` or another login's: the
  cookie may name a newer login that can still finish (ADR-0005). A
  rejected request never gains a cookie. `Proceed` leaves the response as
  janiform would have sent it.
- **No timeout.** Janiform puts no timeout on a write. A hanging write holds
  the request open. A sink that can stall bounds its own writes and returns
  an error, which then goes to `OnAuditFailure` at the routes. At a
  check it turns an `Allow` into `CheckError::AuditUnacknowledged` and is
  reported in `Checked.audit` next to a `Deny` (ADR-0007).

## Alternatives considered
- **Write after the session is saved at the callback.** `Reject` could then
  not prevent the session, only hide its cookie, leaving a live session in
  the store that nobody holds a record of.
- **Write before revoking at logout.** A sink outage combined with `Reject`
  would leave the session valid after the user logged out.
- **A janiform-side write timeout.** Janiform would have to choose a bound
  and a status for every host. The sink knows its backend and can bound
  its own writes.
- **The session id in the record.** It is the session cookie's value.
  Anyone who can read the audit log could then act as the user.

## Consequences
- A host with `Reject` gets no session, pending login or cookie that its
  audit log does not account for.
- Audit latency is added to every login, callback and logout response.
- With a sink that acknowledges the callback write and a store whose save
  then fails, the log holds an ok record followed by an error record for
  the same callback.
- The ok `tracing` event for login and callback is emitted after the write
  (and, at callback, after the session is saved), while the record is
  written before. When that write fails and the host rejects, the request
  answers with the host's status and the event says so instead: `outcome =
  "rejected"`, `reason = "audit_write"`. The tracing stream then agrees
  with what the browser got. The failed write itself is logged at `warn`.
