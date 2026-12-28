# janiform design

This page sets out what janiform is for, how its responsibilities divide
between janiform and the application that embeds it, and where it is
headed. It is design direction, not a record of what has been built. The
decisions that have been built are recorded as ADRs in [`adr/`](adr/), and
where this page and an ADR disagree, the ADR is right. Anything described
here as planned does not exist on `main` yet.

## What janiform is

janiform is a Rust library that an MCP application embeds to get identity,
sessions, policy and audit. It runs inside the host application's process.
It is not a service: there is no separate janiform server to deploy, call
over the network or keep available. It is a separate component in the
design, with its own boundaries, but not a separate process.

The host application configures janiform, mounts the routes and the tower
layer it provides, and from then on its handlers receive a verified
`Principal` rather than tokens or claims. The host asks janiform for
decisions and records the outcomes of its own operations in its own audit
pipeline.

janiform is meant to be reusable by any MCP application. It was written
with one host in mind first (pali), but no host application's types appear
in its public API.

## Four concerns

janiform covers four concerns:

| Concern | What janiform provides |
|---|---|
| Authentication and identity | Resolving the caller to a `Principal` |
| Authorization | A decision for a principal, an action and a resource (see [Policy](#policy)) |
| Session lifecycle | Creating, expiring and revoking sessions |
| Audit and accounting | Events for its own decisions and session changes (see [The audit boundary](#the-audit-boundary-permitted-is-not-completed)) |

Configuration and administration cut across all four: identity providers
and identity mappings, policies, sessions and credentials, and access to
audit records.

## What the host supplies and what janiform owns

janiform has two faces. Toward an identity provider it speaks OpenID
Connect. Toward the host application it offers a small Rust surface:

- an axum `Router` to mount, with the login, callback and logout routes;
- a tower layer that attaches a typed `Principal` to the request
  extensions when the request carries a live session, and attaches nothing
  otherwise ([ADR-0001](adr/0001-non-rejecting-principal-layer.md));
- an extractor that gives a handler the `Principal`, or answers 401 when
  none is attached;
- `require_principal()`, a layer a host puts on a whole subtree, inside the
  principal layer, so that nothing in it is served without a `Principal`:
  it refuses with the extractor's own 401 and passes every other request
  through unchanged
  ([ADR-0009](adr/0009-require-principal-for-a-subtree.md));
- `resource_server(resource).layer()`, the same principal layer for a resource server
  such as an MCP endpoint: it attaches a `Principal` when the request's
  `Authorization: Bearer` header carries a valid JWT access token
  (`typ: at+jwt`) from the configured issuer for this resource, and reads
  no cookie
  ([ADR-0010](adr/0010-bearer-resource-server-mode.md)).

The host supplies the things only it can know or own:

- **Storage.** Sessions, policies, and the authorization server's grants
  and signing keys sit behind traits.
  The host may bring its own backend for any of them. janiform ships an
  in-process store for each, and SQLite and Postgres stores for all four
  (built; ADR-0021 D90, ADR-0022 for the policy store's write side),
  with a lookup of a person's sessions, `SessionStore::sessions_of`
  (built, #122; ADR-0021, card P2).
- **Domain facts.** Resource ownership, tenant membership and other facts
  about the application's data come from the host. The host does not
  implement policy machinery; it hands janiform the facts a decision needs.
- **Enforcement.** The host enforces a decision at its own operation.
  janiform decides; it does not run the operation.
- **The audit pipeline.** The host owns the combined record of what its
  application did. janiform contributes its own events to it (see
  [The audit boundary](#the-audit-boundary-permitted-is-not-completed)).

janiform owns the protocol work behind the routes, the session lifecycle,
the policy decision itself, and the events that report them.

## Identity

OpenID Connect is the identity protocol janiform implements. It implements
it against an identity and session boundary that does not depend on the
protocol:

- No OpenID Connect token or claim type appears in the application-facing
  API. A handler sees a `Principal`, not the token it came from.
- That boundary is what leaves room for another protocol, such as SAML,
  later: an adapter for it would map verified identity into the same
  contract. There is no SAML stub or placeholder adapter, and the
  extension point is not a claim that SAML compatibility has been shown.
- No host application's types appear in the public API either.
- `Principal` carries no tenant. Tenant membership is a host fact, supplied
  to a decision like any other domain fact, never part of the identity.

Host facts are inputs to a decision. They are never identity, and they do
not stand in for it.

## The audit boundary: permitted is not completed

janiform can only report what it knows. Granting permission for an
operation is not the same as the operation happening:

| Claim | Who can make it |
|---|---|
| Allowed | janiform, in its decision event |
| Attempted, completed | The host application, which owns the operation's lifecycle |
| No outcome reported | Nobody: the operation is "unreported", which is not the same as failed |

So neither a janiform decision event nor a sink's acknowledgement of a
record claims that the application's operation committed. An operation
with no reported outcome is unreported, and a reader of the audit trail
should not treat it as a failure.

janiform emits its decision and session events as `tracing` events under
its own target. It installs no global subscriber; the host's subscriber
routes them. Operational logs may drop events, but audit records must not,
so a small `AuditSink` trait lets the host take durable, acknowledged
records as well.

## The host chooses the audit mode

Whether audit records must reach an acknowledging sink is a choice for the
host, not one policy janiform imposes on every application. Diagnostic
events and required, acknowledged audit delivery are different guarantees,
and a host picks the one it needs:

- With diagnostic delivery, janiform emits `tracing` events only.
- With required delivery, each audit point is also written to the host's
  sink and janiform waits for the answer. At janiform's own session
  transitions (login, callback and logout), a host-supplied hook decides
  whether a request whose write failed proceeds or is rejected. At a check
  the hook is not consulted: an `Allow` the sink did not acknowledge is
  returned as an error, not a decision, so the check fails closed whatever
  the host does (see Policy, below).
- The principal layer is not an audit point. Attaching identity from an
  existing session is neither a session transition nor a decision, so the
  layer stays non-rejecting and needs no acknowledged write. A later layer
  that changed session state would be reviewed as a transition of its own.

How this is built, including the order of each write relative to the state
change it records, is in [ADR-0006](adr/0006-required-audit-delivery.md).

## Policy

- **Engine.** Policies are Cedar, through the `cedar-policy` crate.
  [ADR-0007](adr/0007-check-and-cedar.md) records the selection. Policies
  are parsed together with a schema and validated against it before any
  store holds them.
- **Check.** A host asks for a decision with `Janiform::check(principal,
  action, resource, facts)`, an async method that returns
  `Result<Checked, CheckError>`. The facts are the host's trusted domain
  facts for this request. `Checked` carries the `decision`, `Allow` or
  `Deny`, and the `audit` result. The host enforces the decision.
- **Errors.** No store attached, a store failure, or a request that does
  not fit the schema returns a `CheckError`, never a decision. A host
  treats each as a refusal.
- **Deny on error.** Cedar denies by default. A policy that raises an
  error at evaluation makes the decision `Deny`, with reason
  `policy_error`, so an erroring `forbid` cannot let a `permit` through.
- **Permitted, not performed.** `Decision::Allow` says the caller may
  perform the operation, not that it was performed or committed.
- **Audit.** Every check is an audit point. Under required delivery the
  check writes its record and awaits the sink before it returns. An
  `Allow` whose write failed is returned as the error
  `CheckError::AuditUnacknowledged`, never as a decision, so a host that
  reads only the decision does not proceed unaudited. A `Deny` whose write
  failed is returned as a decision, with the failure in `Checked.audit`.
  Every failed write is logged at `warn`.
  Under diagnostic-only audit nothing is written to a sink, and
  `Checked.audit` is `None`. A host that wraps `check` in its own timeout and gives up gets no
  decision, while the record, even an `Allow`, may already be in the sink.
- **Policy store.** Policies sit behind the host-supplied `PolicyStore`
  trait, read once on every check. Every store, `MemoryPolicyStore`
  in-process and the SQLite and Postgres ones, has a `replace()` that
  takes only validated `Policies` (ADR-0022). The host may
  register probes, requests a candidate set must evaluate without error,
  optionally with a required decision; `replace()` refuses a candidate that
  fails one and leaves the live set unchanged.
- **Policy changes.** A change takes effect on the next check, without a
  new login: a session does not freeze permissions.

## Authorization server (built through increment 6; first binding slice of 7)

janiform issues its own OAuth 2.1 access tokens for its
host's MCP resources (#25), with the company's identity provider still
the only place a person signs in. The design, with the decisions still
open for review, is on its own page,
[janiform as an authorization server](authorization-server.md), and the
decisions it rests on are proposed as ADR-0012 to ADR-0017.

| Increment of the plan | Status |
|---|---|
| 1 to 5: issuer core, client credentials, authorization code with consent, Client ID Metadata Documents, refresh and revocation | built |
| 6: the backend-neutral store contract (#73) and the Postgres grant and signing-key stores behind `postgres` (janiform#88) | built |
| 6b: the embedded SQLite grant and signing-key stores behind `sqlite`, on by default (janiform#72) | built |
| 7: certificate-bound tokens | static assertion-client binding implemented; certificate authentication and durable public binding deferred; [ADR-0026](adr/0026-certificate-bound-tokens.md) |

An owner task that refreshes each key set (ADR-0018, janiform#50) is
planned.

## How work is scoped

Before code is written for a feature, three things are written down: the
public Rust signatures, one host example, and the acceptance cases, as
testable "passes when" statements.

The first slice was one real OpenID Connect login, through a session, to a
protected handler in a small host application, built in two increments:
identity and sessions first, then policy and enforcement with one
policy-protected operation. Kept out of that slice: SAML, a generic console
framework, tracking of application transactions, and an empty management
API. janiform is planned to have a management API of its own. Its shape is
ADR-0020's: each capability arrives with its administrative methods on the
handle, and an admin router over those methods follows as its own
increment, before janiform is integrated with pali.

A host example for the policy increment looks like this in outline: a
handler takes the verified `Principal`, never claims or tokens; it loads
the resource, builds the facts the decision needs (the owner and the
tenant, say), asks `check`, and answers according to the decision. The
identity increment is the same application without the `check` call.

## Acceptance cases

The identity and session increment passes when:

- a login with the authorization code flow and PKCE succeeds against a
  controlled test provider, and the protected handler observes the verified
  principal from that login;
- the callback rejects a bad state, nonce, issuer or signature;
- one caller's session never authenticates another (session isolation,
  which is not access isolation);
- a session expires, and authenticating again works;
- logout invalidates the session;
- janiform's structured events reach a subscriber the host installed.

The test provider is a pinned, throwaway Dex instance per test run, with
fictional users, isolated from real identities and production credentials.
Bad responses for nonce, issuer and signature are forged, because a
successful Dex login does not prove rejection.

The policy and enforcement increment passes when trusted host
facts go into `check`, allow or deny comes out, and the host enforces it;
when a policy change between requests takes effect; and when, with a
required sink failing at login, the host hook's choice holds: proceed
completes the login, reject returns its status.

A principal present on a request is not evidence of isolation between
callers. Isolation is shown only once policy and enforcement are in place,
and a new guarantee needs new acceptance cases.

## Open questions

Each item below is planned: none of it exists on `main`.

- Audit delivery beyond the contract above: retrying and buffering in the
  sink.
- The admin router's endpoints (ADR-0020; janiform#90). The write side
  of the policy store, card P1, is built (ADR-0022, #108), and so is a
  lookup of a person's sessions, card P2 (#122); `revoke_subject`
  ending those sessions itself is not.
- More than one required scope for a resource (ADR-0015).
