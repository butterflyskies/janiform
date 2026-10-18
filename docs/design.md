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
| Authorization | A decision for a principal, an action and a resource (planned; see [Policy](#policy-planned)) |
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
  none is attached.

The host supplies the things only it can know or own:

- **Storage.** Sessions, and later tokens and policies, sit behind traits.
  The host brings its own backend.
- **Domain facts.** Resource ownership, tenant membership and other facts
  about the application's data come from the host. The host does not
  implement policy machinery; it hands janiform the facts a decision needs.
- **Enforcement.** The host enforces a decision at its own operation.
  janiform decides; it does not run the operation.
- **The audit pipeline.** The host owns the combined record of what its
  application did. janiform contributes its own events to it (see
  [The audit boundary](#the-audit-boundary-permitted-is-not-completed)).

janiform owns the protocol work behind the routes, the session lifecycle,
the decision itself once policy lands, and the events that report them.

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

## The audit contract is the host's choice

Whether a failed audit write should stop a request is a choice for the
host, not one policy janiform imposes on every application. Diagnostic
events and required, acknowledged audit delivery are different guarantees,
and a host picks the one it needs:

- With diagnostic delivery, janiform emits `tracing` events only.
- With required delivery, each audit point is also written to the host's
  sink, and a failed write is visible to the host, so it can enforce its
  own fail-closed rule. At janiform's own session transitions (login,
  callback and logout), a host-supplied hook decides whether the request
  proceeds or is rejected.
- The principal layer is not an audit point. Attaching identity from an
  existing session is neither a session transition nor a decision, so the
  layer stays non-rejecting and needs no acknowledged write. A later layer
  that changed session state would be reviewed as a transition of its own.

How this is built, including the order of each write relative to the state
change it records, is in [ADR-0006](adr/0006-required-audit-delivery.md).

## Policy (planned)

Nothing in this section is merged. It describes the direction of work in
progress.

- **Engine.** The policy engine is Cedar (the `cedar-policy` crate),
  selected by the maintainer. ADR-0007 will record the selection when the
  policy work lands.
- **Check.** A host will ask for a decision with
  `check(principal, action, resource, facts)`, where the facts are the
  host's domain facts for this request. The answer is allow or deny, and
  the host enforces it. The exact signature is not settled.
- **Errors.** The planned `check` returns a `Result`, so an evaluation
  error is distinct from a decision.
- **Audit.** `check` becomes an audit point when policy lands
  ([ADR-0001](adr/0001-non-rejecting-principal-layer.md)). Under required
  delivery, a failed write is reported in the result of `check` rather than
  failing it, so the host decides what it means.
- **Policy changes.** A policy change between two requests is meant to take
  effect on the second: a session does not freeze permissions. How policies
  are supplied and updated is not designed yet.

## How work is scoped

Before code is written for a feature, three things are written down: the
public Rust signatures, one host example, and the acceptance cases, as
testable "passes when" statements.

The first slice was one real OpenID Connect login, through a session, to a
protected handler in a small host application, built in two increments:
identity and sessions first, then policy and enforcement with one
policy-protected operation. Kept out of that slice: SAML, a generic console
framework, tracking of application transactions, and an empty management
API. janiform is planned to have a management API of its own; its shape is
not designed yet, and each management endpoint is meant to arrive with the
capability it administers.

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

The policy and enforcement increment (planned) passes when trusted host
facts go into `check`, allow or deny comes out, and the host enforces it;
when a policy change between requests takes effect; and when, with a
required sink failing at login, the host hook's choice holds: proceed
completes the login, reject returns its status.

A principal present on a request is not evidence of isolation between
callers. Isolation is shown only once policy and enforcement are in place,
and a new guarantee needs new acceptance cases.

## Open questions

- Audit delivery beyond the contract above: retrying and buffering in the
  sink.
- How policies are supplied and updated (see [Policy](#policy-planned)).
- The shape of the management API.
