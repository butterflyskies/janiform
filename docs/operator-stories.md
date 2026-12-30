# Operator stories

These stories collect the operator outcomes behind the design, not a second
set of decisions. ADRs remain authoritative. They reconcile the
[base-functionality map][gap-map] with the recorded decisions and current docs.

## Reading the status

- **Current contract:** implemented on main at the baseline below, as its
  code and docs describe it; this document does not claim a fresh runtime
  check.
- **Decided, unbuilt:** the maintainer chose the outcome, but implementation
  and its acceptance evidence remain outstanding.
- **Proposed:** a design recommendation, not a maintainer commitment.
- **Open:** a question that must be answered before the outcome is promised.

A story carries one label for each part of its outcome, so one story can
hold several. An ADR whose status is Proposed can still describe built
behaviour; the label follows main, not the ADR's status line.

Baseline: main `cfb84bf`, with [ADR-0021][store-design] and
[ADR-0019][sqlite-design] as merged there; the pending store in OP-05,
OP-06 and OP-11 is read at main `9a990d6`, after
[ADR-0024](adr/0024-pending-state-in-the-store.md) was built. OP-15
reflects the JWT-SVID implementation in #253. Janiform is prerelease:
there are no users until a live announcement and record explicitly change
that status. A story here is not a release gate or a claim that a test passes.
The gap map remains [issue #90][gap-map]; story ids are references, not a
replacement work queue.

The planning sources are [issue #90][gap-map] and
[SPIFFE requirement #96][spiffe-issue], read on 2026-11-13.
Where the map leaves shared pending flows out on purpose, D93's decision
brings them in. The map's F1 phrase “every administrative act is
authorized” must be read with ADR-0020's distinction: public router calls
are policy-authorized; trusted handle calls are not.

| Map cards | Stories covering the operator outcome |
|---|---|
| F1 management | OP-07, OP-09, OP-10, OP-14 |
| F2 whole stores and migration | OP-02 through OP-06, OP-11 |
| P1 policies | OP-06, OP-09, OP-17 |
| P2 sessions | OP-06, OP-07 |
| P3 handle acts and lookups | OP-07, OP-09, OP-10 |
| P4 audit | OP-10, OP-14, OP-18 |
| P5 backup, restore and backend moves | OP-03, OP-04 |
| P6 emergency keys | OP-12 |
| P7 clients and scopes | OP-08 |
| D1 documentation truth | OP-16 |
| D2 runbooks and operator guide | OP-01, OP-02, OP-11, OP-13 |
| SPIFFE issue #96 | OP-15 |
| Shared pending flows (D93) | OP-05 |

## Deployment and lifecycle

### OP-01 — Know what I am deploying and who configures it

**Story:** As an operator, I need to distinguish the host application from
janiform, so I can identify which executable, configuration and owner to use.

**Current contract:** Janiform is an embedded Rust library, not a server or
CLI. The integrator exposes configuration and mounts routes; the operator
sets what the host exposes. The SQLite store is in the default features
(ADR-0019 D78), and compiling it selects nothing at runtime: the host's
code opens a file (`SqliteConfig::new(path).open()`) and hands its stores
to the handle, or hands it other stores.

**Evidence:** [design: ownership](design.md#what-the-host-supplies-and-what-janiform-owns),
[runbook: readers and configuration](runbooks/multi-instance.md),
[SQLite design, D78][sqlite-design].

### OP-02 — Admit a new instance only when its prerequisites are ready

**Story:** As an operator, I need a restarted instance to say whether it can
serve authenticated traffic, rather than learning that from failed users.

**Current contract:** The host starts the revocation refresher and awaits
its first successful poll with a time limit. An uninitialized revocation
list refuses otherwise-valid bearer requests with 503. The Postgres
stores' contract tests run in CI (#88), and the multi-instance runbook's
status line still marks that deployment as not yet supported for
production.

**Open:** Whether the key-set owner tasks wait for their first load before
an instance counts as started (ADR-0018, Open). Do not equate spawning a
task with readiness or claim the deployment is supported because an
in-process store passes its tests.

**Evidence:** [runbook: before first deploy](runbooks/multi-instance.md#before-the-first-deploy),
[ADR-0018](adr/0018-key-set-owner-tasks.md).

### OP-03 — Upgrade explicitly and know whether the old binary can return

**Story:** As an operator, I want startup to serve or name the required
migration, never silently change persistent schemas.

**Current contract:** On SQLite and Postgres a store never migrates by
itself (D91, decided). A store that finds an older schema refuses to start,
naming the schema's version, its own and the call that migrates
(`SqliteError::Behind`, `PostgresError::Behind`); one too old for the
schema's floor refuses and changes nothing (`BelowFloor`). `migrate` is the
host's explicit call: on SQLite with every instance stopped, on Postgres
under its advisory lock beside live instances. A store that does not exist
yet creates itself at first start (D91, decided): a SQLite file that is not
there is created at its first open, where its parent directory exists, and
a Postgres schema that holds no janiform table, or is not there, is given
the schema by the first store that connects, under the same advisory lock.
Each logs one line naming what it made and the version. A Postgres role
that may not create the tables is refused (`PostgresError::CannotCreate`),
and `migrate` run once with a role that may creates them; a schema holding
tables with janiform's names and no version is refused (`NotMigrated`),
so the schema is janiform's own, not `public`. A version that only adds,
and needs nothing kept that an older release cannot keep, keeps the floor
(D91), as SQLite's version 4 (#153) does. Schema version
3 (#125) raised it to 3, since a release before it cannot keep the person
digest, so no release before version 3 runs on it: today no binary below
version 3 can return.

**Proposed:** once janiform is published, the supported window is one
release back: an ordinary version only adds and keeps the floor, a version
that drops anything or whose release writes a new value raises the floor
to the version before it, and the changelog names the releases to stop
first (D91). So is a `VACUUM INTO` snapshot of the SQLite file before
`migrate` changes anything, which D91 proposes outside what was decided.

**Evidence:** [store design, D91][store-design],
[ADR-0012: the Postgres schema](adr/0012-host-supplied-authorization-server-stores.md),
[runbook: before first deploy](runbooks/multi-instance.md#before-the-first-deploy).

### OP-04 — Back up and restore without silently reviving revoked authority

**Story:** As an operator, I need a recoverable store, a path from SQLite to
Postgres, and a clear account of what restoring state does to sessions,
spent refresh tokens and revocations.

**Current contract:** Janiform ships no backup. A Postgres deployment's
backups are the host's own tooling (D91). On SQLite, the exclusive lock
keeps every other program, a database tool included, from opening the
live file (ADR-0019 D81), so nothing can back it up while janiform runs.
The runbook's restore procedure: restart every instance after the
restore, since each holds a revocation-list cursor that may be ahead of
the restored list; replay every revocation, `revoke_consent` and
narrowing `put_consent` made since the backup; delete the restored
`sessions` rows, signing everyone out once, since logouts cannot be
replayed; and put the current policy set in force again through a store
handle that holds the probes, before the instances serve.

**Decided, unbuilt:** backup is janiform's to give, probably not by direct
`sqlite3` access (ADR-0019 D83). Of ADR-0023's export and import, five
questions are decided: sessions are out of an export unless asked for; one
consistent read and one atomic write per store, with a failed import
discarded with its target; policies on a target that holds a set are
replaced whole through the handle's probes; the new trait methods are
required of every store; and the issuance limit's state is left out.

**Proposed:** the rest of ADR-0023 (#109): export and import as handle
methods over the store traits, which also move an instance from SQLite to
Postgres, the format, private seeds out unless asked for, and import only
into empty stores, checked whole before its first write (D99 to D106).

**Open:** restore verification, and treatment of security mutations
accepted after a backup. Restoring consistent tables does not by itself
prove that consumed tokens stay consumed or completed revocations stay
enforced; the runbook's replay covers the revocation list's cursor, the
revocations, consents, sessions and policies, not every consumed
credential.

**Evidence:** [SQLite design, D81 and D83][sqlite-design];
[ADR-0023](adr/0023-backup-export.md);
[store design, D91][store-design];
[runbook: restoring the store from a backup](runbooks/multi-instance.md#restoring-the-store-from-a-backup);
[ADR-0012](adr/0012-host-supplied-authorization-server-stores.md).

## Browser flows and persistent state

### OP-05 — Finish a login on another instance or after a restart

**Story:** As an operator, I want an admitted login or consent flow to finish
on another healthy instance without unexplained intermittent failures.

**Current contract:** Pending logins and pending authorizations live in
the handle's `PendingStore` (D93, built as ADR-0024; janiform#155,
#156). Given one store every instance shares, on Postgres or in a
SQLite file across restarts, a flow started on one instance finishes on
any instance and survives a restart, with no sticky routing. Each
pending row is taken once, by its callback or its consent answer. The
store caps each kind across the whole deployment and answers 503 at
the cap, removes dead rows on every call, and a route whose store call
fails answers 503 and sends nobody on (ADR-0024 Q1 to Q3). On the
default memory store, pending state is still one process's and is lost
when it stops. A lost pending flow cannot be authenticated by retrying
its consumed callback.

**Evidence:** [ADR-0005](adr/0005-oidc-routes-and-login-state.md),
[ADR-0024](adr/0024-pending-state-in-the-store.md),
[runbook: before the first deploy](runbooks/multi-instance.md#before-the-first-deploy),
[runbook: rolling deploy](runbooks/multi-instance.md#rolling-deploy),
[store design, D93][store-design].

### OP-06 — Restart with the durability I selected

**Story:** As an operator, I need the selected backend to state which
policies, sessions, grants and keys survive a restart.

**Current contract:** Janiform ships each of the four stores (sessions,
policies, grants, signing keys) in memory, in an embedded SQLite file behind
`sqlite`, which is on by default, and on Postgres behind `postgres`
(ADR-0021 D90; #88, #107, #121). On SQLite and Postgres all four survive a
restart; the memory stores do not. A host may still mix backends, so a
durable grant store beside a memory session store leaves sessions volatile.
A session store is given the digest of the cookie, never its value (D92);
that protects stored session lookup material, and does not make a backup
that holds the signing keys' private seeds harmless. Pending logins and
pending authorizations are a fifth store, `PendingStore`, shipped the
same three ways: on SQLite and Postgres they survive a restart, until
each dies at `LOGIN_TTL`; in memory they do not (D93, ADR-0024; OP-05).

**Evidence:** [README: status](../README.md#status),
[store design, D90, D92 and D93][store-design],
[runbook: session and policy storage](runbooks/multi-instance.md#before-the-first-deploy),
[runbook: what the store holds](runbooks/multi-instance.md#what-the-store-holds-and-where-it-ends-up).

### OP-07 — Distinguish a browser session, an OAuth grant and a blocked account

**Story:** As an operator, I need to know exactly which access a revocation
ends, and which access remains possible.

**Current contract:** Browser logout revokes that browser session. Grant
revocation, by a client's `/revoke` or a store-direct
`GrantStore::revoke_grant`, ends that OAuth grant. `revoke_subject`
revokes a person's existing janiform grants and tokens; it does not end
their browser sessions, and a new sign-in after it passes.
`end_sessions(actor, issuer, subject)` on the handle ends a person's
sessions, on every instance from its next request, and writes one audit
record (janiform#126; ADR-0021 D90). It needs no authorization server,
and it is not one step with `revoke_subject`: grants and sessions are two
stores with no shared transaction, so a host makes both calls. Store-direct
calls write no audit record; a grant revoked on the store
reaches validators through polling. Tokens an external issuer issued are a
separate scope. No janiform call blocks a person's future sign-in: remove
them at the provider, and never advertise subject revocation as an
account-disable switch.

**Decided, partly built:** grants and sessions get methods on the
`Janiform` handle, each naming its actor (ADR-0020 choices 1 and 2).
`revoke_subject` and `end_sessions` are built; revoking a single grant or
a single session on the handle is not.

**Proposed:** revoking a single grant and a single session as audited
handle acts (ADR-0020 D84, D85; card P3).

**Evidence:** [ADR-0005](adr/0005-oidc-routes-and-login-state.md),
[runbook: revoke a person](runbooks/multi-instance.md#revoke-a-person),
[runbook: revoke one grant](runbooks/multi-instance.md#revoke-one-oauth-grant),
[authorization design: revocation](authorization-server.md#revocation-increment-5).

### OP-08 — Change client or scope configuration without hidden fleet drift

**Story:** As an integrator/operator, I need to know which changes require a
new host handle and how mixed instances treat existing tokens.

**Current contract:** Pre-registered clients and declared scopes are builder
values. A changed client registration needs a restart; hierarchy is evaluated
using the receiving instance's declaration, not frozen into the token.

**Open:** Rolling configuration changes need an explicit mixed-version
procedure. Token-lifetime changes also interact with validator lifetime
limits and key-retention windows; a routine rolling deploy is not proof that
any combination of settings remains compatible.

**Evidence:** [ADR-0015](adr/0015-host-declared-scopes.md),
[ADR-0016](adr/0016-client-registration-order.md),
[ADR-0014](adr/0014-signing-key-rotation.md),
[runbook: settings](runbooks/multi-instance.md#settings).

## Administration and failure recovery

### OP-09 — Administer through a supported surface and recover from lockout

**Story:** As an operator without access to the embedding application's
source, I need an authorized management surface and a documented recovery
route if policies prevent administration.

**Current contract:** Janiform has no management surface. Administration
is host code: `revoke_subject` and `rotate_signing_key` on the handle, and
everything else on the stores the host holds. A policy set is replaced
with `PolicyStore::replace` on the memory, SQLite and Postgres stores,
gated by the probes registered on the store handle that replaces
(ADR-0022 D97, D98); a host recovers from a set that locks out its
administrators by replacing it through its own code.

**Decided, unbuilt:** each part ships its methods on the handle first; the
admin router follows as its own increment, before janiform is integrated
with pali, and a host can replace it or leave it unmounted. The router is
authorized by janiform's own `check` under reserved actions, and the
default grant of those actions lives in the host's policy set (ADR-0020
choices 2 to 4).

**Proposed:** the handle authorizes nothing and is the way back in when
the policies are what is broken (D87); the host names its administrators,
preferably a group, when it builds janiform, and janiform supplies the
grant's policy text and registers the lockout probe for them (D88). A
non-authorizing handle must not be exposed directly to untrusted callers.

**Open:** how that lockout probe reaches every store handle a host
replaces through, since probes stay with the store handle (ADR-0022
D97).

**Evidence:** [ADR-0020, D84, D87 and D88](adr/0020-management-surface.md),
[ADR-0022, D97](adr/0022-policy-store-write-side.md).

### OP-10 — Retry the right thing after an audit failure

**Story:** As an operator, I need to distinguish an operation that failed
from one that committed but whose audit delivery failed.

**Current contract:** Required audit withholds an unaudited Allow; it does
not undo logout/revocation already performed. A permission record is not a
record that the host's application operation completed. `revoke_subject`
answers `RevokeError::AuditUnacknowledged` once the revocation has
happened and its record was not acknowledged: that is no reason to call
again, since a second call also revokes a grant from a sign-in made in
between. `rotate_signing_key` answers `Rotated` once the key store has
answered that the key rotated, its `audit` carrying the failed write: an
audit failure alone is never its error, but a key store error can mean
that the key has rotated already. When either act itself fails, the host
gets that error whether or not its `Error` record was acknowledged, and a
record that was not is logged as `audit write failed`.

**Proposed:** A committed administrative write returns
its result inside an audit error; a personal-data lookup with failed audit
withholds its result. A relative-to-current rotation or subject revocation
must not be blindly repeated after an ambiguous response.

**Evidence:** [ADR-0006](adr/0006-required-audit-delivery.md),
[ADR-0007](adr/0007-check-and-cedar.md),
[design: audit boundary](design.md#the-audit-boundary-permitted-is-not-completed),
[ADR-0020, D85](adr/0020-management-surface.md#d85-what-every-act-does-in-this-order).

### OP-11 — Diagnose a shared-store outage without blaming credentials

**Story:** As an operator, I need response codes, cache deadlines and
readiness state to identify an infrastructure outage and recover service.

**Current contract:** Issuance fails on a signing-store error. Revocation
readiness/staleness can produce 503; an own-key cache beyond its hard
deadline refuses tokens with 401 (D28, ADR-0014), and so does a resource
server that can't fetch an external issuer's keys (ADR-0008). Successful reload can restore validation without a new login.
On the shipped session and policy stores, an unreachable session store
resolves no cookie session, so every request that needs one gets 401 and
no sign-in completes, and an unreachable policy store fails every check
with no decision (ADR-0022 D95, D96); a host on its own session store
keeps it. On the shipped pending store, an outage answers 503 at `/login`,
`/callback`, `/authorize`, the consent page and the consent answer,
each audited `pending_store`, and sends nobody on; a callback or
consent answer whose take failed keeps its cookie, so a retry can
finish (ADR-0024 Q3; OP-05). Never interpret every 401 as proof that
the user's session expired.

**Evidence:** [runbook: store outage](runbooks/multi-instance.md#the-store-is-unavailable),
[ADR-0014](adr/0014-signing-key-rotation.md),
[ADR-0022, D95 and D96](adr/0022-policy-store-write-side.md),
[store design, D90 and D93][store-design].

### OP-12 — Rotate a compromised key with known remaining exposure

**Story:** As an operator, I need to know which keys a compromise rotation
removes and when local and remote validators stop trusting them.

**Current contract:** Signing reads the shared store; validators use bounded
copies. Compromise rotation removes every key in the exposed ring, Current,
Next and Retired, with local reload and remote propagation limits. It is not
a guarantee of instant invalidation at every validator.

Per-token expiry limits one token's life, not how long a validator that still
holds a leaked key accepts fresh forgeries. Do not label the incident fully
contained until every validator is known to have dropped the old keys.

**Evidence:** [ADR-0014](adr/0014-signing-key-rotation.md),
[runbook: signing-key compromise](runbooks/multi-instance.md#a-signing-key-is-compromised).

## Identity integration and release confidence

### OP-13 — Validate provider compatibility before deployment

**Story:** As an integrator, I need an explicit accepted-token profile, not
just an assertion that the provider supports OAuth or JWTs.

**Current contract:** Bearer validation requires RFC 9068 claims, accepted
asymmetric signatures, correct token type, issuer and audience, and expiry.
OIDC discovery is required; an RFC 8414-only server is not supported by that
path. A valid ID token is not an access token.

**Evidence:** [ADR-0010](adr/0010-bearer-resource-server-mode.md),
[ADR-0013](adr/0013-access-token-format-and-audience.md).

### OP-14 — Attribute remote automation without pretending it is a person

**Story:** As an operator, I need administrative audit records to distinguish
a person, an authenticated service and an autonomous embedding-host task.

**Decided, built (janiform#143):** every administrative act names its
actor (ADR-0020 choice 1). An actor is a person, `Actor::Person(Principal)`,
or the host itself with a label it chooses, `Actor::Host(label)`, and the
record says whether the actor was asserted by the host or resolved by
janiform (`ActorEvidence`; D86). Every record today is asserted: only the
unbuilt router (D88) would resolve one.

**Open:** D86 describes person versus host actors, but the router resolves
callers from a session or a token, and ADR-0017 gives service clients their
own principals. Define service-actor attribution or expressly exclude it
from the router; absence of a browser session does not distinguish a user
token from a workload token.

**Evidence:** [ADR-0020, D86 and D88](adr/0020-management-surface.md),
[ADR-0017](adr/0017-principal-of-an-issued-token.md).

### OP-15 — Integrate SPIFFE with an explicit authentication role

**Story:** As an integrator/operator, I need to know what janiform accepts
from SPIFFE and how trust and credential rotation are maintained.

**Current contract:** A static service client can present a JWT-SVID
for the client credentials grant. Register its exact SPIFFE ID and ask
the workload agent for janiform's issuer as the only audience. Protect
the form as a bearer credential. The host must supply authenticated
trust updates and choose both a freshness limit and a maximum remaining
SVID lifetime. A failed update does not extend the last good snapshot.
An access token cannot outlive the SVID that authenticated its client.

This does not implement X.509-SVID authentication, token exchange or
SVID issuance. The host, not janiform, connects to the Workload API.

**Related, not SPIFFE authentication:** the first certificate-binding slice
of [ADR-0026](adr/0026-certificate-bound-tokens.md) lets static assertion
clients bind access tokens to the host's proven TLS leaf. It does not map a
SPIFFE ID, validate a trust-domain bundle or authenticate an X.509-SVID.
Do not infer those capabilities from the presence of mTLS binding.

**Evidence:** [issue #96][spiffe-issue],
[ADR-0025](adr/0025-spiffe-workload-identity.md),
[endpoint tests](../tests/spiffe.rs),
[ADR-0016](adr/0016-client-registration-order.md),
[SPIFFE JWT-SVID specification §7.1](https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md#71-replay-protection).

### OP-16 — Know what a release has actually established

**Story:** As an adopter, I need documentation to distinguish a decision,
a built feature, a verified outcome and a future promise.

**Current contract:** ADR statuses and documented acceptance cases record
scope, and the README's status table labels each part built or planned.
The multi-instance runbook's status line marks that deployment as not yet
supported for production. Maintainer choices do not make unbuilt behaviour
available.

This document is not an outside assessment, a security certification or a
new release gate. A review of janiform needs its own recorded scope and
evidence.

**Evidence:** [README: status](../README.md#status),
[contribution decisions](../CONTRIBUTING.md#how-decisions-are-made),
[spec-validation proposal](spec-validation.md).

## Policy and audit operations

### OP-17 — Inspect and dry-run the policy set before replacing it

**Story:** As an operator, I need to read the policies in force and test a
candidate against the required probes before changing live authorization.

**Current contract:** `PolicyStore::replace` puts a whole validated set in
force on the memory, SQLite and Postgres stores, and the SQLite and
Postgres stores keep it across a restart (ADR-0022 D98; #121). Every
instance decides on a replaced set from its next check (D95); a store that
cannot be read, or holds nothing yet, makes every check fail with no
decision (D96). Probes registered on a store handle (`with_probes`) gate
only the replacements made through that handle, in that process; they are
not stored, so a host registers them again at every start and on every
handle it replaces through (D97). The sources in force are read back
through the store: `current()` answers the set, whose `policy_source()` and
`schema_source()` are the sources byte for byte. These are store calls,
not audited handle acts, and there is no dry run apart from a `replace`
the probes refuse.

**Decided, unbuilt:** policies get methods on the `Janiform` handle, each
naming its actor (ADR-0020 choices 1 and 2).

**Proposed (card P1, #90):** handle methods that replace, read and try out
a policy set, each audited (ADR-0020 D84, D85).

**Open:** how a successful dry run is bound to the set actually replaced:
`replace` takes no generation to compare against (ADR-0022, alternatives
considered). A dry run must not be advertised as shipped.

**Evidence:** [design: policy](design.md#policy),
[ADR-0022, D95 to D98](adr/0022-policy-store-write-side.md),
[ADR-0020, D84 and D85](adr/0020-management-surface.md),
[store design, D90][store-design], [gap map P1][gap-map].

### OP-18 — Obtain durable audit records and inspect them after an incident

**Story:** As an operator, I need to know where acknowledged audit records
are kept, how I read them, and what happens when delivery cannot keep up.

**Current contract:** The host supplies the sink (`AuditSink`) and
operates the audit pipeline; janiform ships no sink. Diagnostic tracing is
not the required acknowledged-delivery guarantee. Janiform's decision
events do not establish that the host operation completed.
`revoke_subject` and `rotate_signing_key` write a record naming the act
and the actor, as the host asserted it (ADR-0020 D86, janiform#143),
outcome `Ok` or, when the act failed, `Error` with a reason
(janiform#273). An `Error` record says that the call failed, not that
nothing changed.

**Decided, built (janiform#143):** every administrative act names its
actor (ADR-0020 choice 1).

**Built for the acts the handle has:** each is recorded under
`AuditMode::Required` whichever way it went, the record naming the act
and the actor (ADR-0020 D85, D86).

**Proposed (card P4, #90):** a sink shipped with janiform, with retrying
and buffering (design: open questions).

**Open:** which sink, and operator retrieval, retention and delivery
behaviour for it; no exactly-once or lossless-buffering promise is
inferred here.

**Evidence:** [design: audit](design.md#the-audit-boundary-permitted-is-not-completed),
[design: open questions](design.md#open-questions),
[ADR-0006](adr/0006-required-audit-delivery.md),
[ADR-0020, D85 and D86](adr/0020-management-surface.md),
[gap map P4][gap-map].

[gap-map]: https://forgejo.svc.echoes/lacuna/janiform/issues/90
[store-design]: adr/0021-what-a-shipped-store-keeps.md
[sqlite-design]: adr/0019-embedded-sqlite-store.md
[spiffe-issue]: https://forgejo.svc.echoes/lacuna/janiform/issues/96
