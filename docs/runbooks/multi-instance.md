# Runbook: several instances on a shared store

**Status: not yet supported for production:** the authorization server
this page deploys is built through increment 6b of #25, and CI runs the
Postgres store's contract tests against Postgres 18 (increment 6, D30).
ADR-0021 D93 is built (janiform#155, #156; ADR-0024): pending logins
and pending authorizations live in one pending store every instance
shares, `PostgresPendingStore` at schema version 8, so any instance can
finish a flow another started, and no route needs sticky routing
(item 1 below). This runbook
describes deploying janiform's authorization server ([the #25
design](../authorization-server.md)) as merged to `main` with #30
(`9f435eb`). Where this page
and the design page or an ADR disagree, they are right and this page is
stale. It is the first of four runbooks ([index](README.md)).

It is written for two readers:

- the **integrator**, who writes the host application's Rust, picks the store
  backend and decides which of janiform's settings to expose;
- the **operator**, who deploys that application and sets what the
  integrator exposed.

Janiform is a library. It reads no file, environment variable or flag:
every setting below is a builder call in the host's code
(`AuthorizationServerConfig::with_*`, `ProviderConfig::with_*`), with
one exception. With the `postgres` feature, the stores connect with
sqlx, which starts the URL given to `PostgresConfig::new` from the
`PG*` environment variables (`PGHOST`, `PGHOSTADDR`, `PGPORT`, `PGUSER`,
`PGDATABASE`, `PGPASSWORD`, `PGSSLMODE`, `PGSSLROOTCERT`, `PGSSLCERT`,
`PGSSLKEY`, `PGAPPNAME`, `PGOPTIONS`) and sets each field the URL names
in place of its variable, as libpq clients do. The maintainer accepted
this for that feature only (ADR-0012, as amended). No URL keeps the
environment out: the URL's `options` are added after `PGOPTIONS`, not
put in its place; a variable whose field the URL leaves out stays, so
`PGSSLCERT` and `PGSSLKEY` give a client certificate the URL never
named, and `PGSSLROOTCERT` a root trusted beside the platform's; and
with no password from the URL or `PGPASSWORD`, sqlx reads one from
`PGPASSFILE` or `~/.pgpass`; a URL with a password reads neither. A URL
naming no `sslmode` is connected `verify-full`, whatever `PGSSLMODE`
says, except over a Unix socket, which takes `PGSSLMODE`'s mode, or
`prefer`. If neither the URL nor `PGHOST` names a host, sqlx uses a
local socket when it finds one, ahead of `hostaddr` and `PGHOSTADDR`.
Name the host in the URL. An operator who wants none of this unsets the
`PG*` variables in the host's environment. A host
that layers configuration from files, env and args (for example with
Figment) maps its keys to those calls. Which settings reach the operator
is the integrator's choice; the "Who" column below gives a recommendation.

## The shape

N instances of one host application, each embedding janiform with its own
issuer, behind one load balancer, sharing one `GrantStore` and one
`SigningKeyStore` (ADR-0012), one `PendingStore` (ADR-0024), and, for
cookie sessions and checks, one `SessionStore` and one `PolicyStore`
(ADR-0021 D90): on Postgres, all five in one schema at schema version 8
(`POSTGRES_SCHEMA_VERSION`). The load balancer may send any request to
any instance. Clients reach every instance at the same
issuer URL. That URL has a path (`https://example.com/oauth`): `compose`
refuses a root issuer with a named `ConfigError` (D19b), and a path that
is or begins the redirect URL's path or a same-origin resource's
(`IssuerPathShadows`). A deployment
that wants janiform on its own origin runs it alone there, with no app
composed.

## Before the first deploy

1. **One pending store for the browser legs.** A pending login
   (ADR-0005) and a pending authorization (D3) live in the handle's
   `PendingStore` (ADR-0024). Give every instance the one shared
   store: `Janiform::with_pending_store` with the store from
   `PostgresConfig::pending_store()`, `PostgresPendingStore`, in the
   same schema as the other stores. Then `/login`, `/callback`,
   `/authorize`, the consent page and the consent answer may each
   reach any instance, and no route needs sticky routing: a sign-in or
   an authorization started on one instance is shown, answered and
   finished on whichever instance the next request reaches (janiform#31,
   items 1 to 3, closed by ADR-0021 D93). The handle's default pending
   store is a `MemoryPendingStore`, which holds its rows in one
   process: an instance left on it answers a callback or consent answer
   that another instance started as unknown (400, `unknown_state` or
   `pending_unknown`), so no instance of this deployment keeps the
   default. Every instance composes the same issuer: a pending
   authorization is keyed by its composition's issuer, so one issuer is
   one composition, and any instance composing it can finish what
   another accepted (ADR-0024 Q4). Set the same caps on every
   instance's pending store, as on its grant store: each `put` counts
   the live rows of its kind in the whole store against the caps of the
   handle that calls it (`with_caps`, below).
2. **A store that keeps the contract.** The reference backend is
   Postgres, built in increment 6 behind the `postgres` feature
   (`PostgresConfig`, `PostgresGrantStore`, `PostgresSigningKeyStore`),
   with its contract tests in CI against Postgres 18 as a release
   criterion (D30); no other major is claimed. The schema (default
   `janiform`, `with_schema` to rename it) is created by the first
   store that connects to it while it holds no janiform table, and the
   store logs one line naming the database, the schema and the
   version; instances starting at once make it once. Check the schema
   name: a mistyped one starts on a fresh, empty store. If the
   instances' own role has no DDL rights, run
   `PostgresConfig::migrate()` once with a role that may create the
   schema before the first start; otherwise their first connect
   answers `PostgresError::CannotCreate`. At each upgrade, run
   `migrate()` once per deploy, before the new instances start, with
   a role that may change the schema; a store never migrates by
   itself. The schema records its version and its floor: a store runs
   when floor ≤ its version ≤ the schema's, and refuses a schema not
   migrated yet or one whose floor is above it. A version that only
   adds, and needs nothing kept that an older release cannot keep, keeps
   the floor (ADR-0021 D91), so the previous release still runs on it:
   roll back the application, not the schema. A release
   that rolls back past version 2 runs on the version-2 schema but writes no session or
   policy there: a sign-in or logout made during the rollback is not in
   the `sessions` table when the newer release returns, and the
   policies in force are the ones it left. After rolling forward again,
   delete the `sessions` rows if the rollback took logouts, and put the
   current policies in force again. Version 3 raises the floor to 3,
   since a release before it cannot keep the person digest, so a
   release before version 3 is refused a version-3 schema
   (`PostgresError::BelowFloor`), and every instance is stopped before
   version 3's `migrate`. Version 4 adds the pending store's tables and
   keeps the floor at 3, so a version-3 release still runs on it.
   Version 5 adds a creation time to each pending authorization and
   raises the floor to 5, since a release before it could put one with
   none: a release before version 5 is refused a version-5 schema, and
   every instance is stopped before version 5's `migrate`. A pending
   authorization made before the upgrade is a failed store call after
   it (503, `pending_store`) and holds its slot under the cap until its
   `expires_at`; the person starts the sign-in again. Version 6 adds an
   index on a session's expiry and keeps the floor at 5, so a version-5
   release still runs on it, and forgets no expired session. Version 7
   adds the order of the issuance limit's give-ways and keeps the floor at
   5 too, so a version-5 or version-6 release still runs on it; what that
   does to the order is under [`/token` or `/revoke` answers
   503](#token-or-revoke-answers-503). Version 8 adds the tables of the
   workspace store (ADR-0030), whether or not the app uses it, and keeps the
   floor at 5, so a release at version 5, 6 or 7 still runs on it. A breaking version
   raises the floor, and its changelog entry says so. A store reads the
   floor when it connects, not after: an instance already running does
   not see a floor raised under it, so stop every instance before a
   breaking version's `migrate`. `migrate` never
   drops data. Set the same caps on every instance's grant store. A host that keeps its signing keys in
   `PostgresSigningKeyStore` has the private seeds, unencrypted, in that
   database and in every backup of it: protect both, or keep the keys
   in a store of its own (D2). The grant store holds people's ids too:
   see [What the store holds, and where it ends up](#what-the-store-holds-and-where-it-ends-up).
   Every `GrantStore` and
   `SigningKeyStore` operation is linearizable (ADR-0012): a SQL backend
   uses a conditional `UPDATE … WHERE` and checks the row count. The
   store also enforces the admission caps on live codes and grants, per
   principal and per client, so they hold across instances, and keeps each
   client assertion's `jti` single-use until its `exp` (`use_assertion`,
   D21). The store keeps each use until its `exp` plus 60 s, not just
   until `exp`, and keys of a registered client id and a `jti` of at most
   256 bytes (`MAX_JTI_BYTES`) fit every call. With clocks within 60 s
   of each other (item 4), a replayed assertion is then refused on every
   instance: a request at an instance whose clock is ahead cannot make
   the store forget a use that a slower instance still sees as live. The
   store also keeps the issuance limit's buckets, one for the deployment
   and one per client, and charges both or neither in one step
   (`charge_issuance`, D35), so the limit holds across instances. Run
   janiform's store contract tests against the backend before it carries
   traffic (ADR-0012, Consequences). The store holds private signing keys
   as 32-byte seeds, or a PKCS#8 document for an RS256 one; protect it at
   rest (ADR-0012).
3. **The revocation refresher, running on every instance.** Revocations
   made on one instance reach the others only by each one's poll of the
   store, which the handle's refresher drives (#71, Decision 1): the
   host spawns `jf.revocation_refresher()?.run()` on its runtime and
   awaits `jf.revocations_ready()`, with a time limit, before serving.
   An instance whose list has never polled successfully answers 503 to
   every bearer token valid in every other way, whatever the
   stale-list setting, so an instance with no refresher serves no
   bearer request. A store's change notice (for example Postgres
   `LISTEN/NOTIFY`) is not wired: D12 allows one beside the poll, and
   janiform does not use one today.
4. **Clocks within 60 s of each other.** The validator refuses a token
   whose `exp` is more than the access token lifetime plus 60 s ahead of
   its own clock (D28, item 4). An issuing instance whose clock is more
   than 60 s ahead of a validating one therefore has its fresh tokens
   refused there. Every time decision reads the host clock with no skew
   allowance (ADR-0010), so keep NTP running
   on every instance and alert on drift (design, Threats considered).
5. **Session and policy storage.** Cookie sessions live in the host's
   `SessionStore`, and the policies a check reads in its
   `PolicyStore`. With the `postgres` feature, `PostgresConfig::session_store()`
   and `policy_store()` share both through the database, beside the
   grant and key stores (ADR-0021 D90). A session is kept under the
   SHA-256 of its id, never the id, which is the cookie (D92), until it
   is revoked, replaced or forgotten. Each sign-in, on any instance,
   deletes up to 100 sessions 60 s or more past their expiry, the oldest
   first, so a backlog drains over the next sign-ins; with no sign-ins
   nothing is deleted. The 60 s is item 4's bound on the clocks: no
   instance within it still has a deleted session in force. A person's sessions
   are found on any instance by `SessionStore::sessions_of(issuer,
   subject)`, which answers their digests, never their ids, through an
   index on the person digest (schema version 3). A policy set put in
   force on one instance (`PolicyStore::replace(set).await` on a store
   from `policy_store().await?`) is read by
   every instance at its next check: each check reads the stored
   generation, so a database that cannot be reached fails every check
   (no decision), not only every write. A fresh schema holds no
   policies, and every check makes no decision until a set is put in
   force. Probes (`with_probes`) gate only the replacements made
   through the handle they are registered on, in that instance. With
   sticky routing a per-instance session store works; without it, the
   session store must be shared too.

6. **Workspaces, if the app uses them.** With the features `postgres` and
   `workspaces`, `PostgresConfig::workspace_store()` gives a `WorkspaceStore`
   (ADR-0030) that every instance shares. No part of janiform uses it yet. A
   change to a workspace waits for the one before it to the same workspace,
   and a move of someone's attribute generation for the one before it to the
   same person, or to everyone; one that waits past the lock timeout is an
   error that changed nothing. `roster` and `invitation` wait for changes to
   their one workspace, and those changes for them. `offers_to` waits only for a
   new offer to the same person and for their accept of one, and these for it.
   So these reads can also fail on the lock timeout. `offers_to` doesn't wait
   for a withdrawal, a decline or a delete that has not committed, and shows
   the offer as it was. A call that waits holds one of this store's
   connections until it is done, on the instance that made it. There are 5
   unless `with_max_connections` says otherwise, so 5 calls waiting on one
   slow change make that instance's calls for every other workspace wait too,
   and one that gets no connection within the acquire timeout is an error.
   What runs out does so on the database's clock, read when the call has its
   locks, so the instances' own clocks don't matter here. **`Janiform::export`
   carries none of this, and says so:** once the schema holds a workspace, a
   deleted one included, an export through any store on that schema fails with
   `ExportError::WorkspacesLeftOut`. Back the workspaces up with the database.
   To export the rest without them, call `ExportScope::without_workspaces()`.
   The app's own code may wrap a store: then the wrapper has to forward
   `holds_workspaces`, or the export leaves them out with no word. The same
   happens if the workspaces are in a schema that holds none of the grant, key,
   session and policy stores.

## What the store holds, and where it ends up

For the Postgres stores, schema version 8. "In the clear" means the
value itself; "digest" means only its SHA-256, which keys the row.

| What | Table | Kept in the clear | Kept until |
|---|---|---|---|
| Authorization codes, live and taken | `codes` | client id, issuer, subject, redirect URI, PKCE challenge, scope, resource; a taken code's grant id | its expiry plus 60 s, then deleted by the next `put_code` or `take_code` |
| Grants | `grants` | grant id, client id, issuer, subject, scope, resource | an unrevoked grant: the later of its access tokens' end and, if it has a refresh token, the grant's absolute end (D47); a revoked one: at once. Either is then deleted by the next `take_code` on any instance |
| Refresh tokens | `refresh` | nothing (the token's digest, its grant's digest) | deleted with its grant |
| Subjects (generation records) | `subjects` | nothing (digest of issuer and subject) | for good |
| Remembered consents | `consents` | the scopes approved (digest of issuer, subject, client and resource) | `revoke_consent` |
| Revocation list entries | `revocations` | issuer, subject, a token's `jti`, a grant id | the revoked tokens' `exp` plus 60 s, then deleted by the next revocation, or refresh token reuse, on any instance |
| Client assertions used | `assertions` | nothing (digest of client id and `jti`) | their `exp` plus 60 s, then deleted by the next `use_assertion` |
| Issuance buckets | `issuance_shares`, `issuance_instances` | nothing (digests of a client, a person or an instance id) | a full share: until its bucket refills; an instance's give-way record: until it is the one made longest ago of 65 (at most 64 are kept) |
| Signing keys | `key_ring` | the private seeds, and an RS256 key's PKCS#8 document, unencrypted | the next rotation that drops them |
| Browser sessions | `sessions` | issuer, subject, expiry, and the provider's `auth_time` when its ID token carried one (the digest of the session id, never the id; the person digest of issuer and subject, the key `grants` and `subjects` keep the person under) | `revoke` (logout, or each digest `sessions_of` answers) or a save under the same digest; an expired one, the first sign-ins at least 60 s past its expiry, each deleting up to 100, the oldest first |
| Policies in force | `policies` | the Cedar policy and schema sources, as written: a policy that names a subject keeps the name | the next replacement |
| Pending logins | `pending` | the OIDC `nonce` and the PKCE verifier; the key of the pending authorization it serves (the login's state value only as a digest, which keys the row) | taken by its callback, or its expiry, then deleted by the next call of the pending store on any instance |
| Pending authorizations | `pending` | issuer and subject once bound, the issuer of the authorization server that holds it, when the request was made, client id, redirect URI, the client's `state`, PKCE challenge, resource, scope, and a client document's name, redirect URIs and refresh flag (the request id only as a digest, with the authorization server's issuer) | taken by its consent, removed, or its expiry, then deleted by the next call of the pending store on any instance |
| Pending kind locks | `pending_kinds` | nothing (one row per kind, locked by every `put`) | for good |
| Workspaces | `workspaces` | id, name, title | the title: until the workspace is deleted; the id and the name: for good, so that neither is given twice |
| Members and blocked people | `workspace_members`, `workspace_blocks` | issuer, subject, roles, and the label someone typed | removed or unblocked, or the workspace is deleted |
| Rules, and who has a workspace in their searches | `workspace_rules`, `workspace_yeses` | an attribute's name, the value asked for, and the roles; of the people, nothing (the digest of issuer and subject) | removed, or the workspace is deleted |
| Invitations and offers | `workspace_invitations`, `workspace_offers` | id, roles, label, who made it, and for an offer the issuer and subject it is for and its message (an invitation's secret only as a digest, which keys the row) | used, withdrawn or declined, or its expiry, then deleted by a later `invite` or `make_offer` that succeeds, on any instance; this is best effort: each such call deletes up to 100 ended rows of one workspace, the one that has the oldest, in addition to any row it replaces, and none if a change to that workspace is under way |
| Workspace history | `workspace_history` | who did what to whom: issuers, subjects, labels, roles, ids | for good, after the workspace is deleted too |
| Freshness of attributes | `attribute_generations`, `everyones_generation`, `attribute_floors` | an attribute's name and the least revision (of the person, only the digest) | for good |
| Events acted on | `event_receipts` | the event's source and id, and the issuer and subject it was about | its end, seven days after the event when janiform sets it, then deleted by a later call that moves a generation, on any instance; each such call deletes up to 100, the oldest first, in addition to any receipt it replaces |

Every row, and every value a call sent, also ends up in places a
`DELETE` does not reach:

- **WAL, replicas and backups.** A deleted row stays in the
  write-ahead log, in archived WAL, on every streaming replica until it
  replays the delete, and in every base backup or dump taken while it
  was there, until those age out under your retention.
- **The server log.** Postgres logs a statement with its bound
  parameters by several roads: `log_statement` at `mod` or `all`,
  `log_min_duration_statement`, and the sampling settings
  (`log_min_duration_sample` with `log_statement_sample_rate`, and
  `log_transaction_sample_rate`), unless `log_parameter_max_length` is 0.
  Those parameters are ids, scopes and, from the key store, the
  private keys. So for the role the stores connect as,
  `log_parameter_max_length` must be 0 (a superuser runs
  `ALTER ROLE <role> SET log_parameter_max_length = 0`), whatever the
  other settings are, and `log_parameter_max_length_on_error` stays at
  its default, 0. Turning the logging settings off one by one is not a
  substitute: the cap covers every road at once. Janiform's own client
  log carries no statement (sqlx's is turned off).

**Revoking a person is not erasure.** `revoke_subject` revokes their
grants and forgets their codes not yet taken, but the revoked grants
stay until the next `take_code`, a taken code's tombstone until its
expiry plus 60 s, the list entry with their issuer and subject until
their tokens' `exp` plus 60 s, their generation record for good, and
their remembered consents until `revoke_consent`. It does not touch the
person's browser sessions: on the shipped session store each sign-in
writes a row with their issuer and subject in the clear, kept until
that session's logout, or, when they never log out, until a sign-in by
anyone at least 60 s past its expiry deletes it. To end and erase them,
call `end_sessions(actor, issuer, subject)` on the handle: on the
shipped stores each revoke deletes the row. Policy sources are
kept as written, so a policy that names a subject keeps that name in
the `policies` row until the next replacement. Janiform has no call
that erases a person; WAL, replicas, backups and logs keep what they
hold whatever the store does.

## Settings

Defaults are the design's (D6, D12, D12a, D28, D35, D51; ADR-0005, ADR-0008).
"Code" means the integrator fixes it; "operator" means it is worth
exposing.

| Setting | Default | Who | Trade-off |
|---|---|---|---|
| Access token lifetime | 5 min | code | longer: an unseen revocation, and every remote validator, waits longer for `exp`, and the revocation list's size bound grows (below); shorter: more refreshes, so more `/token` traffic, each with one key store read |
| Authorization code | 120 s (D51) | fixed | a constant today. Two minutes, so a code checked on an instance whose clock is up to 60 s ahead of the issuer's still has a minute. Longer: a stolen code stays redeemable longer; shorter: slow clients, or skewed instances, fail the redemption |
| Pending authorization | 10 min (`LOGIN_TTL`) | fixed | a constant today. It is D18b's request lifetime: `max_age` is measured from the request's creation, so a grant's authentication is up to `max_age` + `LOGIN_TTL` old when consent is given, and refreshes do not renew it |
| Pending logins, and pending authorizations | 10,000 each (`MAX_PENDING_LOGINS`, `MAX_PENDING_AUTHORIZATIONS`) | code (`PostgresPendingStore::with_caps`) | the pending store's caps, counted across the whole deployment, not per instance (ADR-0024 Q1): N instances hold 10,000 of each kind between them. A flood that fills one gives real sign-ins, or authorizations, 503 until `LOGIN_TTL` passes, on every instance. Higher: a flood writes more rows before it is refused; lower: fewer sign-ins fit at once, and a flood fills it sooner. Set the same caps on every instance |
| Refresh token | 7 days | operator | longer: idle sessions survive; shorter: idle people sign in again sooner |
| Grant, absolute | 30 days | operator | longer: a leaked refresh token is useful for longer; shorter: everyone signs in again more often |
| Key rotation period | 6 hours | operator | longer: a key is exposed for longer; shorter: more key store writes, one per rotation |
| Key publish lead | 1 hour | code | shorter: an idle remote validator may meet a new key cold, though its unknown-`kid` refetch, unless it is on cooldown, still finds a key published with its lead; below twice the refetch interval, it also shortens `/jwks`'s refresh period (to half the lead) and so adds key store reads (janiform#45). A key that signs with no lead (the first key, a host rotation with no Next key, a compromise rotation) may be missing from another instance's `/jwks` for up to that period (ADR-0014, Consequences) |
| Signing algorithm of a new key (`with_signing_algorithm`) | the Current key's; `ML-DSA-65` for the first key (ADR-0027 D115, D116) | operator | `ML-DSA-65` protects against a quantum computer and puts at least about 4.8 KB in the `Authorization` header of every request, which every proxy on the path must accept and every server that checks the tokens must understand; `ML-DSA-87` has a larger margin at 6.6 KB or more, which some proxies refuse; Ed25519 does not protect, at 0.5 KB or more; `RS256` does not protect either, at 0.9 KB or more, and is for a server that can check nothing else. Each grows with the token's scopes: measure it first ([Signing keys and rotation](../authorization-server.md#signing-keys-and-rotation)). Upgrade every instance before selecting ML-DSA: from the first such key written, an older one cannot read the ring, and the same holds for `RS256`, which neither 0.1.0 nor 0.1.1 can read. The request that needs a new RS256 key waits while it is made ([Signing keys and rotation](../authorization-server.md#signing-keys-and-rotation)). On a store with no key yet, upgrade every instance before the first token is issued, or select Ed25519 until they all are. A change can take two rotations to reach the key that signs |
| Own key ring hard deadline (`with_key_ring_deadline`) | 5 min (D28), reloaded before it | operator | longer: another instance accepts a compromised key for longer; shorter: more key store reads, and a store outage refuses bearer requests sooner (below) |
| External key set's refresh age (`with_jwks_refresh_age`) | 5 min (D28) | operator | read by a resource server for another issuer's tokens. Longer: a key that issuer withdraws is accepted for longer; shorter: more requests to the issuer, each made by a request that waits for it |
| External key set's hard deadline (`with_jwks_deadline`) | 15 min (D28), longer than the refresh age | operator | longer: an issuer that can't be reached is trusted for longer, a key it withdrew included; shorter: its outage refuses bearer requests sooner. A server that had no requests for this long has made no attempt to fetch either, so one failed fetch then refuses every token until the next attempt, up to the refetch interval later |
| Unknown-`kid` refetch interval | 60 s (ADR-0008) | code | also spaces the attempts to refresh an external key set. Longer: a new key is picked up later, and `/jwks`, which refreshes its snapshot once per interval (at most half the publish lead and half the key ring deadline, at least 1 s) and is cached for less than that, publishes another instance's new key later; shorter: more key store reads from `/jwks` (janiform#45) |
| Issuance limit on `/token`: `I` (`with_issuance_rate`), `B` (`with_issuance_capacity`) and each client's share (`with_client_share`) | 100 a second, 1,000, and a tenth of each per client (D35) | operator | higher: more tokens a second, and a larger revocation list bound (below); lower: `/token` and `/revoke` answer 503 sooner. A larger share lets one client, or one replayed assertion, spend more of the deployment's issuance |
| Revocation-list trusted age | 30 s (D12) | code | the refresher polls every third of it, 10 s at the default, so one failed poll does not make the list stale (#71, Decision 1). Longer: an instance runs on a stale list for longer before it counts as stale, and polls less often; shorter: store hiccups make it stale more often, and each instance polls the store more often |
| Stale revocation list | fall back to `exp` (D12) | operator | fail-closed instead: every bearer token valid in every other way is refused with 503 while the list is stale. Either way, the own key ring's 5-minute deadline still applies: the fallback never extends it (D28) |
| Audit delivery | (ADR-0006) | code | `AuditMode::Required` with `OnAuditFailure::Reject` makes an audit write failure refuse the request |

Not settable, by design: the Retired window of a key (at least the
access token lifetime after retirement, until the next ring write,
ADR-0014),
and the strict refresh rule (D11: a retried refresh with a used token
ends the grant).

## Numbers at the defaults

- **Revocation list:** an entry exists only while a token it could match
  can still be accepted, and lives until that token's `exp` plus 60 s
  (D12, D12a). So live entries ≤ 3 × (`I` × `T` + `B`) per instance, with
  `T` = access token lifetime + 60 s (360 s by default): 3 × (100 × 360
  + 1,000) = 111,000 at the defaults with clocks in step. A clock ahead
  by up to 60 s runs the buckets that far ahead for as long as the drift
  lasts, so the bound at the defaults is 3 × (100 × 420 + 1,000) =
  129,000 (D35). An instance more than 60 s off can push it past that by
  up to one burst `B` each time the store gives way to it. The store
  gives way to each instance at most once per 60 s on that instance's
  clock (one per real minute unless that clock jumps forward while
  disputed), so `N` instances far off add at most `N` × `B` a minute,
  each restart counting as a new instance, for as long as the drift
  lasts (D35): alert on drift (below). A clock behind by `A` that keeps
  jumping forward 60 s to 120 s on each call while disputed can earn up
  to about `A / 60 s` give-ways more than that, each worth up to `B`
  (about 1,440 × 1,000 = 1,440,000 for a clock a day behind, at the
  defaults), until it has caught up. A changed access token lifetime
  moves `T`, and with it the bound.
- **Client assertions held:** at most `I` × (5 min + 60 s + 60 s of
  skew) + `B` = 100 × 420 + 1,000 = 43,000 `jti` entries in the store at
  the defaults (37,000 with clocks in step; D35).
- **Published key set:** up to three keys in normal rotation, Retired,
  Current and Next. A manual rotation inside an earlier key's Retired
  window keeps each Retired key until its own window ends, so there may
  be more for a while (ADR-0014).
- **Store reads:** one key store read per token issued; none per bearer
  request (D24); at most one per refresh period per instance for `/jwks`,
  however often it is called (janiform#45). The period is one minute at
  the defaults: the refetch interval, at most half the publish lead and
  half the key ring deadline, at least 1 s. Each instance also reloads
  its ring every 5 minutes and polls the revocation list every 10 s (a third of
  its trusted age).

## Operations

### Switching a resource from an external issuer to janiform

Once an authorization server is configured, `resource_server` accepts
only janiform's own tokens for that resource (D22). Tokens from the
upstream issuer are refused from then on, so every client reauthorizes
through janiform. Accepting both during a move is not planned. Plan the
switch as a sign-in event for every client of that resource.

### Rolling deploy

Old and new instances run side by side (janiform#31). A login or
consent in flight is held in the shared pending store, not in the
instance that started it, so it finishes on any instance, and an
instance can stop at once, with its `/login`, `/callback`,
`/authorize`, consent and `/token` traffic moved to the others. A
deploy that moves the schema to a version that raises the floor stops
every instance first (item 2); a pending authorization made before
version 5's `migrate` is a failed store call after it (503,
`pending_store`) and holds its slot under the cap until its
`expires_at`; the person starts again.

A deploy that narrows a client (a scope or resource taken from it)
governs new requests at once, on each instance as it takes the new
configuration. A pending authorization accepted before keeps the
client, scope and resource it was accepted with: the consent answer
does not check them again, and `/token` does not check a code's scope
or resource again either (ADR-0024 Q4). So such an authorization can
still yield a code, and that code a token, with the old scope until
`LOGIN_TTL` plus the code's 120 s (twelve minutes) after the last
instance runs the new configuration.

### Taking a backup with an export

`Janiform::export(actor, ExportScope::default())` reads each store the
handle holds through its trait and returns an `Export`, whose `encode()`
is the bytes to keep (janiform#128; ADR-0023 D99 to D103). It is the
same on memory, SQLite, Postgres and a host's own stores, and is
imported into any of them. janiform writes no file and ships no
command-line tool: the host calls it, from a subcommand or a job of its
own, and keeps the bytes where it keeps the database's backups.

- **What is in it.** What a restart keeps (invariant 52), as of one
  `now` on the handle's clock, less what the store may forget by then:
  live codes, taken codes' tombstones, unrevoked grants and their
  refresh tokens, subjects' generations, the revocation list's live
  entries, consents, used assertions, the key ring's generation and
  each key's state, and the policy set. Never the issuance buckets: the
  target's start full (D100).
- **What is out unless asked.** The ring's private keys
  (`with_signing_key_seeds()`) and the sessions (`with_sessions()`).
  Without the seeds, a restore makes a new key at its first issuance,
  every access token signed before is refused once, and each client
  refreshes; without the sessions, every person signs in once. An export
  holding the seeds lets its holder sign as the deployment: treat it as
  the key itself, and delete it when it is no longer needed.
- **What is never in it: workspaces.** If a store's database holds any, the
  export is refused (`ExportError::WorkspacesLeftOut`), unless the scope says
  `without_workspaces()`. Keep a backup of the database for them.
- **Writing it down.** Call `export` first, before you touch any file. Write the
  bytes to a temporary file beside the old backup. Replace the old one only
  after the write and the close have both succeeded. Then a refusal, a failed
  store or a full disk leaves you the last good backup.
- **Before an upgrade from 0.1.0 or 0.1.1,** take an export with it and keep
  it. The new version's exports are version 3, which neither can import, even
  where no key is RS256. The export from before the upgrade holds nothing
  written after it: going back with it loses that.
- **Each store is read in one consistent step,** in the order grants,
  keys, sessions, policies; nothing spans the stores, and writes go on
  while it reads (D102). So an export that succeeds does not mean that the
  stores were read at the same instant. On Postgres a whole read runs under
  `PostgresConfig::with_export_timeout`, not the per-call bound.
- **The record.** The handle writes one `Export` audit record after the
  reads, naming the actor and what the export holds, never a value.
  Under `AuditMode::Required` a sink that does not acknowledge it
  withholds the export (`ExportError::AuditUnacknowledged`).
- **The format.** One JSON header line (`format`
  `"janiform-export"`, `version`, the janiform version, `exported_at`,
  whether the seeds are in, each section's count, and the body's length
  and SHA-256), then the body. A release reads every version up to its
  own and refuses a newer one: going back a release means an export that
  release took. This release writes version 3, which 0.1.0 and 0.1.1 refuse.
  The digest catches damage, not tampering: whoever can edit the file can compute it
  again.

### Restoring the store from a backup

**From an export,** into a new, empty schema: build one handle on its
stores, with the deployment's configuration and probes, and call
`Janiform::import(actor, Export::decode(&bytes)?)` on it, with no other
instance running on the target; then start every instance (D104).
Import an export taken without sessions, which signs every person out
once and brings back no session signed out since. A refusal is
one of two kinds:

- *nothing written* but, at most, the policies, which a retry replaces
  again: a `DecodeError` (damage, a newer version, a set Cedar refuses,
  an invalid ring, a count past what a store keeps),
  `ImportError::NoStore`, `NotEmpty` (the schema was not the empty one
  meant), `Refused` (a probe refused the set), or a store error before
  any write. Fix the cause and import again;
- `ImportError::Partial`, naming the stores written and the one that
  failed: drop the schema and start over on a new one. A host serves
  from no handle whose import did not answer `Ok`.

Then replay what came since the export, as below, but the sessions,
which the export left out.

**From a database backup,** restart every instance after the store is
restored. Each holds
the cursor of its last poll of the revocation list, which may be ahead
of the restored list's counter; until it restarts, it would skip the
entries numbered between the two. A restored store also forgets every
revocation made after the backup: plan it as you would a store outage
(below), and revoke again what was revoked since. It also brings back
every consent withdrawn since: each `GrantStore::revoke_consent` the
host made (janiform has no route that withdraws one), and each
`put_consent` that narrowed one. Until they are made again, an
authorization asking for the scopes a person withdrew is answered from
the remembered consent, with no page for them to refuse (D13, D42). So
replay, after the restore and before the instances serve again:

- every revocation made since the backup;
- every `revoke_consent`, and every narrowing `put_consent`, made since
  the backup;
- the sessions: a restored `sessions` table brings back every session
  signed out or revoked since the backup, and a logout cannot be
  replayed, since nothing records which sessions were ended. Delete the
  `sessions` rows (`DELETE FROM janiform.sessions`, in the schema you
  named), which signs every person out once;
- the policies: a restored `policies` row puts back the set in force at
  the backup. Put the current set in force again
  (`PolicyStore::replace`), through a store handle that holds the
  probes, since each `policy_store()` call makes a new handle with none,
  before the instances serve.

### Moving from SQLite to Postgres

The move ADR-0023 D106 is built on. It loses nothing: the seeds and the
sessions go with it, so no token is refused and nobody signs in again.
**It can't move workspaces.** If the file holds any, step 2 is refused. Adding
`without_workspaces()` there moves the rest, and the app starts on Postgres with
no workspaces.

1. Stop traffic to the SQLite instance and keep it running: its file is
   read only through it (ADR-0019 D81).
2. On it, `export(actor, ExportScope::default().with_signing_key_seeds().with_sessions())`,
   and keep the bytes as a secret: they hold the signing keys.
3. Point the target at an empty Postgres schema, which creates itself at
   first connect (ADR-0021 D91), and build one handle on its stores, with
   the same configuration and the same probes.
4. `import(actor, Export::decode(&bytes)?)` on that handle. A refusal
   before any write leaves the grants, sessions and ring empty, so the
   schema is fit to use: fix the cause and import again. A refusal of the
   export or of the policy set comes back every time until the cause
   changes: a probe on the target that the source's set fails means the
   probes, or the set, differ. `NotEmpty` means the schema was not the
   empty one meant. On `Partial`, drop the schema and go back to 3.
5. Start every instance on Postgres, each awaiting `revocations_ready`.
6. Keep the SQLite file, stopped, until the move is trusted; then delete
   it and the export, both of which hold the seeds.

Postgres to SQLite, for a deployment that shrinks, is the same steps.
Without the seeds, step 2 works too, and every live access token is
refused once at the target, until its client refreshes. A move keeps the
configuration: a target with another issuer is not a move.

### Revoke a person

`revoke_subject(actor, issuer, subject)`, where `actor` names who
revoked: the person who asked, `Actor::Person(principal)`, or the host
itself, `Actor::Host("deprovisioning-job")`, and the `Revoke` record
names it (ADR-0020 D86). In one store step it revokes every
grant of that person and advances their generation (D12):

- no refresh of those grants succeeds again, on any instance;
- a code issued to them before the call is not redeemed after it: the
  same step forgets their codes not yet taken;
- the instance that made the call refuses their live access tokens at
  once when the call answers `Ok` or `AuditUnacknowledged`; the others,
  and that one too after `RevokeError::Store` if the revocation happened,
  within one refresher interval plus one poll (10 s plus the poll, by
  default). A revocation always writes the entry while any of their tokens
  is still live, and not at all once every one has expired (D12a);
- an instance whose list is stale refuses them by `exp` (at most 5 min),
  or answers 503 to every token valid in every other way if it fails
  closed; one whose list has never polled answers 503 so with either
  choice;
- a remote validator that checks only the key set refuses them by `exp`.

Under `AuditMode::Required` each call writes one `Revoke` record: outcome
`Ok` after the revocation, or `Error`, reason `grant_store`, when the
grant store failed. The two errors ask for different things:

- `RevokeError::Store`: whether the revocation happened is unknown. Call
  again. If it had happened, the second call also revokes a grant from a
  sign-in made in between;
- `RevokeError::AuditUnacknowledged`: the revocation happened and its
  record was not acknowledged. Do not call again for that: a second call
  advances the person's generation again, so it also revokes a grant from
  a sign-in made in between.

A new sign-in after the revocation passes, and nothing the upstream
provider issued them is revoked: keeping a person out takes the
provider's own controls (below).

It does not end their browser sessions: `revoke_subject` does not touch
the session store, and on the shipped stores a restart no longer ends
them either. End them with a second call on the handle,
`end_sessions(actor, issuer, subject)`, which needs no authorization
server:

```rust
jf.revoke_subject(&actor, &issuer, &subject).await?;
let ended = jf.end_sessions(&actor, &issuer, &subject).await?;
```

`end_sessions` reads the digests of every session of that person, by
issuer and subject together, with `sessions_of`, in one read (ADR-0021
D90, card P2), and revokes each; each ends on every instance from its
next request, since each request loads its session from the store. It
answers how many it ended (janiform#126). Four things to know:

- under `AuditMode::Required` it writes one `EndSessions` record per
  call, naming the act, the actor and the person: outcome `Ok` after the
  revokes, or `Error`, reason `session_store`, when the store failed.
  Calling `sessions_of` and `revoke` on the store yourself ends the same
  sessions and writes no record (ADR-0020 D84);
- the two calls are on separate stores with no shared transaction, and
  neither is one step with a sign-in: a sign-in that lands after the
  lookup keeps its session, as any sign-in after `revoke_subject` passes
  (above). To keep a person out, remove them at the provider first;
- if the store fails part way, `EndSessionsError::Store` carries how
  many were ended, and the rest may not be. Calling again ends what is
  left: a digest already revoked is not answered, and revoking one
  changes nothing. A repeat also ends any session the person signed in
  with since the first call: it ends every session of theirs as of now;
- `EndSessionsError::AuditUnacknowledged` means every session was ended
  and the record was not acknowledged, and carries how many: there is
  nothing to call again for.

### Revoke one OAuth grant

The handle has no `revoke_grant` yet: `Janiform` has `revoke_subject`
and nothing for one grant (janiform#90, card P3). A client signing out
through `/revoke` with its refresh token revokes its own grant. A host
can call `GrantStore::revoke_grant(grant, now)` on the store it gave
`with_authorization_server`, if it knows the `GrantId` (the store has no
lookup by person), but that call writes no `Revoke` audit record, and
every instance, this one included, refuses the grant's live access
tokens only from its refresher's next poll.

This is not browser-session logout: the grant's revocation ends no
browser session.

### A signing key is compromised

`rotate_signing_key(actor, compromised: true)` drops every key in the
ring, the Current key, the Next key and any Retired one, since whoever
read the key store has all of them (D5, ADR-0014). Every token those
keys signed stops verifying, honest ones included, so clients refresh or
sign in again. The call writes a
`RotateSigningKey` record naming `actor` (ADR-0020 D86): outcome `Ok`,
or `Error` with reason `key_store` or `random` when the call failed. After
`SigningKeyError::Store` the key may have rotated all the same. A second
call is safe against the leaked key, and drops the key the first one
made if it did rotate, so tokens signed with that one stop verifying.

**The call drops every key it finds at its first read of the store, and any
key its own handle had begun before the call.** It can't reach a key that
another instance has begun and not yet written: that instance may still
publish it afterwards, even on the new ring, and nothing in the store shows
it (ADR-0027 D125). So when more than the store may have leaked, an
instance's memory say:

1. stop every instance whose memory may have leaked, which discards the keys
   it had begun;
2. rotate with `compromised` from an instance started since;
3. start the others again.

Once it has rotated:

- every instance signs with the new key from its next issuance;
- the instance that made the call reloads its validator and the key set it
  publishes at once when the call answers `Ok` (ADR-0014). After
  `SigningKeyError::Store` don't count on it: until its first reload that
  observes the rotation it may still accept tokens the leaked key signed,
  as the others do;
- a signer that loaded the old ring under 30 s ago may still sign one
  token with it (the signing budget, ADR-0014);
- each instance's validator drops the old keys at the first reload that
  observes the rotation. One already running when the keys rotated can
  still return the old ring. Its hard deadline (`with_key_ring_deadline`, 5 minutes by default)
  bounds how long the old ring is trusted, counted from before the read
  that returned it began, not when a reload succeeds:
  at the deadline the instance refuses every bearer token until one does
  (D28);
- a remote validator drops them once it fetches a key set without them. One that is a
  janiform resource server needs no restart: it fetches the set again once
  its copy is 5 minutes old (`with_jwks_refresh_age`), and refuses every
  token if it hasn't managed to by 15 (`with_jwks_deadline`; D28).
  **Count those times from when every path it can fetch `/jwks` through has
  dropped the keys:** every instance that serves it, and every cache in
  between. The instance that rotated publishes the new set at once, while
  another may still serve its old one, and a fetch that gets the old set
  starts the age again. To cut the wait short, restart the server once none
  of those paths lists any key this rotation removed: any `kid` the ring in
  the store no longer holds;
- at an instance's own validator, a token forged with the old key lives at
  most the access token lifetime plus 60 s, whatever `exp` it carries
  (D28, item 4). A remote validator may take the forged `exp` as it is, as
  a janiform resource server does.

### The store is unavailable

| From | What fails |
|---|---|
| at once | `/token` answers 500: the signer keeps no ring to fall back to (ADR-0012, ADR-0014). No token is issued or refreshed. |
| at once | the consent step cannot issue a code (`put_code`). |
| at once | on the shipped session store (`PostgresConfig::session_store`), no cookie session resolves: every request that needs a session gets 401, and no sign-in completes, since its session cannot be saved. A host on its own `SessionStore` keeps it |
| at once | on the shipped policy store (`PostgresConfig::policy_store`), every check fails with no decision: each check reads the stored generation (ADR-0022 D95, D96) |
| at once | on the shipped pending store (`PostgresConfig::pending_store`), no sign-in or authorization starts or finishes: `/login`, `/callback`, `/authorize`, the consent page and the consent answer answer 503 and send nobody on, each writing an `Error` record tagged `pending_store` (ADR-0024 Q3). A callback or consent answer whose take failed keeps its cookie, and a retry after the outage finishes it if the take did not commit and the row is within `LOGIN_TTL` |
| 30 s | the revocation list is stale: unseen revocations fall back to `exp`, or every bearer token valid in every other way answers 503 if the host chose fail-closed (D12). An instance that starts during the outage has never polled: it answers those tokens 503 from the start, with either choice, until its refresher's first poll succeeds (#71, Decision 1) |
| 5 min | bearer requests are refused: the own key ring is past its hard deadline (D28, item 2) |

One outage that takes both the revocation list and the key store stops
bearer validation 5 minutes after the last good key load, whatever the
stale-list setting: the `exp` fallback does not override the key deadline
(D12, D28).

Successful store reload can restore validation without a new sign-in.
Revocation readiness and fail-closed staleness refusals are 503s;
an own-key copy past its hard deadline instead refuses tokens with 401
(D28, ADR-0014). Do not diagnose every such 401 as an expired user
credential.

### What a Postgres store's error says

janiform's own log lines never carry the store's error, so these texts
appear only where the app logs an error it was given, with its sources.
The text names the operation and what failed, never a value, as in
`postgres store: load failed: SQLSTATE 40001`. An SQLSTATE is Postgres's own
code for an error that the server reported. Two other texts are about one
value:

- `decode` and a name (`decode an instant`) means that something in the
  schema could not be read, so look for a damaged row.
- `out of range` and a name (`out of range: a lifetime`) means that a value
  to be written was past what the store can hold. No row is damaged, and the
  call wrote nothing.

### `/token` or `/revoke` answers 503

The issuance limit (D12a) is reached: `/token` over the deployment's
bucket or its client's share, or `/revoke` with an access token over
its client's share. The audit record is `Rejected`, tagged
`issuance_limit`. A `/token` client retries after `Retry-After`. The
exception is a public client's code redemption, charged only once its
code is taken and checked (D49): refused there, the code is spent and
its grant revoked, so the 503 has no `Retry-After` and no body, and is
tagged `issuance_limit_code_spent` (`issuance_clock_code_spent` when
the clock is disputed, below). The same request sent again is
`invalid_grant`, audited `code_reused`; the client starts the
authorization again. One
client answered 503 while others are issued tokens is over its share:
a client misbehaving, or a captured assertion being replayed until its
`exp` (D35). While the replays go on they can keep its share empty;
once the captured assertion has expired, its own new assertion succeeds
when its share has regained a charge. An instance whose clock is behind
another's by up to 60 s can also wait up to that much longer for a
bucket the other emptied; `Retry-After` counts it.

If one instance's requests all answer 503 audited `issuance_clock`
(`issuance_clock_code_spent` for a public client's code redemption),
and it logs "issuance clock disputed" with `behind_secs`, the grant
store's clock and that instance's disagree by more than 60 s (D35).
Either that instance is behind, or another instance is far ahead and
set the store's clock: if every instance but one warns, the one that
does not is the one whose clock is wrong. Fix the clock; the store
gives way to the correct instances, with no restart, at least 60 s
after the wrong one's last request: 60 s into the first dispute a
correct instance begins after it, so expect up to a minute or more of
503s once the clock is fixed. A correct instance that asks less than
once a minute can miss the window in which its dispute would win (60 s
to 120 s in) and stay refused until it asks more often or another
instance is trusted.

If every instance is behind the store's clock and each restarts faster
than every 60 s (a crash loop), none is ever given way to: each
restart is a new instance id, so its dispute begins again. The
deployment fails closed, every `/token` request answering 503
`issuance_clock` (or `issuance_clock_code_spent`), until one instance stays up for a minute of dispute
or a clock is fixed. Stop the crash loop first. (A crash-looping
instance whose clock also flaps by 60 s to 120 s while disputed is the
exception: each new process starts with no cooldown, so it can be given
way to once per restart.) `MemoryGrantStore` keeps at most 64
instances' disputes, and it and the SQLite and Postgres stores keep at
most 64 instances' last give-ways (a host's own store may keep more, not
fewer), dropping the one the store set longest ago to make room, which
only restarts that dispute or ends that cooldown early. The order is the
store's own: an older give-way goes before a newer one, however far
behind either instance's clock is. The store does not know which
instances are still running. While a release at schema version 5 or 6
runs beside version 7, the order is not kept: that release still drops by
the clocks, and the give-ways it makes get no number, or keep an old one,
so they go early. At worst that ends a cooldown early. A `/revoke`
client must
assume the token is still live and retry after `Retry-After` (RFC 7009
section 2.2.1). Revoking a grant or a person is never limited: its list
entry is always written while it has live tokens.

## What to watch

- Clock drift between instances (above 60 s, fresh tokens are refused
  elsewhere, and `/token` on one side answers 503 `issuance_clock`
  or `issuance_clock_code_spent` while the issuance limit's bound loosens by up to `B` each time the
  store gives way: at most once a minute per instance far off, on its
  own clock, so up to `N` × `B` a minute for `N` such instances, each
  restart counting as a new one).
- "issuance clock disputed" warnings, at most one a minute of real time
  per instance (a wall clock stepped back does not repeat them), with
  `behind_secs` (D35).
- `/token` 500s: store errors.
- `/token` and `/revoke` 503s: the issuance limit.
- `Login` and `Authorize` `Error` records tagged `too_many_pending`:
  the deployment's pending store is at a cap, for every instance at
  once; `pending_store` on any point: the pending store failed.
- Bearer 503s: a revocation list that is stale on a fail-closed host,
  or, on any host, one that has never polled successfully: its
  refresher was never spawned, its runtime has no timer, or every poll
  since start-up has failed (#71, Decision 1).
- An error-level count of list entries above 3 × (`I` × `T` + `B`): the
  instances' clocks differ, or a limit failed, which is a bug (D12a).
  Clocks up to 60 s apart allow up to 129,000 at the defaults; see
  "Revocation list" in [Numbers at the defaults](#numbers-at-the-defaults).

## Open in the design

Each of these is a number or a choice the design does not give yet:

1. Defaults for the admission caps on codes and grants (ADR-0012).
2. Whether the access token lifetime should stay a setting. It is one
   today (`AuthorizationServerConfig::with_access_token_ttl`, default
   5 minutes, D6). It moves
   the revocation fallback window, the list's size bound and `/token`
   load together.
3. The client assertion's maximum lifetime: increment 2 built 5 minutes,
   not a setting, still proposed (D34).
4. Whether `LOGIN_TTL`, a constant today, becomes a setting. Under D18b
   a shorter `LOGIN_TTL` is also how a host tightens the freshness
   bound. The pending caps are settings already (`with_caps`, above).
