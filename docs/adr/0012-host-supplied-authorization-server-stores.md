# ADR-0012: Authorization-server state lives behind host-supplied stores

## Status
Proposed (#25). D2 and D3 are **Decided** by the maintainer in the #30
design thread, as stated below. Increment 1 built the key store half:
`SigningKeyStore` (`load`, and `replace` as a compare-and-set on the
generation), `KeyStoreError` and `MemorySigningKeyStore` (`src/keys.rs`),
and the own validator's copy of the ring, which keeps its last ring
through a failed reload only until its hard deadline (`src/own_keys.rs`).
Increment 2 built the first operation of `GrantStore`,
`use_assertion(client, jti, exp, now) -> Fresh | Replayed` (D21), with
`GrantStoreError` and `MemoryGrantStore` (`src/grants.rs`), and its
contract tests (`tests/grant_store.rs`): a model of random uses, parallel
uses of one `jti`, and one assertion sent to two instances sharing the
store. The token endpoint's issuance limit (D12a) followed
(janiform#43): the maintainer decided that its bucket lives in the
store, one for the deployment, as a second operation,
`charge_issuance(client, limit, instance, now) -> Charged | Exhausted {
retry_after } | ClockDisputed { behind, retry_after }` (design page,
D35), with `IssuanceLimit`, `IssuanceBucket`, `IssuanceCharge` and
`InstanceId`, in `MemoryGrantStore` and the
same contract tests (a worked sequence, a model of random charges,
and parallel charges). Increment 3 built the code, grant and consent
operations: `put_code(code, now) -> Stored | AtCapacity`,
`take_code(digest, grant, now) -> Fresh | Redeemed { grant } | Unknown
| AtCapacity`, `activate_grant(grant, refresh, live_until) -> Activated |
Revoked`, `revoke_grant`, and `consent`, `put_consent` and
`revoke_consent` (D13), with `TokenDigest`, `GrantId`, `CodeRecord`, the
admission caps in `MemoryGrantStore` (`with_caps`, defaults
`DEFAULT_CODE_CAP` per client and `DEFAULT_GRANT_CAP`;
`with_principal_code_cap`, default `DEFAULT_PRINCIPAL_CODE_CAP`, the
codes one principal may hold at one client, far below the client's,
D54), and the browser-leg table,
then in process (`src/consent.rs`) and now in the pending store (the
janiform#147 note below). `put_code` takes `now`, which the design
did not name, so the store can tell which codes are live. A `Pending`
grant counts toward the cap of live grants (D38, proposed), and no grant
counts past its bound (D47, below). Their tests
are `tests/grant_store_codes.rs` (the caps as models), and
`tests/code_replay.rs` (the race below). Increment 5 built refresh and
revocation: `refresh(digest) -> Option<RefreshView>`,
`rotate_refresh(presented, next, now, live_until) -> Rotated(grant) |
Reused { grant, entry } | Unknown`, `issue_service(issuer, subject,
live_until) -> generation`, `revoke_subject(issuer, subject, now) ->
SubjectRevocation`, `revoke_client(client, now) -> Vec<Revocation>`
(D74, proposed), `revoke_token(issuer, jti, until, now)` and
`revocations_since(cursor, now) -> RevocationPage`, with `RefreshIssue`,
`Revocation` and `RevocationCursor`; `take_code` answers `Fresh { code,
generation }`, `revoke_grant(grant, now)` answers the entry it wrote,
`activate_grant` takes a `RefreshIssue`, and `CodeRecord` carries
`refresh_token`. Their tests are `tests/grant_store_contract.rs`, which
also runs `grant_store_contract`, the cases a host runs against its own
store. #74 added `add_consent_scopes(issuer, subject, client, resource,
scope)`, the union of what is remembered and `scope` made in one step,
with which janiform remembers a consent, so a `revoke_consent` that
lands while a consent is remembered is not undone; `put_consent` stays,
for a host that sets a consent outright.

Increment 6 amends the decision that janiform ships no database driver
(the maintainer's O1 to O4, janiform#25, 2026-11-08): a `postgres`
feature, off by default, ships `PostgresGrantStore` and
`PostgresSigningKeyStore` on sqlx, made from `PostgresConfig`, with
their contract tests run in CI against one pinned Postgres major.
Increment 6b (#72; ADR-0019) adds the embedded store as a feature of
its own, `sqlite`, on by default (ADR-0019 D78): `SqliteGrantStore` and
`SqliteSigningKeyStore` in one file, made from `SqliteConfig`, their
contract tests run in CI with no service. The two traits stay
backend-neutral, and a host picks a backend per store.

**Status note, janiform#147, not an amendment of the decisions below,**
added on 2026-12-12 (janiform#201): D3's browser-leg state no longer
stays in process. [ADR-0024](0024-pending-state-in-the-store.md),
accepted on 2026-12-03 and built (janiform#150 to #158), puts pending
authorizations, with pending logins, in a pending store every handle
that shares it reads, so `/authorize`, the callback's bind, the
consent page and the consent answer can each reach any instance. D3
below, the alternative "Pending authorization requests in the store
too", and the Consequence that multi-instance hosts need sticky
sessions for the authorization's browser leg record the decision of
the time; the in-process table and the sticky-session caveat are
superseded by ADR-0024, not current. Codes still go to the grant
store, as D3 says.

## Context
As an authorization server (see [the design](../authorization-server.md)),
janiform keeps state that outlives one request and must be shared by every
instance of the host:

- **Authorization codes.** The browser carries a code to the client, and
  the client redeems it at the token endpoint from its own connection. A
  load balancer may send that request to any instance, so the code cannot
  live only in the process that issued it.
- **Grants and refresh tokens.** A grant lasts days. It has to survive a
  restart, and refresh-token rotation has to be single-use across
  instances.
- **Consents**, if they are remembered (design, D13).
- **Signing keys.** Every instance must sign with the same current key and
  publish the same key set, and a restart must not discard a key that
  still verifies live tokens.

Janiform already keeps sessions behind `SessionStore` (`src/session.rs`)
and policies behind `PolicyStore` (`src/policy.rs`), held as
`Arc<dyn Trait>` and returning `BoxFut` so they stay dyn-compatible
(`src/lib.rs`; `tests/dyn_compat.rs`). Time comes from the host clock
(ADR-0004).

## Decision
- **Two new host-supplied traits** (new API, names provisional):
  - `GrantStore`: codes, grants, refresh tokens and consents.
  - `SigningKeyStore`: the key ring (ADR-0014).

  **Decided (D2):** two traits rather than one. Key material
  is private-key data a host may keep in a secret manager, apart from the
  database that holds grants, and the two have different write rates and
  backup rules. A host with one backend implements both on it.
- **One compare-and-set vocabulary across both traits.** Every atomic
  step has one shape: the caller names the state it expects (a
  generation, a code not yet redeemed, a current refresh token, a
  `Pending` grant), and the store writes only if that still holds, and
  says which way it went. A generic compare-and-set key/value adapter, on
  which both traits could be built, may come later.
- **Janiform ships `MemoryGrantStore` and `MemorySigningKeyStore`** for
  tests and examples, as it ships `MemorySessionStore`. They do not
  survive a restart and are not shared between processes.
- **Janiform ships optional SQL backends behind features, none but the
  embedded store in the default build** (amended in increment 6, O1; it
  said "Janiform ships no database driver"; amended again in increment
  6b by ADR-0019 D78; it said "none in the default build"). The
  `postgres` feature holds a Postgres implementation of both traits,
  and the `sqlite` feature (increment 6b, #72), on by default, an
  embedded SQLite one, for one instance with no outside service
  (ADR-0019). A host that leaves `postgres` off and sets
  `default-features = false` builds no driver, and
  a host may still bring its own store for either trait, keys in a
  secret manager beside grants in Postgres included (D2).
  - **The host gives a URL; janiform owns the pool and its TLS** (O2).
    The driver is sqlx, which fills what the URL leaves out from the
    `PG*` environment variables and `~/.pgpass`, as libpq clients do.
    The maintainer accepted that: it is the one exception, under this
    feature only, to the rule that janiform reads no file, environment
    variable or flag (the multi-instance runbook). A URL that names no
    `sslmode` is connected `verify-full`.
  - **The schema is janiform's** (O4). A schema that holds no janiform
    table, or is not there, is given the schema by the first store that
    connects to it, under `migrate`'s advisory lock, and the store logs
    one line naming it (ADR-0021 D91). After that the host calls
    `PostgresConfig::migrate()` at each upgrade, at deploy, with a role
    that may change the schema; a store never migrates by itself. A
    host whose runtime role has no DDL rights runs `migrate()` once
    with a role that has them before the first start; a store whose
    role may not create the tables answers `CannotCreate`. The tables
    live in a schema named `janiform` unless the host names another.
    The schema records its version and its floor, the oldest janiform
    version that can run on it; a store runs when floor ≤ its version ≤
    the schema's, and refuses a schema holding janiform tables and no
    version, one behind it, or one with a floor above it. A breaking
    version raises the floor (ADR-0021 D91). `migrate` never drops data. From
    its first release the schema is a compatibility promise.
  - **Poll only** (O3). The revocation list is read by each instance's
    poll; a change notice (`LISTEN/NOTIFY`) is its own later change, and
    invariant 47 is unchanged.
  - Each call is one transaction that sets its own isolation level,
    timeouts and `search_path`, retried a bounded number of times on a
    serialization failure or a deadlock and answered as an error
    otherwise. Its errors carry the operation and the SQLSTATE, never a
    value of the call or the server's text (design page, invariants 51
    to 56).
- **Secrets are stored only as digests.** Codes and refresh tokens are 32
  bytes from a CSPRNG, base64url, as session ids are (`random_token` in
  `src/oidc.rs`). The store is given and queried by the SHA-256 digest of
  the token, never the token. A copy of the store does not yield a usable
  code or refresh token. Private signing keys are the exception: the key
  store must hold them, as 32-byte seeds, or a PKCS#8 document for an RS256
  key (ADR-0014, ADR-0027), and the host protects them at rest.
  `PostgresSigningKeyStore` stores the ring as `KeyRing`'s serde form, seeds
  included, unencrypted: a host that chooses it has the seeds in that database
  and in every backup of it. Janiform encrypts nothing at rest.
- **The atomicity contract is part of the trait.** Each operation below is
  linearizable: concurrent calls behave as if they ran one at a time.
  - `take_code(digest, grant, now)` reserves the grant atomically. Of two
    concurrent calls with one digest, at most one receives the code, as
    `Fresh { code, generation }`, and in the same step the code becomes a
    tombstone `Redeemed { grant }` and a grant record with that id appears
    as `Pending`, at the subject's generation read in that step, which
    `Fresh` answers. The tombstone lives until the code's expiry, so a
    second redemption is told `Redeemed { grant }` and not `Unknown`, and
    revokes that grant.
  - `activate_grant(grant, refresh, live_until)` is compare-and-set
    `Pending → Active`, storing the first refresh token and `live_until`
    in the same step. It fails on `Revoked`, and on a grant the store
    does not hold, one it forgot once it was no longer live included
    (D47). A replay that revokes a `Pending` grant therefore wins:
    the first redemption's activation fails, it answers `invalid_grant`,
    and no token is sent.
  - `rotate_refresh(presented, next, now, live_until)` succeeds only
    when `presented` is the grant's current refresh token, unused,
    unexpired at `now`, and the grant is live. It then marks `presented`
    used, makes `next` current and raises the grant's `live_until` to
    the later of its old value and `live_until` (D12a), in one step. When
    `presented` is a used token of a live grant, the same step revokes
    the grant and returns `Reused { grant, entry }`, whether or not the
    used token has expired since, with the grant's entry live at `now`,
    the one this step wrote, so the instance that revoked holds it at
    once (invariant 47) without reading it back through `revoke_grant`.
    For a grant already revoked, the store answers `Reused` with the
    earlier revocation's live entry if it still holds the grant, or
    `Unknown` if it has forgotten it, as D47 allows; either way nothing
    rotates and the request is `invalid_grant`. Used refresh-token
    digests of an unrevoked grant are kept until
    the grant's absolute end, the `grant_ends_at` stored at activation,
    which a rotation's `next` cannot move (D11). That is a sizing bound
    a host's store must meet, not a cap: one used digest per rotation
    per live grant, at most `I` × grant lifetime + `B` across the
    deployment, since every rotation is charged to the issuance limit
    (design page, "Refresh with rotation").
  - `revoke_grant(grant, now) -> Option<Revocation>`: once it returns
    `Ok`, no `rotate_refresh` on that grant succeeds, and a `Pending`
    grant never activates. Revocation is sticky. In the same step it
    writes a grant entry to the revocation list while the grant's
    `live_until` is ahead of `now`, and answers it. A grant already
    revoked writes nothing again, and answers as `rotate_refresh` does
    for a reuse of one: the earlier revocation's live entry, or `None`
    from a store that has forgotten the grant (D47).
  - `revoke_subject(issuer, subject, now) -> SubjectRevocation` revokes
    every grant of that principal and advances the subject's generation
    in one step; a grant reserved by `take_code` records the generation
    in its own linearizable step, so the two are ordered by the store
    (design, D12). In the same step it forgets every code of that
    principal not yet taken, so a code issued before the revocation is
    never redeemed after it (`take_code` answers `Unknown`). It answers
    the new generation and every entry it wrote: a grant entry for each grant whose `live_until` was ahead, and
    a subject entry, replacing any older one, while the subject's
    `live_until` is.
  - `issue_service(issuer, subject, live_until) -> generation`, for a
    service account's token, which has no grant: in one step it raises
    the subject record's `live_until` and answers its generation, so an
    issuance is ordered against `revoke_subject` as a take is (design,
    "Two boundaries").
  - `revoke_client(client, now) -> Vec<Revocation>` revokes every grant
    of that client, as `revoke_grant` does each, and forgets every code
    of that client not yet taken in the same step (D74, proposed).
  - `revoke_token(issuer, jti, until, now)` writes a token entry, and
    may forget the entries dead at `now` in the same step, as the
    other writers may; and
    `revocations_since(cursor, now) -> RevocationPage` reads the entries
    written after `cursor` that are live at `now`, with the cursor to ask
    with next (D12).
  - `charge_issuance(share, limit, instance, now)` takes one charge
    from two token buckets in one step, the deployment's and `share`'s,
    a pre-registered client's or a principal's (D57), or from neither
    (D12a, D35). Every call charges both: a
    public client's redemption too, once its take is fresh and checks 3
    to 7 have passed, and nothing before (D49, the maintainer's answer
    to Decision 3). The store keeps a clock, the
    time of its last charge. A caller more than 60 s (`MAX_CLOCK_SKEW`)
    behind it is answered `ClockDisputed` and moves nothing, until the
    dispute of its `instance` (an id janiform makes once per composed
    token endpoint), measured on that instance's own clock, has lasted
    60 s with no trusted call, charged or refused: then the store gives
    way, setting its clock to the caller's `now` and lowering every
    bucket to empty there. A dispute begins again when its instance's
    `now` is more than 120 s (`DISPUTE_WINDOW`) past its start, and the
    store gives way to one instance at most once per 60 s of that
    instance's clock, a cooldown no call ends: `N` instances far off
    are given way to at most `N` times a minute, but one behind by `A`
    whose clock keeps jumping forward 60 s to 120 s on each call while
    disputed up to about `A / 60 s` times more (design page, D35;
    janiform#55). Otherwise a charge is
    taken at `t`, the later of `now` and the clock, so a caller behind by up to 60 s sees the buckets as
    the one ahead left them. Each bucket is kept as `full_at`, the
    instant it is full again; with capacity `C` and interval `T` from
    `limit`, a charge fits from `start` = max(`full_at`, `t`) when
    `start + T − t ≤ C × T`, and when it fits both, both become
    `start + T` and the clock `t`. Otherwise nothing more changes and
    the answer names the wait on the caller's own clock. No charge
    lowers a `full_at`. The limit is an argument, so the store holds
    state and janiform the configuration. Time from the backend (the
    store's own `now()`) would remove the dispute rule; it is a
    follow-up (design page, D35).
  - **Admission limits.** Authentication bounds who writes, not how
    often. The store holds a cap on live codes and on live grants, per
    principal and per client: `put_code`, and the grant reservation in
    `take_code`, are refused once either cap is reached. A principal's
    codes are counted at each client apart (D54). The cap is part
    of the contract, not an in-process counter, so it holds across
    instances. A code is live from `put_code` until it is taken or its
    expiry; a grant is live while `Pending` or `Active` (D38: `Pending`
    counts), until it is revoked, and no longer than its bound (D47): a
    `Pending` grant until its code's expiry plus 60 s
    (`ASSERTION_KEPT_AFTER_EXP`), an `Active` one until the `live_until`
    its activation stored, dead at that instant on the caller's clock.
    A store may forget a grant once it is not live, except an unrevoked
    `Active` grant, which a refresh still reads, with its used digests,
    until its absolute end, the `grant_ends_at` stored at activation (D6,
    D11): not counted is not forgettable. `take_code` refused
    at the cap spends the code, and no grant appears. The token endpoint
    revokes, best-effort, the grant of a redemption refused after its
    take (D48), so the bound is the backstop, not the usual way a grant
    stops counting.
  - `SigningKeyStore::replace(expected_generation, ring)` writes only if
    the stored ring still has `expected_generation` (compare and set).
    `load()` on a store never written returns the empty ring with
    generation 0, so the first key is written by the same compare and
    set (ADR-0014).
- **Errors are not answers.** A store error fails the request: the token
  endpoint answers 500 (baseline, ADR-0006 may replace it), never a token
  and never `invalid_grant`. The layer's local key cache keeps its last
  ring when a reload fails only until that ring's hard deadline (D28,
  ADR-0014): within it, a key store outage does not refuse tokens
  already verifiable; past it, the layer fails closed and refuses every
  bearer token until a reload succeeds. A failed reload never resets
  the ring's age. The signer has no such cache: it reads the ring
  before each signing (ADR-0014), so a key store outage stops issuance.
- **Browser-leg state stays in process.** **Decided (D3):** a
  pending authorization request (from `/authorize` to the consent answer)
  lives in a bounded in-process table bound to the browser by a
  `__Host-` cookie, like a pending login (ADR-0005). It is short-lived and
  browser-bound, and the same sticky-session caveat applies. Codes, which
  cross to another connection, go to the store.

## Alternatives considered
- **One trait for everything** (the scope note's default). Simpler to
  name, but it forces key material into the grant database and makes a
  host that keeps keys in a secret manager write an adapter around one
  half of a trait.
- **Janiform-managed storage** (an embedded database or a SQL driver).
  It would choose a backend for every host and add a large dependency.
  The host already brings storage for sessions and policies. Taken in
  part by the increment 6 amendment: the backends are optional
  features, not a choice made for every host, and the traits stay the
  seam.
- **A host-built pool handed to janiform** (the scope's first proposal
  for O2). It would keep janiform from building connect options, and so
  from triggering sqlx's environment reads, at the cost of a sqlx type
  in janiform's API that breaks at each sqlx minor version. The
  maintainer chose the URL, with janiform owning connectivity. A
  "bring your own pool" constructor stays possible later.
- **tokio-postgres** for O2, which reads no environment: a second
  driver family, a pool crate and a third-party rustls adapter, where
  sqlx covers Postgres and SQLite with one.
- **Plain tokens in the store, compared on load.** A read-only leak of the
  store (a backup, a replica, a log of queries) would hand out live
  refresh tokens.
- **Self-contained refresh tokens** (signed or encrypted, no server
  state). Single use and reuse detection need server state anyway, as
  ADR-0005 found for login state.
- **Leave atomicity to "a reasonable implementation".** Refresh-token
  rotation and code redemption are only single-use if the store makes
  them so. A contract that does not say it cannot be tested.
- **Pending authorization requests in the store too.** It removes the
  sticky-session caveat, at the cost of a store write for every
  `/authorize`, an unauthenticated route. It can come later, with the
  login-state store ADR-0005 defers.

## Consequences
- A production host implements two traits with compare-and-set or
  row-locking semantics. A SQL store can use a conditional `UPDATE ...
  WHERE used = false` and check the row count; the design page lists the
  operations.
- `tests/dyn_compat.rs` gains both traits.
- With the `postgres` feature, the lockfile and a host's build carry sqlx
  and its dependencies (37 lockfile entries, a second RustCrypto
  generation among them), and the tokio features sqlx's runtime needs.
  Without it, and with `default-features = false`, nothing changes;
  the default `sqlite` feature (ADR-0019 D78) brings sqlx and a C build
  of SQLite. `deny.toml` checks every feature.
- Each atomicity clause gets a concurrency test against
  `MemoryGrantStore` (N concurrent redemptions, exactly one succeeds) and
  a contract test module a host can run against its own store, the
  admission caps included. A permanent test pauses the winning redemption
  after `take_code`, completes a replay that revokes the grant, then
  resumes the winner: no live grant remains and no token is sent.
- Multi-instance hosts need sticky sessions for the authorization's
  browser leg, as for login (ADR-0005), but not for the token endpoint
  (janiform#31 lists what running without them would need).
- A new store error type is needed: `StoreError` in `src/session.rs`
  displays as "session store backend error".
