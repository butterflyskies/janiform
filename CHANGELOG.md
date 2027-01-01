# Changelog

Changes to janiform's public API, newest first. Each release lists what it
adds, and under **Breaks** what a host that built against the previous
release has to change.

## Unreleased

### Breaks

- `Janiform::export` refuses when a store's database also holds workspaces
  (#365), with the new `ExportError::WorkspacesLeftOut`. An export carries no
  workspaces, and until now it said nothing about it. Deleted ones count too:
  their history and spent names would be lost. If your app has workspaces in
  the same SQLite file or Postgres schema as its other stores, back them up
  with the database, and call `ExportScope::without_workspaces()` to export
  the rest. An app with no workspaces changes nothing.
- `ExportError` has the new variant `WorkspacesLeftOut`, so a host's `match`
  on it needs an arm for it.
- `ExportError` has the new variant `WorkspaceCheck` too, so a host's `match`
  on it needs an arm for it (#387). It means that every read succeeded, and a
  store then failed to say whether its database also holds workspaces. `store`
  names the store, and `source` is that store's own error. Treat it as you
  treat a store that failed its read. The audit record's reason is the same
  for both.
- If your app has a store that wraps one of janiform's, forward
  `holds_workspaces` to the inner store (#365). The compiler doesn't ask for
  it. Without it the wrapper answers no, and an export leaves the workspaces
  out with no word.
- `SqliteCode` and `PostgresCode` each have the new variant `OutOfRange`, so a
  host's `match` on either needs an arm for it (#364). It means that a value
  to be written is past what the store can hold, such as a lifetime that ends
  later than the clock can say, and it is shown as `out of range: a lifetime`.
  Until now that was `Undecodable`, shown as `decode a lifetime past the
  clock's range`, which sent you looking for a damaged row. `Undecodable` now
  always means that something the store holds could not be read. If you match
  on it, or on the text, for a value your app gave, match on `OutOfRange`. A
  key ring that can't be encoded, as one with a key made before 1970, was
  `Undecodable` too and is now `Encode`.

### Added

- `ExportScope::without_workspaces()` lets an export go ahead without the
  workspaces in the stores' database (#365).
- `GrantStore`, `SigningKeyStore`, `SessionStore` and `PolicyStore` each have
  `holds_workspaces`, which says whether the store's database also holds
  workspaces (#365). Its default answer is no. Every SQLite and Postgres store
  answers from its database, with the feature `workspaces` or without it.

## 0.2.0

### Breaks

- The SQLite schema is at version 8, and `SQLITE_SCHEMA_VERSION` is 8 (#361):
  stop the app, run `SqliteConfig::migrate` once, and start it. Until then
  the file is refused with `SqliteError::Behind`. The version adds the tables
  for workspaces and changes nothing else. It is the same with the feature
  `workspaces` and without it. The floor stays at 5, so 0.1.0 and 0.1.1 still
  run on the file.
- The Postgres schema is at version 8 too, and `POSTGRES_SCHEMA_VERSION` is 8
  (#361): run `PostgresConfig::migrate` once, before the new instances start.
  Until then they are refused with `PostgresError::Behind`. It adds the same
  tables and changes nothing else, with the feature `workspaces` or without
  it. The floor stays at 5, so instances at 0.1.0 and 0.1.1 go on running
  beside the new ones, and you can roll back to them.
- If your app keeps tables or indexes of its own in janiform's SQLite file or
  Postgres schema, check their names before you migrate (#361). If one is
  already called what version 8 calls a table or an index, `migrate` fails
  and changes nothing, and this version is refused with `Behind`. Rename
  yours first, or give janiform a file or schema of its own. The new tables
  are `workspaces`, `workspace_members`, `workspace_rules`,
  `workspace_blocks`, `workspace_yeses`, `workspace_invitations`,
  `workspace_offers`, `workspace_history`, `attribute_generations`,
  `everyones_generation`, `attribute_floors` and `event_receipts`. The
  indexes are named in the list `V8` of each store's schema:
  [SQLite](https://github.com/butterflyskies/janiform/blob/v0.2.0/src/sqlite/schema.rs),
  [Postgres](https://github.com/butterflyskies/janiform/blob/v0.2.0/src/postgres/schema.rs).
- `SigningAlgorithm` has the new variant `Rs256`, so a host's `match` on it
  needs an arm for it.
- An export is written as format version 3, whichever keys it holds (ADR-0027
  D126), also on a host that never selects RS256. Versions 1 and 2 are still
  read. 0.1.0 and 0.1.1 refuse version 3, so upgrade whatever imports the
  exports before what writes them. Going back to one of them needs an export
  it took itself, which has nothing written since.
- `OidcError` has the new variant `CertificateBindingRequired` (#376), so a
  host's `match` on it needs an arm for it. Only
  `ResourceServer::layer_or_session` returns it.

### Added

- `SignInSettings` checks an app's sign-in settings together (#375). The app
  fills it in and calls `check` with a `SignInMode`: `Off`, `Login` or
  `LoginAndTokens`. It gets back a `SignIn` with the `Config`, the
  `ProtectedResource` if it takes access tokens, and where to put janiform's
  routes (`RoutesAt`). Otherwise a `SignInSettingsError` says which setting is
  wrong and why, by `SignInSetting`, so the app can print its own name for it.
  - A setting that is set while sign-in is off is an error, so an app doesn't
    run open by mistake. So is an audience in a mode that takes no tokens.
  - An empty string counts as not set. An empty client secret therefore means
    a public client: if yours failed to load, this doesn't notice.
  - The redirect URL has to be `https`, or `http` on a loopback host. Anywhere
    else, janiform's `Secure` cookies would keep everyone from signing in.
  - A session lasts 8 hours (`DEFAULT_SESSION_TTL`) unless the app says
    otherwise.
- `ResourceServer::layer_or_session` gives a layer for a path that both
  browsers and token clients call (#376; ADR-0010's amendment). A request
  with an `Authorization` header is judged on that header alone, and a
  refused token never falls back to the cookie. Only with no such header is
  the session cookie read, and not when `Origin` is another than your app's
  own. A session is let in without the resource's required scope. Your app
  must change nothing on a `GET`, and refuse a write that came by cookie with
  no `Origin`: the method's docs have the guard. `ResourceServer::layer` still
  takes tokens only.
- With the features `workspaces` and `sqlite`, `SqliteStore::workspace_store`
  gives a `SqliteWorkspaceStore`, which keeps workspaces in the file with
  everything else (#361). `Janiform::export` doesn't carry them yet.
- With the features `workspaces` and `postgres`,
  `PostgresConfig::workspace_store` gives a `PostgresWorkspaceStore`, which
  every instance of the app can share (#361). Invitations, offers and the
  receipts of events run out on the database's clock. `Janiform::export`
  doesn't carry workspaces from here either.
- Janiform can sign its own access tokens with RS256 (#258; ADR-0027 D123 to
  D126), for resource servers that can check neither ML-DSA nor Ed25519. A
  host selects it with
  `AuthorizationServerConfig::with_signing_algorithm(SigningAlgorithm::Rs256)`.
  A host that does not goes on as before (but see Breaks). RS256 does not
  protect against a quantum computer. Its keys are 3,072 bits, and the
  `Authorization` header is at least about 0.9 KB, 426 bytes more than with
  Ed25519.
  - Upgrade every instance before selecting it: 0.1.0 and 0.1.1 cannot read
    a ring that holds an RS256 key, as Next already.
  - An RSA key takes time to make, typically 0.3 s and up to 0.9 s where it
    was measured, and the request that needs one waits: the first on an empty
    store, and one in each rotation period. It is made on tokio's blocking
    pool, so the handle must be used inside a tokio runtime. Requests that
    wait together share one key.
- `signing_key_store_contract` also keeps a ring with an RS256 key in it,
  whose stored form is about 2.4 KB. A store that keeps the whole of what
  `Serialize` gives it passes. Each run generates one RSA key.

### Changed

- `rotate_signing_key` with `compromised` also drops a key the same handle
  began before the call and wrote while it ran, of any algorithm. A handle
  that has made more than 64 keys may also drop another instance's key that it
  first sees on a retry, since it can no longer tell the two apart. On an
  empty store it writes a first key if the handle ever began one; before, it
  left every empty store as it was.
- `WorkspaceStore`'s rule about one atomic call says more than it did (#368),
  so check it if your app has its own store. A change is judged at one time on
  the store's clock, and other calls may see it a little later. A call that
  leaves something out because it has ended must not miss a change to the same
  workspace that used it before its end. The rules now say, too, that they
  hold while the store's clock is not set back. The stores that come with
  janiform keep the rule as it now reads.

## 0.1.1

### Added

- The `warn` event for a failed fetch of a provider's keys says why in a new
  field, `error` (#317). It never quotes the provider's answer. The `debug`
  event "signing key set fetch failed" is gone.
- A failed pending store at `/login` and `/callback` logs a `warn` with a
  message, beside the audit line (#354).
- A new feature, `workspaces`, off by default, with the store that workspaces
  will be built on (#356; ADR-0030). Nothing in janiform uses it yet: there
  are no routes, no checks and no SQL store. An app that leaves the feature
  off builds as before. It is unfinished: expect breaking changes to what it
  exports in 0.2.0, and maybe in later minor releases. A patch release
  doesn't break it.
  - `WorkspaceStore` is a trait an app can implement. It keeps workspaces,
    members with their roles, rules on an attribute, blocks, invitations,
    offers and a history of the changes to them. `MemoryWorkspaceStore` keeps
    them in one process.
  - `workspace_store_contract` is the suite any such store has to pass. It
    includes two managers removing or blocking each other at once, and an
    invitation accepted while its maker is removed.
  - The store also keeps what says that an answer about someone's attributes
    is out of date. An event from outside is acted on once for each person it
    is about, and once for everyone. For seven days
    (`EVENT_RECEIPT_LIFETIME`) a repeat of it changes nothing, and after that
    it is treated as a new event.

### Changed

- The `warn` event for a failed fetch of a provider's keys reads "signing key
  set could not be fetched" (#354). It read "signing key set refetched", as
  the `info` event for a fetch that worked still does: change an alert that
  matches the text.
- A session store that fails at `/authorize` or the consent page is logged at
  `warn`, not `debug`: "session store load failed; the person counts as
  signed out" (#354).
- The `error` event for too many entries in the revocation list no longer
  says that an issuance limit failed (#354). Clocks that differ can cause it
  too.

## 0.1.0

The first public release, on crates.io.

### Added

- `/token` and `/revoke` refuse any `Authorization` header with 401
  `invalid_client`, once the request reaches client authentication, and the
  `WWW-Authenticate` challenge names the scheme the client used, with a
  realm, such as `Basic realm="janiform"` (#223). The scheme is one of the 14
  in the IANA registry of HTTP authentication schemes, as janiform spells it.
  Any other value gets no challenge, so a token sent without its scheme does
  not come back in the answer.
- A resource server that checks another issuer's tokens puts an age limit on
  that issuer's keys (#292; D28), so a key the issuer withdraws stops being
  accepted with no restart. From `ProviderConfig::jwks_refresh_age` (5
  minutes; `with_jwks_refresh_age`, `DEFAULT_JWKS_REFRESH_AGE`) a request
  fetches the keys again. At `ProviderConfig::jwks_deadline` (15 minutes;
  `with_jwks_deadline`, `DEFAULT_JWKS_DEADLINE`) every token is refused with
  401, tagged `stale_keys`, until a fetch succeeds. The age counts on
  `Clock::monotonic` from before the last fetch that succeeded, and a failed
  fetch never resets it. One request fetches; others whose key is known
  don't wait for it. Sign-in has no age limit.
- Past that deadline, requests wait for a fetch that is running, so a burst
  after an idle spell is not refused. Attempts to refresh are held back only
  after one that failed: by `ProviderConfig::jwks_refetch_interval`, at most
  half the time between the two ages and at least 1 s. A server that was idle
  for the whole deadline has made no attempt in it, so one failed fetch then
  refuses every token until the next attempt.
- A fetch of a provider's keys goes on when the request that started it is
  dropped, at a resource server and at sign-in (#292), so a client that
  disconnects can't keep new keys out. It runs in a tokio task, for at most
  `ProviderConfig::request_timeout`. tokio's `rt` feature is now declared;
  `reqwest` already turned it on.
- A read of janiform's own signing keys, for `/jwks` or to check janiform's
  own tokens, also goes on when the request that started it is dropped (#50),
  so clients that disconnect can't make an instance refuse valid tokens or
  answer 500 at `/jwks`. It runs in a tokio task and is given up after 15
  seconds, so the runtime that builds a resource server for janiform's own
  tokens, and the one that serves requests, need tokio's timer
  (`enable_time` or `enable_all`).
- `VerifiedPrincipal::client` gives the client the request's bearer token
  was issued to, so a policy can tell a person from an app acting for them
  (ADR-0017, amended). It is a `TokenClient`: the token's `issuer()` and the
  client's `id()`, which name a client only together. The token's issuer can
  differ from the principal's. A session's caller has none (`None`). Pass
  both to a check as context facts, declared required in the schema, with an
  empty id for a session, so a check that leaves them out fails. A public
  client's id is a claim, not proof: anyone can present it. No client's id
  says who presents the token now.
- `VerifiedPrincipal::scopes` gives the scopes the request's bearer token
  grants, so a host can pass them to a check and a Cedar policy can ask for
  several at once (ADR-0015, amended). A session's caller has none (`None`).
  For one of janiform's own tokens they are the declared scopes it names and
  every scope they imply, and for another issuer's the names it lists. Pass
  them as a context fact: `Facts::context` takes the set as it is. Declare
  the field required in the schema where every request carries a token, so a
  check that leaves it out fails.
- Janiform can sign its own access tokens with ML-DSA-65 or ML-DSA-87,
  post-quantum signatures (#256; ADR-0027). A host selects one with
  `AuthorizationServerConfig::with_signing_algorithm(SigningAlgorithm)`,
  which decides what a new signing key gets. With nothing selected, a new
  key has the Current key's algorithm, so an Ed25519-only store goes on with
  Ed25519; the first key of an empty store is ML-DSA-65 (see Breaks). With
  ML-DSA the `Authorization` header is at least about 4.8 KB or 6.6 KB, and
  it grows with the token's scopes. Measure it against your proxies'
  limits. A server that checks the tokens must support ML-DSA. A change can
  take two rotations to reach the key that signs. Upgrade every instance
  before selecting ML-DSA on an existing key store: from the first ML-DSA
  key written, an older janiform fails to read the ring.
- A resource server that checks another issuer's tokens accepts ones
  signed with ML-DSA-65 or ML-DSA-87 (#257; ADR-0027 D119). It reads that
  issuer's `AKP` keys (RFC 9964) at discovery and when a token names an
  unknown `kid`, under the same limits as its other keys. A host sets nothing.
  The issuer still has to serve an OpenID Connect discovery document, which
  janiform's own authorization server does not (ADR-0010). Upgrade such a
  server before the issuer selects ML-DSA: an older one refuses every ML-DSA
  token. ID tokens at sign-in are not affected, and one signed with ML-DSA is
  refused.
- `SigningKey::algorithm` says which algorithm a key of the ring signs
  with, and `KeyRing::current` gives the key that signs now (ADR-0027
  D122). They, not the setting, say what is in use.
- `signing_key_store_contract` also keeps a ring with an ML-DSA key in it,
  whose stored form has members an Ed25519 key's does not. A store that
  persists a ring through its `Serialize` and `Deserialize`, and keeps the
  field names, passes.

- Outbound HTTP clients prefer X25519MLKEM768 hybrid key exchange by
  default. `ProviderConfig::require_hybrid()` and
  `ClientMetadataDocuments::require_hybrid()` independently require
  TLS 1.3 hybrid exchange and disable resumption, refusing classical-only
  peers and plain HTTP. The optional PostgreSQL driver uses AWS-LC TLS
  with hybrid preference, not the HTTP strict policy. See ADR-0028.

- A service account can use a SPIFFE JWT-SVID for the client credentials
  grant (#96). Register it with `Client::jwt_svid` and provide fresh
  trust bundles through `SpiffeTrust`. The workload sends the request of
  the IETF draft "OAuth SPIFFE Client Authentication",
  draft-ietf-oauth-spiffe-client-auth-03: the SVID as `client_assertion`,
  with the `client_assertion_type`
  `urn:ietf:params:oauth:client-assertion-type:jwt-spiffe`. It may leave out
  `client_id` when it is registered under its SPIFFE ID. The metadata lists
  the method as `spiffe_jwt`. This is a draft and may change; ADR-0025 lists
  the parts janiform does not have. The access token expires no later than
  the SVID. Other clients need no configuration for it.
- Certificate-bound access tokens (janiform#215; ADR-0026, first slice).
  Static `private_key_jwt` clients opt in with
  `Client::with_certificate_binding()`. The host supplies `PeerLeaf` from
  the completed full TLS handshake and calls `PeerLeaf::install` for each
  request. Code, service and confidential-refresh issuance bind the token
  to that request's exact leaf. Public clients cannot opt in yet; nothing is
  added to a grant store or a persisted format. Both resource-server modes enforce a
  token's `cnf`; `ProtectedResource::require_certificate_binding()` also
  refuses unbound tokens. Upgrade all validators and issuers before
  opting in. See the ADR for rollback and renewal behavior.

- `Janiform::export(actor, scope)` and `Janiform::import(actor, export)`
  (janiform#128; ADR-0023 D99 to D106), administrative acts on the
  handle (ADR-0020 D84 to D86). `export` reads each store the handle
  holds through its trait, one consistent read each, in the order grants
  (`GrantStore::export`), signing keys (`SigningKeyStore::load`),
  sessions and policies (`PolicyStore::current`), as of one `now` on the
  handle's clock, and answers an `Export` or an `ExportError`.
  `ExportScope::default()` leaves out the ring's private seeds and the
  sessions; `with_signing_key_seeds()` and `with_sessions()` add them.
  A grant store holding a count past `i64::MAX` is refused
  (`ExportError::OutOfRange`), and so is a signing key store holding
  keys at generation 0, which `decode` would refuse
  (`ExportError::UnwrittenRing`). Under `AuditMode::Required` one
  `AuditPoint::Export` record follows the reads, and a sink that does not
  acknowledge it withholds the export
  (`ExportError::AuditUnacknowledged`). `import` needs each of the
  handle's ring, grant and session stores empty, whatever the export
  holds (`ImportError::NotEmpty`, naming the store; a ring that holds
  keys is not empty, at generation 0 either), and every section to
  have a store on the handle (`ImportError::NoStore`); it replaces the
  policy set first, through the handle's store and so its probes
  (`ImportError::Refused`, which carries no `ReplaceError`: its text may
  quote the probe's values), then writes the grants, the sessions and the
  ring, each in one step (`GrantStore::import`, `SessionStore::import`,
  `SigningKeyStore::replace` from generation 0); an export without
  seeds writes no ring, and the target makes a key at its first
  issuance. A failure after the first write is `ImportError::Partial`,
  naming the stores that acknowledged their writes, the one that failed
  and why (`PartialCause`); the failed store may hold its section or not
  (a deadline passed after its commit, say): the target is discarded. On success it answers
  `Imported`, naming the stores written; this handle's validators and
  published key set take the imported ring, and its revocation list the
  imported entries. One `AuditPoint::Import` record follows the writes,
  whichever way they went, and an unacknowledged one answers
  `ImportError::AuditUnacknowledged` with the `Imported` inside.
- `Export::encode()`, `Export::decode(bytes)` and `Export::contents()`
  (janiform#128; ADR-0023 D103), with `Contents`, `GrantCounts`,
  `SigningKeyCounts`, `ExportSection` and `DecodeError`. The bytes are
  one JSON header line (`format` `"janiform-export"`, `version` 2, the
  `janiform` version, `exported_at`, `signing_key_seeds`, `sections`
  with each count, `body_length` and `body_sha256`), then the body, each
  section sorted by its key's bytes, so two exports of one state at one
  `now` are the same bytes on every backend. `decode` checks the format,
  the version (a newer one is refused), the header, the length and
  digest, the body (strictly: an unknown field is refused), the counts,
  every count against `i64::MAX`, a grant or session section holding a
  key twice, the ring (keys at generation 0 refused) and the policies,
  and its
  errors name the part, never a value. `Export`'s `Debug` prints its
  `Contents` only.
- The runbooks gain a backup by export, a restore by import, and the
  move from SQLite to Postgres (ADR-0023 D106), in
  `docs/runbooks/multi-instance.md`, with the live backup of an SQLite
  instance in `docs/runbooks/one-instance.md`.
- `GrantStore::export(now)` and `GrantStore::import(export, now)`, and
  `SessionStore::export(now)` and `SessionStore::import(sessions, now)`
  (janiform#128; ADR-0023 D100, D102, D104, D105): the whole store, read
  in one consistent step and written in one atomic step, on every store
  janiform ships. `export` answers what invariant 52 requires a store
  opened again to answer, as of `now`, less what the contract lets a
  store forget by then: for grants, live codes, taken codes' tombstones,
  `Pending` and `Active` grants still kept under D47 with every refresh
  digest, subjects' generation records, the revocation list's live
  entries oldest first, remembered consents and used assertions, by the
  public digests; never the issuance limit's state, a revoked grant or
  the caps. For sessions, every session live at `now`. Each section is
  sorted by its key's bytes, so two exports of one state are equal.
  `import` writes only into a store empty at `now` (what it may forget
  and the issuance limit's state do not count), checks that inside its
  own step, and answers `StoreImport::Imported` or
  `StoreImport::NotEmpty`; it writes everything or nothing, and an export
  holding two records under one key is refused with an error, never
  merged. The handle's `export` and `import` call these.
- `GrantExport` and its records, `CodeTombstone`, `GrantRecord`,
  `RefreshRecord`, `SubjectGeneration`, `ConsentRecord` and
  `AssertionRecord`, all with public fields so that a host's store can
  build one, and `StoreImport` (janiform#128; ADR-0023 D105).
- `SqliteConfig::with_export_deadline` and
  `DEFAULT_SQLITE_EXPORT_DEADLINE` (ten minutes), and
  `PostgresConfig::with_export_timeout` and
  `DEFAULT_POSTGRES_EXPORT_TIMEOUT` (ten minutes) (janiform#128;
  ADR-0023 D105): the SQL stores' export and import are bounded by these
  in place of the connection deadline, and of the statement and call
  timeouts, since a whole store's read or write can outlast them. An
  SQLite export or import past its bound answers `SqliteError::Backend`
  with `SqliteCode::TimedOut`.
- The grant and session store contracts gain the export cases
  (janiform#128; ADR-0023, "What proves it"), run on every store, the
  memory store included: `export_is_canonical`,
  `export_imported_answers_as_the_source`,
  `import_into_a_store_holding_anything_is_not_empty`,
  `import_failing_part_way_leaves_the_store_empty` and
  `export_holds_nothing_the_store_may_forget` for grants, and
  `session_export_imported_answers_as_the_source`,
  `session_import_into_a_store_holding_anything_is_not_empty`,
  `session_import_failing_part_way_leaves_the_store_empty` and
  `session_export_holds_no_expired_session` for sessions.
  `export_holds_nothing_the_store_may_forget` reads each record one
  nanosecond before its forgetting and at it (held strictly before,
  forgotten at), and imports into a store whose only records, forgotten
  by then, sit under the grant id and refresh digest the export holds, so
  a store whose import does not remove a forgotten grant before it writes
  fails it. The export it imports holds no code, assertion or list entry,
  so a missing delete of those is not caught here.
- `SubjectDigest::of(issuer, subject)`, `ConsentDigest::of(issuer,
  subject, client, resource)` and `AssertionDigest::of(client, jti)`
  (janiform#128; ADR-0023 D105): the digests a grant store keys a
  subject's generation record, a remembered consent and a used
  assertion by, public as `SessionDigest::of` is (ADR-0021 D92), each
  with `from_bytes` and `as_bytes`. Each is SHA-256 of a kind byte (6,
  8 and 1), then each id after its length as eight big-endian bytes:
  the bytes the SQLite and Postgres stores keep. `MemoryGrantStore` keys
  the same three by them, as the SQL stores do.
- `GrantState` (`Pending`, `Active`, `Revoked`) is public
  (janiform#128; ADR-0023 D105), so that a host's own
  store names a grant's state as the shipped stores do.
- `Janiform::end_sessions(actor, issuer, subject)`, answering
  `SessionsEnded { ended }` or an `EndSessionsError` (janiform#126;
  ADR-0020 D84, D85, D86). It ends every browser session of one person:
  one `SessionStore::sessions_of` read, then a `revoke` of each digest.
  It needs no authorization server. Under `AuditMode::Required` it
  writes exactly one `AuditPoint::EndSessions` record per call, naming
  the act `end_sessions`, the actor (asserted) and the person: outcome
  `Ok` after the revokes, or `Error` with reason `session_store` when the
  store fails. `EndSessionsError::Store` and
  `EndSessionsError::AuditUnacknowledged` both carry how many sessions
  were ended; a failed write never undoes the revokes and does not
  consult `OnAuditFailure`. A repeat ends nothing the first ended, but
  does end any session the person signed in with since. Its
  `janiform::audit` event carries `point = "end_sessions"`, `ended`, and
  `revoke_subject`'s subject, issuer, act and actor fields. The
  multi-instance runbook's "Revoke a person" now calls it beside
  `revoke_subject`.
- `Actor` and `ActorEvidence` (janiform#143; ADR-0020 D86). An `Actor` is
  who performed an administrative act: a person, `Actor::Person(Principal)`,
  or the host itself, `Actor::Host(label)`, under a short `&'static str`
  label the host chooses, such as `"deprovisioning-job"`.
  `ActorEvidence` says how the actor is known: `Asserted`, the host's
  word on a handle call, or `Resolved`, by janiform through the admin
  router (D88), which is not built, so no record carries it yet.
- `rotate_signing_key` writes an audit record (ADR-0020, Context, fact
  2): under `AuditMode::Required`, one `AuditPoint::RotateSigningKey`
  record, outcome `Ok`, after the rotation, also when the store held no
  key to rotate. A failed write never undoes the rotation and does not
  consult `OnAuditFailure`. Its `janiform::audit` event carries `point =
  "rotate_signing_key"`, `outcome = "ok"`, `compromised`, and the act
  and actor fields `revoke_subject`'s events carry (under Breaks).

- Pending logins and pending authorizations in one pending store every
  instance shares (#147; ADR-0021 D93, ADR-0024): a deployment of
  several instances on one `PostgresPendingStore` finishes on any
  instance a sign-in or an authorization another started, so no route
  needs sticky routing (the multi-instance runbook, #158), and one
  instance on a `SqlitePendingStore` keeps them across a restart. The
  entries below and under **Breaks** give each part; in one place:
  - schema versions, on SQLite and Postgres alike: version 4 adds the
    `pending` table (and Postgres's `pending_kinds`) and keeps the floor
    at 3 (#153, #154); version 5 adds a pending authorization's creation
    time and raises the floor to 5 (#156).
  - `MAX_PENDING_LOGINS` and `MAX_PENDING_AUTHORIZATIONS` (10,000 each)
    are the default caps of every shipped pending store, set otherwise by
    its `with_caps`, and count the live rows of a kind in the whole
    store: every handle and every instance sharing it together, not one
    instance. A deployment of N instances on one store holds 10,000 of
    each kind between them, where it held N times that, and a flood at
    one instance fills the cap for all (ADR-0024 Q1). A `put` counts the
    whole store against the caps of the handle that calls it, so every
    instance sets the same caps.
  - audit tags, slice 6 (#155): `Login` `Error` `pending_store`, new;
    `Callback` `Error` `pending_store`, new; `Callback` `Rejected`
    `unknown_state` for a dead login an earlier store call removed,
    where `login_expired` was given before. Slice 7
    (#156): `Authorize` `Error` `too_many_pending`, new; `Authorize`
    `Error` `pending_store`, new, at `/authorize`, the consent page and
    the consent answer; `Callback` `Error` `pending_store` at a failed
    bind too; `Authorize` `Rejected` `pending_unknown` for a dead
    pending authorization an earlier store call removed, where
    `pending_expired` was given before. `Login` `Error`
    `too_many_pending` keeps its tag, now at the store's cap.
- `Janiform::with_pending_store(Arc<dyn PendingStore>)` keeps pending logins
  and pending authorizations in a host-supplied store (#155, #156;
  ADR-0024). The default is one `MemoryPendingStore` on the handle's clock.
  A sign-in or an authorization started on one handle can be shown,
  answered and finished on another handle sharing the store.
- `/authorize` at the pending store's cap of pending authorizations writes
  an `Authorize` record, `Error` tagged `too_many_pending` (#156; ADR-0024
  Q1), as `/login` does at the cap of pending logins. Like `/login`'s, it
  carries no principal: only the client the request names, with no
  subject, issuer, scope or audience.
- `PendingPrincipal: From<&Principal>`, the principal's issuer and
  subject, the one way janiform builds the person a pending
  authorization is bound to (#156).

- `SqlitePendingStore`, the `PendingStore` in the SQLite file (#153;
  ADR-0024), from `SqliteStore::pending_store()`, on the file's one
  connection. Each call is one transaction that reads the store's clock,
  deletes every row of either kind dead at it, and then makes its own
  read, check and write; `put` counts after the delete, and a `put` of a
  row under a key of the other kind is refused with an error after it,
  the delete kept. A row is kept
  under its kind and the SHA-256 its `PendingKey` carries, never the
  login's `state` or the pending authorization's id. Its clock is the
  machine's: a host cannot set another. `with_caps` sets the caps, which
  default to `MAX_PENDING_LOGINS` and `MAX_PENDING_AUTHORIZATIONS`. It
  passes `pending_store_contract` with the restart case, and agrees
  with the pending model (`agrees_with_the_model`, #152). A host hands
  it to `Janiform::with_pending_store` for its logins.
- SQLite schema version 4 (#153; ADR-0021 D91, ADR-0024): the `pending`
  table and an index on its `expires_at`. It only adds, and keeps the
  floor at 3, so a version-3 janiform still runs on a version-4 file; a
  version-3 file is refused at open (`SqliteError::Behind`) until
  `migrate()` brings it up, with every instance stopped, as before.
- `PostgresPendingStore`, the `PendingStore` on Postgres (#154;
  ADR-0024), from `PostgresConfig::pending_store()`, on a pool of its
  own. Each call is one transaction that reads `now()`, deletes every
  row of either kind dead at it, and then makes its own read, check and
  write, as the SQLite store's do. The cap is counted across every
  instance sharing the schema: a `put` locks its kind's row before it
  counts, so two `put`s on two connections at one short of the cap add
  one row. Its clock is the database's: a host cannot set another.
  `with_caps` sets the caps. It passes `pending_store_contract` with the
  restart case, and agrees with the pending model.
- Postgres schema version 4 (#154; ADR-0021 D91, ADR-0024): the
  `pending` table, an index on its `expires_at`, and `pending_kinds`,
  one row per kind, which a `put` locks. It only adds, and keeps the
  floor at 3, so a version-3 janiform still runs on a version-4 schema;
  a version-3 schema is refused by every store
  (`PostgresError::Behind`) until `migrate()` brings it up.
- `pending_store_contract(open, caps)`, the `PendingStore` contract a
  host runs against its own store (#151; ADR-0024 Consequences,
  ADR-0003), with `PendingContractCaps`, the caps the store was opened
  with. Its cases: the cap of each kind, refused and never made room for
  by removing a live row; `Exists` under a held key; dead rows holding
  no slot, and removed by every call; `Expired` and `Unknown`; a row
  with no lifetime, created and never held; a row taken once, as it was
  put; each answer of `bind` and `mark_stale`;
  `remove` and `unmark_stale` of a missing row; two `put`s at one short
  of a cap, and two `take`s of one row, on two handles at once; and, for
  a store opened `with_reopen`, rows that survive a restart
  (`pending_restart`). It takes the same `ContractStores` and answers the
  same `ContractRun` as the other contracts. A case that lets a row die
  puts it with a lifetime of 25 ms and waits on tokio's timer, so the
  store's clock must move with real time. Below a cap of 2, the cases
  that hold two rows of a kind are named in `not_run`. `MemoryPendingStore`
  passes it, with the restart case not run.
- `PendingStore`, a fifth host-supplied store trait, for pending logins
  and pending authorizations (#150; ADR-0024 Q4), and
  `MemoryPendingStore` behind it. A row is named by a `PendingKey`, a
  kind and a SHA-256, never the value: of a login's `state`, or, for a
  pending authorization, of its issuer's length in bytes, `:`, the
  issuer and its id. `put(key, row, lifetime)`
  answers `Created`, `AtCapacity` or `Exists` (a live row is already
  held under the key, and is left unchanged; answered before the cap is
  checked); `take` answers `Taken(row)`,
  `Expired` or `Unknown`; `bind` answers `Bound(row)`, `Discarded` or
  `Gone`; `mark_stale` answers `First`, `Already` or `Gone`;
  `unmark_stale` and `remove` answer nothing; each can fail with
  `PendingStoreError`. No call is given a clock reading: the store
  stamps `expires_at` from its own clock, and every call removes every
  row of either kind dead at its `now` (Q2). A row is a `PendingRow`,
  a `PendingLogin` or a `PendingAuthorization`, with public fields, so
  a host-written store holds it in a form of its own choosing; the
  nonce and the PKCE verifier are `PendingSecret`s, whose `Debug` shows
  neither. `MemoryPendingStore::new(clock)` reads the host's clock, and
  caps each kind at `MAX_PENDING_LOGINS` and
  `MAX_PENDING_AUTHORIZATIONS` unless `with_caps` sets others (Q1); a
  put at a cap is refused, and no live row is removed to make room.
- `SessionStore::sessions_of(issuer, subject)`, a lookup of a person's
  sessions (#122; ADR-0021 D90, card P2): the digests of every session
  stored for that person, in one read, never their ids (D92), so a host
  ends each with `revoke(digest)`. The memory, SQLite and Postgres
  stores implement it, and `session_store_contract` gains three cases
  for it (a person's sessions found and no one else's, by issuer and
  subject together; each digest answered revokes its session; a record
  saved again as another person's follows that person), with the
  restart case reading it after the reopen. `Janiform::revoke_subject`
  does not call it: revoking a person still leaves their sessions, which
  `Janiform::end_sessions` ends (the runbooks, "Revoke a person"). The
  call on the store writes no audit record.
- Schema version 3, on both SQL backends (#122; ADR-0021 D90, D91):
  each session row carries a person digest, `person_h`, the key the
  grant stores keep the same principal under, with an index the lookup
  reads; the ids stay beside it, as `load` reads them back. `migrate()`
  fills it for the sessions already stored, in Rust on SQLite and with
  `sha256()` in SQL on Postgres, the same bytes. It only adds, and
  still raises the floor to 3, since a janiform below 3 cannot keep the
  person digest: a version-2 janiform is refused a version-3 file or
  schema (`BelowFloor`), and every session there has its person digest.
- Sessions and policies in both durable stores (#108; ADR-0021 D90):
  `SqliteStore::session_store()` and `policy_store()`, on the file's
  one connection, and `PostgresConfig::session_store()` and
  `policy_store()`, each on a pool of its own, so a host that names a
  file or a database keeps its people signed in and its policies across
  a restart. `SqliteSessionStore` and `PostgresSessionStore` keep a
  session under the digest of its id, never the cookie (D92), until it
  is revoked, replaced, or forgotten by a later save once it is 60 s
  past its expiry (#123, under **Breaks**). `SqlitePolicyStore` and
  `PostgresPolicyStore` keep the two sources of the set in force and a generation each
  replacement moves; every `current` reads the generation, so a set
  replaced on one instance is decided on by every instance from its
  next check, and a handle parses the sources again only when it has
  moved. A database or file that cannot be read fails the check (no
  decision), as any store error does. A fresh store answers
  `PolicyStoreError::Empty` until a set is put in force.
  `with_probes` gates a replacement through that handle, in that
  process (ADR-0022). Both schemas move to version 2: two tables added, nothing of version 1
  touched, so version 1's floor stays and a version-1 janiform still
  runs on a version-2 schema. An existing file or schema is refused
  until `migrate()` brings it up (a SQLite file with every instance
  stopped; Postgres as a rolling deploy).
- `session_store_contract` and `policy_store_contract` (#108; ADR-0003,
  ADR-0021 D90): the contracts a host runs against its own session or
  policy store, with the restart case, as `grant_store_contract` and
  `signing_key_store_contract` are. The memory, SQLite and Postgres
  stores each pass them.
- `SessionDigest` (`of`, `from_bytes`, `as_bytes`), the SHA-256 of a
  session id: the only form in which a session id reaches a
  `SessionStore` (#108; ADR-0021 D92). A host that seeds a session saves
  a record under `SessionDigest::of(&id)` and sets `id` as the cookie
  itself.
- `Policies::policy_source()` and `schema_source()`: the two sources a
  set was parsed from, byte for byte, which a durable store keeps
  (#108).
- The `sqlite` feature, on by default (#72, #25 increment 6b;
  ADR-0019, D78; under Breaks): `SqliteGrantStore` and `SqliteSigningKeyStore`, a
  `GrantStore` and a `SigningKeyStore` in one SQLite file, for one
  instance with no outside service. SQLite is compiled from the source
  libsqlite3-sys carries (3.54.1), so the feature needs a C compiler at
  build time and no system library. A host names a file:
  `SqliteConfig::new(path).open()` answers a `SqliteStore`, whose
  `grant_store()` and `signing_key_store()` share its one connection;
  there is no pool. The open takes SQLite's exclusive lock and holds it
  until `SqliteStore::close()`, which a host awaits before it opens the
  file again in the same process; a second janiform, a `sqlite3` shell
  or a file-level backup is refused at its open, at once
  (`SqliteError::HeldElsewhere`), so a file-level backup is taken with
  janiform stopped. A path that begins `file:` is refused (`SqliteError::NotAPath`):
  SQLite would read it as a URI, and `immutable=1` reads past the lock.
  A file not there is created at mode 0600, only where its directory
  exists, and its creation logged once at `info`; an existing file, or
  its `-wal`, that its group or others may read or write is refused
  (`SqliteError::Mode`). Every call is one `BEGIN IMMEDIATE`
  transaction with `synchronous = FULL`; a call waits at most
  `DEFAULT_SQLITE_CONNECTION_DEADLINE` (5 s,
  `with_connection_deadline`) for the connection
  (`SqliteError::Deadline`). The file records its schema version and
  floor as the Postgres schema does (`SQLITE_SCHEMA_VERSION`);
  `SqliteConfig::migrate()` is the upgrade, run with janiform stopped,
  and an open refuses a file behind it (`SqliteError::Behind`), one
  whose floor is above it (`SqliteError::BelowFloor`), and one holding
  janiform tables with no version (`SqliteError::NotMigrated`). The
  file holds the signing keys' private seeds, unencrypted. Sessions and
  policies joined it later in this release (above).
- The `postgres` feature, off by default (#25 increment 6; ADR-0012, as
  amended): `PostgresGrantStore` and `PostgresSigningKeyStore`, a
  `GrantStore` and a `SigningKeyStore` on Postgres, built on sqlx. A host
  gives a URL to `PostgresConfig::new(url)`, and janiform builds and owns
  each store's pool and its TLS: a URL that names no `sslmode` is
  connected `verify-full`, except over a Unix socket, whether the URL,
  `PGHOST` or sqlx's default names it, and one whose query names a
  parameter sqlx does not read is refused (`PostgresError::UrlParameter`,
  giving the parameter's `position` in the query, from 1, never its name
  or value, since a `&` left bare in a password makes the rest of it a
  name). Where the URL leaves a field out, sqlx
  fills it from the `PG*` environment variables and `~/.pgpass`, as libpq
  clients do, and only with this feature. The schema is janiform's own: a
  schema that holds
  no janiform table, or is not there, is given it by the first store
  that connects, which logs one line at `info` naming the database, the
  schema and the version (since #132, under Breaks); after that,
  `PostgresConfig::migrate()` is the upgrade, at deploy, with a role
  that may change the schema. The schema records its version and its
  floor, the oldest janiform version that can run on it (ADR-0021 D91):
  `grant_store()` and `signing_key_store()` run when floor ≤ their
  version ≤ the schema's, and refuse a schema holding tables with
  janiform's names and no version (`PostgresError::NotMigrated`), one behind them
  (`PostgresError::Behind`; run `migrate`) or one whose floor is above
  them (`PostgresError::BelowFloor`). A breaking version raises the
  floor; an ordinary one does not, so the previous release still runs
  on it. `migrate` never drops data. Concurrent `migrate` calls wait
  for each other, whatever `statement_timeout`, `lock_timeout` or
  `transaction_timeout` the role or the database sets; once one holds the
  lock, the server ends its transaction after 10 minutes open or idle, so
  a `migrate` whose client has gone does not hold the next one off, and
  no `statement_timeout` ends a long statement sooner.
  The tables live in the schema `janiform` unless `with_schema` names
  another. `with_max_connections`, `with_statement_timeout`,
  `with_lock_timeout`, `with_acquire_timeout` and `with_call_timeout`
  bound each store. The call timeout (`DEFAULT_POSTGRES_CALL_TIMEOUT`,
  10 s) bounds each attempt of a call from the wait for a connection to
  its commit, so a connection whose server stops answering fails the
  call (`PostgresError::Backend`, `timed out`) and is closed, not
  returned to the pool; a timed-out attempt is never run again. Each
  call also sets its transaction's `idle_in_transaction_session_timeout`
  and `transaction_timeout` to the call timeout, so the server ends a
  transaction whose client has gone, and frees its locks; the second
  needs Postgres 17 or later. The
  grant store's caps are set as `MemoryGrantStore`'s
  (`with_caps` and the others). A host that keeps its signing keys in the
  Postgres key store has the private seeds, unencrypted, in that
  database and in its backups. The revocation list is read by the poll
  alone; a change notice is not wired.
- `signing_key_store_contract(open)` (#25 increment 6): the
  `SigningKeyStore` contract a host runs against its own store, as
  `grant_store_contract` is for the grant store. `open` answers a
  `ContractStores<dyn SigningKeyStore>`; the answer is
  `Result<ContractRun, Vec<ContractFailure>>`, with `key_ring_restart`
  in `not_run` for a store opened `without_restart()`.
- `ContractRun::ran_all_but(&[case, …])` (#25 increment 6): whether every
  case ran but those named, for a host whose store is opened
  `without_restart()`, for which `is_complete()` is never true.
- `grant_store_contract` runs more cases (#25 increment 6): the
  assertion and issuance cases that pinned the memory store alone, the
  consent cases, races on every admission cap and the issuance limit
  across both handles, a race on the revocation list's cursor
  (invariant 51), and `restart` (invariant 52) for a store that can be
  reopened. A second `revoke_grant` of a grant may answer the live entry
  or `None`, as the trait says, and any other answer fails.
- The revocation list's refresher (#71, Decision 1).
  `Janiform::revocation_refresher()` answers `Result<RevocationRefresher,
  RevocationsError>`; the host spawns `RevocationRefresher::run` on its
  tokio runtime (`tokio::spawn(refresher.run())`) and stops it by
  aborting the task and awaiting its handle before taking another
  refresher: dropping the `JoinHandle` leaves the task running, and
  `abort()` cancels it asynchronously, so a take right after `abort()`
  can still be `RefresherTaken`. Under a runtime built without
  `enable_time` the task panics at its first tick, and
  `revocations_ready` never resolves. It polls the grant store's revocations
  at once and then every `RevocationRefresher::interval()`, a third of
  `revocation_max_age` (10 s at the default 30 s) and at least 1 ms; a
  failed poll is logged and retried at the next tick. It is
  the one way the list is refreshed. `RevocationRefresher` is
  `#[must_use]`: `jf.revocation_refresher()?;` alone drops it unrun, and
  warns. A handle gives one refresher at a time: a second take while one is alive is
  `RevocationsError::RefresherTaken`, and one without an authorization
  server `RevocationsError::NotConfigured`. tokio's `time` feature is
  now on, which adds no crate to the tree, and tokio's floor is 1.33.
- `Janiform::revocations_ready()`, async, answering `Result<(),
  RevocationsError>` (#71, Decision 1): it resolves once the handle's
  revocation list has first read the grant store successfully, and a
  failed poll does not resolve it. It never resolves while no poll has
  succeeded: with no refresher running, when every poll fails, or when
  the task ends before its first success, aborted or panicked, so a
  host bounds it with `tokio::time::timeout`. It proves that first
  read only: it does not see a refresher that stops later. Until it resolves,
  janiform's own resource server answers 503 to every bearer token
  whose signature and claims verify, and that its list does not hold,
  with either `StaleRevocations`; a token refused on its signature or
  claims is still 401. Without an authorization server,
  `RevocationsError::NotConfigured` at once.
- Refresh and revocation (#25 increment 5; invariants 44 to 50 and D74
  to D76, proposed). `grant_type=refresh_token` at `/token`, rotating
  on every use, a used token revoking its grant even once expired (D11);
  a redemption answers a refresh token where its code may (D11, D74).
  A pre-registered client no longer registered for the grant is
  `unauthorized_client`; a refresh narrows silently to what the client
  may still have, to an empty scope if nothing is left, and the grant
  keeps its scope, so a restored allowance widens the next refresh again
  (D76). `POST {issuer}/revoke` (RFC 7009) for refresh and access
  tokens: 200 with an empty body for any token, known or not, and
  `invalid_request` for a missing or empty `token`, after client
  authentication. `Janiform::revoke_subject(&actor, issuer, subject)`
  answers `Result<(), RevokeError>`. Each revocation writes an
  `AuditPoint::Revoke` record after it is made (D27): `/revoke`,
  `revoke_subject`, and D74's below. Janiform's own validator refuses
  what its handle's revocation list holds (D12, D24).
  Another instance refuses it from its refresher's next successful poll
  (`Janiform::revocation_refresher`, below). An instance whose list has
  never refreshed answers 503 to every token whose signature and claims
  verify, and that the list does not hold, with either choice.
  One whose refresher has stopped after a successful poll sees only
  what that poll read and the revocations made through it since: with
  `FallBackToExp` it accepts any other revoked access token until its
  `exp`; with `FailClosed` it answers those tokens 503 once its list is
  older than `revocation_max_age`. A revoked grant refreshes nowhere, since that
  is the store's record. A CIMD document naming another `client_id`
  revokes every grant of its id (D74). `Client::refresh_token` registers
  a client for the grant; `AuthorizationServerConfig::with_refresh_token_ttl`
  (`DEFAULT_REFRESH_TOKEN_TTL`, 7 days), `with_grant_ttl`
  (`DEFAULT_GRANT_TTL`, 30 days) and `with_revocation_max_age`
  (`DEFAULT_REVOCATION_MAX_AGE`, 30 s), each refused as
  `ConfigError::ZeroDuration` when zero, and `with_stale_revocations`
  (`StaleRevocations`, `FallBackToExp` by default; with either, a
  token whose signature and claims verify, and that the list does not
  hold, is 503 until the list's
  first successful refresh, which `Janiform::revocations_ready` waits
  for; after it, with `FailClosed` such a token is 503 whenever the list
  is older
  than `revocation_max_age`, and with `FallBackToExp` a revocation the
  list has not seen is accepted until the token's `exp`). Used refresh digests are kept
  until their grant's end, one per rotation per live grant, which a
  host's store sizes for (design page, "Refresh with rotation"). The
  store's types
  `RefreshIssue`, `RefreshView` (with `grant_ends_at`, the end a
  rotation's next token keeps), `RefreshRotation`, `Revocation`,
  `RevocationCursor`, `RevocationPage` and `SubjectRevocation`, built in
  `MemoryGrantStore`; and `grant_store_contract` with `ContractCaps` and
  `ContractFailure`, the `GrantStore` contract a host runs against its
  own store.
- A cap of live codes per principal across all clients (D57, invariant
  43; #25 increment 4): `DEFAULT_PRINCIPAL_TOTAL_CODE_CAP`, 100, set
  with `MemoryGrantStore::with_principal_total_code_cap` (under Breaks).
- `MemoryGrantStore` forgets a share's issuance bucket at the first
  charge that finds it full at the store's clock (D57), as the
  `charge_issuance` contract allows, so it holds only the shares charged
  within one share window.
- Client registration by Client ID Metadata Documents (#25 increment 4;
  invariants 32 to 42 and D55 to D73, all proposed except D57, D72
  and D73, which are decided; the draft is
  draft-ietf-oauth-client-id-metadata-document-03). Off unless the host
  calls `Janiform::with_client_metadata_documents(policy)` before
  `compose`, in either order with `with_authorization_server` (D58); `compose` fails with `ConfigError::ClientScope` or
  `ConfigError::ClientResource`, naming the client `client metadata
  documents`, for a ceiling scope the server it holds does not declare
  or a resource it is not configured with. These errors, and
  `ConfigError::NoAuthorizationServer` when no server was given, come
  from `compose`, not from `with_client_metadata_documents`, which fails
  only with `ConfigError::ZeroSizeCap`: a host sees them at a different
  call from the one that gave the ceiling, and checks `compose`'s result
  for them. `ClientMetadataDocuments` holds
  the ceiling of scopes and resources every CIMD client may have, with
  no default, whatever its document claims (D55), and the document size
  cap, `DEFAULT_MAX_DOCUMENT_BYTES`, 5,120 bytes (D60); a cap of zero
  is refused with `ConfigError::ZeroSizeCap`. With it on:
  - A document client's faulty request at `/authorize` gets janiform's
    error page, 400, never a redirect to the client with an `error`, so a
    link to `/authorize` can't send people to an address only the
    document's owner has vouched for (#289). A pre-registered client's
    errors redirect as before.
  - At `/authorize`, a `client_id` that names no pre-registered client
    (a pre-registered one always wins, D71) and is an `https` URL with a
    path, no userinfo, query, fragment or dot segment, written as it
    parses, at most 2,048 bytes, not an IP literal outside global
    unicast, and not the issuer, on its origin or the upstream issuer
    (D64), is resolved by fetching its document.
    The fetch reaches only global unicast addresses, every resolved
    address and IP literals checked and the connection made to the
    address checked (D59); follows no redirect (D62); uses no proxy
    whatever the environment says; sends no cookie, `Authorization`,
    `Referer` or `Accept-Encoding`, and `Accept: application/json`;
    and stops at the size cap, 3 s to connect and 5 s in all (D60).
  - A document is accepted only as invariant 34 says (D65, D66): a JSON
    object with no member twice, `client_id` equal to the id, 1 to 16
    redirect URIs, each `https` or `http` on a loopback host, a
    `client_name` not blank once cleaned and trimmed as the page shows
    it (not empty, nor only marks and the Braille blank U+2800), no
    client secret or private key, method `none`, and
    `authorization_code` and `code` among its types.
  - Documents are cached per instance by `s-maxage`, then `max-age`,
    else 5 minutes, held between 60 s and an hour, never when marked
    `no-store` or `private`, at most 1,000 (D61, D72). One marked
    `no-cache` is kept with its `ETag` or `Last-Modified` and
    revalidated by a conditional `GET` before each reuse, a 304 reusing
    it and a 200 replacing it; with no validator it is fetched whole
    each time. An expired entry with a validator is revalidated the same
    way (D72). After a failed fetch or a refused document, no other
    attempt for that id for 10 s; a valid document, even one never
    reused, releases that hold but still counts toward the fetch cap,
    so a client with an uncacheable document is fetched at each
    sign-in, up to 50 fetches of one id's document in 10 s,
    revalidations included, past which the answer is 503 (D72);
    concurrent requests share one fetch; at most 16 fetches in flight,
    16 name lookup threads alive, and 1,000 attempts remembered per
    instance (D60). A lookup thread whose fetch timed out or was
    abandoned keeps its place until the system resolver answers, and a
    fetch that finds every place held answers 503.
  - A failure answers janiform's error page, 400, or 503 for a
    transient failure, a throttled id or an instance at its in-flight
    cap, never a redirect (invariant 36).
  - Any sender can spend a client's fetch cap: about five `/authorize`
    requests a second for a client whose document may not be reused
    keep its users on the 503 page for as long as they go on. janiform
    has no per-sender limit (D73). A host with CIMD on must put a
    per-sender limit on `/authorize` at its edge, reusing the ingress
    protection it already has, before it faces the internet.
  - A CIMD client is public: the consent page is shown at every
    authorization and no consent is remembered (D13, D50). The page
    names the registration `client metadata document`, shows the
    client's name as its own claim, cleaned and cut to 64 characters,
    with the host of its `client_id` (D67).
  - `/token` takes such an id as method `none` and fetches nothing
    (D63). Its redemption is charged to the issuance share of the
    principal its code was issued to, `IssuanceShare::Principal`, not
    to a share of its id, so one person's ids hold one share between
    them (D57). A pre-registered client keeps its own share.
  - The authorization server metadata carries
    `client_id_metadata_document_supported: true`.
  - Each fetch logs a `tracing` info event with an outcome tag and the id
    cut to 128 characters and escaped, never the body; no new audit
    point (D69).
- The maintainer's answers to D46 to D54 (#25 increment 3,
  `docs/authorization-server.md`, Decisions). A grant stops counting
  toward the cap of live grants at its `live_until` once `Active`, and at
  its code's expiry plus 60 s while `Pending` (D47); `MemoryGrantStore`
  forgets such grants, and revoked ones, at the next take (since
  increment 5, an unrevoked `Active` grant only past its absolute end,
  since a refresh reads it until then). A redemption
  refused after its take (a check, a host `Reject` of its `Token`
  record, a signing failure after activation, a grant store error at
  activation) revokes the grant it reserved, best-effort, and keeps its
  answer (D48). A public client's redemption is charged nothing before
  the take, and to the deployment's bucket and its own share together,
  both or neither, only after a fresh take and checks 3 to 7 (the code's
  client, redirect URI, expiry, PKCE; D49, as the maintainer answered
  Decision 3), so a flood of junk codes spends no client's allowance; it
  is still a grant store lookup each, which a host bounds with a rate
  limit in front of janiform. Refused there, over the limit or with its
  clock disputed, it answers 503 with no `Retry-After`, its code spent,
  audited `issuance_limit_code_spent` or `issuance_clock_code_spent`
  (under Breaks). A public client's consent is never
  remembered or written: each fresh authorization by one shows the page
  (D50). A code lives 120 s, not 60 s (D51). With
  `with_max_auth_age`, discovery logs a warning when the provider's
  `claims_supported` lacks `auth_time`, and an `info` line when it has
  no `claims_supported`; it starts either way (D52). `GET
  {issuer}/consent` writes an `Authorize` record, `Rejected` tagged
  `auth_stale`, the first time it refuses a pending authorization's
  stale authentication (D53; under Breaks). `DEFAULT_PRINCIPAL_CODE_CAP`
  counts a person's codes at each client apart (D54). The consent
  pages' `Referrer-Policy: same-origin` is D46.
- The authorization code grant with PKCE, upstream login and consent
  (#25 increment 3). `GET {issuer}/authorize` checks the client and its
  registered redirect URI (exact, but a loopback IP literal's port, D16)
  and answers janiform's error page when either fails, or when `state`
  is longer than `MAX_STATE_BYTES` (512), then redirects
  refusals to the client with `error`, `state` and `iss` (RFC 9207):
  `unsupported_response_type`, `invalid_request` (a `code_challenge` of
  43 base64url characters with method `S256` is required; a missing
  method is refused), `invalid_target` and `invalid_scope`, the last two
  also for a resource or scope the client is not allowed (D37, D43).
  The request waits in the handle's pending store, in process unless
  `Janiform::with_pending_store` gives another, with room for
  `MAX_PENDING_AUTHORIZATIONS` by default, bound to the browser by
  `AUTHORIZE_COOKIE`. A browser with a live session goes to `GET
  {issuer}/consent`; one without, or whose session is older than the
  host's `AuthorizationServerConfig::with_max_auth_age`, signs in
  upstream first, straight at the provider (D39), with OIDC `max_age`
  (D18a, D40), and the callback continues to the consent route (D17).
  The consent page is janiform's plain page, every string escaped, or
  the host's `ConsentRenderer` given with `Janiform::with_consent_renderer`
  (`ConsentView`, `ConsentScope`; D14), and is never framed or cached,
  and sends a referrer only to its own origin (`Referrer-Policy:
  same-origin`, so a browser's `POST` of it carries the issuer's
  `Origin`). `POST {issuer}/consent` checks the `Origin`, the form token
  against the cookie, single use, `LOGIN_TTL` and the session's
  principal, then redirects with `access_denied`, or writes the new
  `AuditPoint::Authorize` record and redirects with `code`, `state` and
  `iss`. A remembered consent (D13) skips the page through a page that
  posts the answer, never a code from a `GET` (D42). `POST
  {issuer}/token` redeems codes (`grant_type=authorization_code`): a
  public client by `client_id` alone, a confidential one by its
  assertion; a code is single-use, and a second redemption revokes the
  grant the first reserved (its `Token` records: under Breaks). Its
  refusal tags: `invalid_grant`, `code_reused`, `grant_capacity`,
  `grant_revoked`; the consent answer's:
  `cross_origin`, `consent_forged`, `invalid_request`, `pending_unknown`,
  `pending_expired`, `no_session`, `principal_mismatch`,
  `access_denied`, `auth_stale`, `code_capacity`, `grant_store`. The
  metadata lists `authorization_endpoint`, `response_types_supported`
  `["code"]`, the grant `authorization_code` and the method `none`.
- `Client::public(id, redirect_uris)`, and `Client::redirect_uris` for a
  confidential client that uses the authorization code grant.
  `Clients::new` refuses a redirect URI that is not an
  absolute URI, carries a fragment, even an empty one (RFC 6749,
  section 3.1.2), or is not written exactly as it parses, as
  `ClientError::InvalidRedirectUri { id, uri }`: the code is appended to
  the URI's query, which behind a fragment would put it in the fragment.
- `GrantStore`'s code, grant and consent operations: `put_code`,
  `take_code`, `activate_grant`, `revoke_grant`, `consent`,
  `put_consent`, `revoke_consent`, with `TokenDigest`, `GrantId`,
  `CodeRecord`, `CodePut`, `CodeTake` and `GrantActivation`;
  `MemoryGrantStore` implements them under admission caps per principal
  and per client (`MemoryGrantStore::with_caps`, defaults
  `DEFAULT_CODE_CAP` per client and `DEFAULT_GRANT_CAP`; live codes per
  principal under a cap of their own, far below the client's,
  `MemoryGrantStore::with_principal_code_cap`, default
  `DEFAULT_PRINCIPAL_CODE_CAP`, 20, counted at each client apart, D54).
  A `Pending` grant counts toward the grant cap (D38) until its code's
  expiry plus 60 s, an `Active` one until its `live_until` (D47).
- `Janiform::routes` discovers the provider once per handle and shares
  that client, and its pending logins, with the authorization server;
  before, each call built its own.
- The token endpoint's issuance limit (D12a, D35, janiform#43). Every
  token request whose client assertion verifies (signature, `aud`,
  `exp`, `nbf`, and a `jti` within the cap) is charged once, before the
  `jti` is recorded, to a token bucket shared by the deployment and to
  its client's share, through the new
  `GrantStore::charge_issuance(share, limit, instance, now)`, where a
  client's share is `IssuanceShare::Client(id)`: a compare-and-set that
  answers `IssuanceCharge::Charged` or `Exhausted { retry_after }`
  and takes from both buckets or neither. A caller whose clock is more
  than `MAX_CLOCK_SKEW` (60 s) behind the store's clock (the time of its
  last charge) is answered `IssuanceCharge::ClockDisputed { behind,
  retry_after }` and moves nothing, until the dispute of its instance
  has lasted 60 s on that instance's clock with no trusted call
  (charged or refused), when the store gives way; a dispute begins again
  when the instance's `now` is more than `DISPUTE_WINDOW` (120 s) past
  its start, and the store gives way to one instance at most once per
  60 s of its clock, a cooldown no call ends. A disputed charge's
  `retry_after` counts at most 60 s of that cooldown, so it is never over
  60 s (janiform#55). The contract's bound names the case the cooldown
  leaves open: a clock behind by `A` that keeps jumping forward 60 s to
  120 s on each call while disputed can be given way to about `A / 60 s`
  times more than once a minute (janiform#55). The `InstanceId`, which janiform makes once per composed
  token endpoint and sends with every charge, keeps each dispute on one
  clock. `/token` answers a disputed charge 503 with `Retry-After`,
  audits it `Rejected` tagged `issuance_clock`, and logs "issuance clock
  disputed" at `warn`, at most once a minute of real time (the
  monotonic reading) per instance, with `behind_secs`. `IssuanceLimit`
  and `IssuanceBucket` (capacity and interval) are its argument;
  `MemoryGrantStore` implements it, and a host's own store implements
  it to the contract in its docs, against which
  `tests/grant_store.rs` checks `MemoryGrantStore`. Over the limit, `/token` answers 503 with
  `Retry-After` in whole seconds (rounded up, at least 1) and no body,
  records no `jti`, and writes one `Rejected` record tagged
  `issuance_limit`. `AuthorizationServerConfig` gains
  `with_issuance_rate` (`I`, `DEFAULT_ISSUANCE_RATE`, 100 a second),
  `with_issuance_capacity` (`B`, `DEFAULT_ISSUANCE_CAPACITY`, 1,000) and
  `with_client_share(numerator, denominator)` (`DEFAULT_CLIENT_SHARE`,
  1/10: every client a bucket with that fraction of `B`, rounded down,
  and of `I`), with their getters; a host that sets none gets those.
- Janiform's authorization server issues tokens to service accounts (#25,
  increment 2). `Janiform::compose(app)` mounts it in front of the
  host's app (D19a): `POST {issuer}/token`, `GET {issuer}/jwks` and the
  RFC 8414 metadata at `/.well-known/oauth-authorization-server` followed
  by the issuer's path, with every path under the issuer reserved to
  janiform (any other one is 404, a wrong method 405) and the app
  answering everything else. `compose` refuses an issuer whose path, on
  whole segments, is or begins the path of
  `ProviderConfig::redirect_url` or of a resource on the issuer's origin
  (`ConfigError::IssuerPathShadows`): an issuer `…/auth` beside a
  redirect URL `…/auth/callback` would make the callback janiform's 404;
  `…/authx` is not refused. The token endpoint serves the client
  credentials grant to clients registered with
  `Client::private_key_jwt(id, jwks).client_credentials()`, narrowed with
  `scopes` and `resources`, and authenticated only by an RFC 7523
  assertion signed with one of their Ed25519 keys: `iss` = `sub` = the
  client id, `aud` the issuer alone, `exp` within 5 minutes ahead, a
  `jti` used once. Its answers to a `POST` are RFC 6749 JSON with
  `Cache-Control: no-store` and `Pragma: no-cache`, and errors carry the
  error code only. `GET {issuer}/jwks` is served from a snapshot that
  reads the key store at most once per refresh period per instance:
  `ProviderConfig::jwks_refetch_interval`, lowered to half the key
  publish lead and half `key_ring_deadline` if longer and raised to 1 s
  if shorter, so a refresh is due well before the set can no longer be
  served and a request during one is still answered. With no snapshot it
  may serve, a request waits up to 5 seconds for a refresh that is running,
  so a burst at first use or after an idle spell isn't answered 500. While a refresh fails it
  serves the last good set until it is as old as `key_ring_deadline` or
  the publish lead, whichever is shorter (then 500), so a key published
  with its lead is in every instance's answers by a lead after it was
  written to the store; `docs/authorization-server.md` says how that
  can fall a little after it first signs. It
  publishes this handle's own key writes at once, and carries
  `Cache-Control: public, max-age=N` with `N` below the refresh period
  (janiform#45). These routes never read a cookie, and their handlers
  and preflights answer CORS for any origin without credentials; axum's
  405 for a wrong method carries no CORS or cache header. The metadata
  now lists `token_endpoint`, `jwks_uri`, `grant_types_supported`,
  `token_endpoint_auth_methods_supported` and
  `token_endpoint_auth_signing_alg_values_supported`.
- `ClientId`, a client id as a type of its own beside `SubjectId` and
  `IssuerId`, taken by `GrantStore::use_assertion` and held in
  `AuditRecord::client_id`, so a client id and a `jti` cannot be swapped.
- `GrantStore` with `use_assertion(client: &ClientId, jti, exp, now)`, a
  compare-and-set answering `AssertionUse::Fresh` once per client and
  `jti` and `Replayed` until `exp`; `GrantStoreError`; and
  `MemoryGrantStore`. A store keeps a use until its `exp` plus
  `ASSERTION_KEPT_AFTER_EXP` (60 s), not until `exp` alone, so an
  instance whose clock is ahead cannot make it forget a use that one
  behind still sees as live (janiform#46). A `jti` longer than
  `MAX_JTI_BYTES` (256 bytes) is refused at `/token` as `invalid_client`
  before the store is asked, so a backend can size its keys. `Clients::new` refuses an empty or repeated id and
  a key set no assertion could verify against (`ClientError`): one that
  is not Ed25519 public keys, holds an `x` that is not a curve point of
  more than small order, or, beside another key, a key with no `kid`.
- `AuditPoint::Token`: each token request writes one record, before
  anything is signed, so a host `Reject` leaves no token; a body over
  axum's 2 MiB limit is refused by the endpoint, 413 `invalid_request`,
  and written like any refusal. Refusal tags:
  `invalid_request`, `unsupported_grant_type`, `invalid_client`,
  `unauthorized_client`, `invalid_target`, `invalid_scope`; error tags
  `grant_store`, and for issuance that fails after the request was
  allowed, a second record tagged by what failed: `key_store` (the key
  ring could not be read or written), `random` (no key could be made),
  `clock` (the host clock reads before 1970) or `expired` (the token had
  expired once it was signed), or, should an invariant the endpoint
  checked break, that check's tag (`unknown_resource`,
  `undeclared_scope`, `unknown_upstream`, `empty_identifier`,
  `not_configured`). The `janiform::audit` event carries
  `point = "token"`, and names the record's `subject` and `issuer`, as a
  revocation's event does (#294). Where the subject is the client, its id is
  cut and escaped there like `client`.
- The issuer core of janiform's own authorization server (#25, increment
  1). `Janiform::with_authorization_server(AuthorizationServerConfig,
  Scopes, Clients, Arc<dyn GrantStore>, Arc<dyn SigningKeyStore>)`
  configures it and checks the
  configuration: an `https` issuer with no query or fragment, on the
  origin of `ProviderConfig::redirect_url` and not equal to the upstream
  issuer, at least one resource, each one `ProtectedResource::new`
  accepts, and non-zero lifetimes. A redirect URL that does not parse
  is `ConfigError::InvalidRedirectUrl`, not `IssuerOrigin`. `AuthorizationServerConfig::new(issuer,
  resources)` has `with_access_token_ttl` (default
  `DEFAULT_ACCESS_TOKEN_TTL`, 5 minutes, whole seconds),
  `with_key_rotation_period` (`DEFAULT_KEY_ROTATION_PERIOD`, 6 hours),
  `with_key_publish_lead` (`DEFAULT_KEY_PUBLISH_LEAD`, 1 hour, shorter
  than the period) and `with_key_ring_deadline`
  (`DEFAULT_KEY_RING_DEADLINE`, 5 minutes). No public function mints a
  token (D26): only the token endpoint, `POST {issuer}/token` (increment
  2, above), issues one. See ADR-0012 to ADR-0017.
- `SigningKeyStore` (`load`, and `replace(expected_generation, ring)`,
  a compare-and-set answering `CompareAndSet::Replaced` or `Conflict`),
  `KeyStoreError` and `MemorySigningKeyStore`. `KeyRing`, `SigningKey` and
  `KeyState` (Next, Current, Retired) are valid by construction (one
  Current key, at most one Next, no key twice), never show a seed in
  `Debug`, and serialize for a host's store; the serialized form holds the
  private seeds. A host reads a ring through `KeyRing::generation` and
  `KeyRing::keys`, and each key through `SigningKey::kid`,
  `SigningKey::state` and `SigningKey::created_at`, for example to confirm
  that a compromise rotation left no key it meant to drop; none of them
  shows a seed. A key is ML-DSA-65, ML-DSA-87 or Ed25519, made from a
  32-byte seed from the operating system's random number generator, with
  its RFC 7638 thumbprint as key id. The ring rotates lazily at issuance (ADR-0014): a Next key
  a publish lead before the period ends, then Next to Current and Current
  to Retired; a Retired key is published for at least one access token
  lifetime after its retirement, and is removed at the ring's first write
  after that (an issuance or a rotation), not by the clock.
  `Janiform::rotate_signing_key(&actor, compromised)` rotates at once. With
  `compromised` it drops every key in the ring, Current, Next and Retired,
  whose seeds a compromise yields together, and makes a new Current key from
  the operating system's random number generator. Honest tokens the dropped
  keys signed stop verifying too: at janiform's own validators once they
  load the rotated ring, at remote ones once they fetch a key set without
  the dropped keys (ADR-0014, #291). It returns
  `SigningKeyError` on failure.
- `Scopes::new(entries, DefaultScopes)` declares the host's scopes, with
  `Scope::new(name, description)`, `implies` and `advertised`, and
  refuses a malformed or repeated name, `offline_access`, an undeclared
  implied or default name, a cycle, and an empty default list
  (`ScopeError`). `Scopes::satisfies(granted, required)` follows the
  implications. See ADR-0015.
- With an authorization server configured, `resource_server` validates
  janiform's own tokens (D22): the authorization server's issuer, its key
  ring read in process with no discovery, the required scope checked with
  `Scopes::satisfies`, and the principal named by the token's `jf_idp`
  among the configured upstream issuers (a user's, with that issuer), or,
  with no `jf_idp`, the client's, with the authorization server as issuer
  (ADR-0017). New refusal tags, logged at `debug`: `upstream` (a `jf_idp`
  naming no configured upstream), `stale_keys` (the validator's copy
  of the key ring is past its deadline) and `lifetime` (an `exp` more
  than the access token lifetime plus 60 s after the host clock, D28:
  `exp − now ≤ access token lifetime + 60 s`). The copy is reloaded from
  half the deadline and on an unknown key id, measured on the clock's
  monotonic reading, and a failed reload never resets its age (D28).
  Within the deadline no request waits for a reload another request is
  running: it verifies against the copy as it is, so a token whose key id the copy lacks is refused. That
  includes a valid token signed by a new key with no publish lead that
  arrives while another request's reload for it runs; it verifies once
  that reload has finished, if the resulting copy is still within its
  deadline. A key store
  whose `load` hangs therefore holds open only the request running that
  load, which waits with no limit, so a store that can stall bounds its own
  reads. Past the deadline, other requests wait for a running reload for up
  to 5 seconds, so a burst after an idle spell is not refused. After that
  wait they are refused if the copy is still past its deadline. The wait
  uses tokio's timer, so the runtime that serves requests needs
  `enable_time`; without it a request that has to wait panics. The
  two reloads are each limited to one attempt per
  `ProviderConfig::jwks_refetch_interval`, on separate stamps, so a
  routine reload never spends the interval that lets a new key's first
  token reload the copy (ADR-0014). The copy only moves forward in the
  ring's generation: a ring older than the one it holds, from a late
  rotation or load, is ignored and does not reset its age. The metadata
  names the authorization server's issuer and the advertised scopes. The
  resource must be one the authorization server issues for
  (`OidcError::InvalidUrl`), and a required scope a declared one
  (`OidcError::InvalidScope`). Its EdDSA signatures are verified with
  ed25519-dalek's `verify_strict`, which refuses a small-order public key
  or `R` (D32, RFC 8725 section 3.4), and a refusal is tagged `signature`
  as before; an external authorization server's tokens stay on
  openidconnect's plain `verify`.
- `Clock::monotonic`, a monotonic reading with a default from `Instant`.
  `ManualClock` drives it: `advance` moves it with the wall time, and
  `set` moves the wall time only.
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
- Under a bearer layer, `require_principal()` and the `VerifiedPrincipal`
  extractor answer with `WWW-Authenticate: Bearer
  resource_metadata="<metadata URL>"`, plus `scope="<scope>"` when one is
  required: 401 when the request has no bearer token, 401 with
  `error="invalid_token"` when its token is refused, and 403 with
  `error="insufficient_scope"` when a valid token's `scope` claim lacks
  the required scope. Cookie mode still answers a bare 401. See ADR-0011.
- `Janiform::resource_server(&ProtectedResource::new(resource))` discovers
  the provider, and its `layer()` is a `PrincipalLayer` for a resource
  server, such as an MCP endpoint. It attaches a `VerifiedPrincipal` when
  the request's one `Authorization: Bearer`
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
  `VerifiedPrincipal` with the extractor's own 401 and passes every other
  request through, so a nested service or handler that never asks for a
  principal is served only to authenticated callers. `PrincipalLayer` itself
  never rejects. Add it with `route_layer` as the last call on the assembled subtree: a route
  added after it, or the subtree's fallback, is not guarded. Placed
  outside `layer()`, it refuses every request. See ADR-0009.
- The callback refetches the provider's signing keys when an ID token's
  header names a key id the cached set lacks and its unverified claims could
  pass, so a key rotation at the provider needs no restart. The fetched set
  replaces the cached one. Fetches run one at a time, at most once per
  `ProviderConfig::jwks_refetch_interval` on the host clock (default
  `DEFAULT_JWKS_REFETCH_INTERVAL`, 60 s; set with
  `ProviderConfig::with_jwks_refetch_interval`), and each emits a `tracing`
  event, "signing key set refetched", with its outcome and key counts, at
  `info`, or at `warn` when it failed. Refusals keep the `id_token_invalid`
  tag. See ADR-0008.
- `Janiform::check(&caller, &action, &resource, &facts)` evaluates the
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

- A failed `Janiform::revoke_subject` or `Janiform::rotate_signing_key`
  leaves an audit record (janiform#273; ADR-0020 D85, point 3). Under
  `AuditMode::Required`, each call that reaches its store and fails writes
  one record, outcome `Error`, with the act and the actor:
  `AuditPoint::Revoke`, reason `grant_store`, with the person's subject
  and issuer, or `AuditPoint::RotateSigningKey`, reason `key_store` or
  `random`. The host still gets the act's own error, whether or not the
  record was acknowledged, and `OnAuditFailure` is not consulted. An
  `Error` record says that the call failed, not that nothing changed. A
  failed rotation also emits a `janiform::audit` event, `outcome =
  "error"`, with the reason.

- A record of a host's own act (`revoke_subject`, `rotate_signing_key`,
  `end_sessions`, `export`, `import`) that the sink does not acknowledge
  is logged as `audit write failed`, with the audit point and without the
  sink's text (janiform#273). When the act failed too, the host gets the
  act's error, and until now the lost record left no sign.

### Breaks

No release came before this one. These are for a host that built against
janiform from its repository, before `0.1.0`.

- `PostgresError::UrlParameter` holds `position`, the parameter's place in
  the URL's query, in place of `key`, its name (#212): a `&` left bare in a
  password makes the rest of it a name, which the error then showed. A host
  that matches `UrlParameter { key }` matches `UrlParameter { position }`,
  counted from 1 with empty parameters left out, or `UrlParameter { .. }`.
- `Policies::parse` refuses, with `PolicyError::Invalid`, a policy
  template and a policy with a test a check can never answer (#212;
  ADR-0007). A check knows the caller, the resource and their
  attributes, so `resource in Folder::"private"`, `principal in
  Group::"staff"`, `resource.hasTag("secret")`, and `resource.folder has
  secret` where `folder` is an entity, were false whatever the folder or
  group held: a `forbid` that rested on one never applied, and a `permit
  … unless` allowed the people it named. The message gives the line and
  column of the test, or of its policy where the test cannot be told from
  another (#297). Give the answer as a fact instead, such as an attribute
  `sealed` or a set tested with `contains`. A stored set that has such a
  policy no longer reads (`CheckError::PolicyStore`) until it is replaced,
  and an export that holds one no longer decodes. Action groups,
  comparisons (`resource == Folder::"private"` for that one folder), and
  `principal in context.readers` for a set of principals are unchanged.
- With no signing algorithm selected, the first signing key of an empty key
  store is ML-DSA-65, where it was Ed25519 (#266; ADR-0027 D115). In a
  store that holds keys, each keeps its algorithm and a new one takes the
  Current key's. On a new store:
  - the `Authorization` header of every request is at least about 4.8 KB
    and grows with the token's scopes, and every proxy on the path must
    accept it;
  - a resource server must be able to check ML-DSA. A janiform one is
    upgraded first (#257);
  - every instance that shares the store is upgraded before the first token
    is issued, since an older one cannot read an ML-DSA key.

  Where one of these does not hold yet, call
  `with_signing_algorithm(SigningAlgorithm::Ed25519)`: the first key is then
  Ed25519, as before.

- An export is written as format version 2, which names each signing
  key's algorithm (ADR-0027 D117). Version 1 is still read, each of its
  keys as Ed25519. A janiform that reads version 1 alone refuses version 2,
  so going back to one needs an export it took itself.

- A `SigningKeyStore` that persists a `KeyRing` through its `Serialize` and
  `Deserialize` must keep the field names (ADR-0027 D117). A ring stored by
  position, such as each key as a JSON array, was readable before and is
  not now. Such a host reads its ring with the version it runs, and writes
  it again with the names, before it upgrades. The SQLite and PostgreSQL
  stores keep the names and need nothing.

- PostgreSQL `sslmode=verify-ca` without a rustls provider already installed
  by the host returns the new `PostgresError::VerifyCaProviderMissing`
  before connecting, including on Unix sockets. Use `verify-full`, or
  explicitly install the host's provider for intentional chain-only
  verification. This avoids SQLx's implicit installation or panic; no
  mode is silently changed. Exhaustive error matches need the new variant.

- `ProviderConfig` has a new public `tls_policy` field. Struct literals
  must add `tls_policy: TlsPolicy::PreferHybrid` to keep the existing
  compatibility policy; `ProviderConfig::new` supplies that default.
  AWS-LC adds native build requirements. Hosts that also enable rustls's
  ring provider must select their own TLS provider explicitly rather
  than relying on rustls's automatic provider choice. See the outbound
  TLS runbook.

- Resource servers now refuse unsupported, malformed or unfulfilled `cnf`
  claims, including `null`, duplicate members and methods other than
  `x5t#S256`, even without required-binding mode. Previously these claims
  were ignored. Hosts accepting bound tokens must install the actual TLS
  connection's `PeerLeaf`; a proxy header is not proof. `ClientError` gains
  `CertificateBindingUnsupported` and exhaustive matches must handle it.
- `Janiform::check` takes its caller as a `&VerifiedPrincipal`, where it
  took a `&Principal` (janiform#243). `VerifiedPrincipal` is new: the
  principal layer attaches one to a request it authenticated, from a live
  session or from a bearer token that passed every check, and nothing
  outside janiform can make one. It has no public constructor and no
  conversion from a `Principal`. A handler takes `VerifiedPrincipal` as
  its extractor, where it took `Principal`, and passes it to `check` as
  before. It reads as the `Principal` it holds (`Deref`, `principal()`),
  so borrowed field reads (`&caller.subject`) and
  `Facts::entity_of(&caller)` are unchanged; moving a field out by value
  (`caller.subject`) no longer compiles, and `into_principal()` or
  `Principal::from` gives the plain value to move from, for
  `Actor::Person` say. `Principal` is no longer an extractor, and janiform
  no longer attaches a plain `Principal` to the request (a host's own
  plain extension may still be there): a host that read janiform's from
  the request extensions reads `VerifiedPrincipal` there, and the layers remove an earlier
  `VerifiedPrincipal` as they removed an earlier `Principal`. A
  `Principal` the host builds still names a person, as an actor, an owner
  in the facts or a probe's principal; as a check's caller it no longer
  compiles. `SessionRecord::principal` still returns a plain `Principal`.

- `ProviderConfig::issuer_url` must be `https`, or `http` with a loopback
  host (`localhost`, `127.0.0.0/8` or `[::1]`) (janiform#102; OpenID
  Connect Discovery 1.0, section 7.1). Discovery refuses any other with
  `OidcError::InvalidUrl`. With an `https` issuer, discovery, the token
  exchange and key set fetches also refuse an `http` endpoint the
  provider's document names. A host that reaches its provider over plain
  `http` on another machine or container has to put TLS in front of it.

- After `ProviderConfig::issuer_url` changes, people have to log in again
  (#318). A stored session from another provider than the configured one
  attaches no principal and does not reach the consent page, and a code or
  a refresh token from one is `invalid_grant`. Before, that session still
  signed the person in, and no token could be issued for it. Nothing is
  revoked: if the setting is changed back, sessions and refresh tokens that
  have not expired work again.

- An authorization server issuer or a resource URI that is not a URL as
  written is refused at build (janiform#225): the issuer
  (`ConfigError::InvalidIssuer`) when it holds a character a URL must
  encode, such as a space, or a `%` without two hex digits after it; a
  resource URI when it has whitespace around it, or a tab or newline in
  it. Both were accepted before, by what the URL parser made of them,
  and then used as written. A non-ASCII host name in an issuer has to be
  given in punycode (`https://xn--…`): janiform refuses it, and does not
  convert it.

- `SessionStore::save` takes `now: SystemTime`, the handle's clock
  (janiform#123). In the same step a store may forget sessions whose
  expiry is at least `SESSION_KEPT_AFTER_EXPIRY` (60 s, new) before `now`,
  and none sooner; `session_store_contract` checks the second in a new
  case, `session_in_force_is_not_forgotten`. A host's store adds the
  parameter, and may ignore it. The memory, SQLite and Postgres stores
  each forget up to 100, the oldest first, where they kept an expired
  session until it was logged out.

- The SQLite and Postgres schemas are at version 7. Version 6 adds an
  index on a session's expiry, and version 7 the order of the issuance
  limit's give-ways (#191); both keep the floor at 5: run `migrate` once.
  A build at version 5 or 6 still runs on it. `SQLITE_SCHEMA_VERSION` and
  `POSTGRES_SCHEMA_VERSION` are 7.

- A `GrantStore` that keeps fewer than every give-way of
  `charge_issuance` keeps at least 64, and forgets the one it made longest
  ago, in its own order, never by the instances' clocks (#191). By the
  clocks, two live instances far behind could end each other's cooldown on
  every give-way, once a persistent store had filled with the give-ways of
  processes that are gone. `grant_store_contract` checks it in two new
  cases, `issuance_cooldown_outlives_give_ways_made_before_it` and
  `issuance_give_way_again_is_the_latest`. A store that keeps every
  give-way changes nothing.

- `GrantStore` gains `export` and `import`, and `SessionStore` gains
  `export` and `import`, all four required, with no default (janiform#128;
  ADR-0023 D105, decided question 4). Every host store implementing
  either trait implements them: `export(now)` answers what the store must
  keep at `now` in canonical order, in one consistent read, and
  `import(.., now)` writes into a store empty at `now` in one atomic
  step, answering `StoreImport::NotEmpty` without writing otherwise, and
  an error, writing nothing, for a record it cannot keep. The contracts'
  new cases check those answers; they cannot show that a host store's
  import is one atomic step (a store that checks, then writes in several
  steps, passes them), so a host's adapter tests that itself. A wrapper that forwards every
  call to an inner store forwards these two as well.

- `AuditPoint` gains `Export` and `Import`, the points of
  `Janiform::export` and `Janiform::import` (janiform#128; ADR-0023
  D99); their `janiform::audit` events carry `point = "export"` and
  `point = "import"`. A host that matches `AuditPoint` exhaustively adds
  the arms.

- `AuditRecord` gains `export` (`Option<Contents>`): for an export or an
  import, the export's sections, whether the seeds are in and the count
  of each, never a value (janiform#128; ADR-0023 D99). `AuditRecord::new`
  and every other record leave it `None`. A host that builds an
  `AuditRecord` by struct literal adds the field.

- `AuditPoint` gains `EndSessions`, the point of
  `Janiform::end_sessions`'s record (janiform#126); a host that matches
  it exhaustively adds the arm.

- Every administrative act on the handle takes an `Actor` and names it in
  its audit record (janiform#143; ADR-0020 D86, decided: the actor is
  required on every act). `Janiform::revoke_subject(issuer, subject)` is
  now `revoke_subject(&actor, issuer, subject)`, and
  `Janiform::rotate_signing_key(compromised)` is now
  `rotate_signing_key(&actor, compromised)`. A host passes the person who
  asked, `&Actor::Person(principal)`, or, for an act no person asked
  for, a label of its own, `&Actor::Host("deprovisioning-job")`.
  - `AuditRecord` gains `act` (`Option<&'static str>`, the method's
    name, such as `revoke_subject`), `actor`
    (`Option<Actor>`) and `actor_evidence` (`Option<ActorEvidence>`).
    Each act sets all three, with `ActorEvidence::Asserted`;
    `AuditRecord::new` and every other record leave them `None`. A
    person's `session` is always `None` in a record: the session id is
    a bearer secret and never reaches the sink. A host that builds an
    `AuditRecord` by struct literal adds the three fields.
  - `AuditPoint` gains `RotateSigningKey`; a host that matches it
    exhaustively adds the arm. `rotate_signing_key` now answers
    `Result<Rotated, SigningKeyError>`: once the store has answered that the
    key rotated the call succeeds, and `Rotated::audit` carries the record's write (`None`
    under `DiagnosticOnly`, `Some(Err(_))` when the sink did not
    acknowledge it). An audit failure alone is never an `Err`. A
    `SigningKeyError::Store` can mean that the key has rotated all the
    same, and a call again would then rotate away from the key the first
    call made.
  - The `janiform::audit` events of `revoke_subject` carry `act`,
    `actor_evidence = "asserted"`, and `actor_subject` and
    `actor_issuer` for a person or `actor_host` for the host.

- `PostgresError::Backend`'s `code` is a `PostgresCode`, not a `String`
  (#106). A host that matched on the text matches the variant instead:
  `PostgresCode::Sqlstate(s)` for a server error (`s` is the five-character
  SQLSTATE), `PostgresCode::TimedOut` for a call past its bound, and one
  variant for each client-side kind. Its `Display` is the old text, so the
  error's message and logs are unchanged.

- `SqliteError::Backend`'s `code` is a `SqliteCode`, not a `String` (#196).
  A host that matched on the text matches the variant instead:
  `SqliteCode::Extended(n)` for SQLite's extended result code (13 is a full
  disk), `SqliteCode::Closed` after `SqliteStore::close`,
  `SqliteCode::ConnectionLost` once the file must be opened again,
  `SqliteCode::TimedOut` for an export or import past its bound, and one
  variant for each other kind. `Display` is unchanged, for the code and for
  the whole error; `Debug` now shows the variant.

- Login and callback failures can emit `Error` with reason `pending_store`
  (#155; ADR-0024 Q3). A failed login write, or a fresh `state` already
  held, answers 503 without a cookie or redirect. A failed
  callback take answers 503 and keeps the login cookie, including when the
  host rejects its audit write; a retry can finish only if the take did not
  commit. A take that hands back a pending authorization in place of a
  login answers 503 with the login cookie spent. Host audit policy may
  override the response status.
- The store removes expired rows on every call: late callbacks can report
  `unknown_state` instead of `login_expired` (#155; ADR-0024 Q2). Canceled
  login requests and failed cleanup can hold a slot until expiry rather
  than release it at once.
- Pending logins live in the handle's pending store (#155; ADR-0024), not
  in each handle's table: `MAX_PENDING_LOGINS` is the shipped stores'
  default cap across every handle and instance sharing one, not one
  instance's, and a store's `with_caps` sets another. At the cap `/login`
  answers 503 and writes a `Login` `Error` record tagged
  `too_many_pending`, as before.
- Pending authorizations live in the handle's pending store (#156;
  ADR-0024), not in each composition: `MAX_PENDING_AUTHORIZATIONS` is the
  memory store's default cap across every handle sharing it, not one
  instance's. At the cap `/authorize` answers 503 on janiform's error page,
  where it answered a bare 503, and writes an `Authorize` `Error` record
  tagged `too_many_pending`. A failed write is 503 on the error page, with
  an `Authorize` `Error` record tagged `pending_store`, and sends nobody
  on, as does a fresh id already held; each of those two records names
  the client and no principal; a login it starts that is refused at the login cap, or
  whose write fails, removes the pending authorization before the answer,
  or leaves it to die at `LOGIN_TTL` if that removal fails.
- The callback binds a login's pending authorization before it saves the
  session (#156; ADR-0024 Q3). A failed bind answers 503, writes a
  `Callback` `Error` record tagged `pending_store` after the `Ok` one, and
  signs nobody in: no session is saved and no session cookie is set, where
  the callback always continued before. A login `/authorize` started
  continues to the consent route of the composition that holds its
  pending authorization, when the handle composed it, and otherwise to
  that of the handle's last composed authorization server, whose page
  refuses it; on a handle with none it answers 503/`pending_store` before
  the provider exchange.
- The consent page answers 503 on the error page, with an `Authorize`
  `Error` record tagged `pending_store`, when its bind or stale mark fails;
  no `auth_stale` record is then written, and the next page tries again
  (#156; D53). The consent answer answers 503 tagged `pending_store` when
  its take fails, keeping the authorization cookie; a retry can finish only
  if the take did not commit, and otherwise answers `pending_unknown`.
- The store removes dead pending authorizations on every call, so a late
  consent answer can report `pending_unknown` where it reported
  `pending_expired` (#156; ADR-0024 Q2).
- `PendingAuthorization` gains two public fields (#156; ADR-0024 Q4 as
  amended): `created`, when `/authorize` accepted the request, on the host
  clock, which the consent page and answer measure freshness at (D18b);
  and `server_issuer`, the issuer of the authorization server whose
  `/authorize` accepted it. A host-written `PendingStore` keeps both and
  hands them back as they were put, `created` to the nanosecond; a host
  that builds a `PendingAuthorization` gives both.
- A pending authorization stays with the composition that created it
  (#156; D3), in a store every composition shares. Janiform keys it by the
  SHA-256 of its composition's issuer and its id together, not of the id
  alone, so `PendingKey::of(PendingKind::Authorization, id)` no longer
  names it. Another composition's consent page, handed the same id,
  answers 400, and its consent answer `pending_unknown`, and the row
  stays held. A row the store hands back under a composition's key but
  naming another is refused as a failed store call: 503 on the error
  page tagged `pending_store` at the page and at the answer, the answer's
  cookie spent; so is a login the store hands back to the consent
  answer.
- SQLite and Postgres schema version 5 (#156; ADR-0021 D91, ADR-0024):
  `created_s` and `created_ns` on `pending`, a pending authorization's
  creation time, `NULL` for a login. It raises the floor to 5: a
  version-4 janiform is refused a version-5 file or schema
  (`BelowFloor`), since it could put a pending authorization with no
  creation time, and a version-4 file or schema is refused
  (`Behind`) until `migrate()` brings it up, with every instance
  stopped. The migration fills nothing: a pending authorization held at
  version 4 is refused as undecodable until it dies at `LOGIN_TTL`.
- A Postgres store creates an empty schema at its first connect (#132;
  ADR-0021 D91), as the SQLite store creates a file that is not there.
  `grant_store()`, `signing_key_store()`, `session_store()` and
  `policy_store()` on a schema that holds no janiform table, or is not
  there, give it the schema at `POSTGRES_SCHEMA_VERSION` under
  `migrate`'s advisory lock, so stores of several instances starting at
  once make it once, and log one line at `info`, "created a new Postgres
  store", naming the database, the schema and the version. They used to
  refuse it with `PostgresError::NotMigrated` until `migrate()` ran. So
  the first start of a new host is one step, and a mistyped schema name
  starts on a fresh, empty store instead of refusing; `migrate()` is the
  upgrade, and a store on an older schema still refuses (`Behind`). A
  host whose stores connect with a role that may not create the schema
  or its tables gets the new `PostgresError::CannotCreate { schema }`
  and runs `migrate()` once with a role that may before the first
  start; a host that matches `PostgresError` exhaustively adds the arm.
  `NotMigrated` now means a schema that holds tables with janiform's
  names and no recorded version (they may be the host's own, in a
  shared schema: use a schema of janiform's own), which every store and `migrate()` refuse, as
  `SqliteError::NotMigrated` does.
- `SessionStore` is keyed by `SessionDigest`, never the session id
  (#108; ADR-0021 D92): `load(digest)`, `save(rec, now)` and
  `revoke(digest)`, and `SessionRecord` carries `digest` in place of
  `id`. `SessionRecord::principal` takes the id the request carried,
  `principal(&id)`, since the record no longer holds it. A host's own
  session store keys its rows by the digest it is given; a host or test
  that seeds a session writes `digest: SessionDigest::of(&id)` and
  `revoke(SessionDigest::of(&id))`. `load` may now answer `None` for a
  session that has expired. A store may drop the record itself once it is
  60 s past its expiry, and no sooner (#123). `revoke` of a digest never saved must succeed and change nothing.
  A host whose own
  session store is durable and keyed its rows by the id finds none of
  them under the digest after the upgrade: every person signs in once
  more, the one-time cost ADR-0021 D92 names.
- `PolicyStore` gains a required method, `replace(policies)` (#108;
  ADR-0021 D90, ADR-0022): every `current` that begins after it answers reads the
  new set or a later one, through any handle. A store with probes gates
  it and refuses with the new `PolicyStoreError::Refused`. A host store
  that its own code loads answers a refusal of its own.
  `MemoryPolicyStore::replace` is unchanged; the trait's calls it.
  `PolicyStoreError` gains `Empty` and `Refused`: a host that matches it
  exhaustively adds the arms.
- `SessionStore` gains a required method, `sessions_of(issuer,
  subject)` (#122; ADR-0021 D90): a host's own session store answers
  the digests of that person's sessions, matching issuer and subject
  together, and no session revoked before the call.
- Schema version 3, on both SQL backends (#122; ADR-0021 D91): a SQLite
  file or Postgres schema at version 2 is refused (`Behind`) until
  `migrate()` runs. Version 3 raises the floor to 3, since a janiform
  below 3 cannot keep the person digest: a version-2 janiform is
  refused a migrated file or schema (`BelowFloor`), so
  stop every instance before the Postgres `migrate`, as a SQLite file
  is always migrated with janiform stopped.
- Schema version 2, on both SQL backends (#108; ADR-0021 D91): a SQLite
  file or Postgres schema made by an earlier build of this release is
  at version 1, and a store of this one refuses it (`Behind`) until
  `migrate()` runs. The floor stays at 1, so no instance needs stopping
  for Postgres; a SQLite file is migrated with janiform stopped, as
  always.
- janiform has its first default feature, `sqlite` (#72; ADR-0019
  D78), so a host's build now compiles sqlx and SQLite's C source
  unless it depends on janiform with `default-features = false`. The memory stores are still what a host
  gets when it names no file.
- `ConfigError` gains `DurationTooLong { setting }` (#84):
  `Janiform::new` refuses a `session_ttl` of more than 2^52 seconds, and
  `with_authorization_server` a `refresh_token_ttl` or `grant_ttl` of
  more than that. Each is added to a clock reading as a plain
  `SystemTime + Duration`, which panics when the sum does not fit; the
  limit is the one #41 set for the access token lifetime. A host that
  matches `ConfigError` exhaustively adds the arm.
- `ConfigError` gains `SessionTtlBelowOneSecond` (#233): `Janiform::new`
  refuses a `session_ttl` above zero and below one second, whose cookie
  the browser would drop at once. A cookie's `Max-Age` is rounded up to a
  whole second.
- `expires_in` in the token endpoint's answer is the time left to the
  token's `exp` once it is signed, in whole seconds rounded down and at
  least 1, so it is often one less than the access token lifetime (#234).
  A token that has expired by then is not answered: the request gets a
  500, recorded as `Error` with the reason `expired`. `iat` is the
  earlier of the reading the grant's or subject's `live_until` was counted
  from and the one before the key ring's load, so `exp` + 60 s is within
  that `live_until` however long the issuance takes (#245).
- `GrantStore` gains a required method, `add_consent_scopes(issuer,
  subject, client, resource, scope)` (#74): in one step, the consent
  then holds every name it held and every name of `scope`, each once.
  Janiform remembers an allowed consent with it, where it wrote the
  union it had read with `put_consent`, which let a `revoke_consent`
  landing between the read and the write be undone. It still reads
  `consent` first, only to skip a write that would add nothing. A
  host's own grant store makes the add one step against a revocation,
  another add and a put: on SQL, one statement (`INSERT ... ON CONFLICT
  (...) DO UPDATE SET scopes = <union of the old and the new>`) or a
  transaction with `SELECT ... FOR UPDATE` and then the write, never a
  read and a write in two statements. `grant_store_contract` checks
  the union (`consent_add_unites`) and races an add against a
  revocation (`consent_add_racing_revoke`): the race fails an add that
  reads, awaits and writes, but a pass does not prove the add is one
  step, and no case races two adds, or an add and a put. `put_consent`
  stays, and janiform no longer calls it.
- `grant_store_contract`'s `open` is async and fallible, and answers
  `Result<ContractStores<dyn GrantStore>, E>` with `E: Display` in place
  of `[Arc<dyn GrantStore>; 2]` (#25 increment 6), so a networked store
  can connect, or make a schema, for each case, and a connect error
  fails that case by name with the error, displayed, rather than
  panicking. A host's run of it changes `|| [s.clone(), s]` to an
  `open` that says how its store is opened again on its data, with `s`
  made inside the closure as before, and typed `Arc<dyn GrantStore>`
  (an `Arc<MyStore>` there does not compile, E0271):

  ```rust
  let open = || async {
      // A fresh schema for each case; `connect` opens a store on it.
      let schema = fresh_schema().await?;
      let s: Arc<dyn GrantStore> = Arc::new(connect(&schema).await?);
      Ok::<_, MyError>(ContractStores::new([s.clone(), s]).with_reopen(
          move || async move {
              let s: Arc<dyn GrantStore> = Arc::new(connect(&schema).await?);
              Ok::<_, MyError>([s.clone(), s])
          },
      ))
  };
  let run = grant_store_contract(open, caps).await.expect("the contract");
  assert!(run.is_complete(), "{run:?}");
  ```

  A store whose data lives and dies with the process, as the memory
  store's does, answers `Ok::<_, Infallible>(ContractStores::new([s.clone(),
  s]).without_restart())` instead, and its host checks
  `run.ran_all_but(&["restart"])`, since `is_complete()` is never true for
  it. Open the store with small caps, and pass the same ones as
  `caps`: the cases fill each cap, so at the memory store's defaults a
  run makes more than half a million calls. Each case needs a store of its
  own, a fresh schema for a SQL backend: the cases use fixed ids that
  would collide in a shared one. It answers `Ok(ContractRun)` in place of
  `Ok(())`: `ContractRun::not_run` names the cases the store could not
  run, `restart` for a store opened
  `ContractStores::without_restart()`, so a host that claims its store
  survives a restart checks `ContractRun::is_complete()`. A store says
  which it is: `ContractStores::new(handles)` is followed by
  `.with_reopen(reopen)` (whose `reopen` is fallible too, and must answer
  new handles) or `.without_restart()`; one that says neither fails
  `restart`, so a run that skipped it cannot read as a pass, and
  `ContractRun` is `#[must_use]`.
- A host with janiform's authorization server must run the revocation
  list's refresher (#71, Decision 1). Until the list's first successful
  poll, janiform's own resource server answers 503 to every bearer
  token whose signature and claims verify, and that the list does not
  hold, with either `StaleRevocations`, `FallBackToExp` included,
  where a host without
  the refresher used to serve those tokens. Start-up gains two lines,
  after `compose` and before serving:
  `tokio::spawn(jf.revocation_refresher()?.run());` and
  `jf.revocations_ready().await?;`, the second best bounded by a
  `tokio::time::timeout`, since it never resolves while no poll
  succeeds.
- `CodeRecord` gains `refresh_token: bool` (#25 increment 5; D11, D74):
  whether the code's redemption may answer a refresh token, read at
  `/authorize` from the client's registration or, for a CIMD client,
  from the document it validated, since `/token` fetches nothing (D63).
  A host's store keeps it with the code and answers it from
  `take_code`; a struct literal adds the field.
- `AuditPoint` gains `Revoke` (D27; #25 increment 5), written by
  `POST {issuer}/revoke`, `Janiform::revoke_subject` and `/authorize`'s
  D74 revocation. `AuditPoint` is not `#[non_exhaustive]`, so a host's
  exhaustive `match` on it adds the arm.
- `GrantStore` gains seven required methods, none with a default body,
  so a host's store implements each (#25 increment 5; D11, D12, D12a,
  D74; invariants 20 and 45 to 47):
  - `refresh(digest) -> Option<RefreshView>`, the read for a refresh's
    early checks;
  - `rotate_refresh(presented, next, now, live_until) ->
    RefreshRotation`, one linearizable step, revoking the grant on a
    reuse and answering its live revocation entry in
    `RefreshRotation::Reused { grant, entry }`, or `Unknown` for a used token of a grant already revoked that the store has forgotten (D47); used digests of an unrevoked grant are kept until the grant's absolute end, one
    per rotation per live grant, a bound to size the store for;
  - `issue_service(issuer, subject, live_until) -> u64`: a service
    account's token has no grant, so its issuance raises the subject
    record's `live_until` and reads its generation in one step, ordered
    against `revoke_subject` as a code's take is;
  - `revoke_subject(issuer, subject, now) -> SubjectRevocation`, every
    grant of the principal revoked, its codes not yet taken forgotten
    and its generation advanced in one step, so a code issued before
    the revocation is `Unknown` at its take, answering the new
    generation with the entries written;
  - `revoke_client(client, now) -> Vec<Revocation>`, every grant of a
    client revoked and its codes not yet taken forgotten in one step,
    answering the entries written (D74);
  - `revoke_token(issuer, jti, until, now)`, a token entry kept until
    `until`, the token's `exp` + 60 s;
  - `revocations_since(cursor, now) -> RevocationPage`, the entries
    written after `cursor` still live at `now`, for an instance's poll.
  An entry is written only while its record's `live_until` is ahead,
  which needs an instant from the host clock, and the revoking instance
  holds what was written at once (invariant 47). A host's store passes
  `now` through and answers what it wrote.
- `GrantStore::revoke_grant(grant)` becomes `revoke_grant(grant, now)`
  and answers `Option<Revocation>`, the grant entry it wrote to the
  revocation list while the grant's `live_until` is ahead (D12a), in
  place of `()` (#25 increment 5).
- `GrantStore::activate_grant` takes `refresh: Option<RefreshIssue>`,
  the digest with its expiry and the grant's absolute end, in place of
  `Option<TokenDigest>` (#25 increment 5; D6).
- `CodeTake::Fresh` is a struct variant, `Fresh { code, generation }`,
  in place of `Fresh(CodeRecord)` (#25 increment 5; D12, invariant 45):
  the take reads the subject's generation in its own step, and the first
  access token's `jf_gen` is that generation, which nothing else could
  answer for a grant with no refresh token. A host's store answers the
  generation it recorded with the grant; a `match` on `Fresh(rec)`
  becomes `Fresh { code: rec, .. }`.
- `GrantStore::put_code`'s contract adds a cap (D57, invariant 43): a
  code is refused as `AtCapacity` when its principal already holds the
  store's cap of live codes across all clients, pre-registered or not,
  as well as at the code's client (D54). A client metadata document's id
  costs nothing to mint, so the cap at one client no longer bounds one
  person's codes. A host's store counts a principal's live codes at
  every client and refuses past its cap, across every instance; a store
  that counted them at the code's client alone met the old contract and
  does not meet this one. `MemoryGrantStore` caps them at 100.
- `GrantStore::charge_issuance` takes `share: &IssuanceShare` in place
  of `client: &ClientId` (D57): `IssuanceShare::Client(id)` for a
  pre-registered client, as before, or `IssuanceShare::Principal {
  issuer, subject }`. A host's store keys a share's bucket by the whole
  value, so a client's and a principal's are never one bucket; it no
  longer holds only one bucket per client the host registered.
  `IssuanceLimit::client` is now the bucket of every share, and keeps
  its name.
- Every log line that names a client, pre-registered or not, names it
  cut to 128 characters and escaped (invariant 42, D69), CIMD on or off:
  the `client` field of the `janiform::audit` events of `/token` and of
  the consent answer, `/token`'s "issuance limit reached" line and
  `/authorize`'s state-over-the-cap warning. Characters outside
  printable ASCII, and `"`, `'` and `\`, are escaped as Rust's
  `escape_default` does, so a client `café` is logged as `caf\u{e9}`.
  A host whose trail is those events (`AuditMode::DiagnosticOnly`) and
  that matches client ids in it sees the new form; an `AuditRecord`
  under `AuditMode::Required` keeps the id whole.
- `ConfigError` gains `ZeroSizeCap { setting }`, returned by
  `with_client_metadata_documents` for a `max_document_bytes` of zero
  (#25 increment 4).
- `ConsentView`'s `registration: &'static str` becomes
  `registration: ClientRegistration` (D68):
  `ClientRegistration::PreRegistered`, or
  `ClientRegistration::MetadataDocument { name, id_host }` for a client
  registered by its metadata document, so a view cannot carry a name
  without a host, or a pre-registered client with either.
  `ClientRegistration::label` gives the old strings, `pre-registered`
  and `client metadata document`. A host that builds a `ConsentView` in
  its own tests sets it to a variant; a renderer that matched on the
  string matches on the variant, or on `label()`. A renderer that shows
  `name` presents it as the client's own claim, beside `id_host`, and
  escapes it: janiform removes controls, every format and default-ignorable character (Unicode
  16.0.0: the bidirectional, zero-width and soft-hyphen characters, the
  variation selectors and the tags among them) and the line and
  paragraph separators, trims white space from its ends, cuts it to 64
  characters and refuses a document whose name is left blank, but the
  client wrote it (D67).
- A public client's redemption refused by the issuance limit, or by a
  clock dispute, after its code is taken answers 503 with no
  `Retry-After` and is audited `issuance_limit_code_spent` or
  `issuance_clock_code_spent`, not `issuance_limit` or `issuance_clock`
  (D49): its code is spent, so the same request would be refused as
  `code_reused`. A host that alerts on the old tags for public clients
  matches the new ones too.
- `GrantStore`'s contract bounds a grant's place in the cap (D47): a
  host's store stops counting an `Active` grant at the `live_until`
  `activate_grant` gives it, and a `Pending` one at its code's expiry
  plus 60 s; `activate_grant` may answer `Revoked` for a grant the store
  has forgotten. A store that counted every unrevoked grant met the old
  contract and does not meet this one.
- `GET {issuer}/consent` now writes an `Authorize` record (`Rejected`,
  `auth_stale`) for a stale authentication, once per pending
  authorization, before the consent answer's own (D53): a host that
  counts `auth_stale` records counts the page's too.
- A public client no longer gets remembered consent (D50), and its
  consent is no longer written with `put_consent`; a host that relied on
  skipping the page for a public client sees the page each time.
- An authorization code lives 120 s, where it lived 60 s (D51).
- `SessionRecord` gains a public field, `auth_time: Option<SystemTime>`:
  the upstream authentication time the callback reads from the verified
  ID token's signed `auth_time` (D18a). A host that builds a
  `SessionRecord` itself (a store that rebuilds records, a test) names
  the field, `auth_time: None` when it has none; a host's
  `SessionStore` must store and return it, or a freshness requirement
  (`with_max_auth_age`) refuses every session it loads.
- `GrantStore` gains the methods `put_code`, `take_code`,
  `activate_grant`, `revoke_grant`, `consent`, `put_consent` and
  `revoke_consent`: a host's own grant store implements them (ADR-0012's
  contract), or keeps `MemoryGrantStore`.
- `AuditPoint` gains `Authorize`; a host's exhaustive `match` names it.
- `ClientError` gains `InvalidRedirectUri { id, uri }`; a host's
  exhaustive `match` names it. `Clients::new` returns it for every
  redirect URI in a client's list that is not written exactly as it
  parses (`Url::parse(uri)?.as_str() == uri`), since matching is exact:
  trailing whitespace, `https:host/cb` (which a browser resolves against
  the issuer), an upper-case scheme or host, a default port, an empty
  path or a character the parser percent-encodes. A host registers the
  parsed form, such as `https://app.test/` for `https://app.test`.
- The token endpoint now serves `grant_type=authorization_code`, which
  was `unsupported_grant_type`, and the authorization server metadata
  changes as listed under Added.
- A `Token` audit record's `subject` is no longer always the client. For
  the authorization code grant, from the take of the code on (an issued
  token, and a refusal after the take), it is the person the code was
  issued to, with her upstream `issuer`; the client is in `client_id`.
  A host that reads `subject` at `AuditPoint::Token` as the client reads
  `client_id`.
- `Janiform::with_authorization_server` takes the clients and the grant
  store: `(server, scopes, clients, grants, keys)`. A host with no
  clients passes `Clients::new([])?` and a `MemoryGrantStore` or its own
  store. It refuses a client allowed an undeclared scope
  (`ConfigError::ClientScope`) or a resource the server does not name
  (`ConfigError::ClientResource`).
- `ConfigError` gains `ClientScope`, `ClientResource`,
  `NoAuthorizationServer`, `RootIssuer`, `IssuerPath` and
  `IssuerPathShadows`.
- `ConfigError` gains `ZeroIssuanceLimit { setting }` (a zero issuance
  rate or capacity), `InvalidClientShare { numerator, denominator }` (a
  client share outside (0, 1]) and `ClientShareBelowOne` (a share of
  under one request of the capacity), returned by
  `with_authorization_server` (janiform#43).
- `AuditPoint` gains `Token`, and `AuditRecord` gains `client_id`,
  `grant_type`, `scope` and `audience` (D27's `resource`; the name is
  taken by a check's resource). A host that builds `AuditRecord` with a
  struct literal adds them, or uses `AuditRecord::new`.
- No public type is `#[non_exhaustive]` any more: `AuditPoint`,
  `AuditOutcome`, `AuditRecord`, `ProviderConfig`, `FactValue`, `Checked`
  and every error enum. A host's `match` on them can be exhaustive, and a
  wildcard arm that now covers nothing draws an `unreachable_patterns`
  warning. From now on, a new variant or field on these types is a
  breaking change and is listed here.
- `ConfigError` gains `ZeroDuration`, `FractionalAccessTokenTtl`,
  `AccessTokenTtlTooLong`, `PublishLeadNotBelowRotation`, `RefetchIntervalNotBelowHalfDeadline`,
  `InvalidIssuer`, `IssuerOrigin`, `InvalidRedirectUrl`,
  `IssuerIsUpstream`, `NoResource` and `InvalidResource`. `ConfigError`
  is no longer `#[non_exhaustive]` (above), so a host that matches it
  exhaustively adds these arms.
- `ProviderConfig` gains `jwks_refresh_age` and `jwks_deadline` (#292). A
  host that builds it with a struct literal adds both;
  `ProviderConfig::new` sets the defaults. `Janiform::new` refuses a refresh
  age that is not shorter than the deadline, with the new
  `ConfigError::JwksRefreshAgeNotBelowDeadline`, which a host that matches
  `ConfigError` exhaustively adds. A resource server now refuses every token
  while its last successful fetch of the issuer's keys is 15 minutes old or
  more. After an idle spell that long, one failed fetch is enough.
- `with_authorization_server` refuses a
  `ProviderConfig::jwks_refetch_interval` that is not shorter than half
  the key ring deadline (`ConfigError::RefetchIntervalNotBelowHalfDeadline`):
  the interval also spaces the reloads of the own key ring's copy, due
  from half its deadline, and could otherwise hold one back until the
  copy was past it, refusing every own token. The defaults (60 s and
  300 s) are accepted.
- `with_authorization_server` refuses an access token lifetime that,
  with the 60 s a token's `exp` may lie beyond it (D28), is more than
  2^52 seconds (`ConfigError::AccessTokenTtlTooLong`), where
  `resource_server` panicked on the overflow before, and where a longer
  one could overflow `exp` at issuance or the token endpoint's own
  clock sum (#41).
- A host's own `Clock` that drives `now()` in its tests and wants
  janiform's key cache ages to follow implements `Clock::monotonic`;
  without it the default reads `Instant`.
- The principal extractor's rejection is `PrincipalRejection`, not
  `StatusCode`, so that it can carry the bearer challenge. A host that
  extracts `Result<Principal, StatusCode>` takes
  `Result<VerifiedPrincipal, PrincipalRejection>` and reads `status()`. See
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
