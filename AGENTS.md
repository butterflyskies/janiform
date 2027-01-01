# AGENTS.md

Guidance for AI coding agents working on janiform. It is meant to be read
whole before a first change.

Each rule here names the file it comes from. Where this file goes beyond what
a file in the repo says, the text is marked **Recommendation**. Those are
inferences from the code or the history, not the maintainer's rules. When a
file and this guide disagree, the file wins: fix this guide in the same PR.

Sources cited by short name:

- **ADR-000N**: `docs/adr/000N-*.md`.
- **Design page**: [`docs/design.md`](docs/design.md). Its sections are
  named by their heading, for example "Acceptance cases". The page is
  design direction, not a record of what was built, and it says so itself
  (its opening paragraph). Where the design page and an ADR disagree,
  follow the ADR. **Recommendation:** the ADRs record what was built, and
  the design page what was planned.

## 1. What janiform is

janiform is an embedded Rust library that gives MCP apps
identity, sessions, policy and audit. A host app mounts its routes and its
tower layer, and its handlers receive a `VerifiedPrincipal` instead of
tokens or claims (`docs/how-a-request-is-decided.md`, `src/lib.rs`). It is a library inside the
host process, not a service (`docs/design.md`, "What janiform is").
This source is version `0.2.0`; what is published is on
[crates.io](https://crates.io/crates/janiform). A `0.x` release may break the
API (`Cargo.toml`, `CHANGELOG.md`).

The design page splits the work into four concerns (`docs/design.md`,
"Four concerns"):

| Concern | In janiform | State on `main` |
|---|---|---|
| Authentication | OIDC code flow with PKCE S256, `Principal` and `VerifiedPrincipal`; bearer access tokens for a resource server, its metadata and challenge | merged (ADR-0002, ADR-0005, ADR-0010, ADR-0011) |
| Sessions | `SessionStore`, `PrincipalLayer`, expiry against a host clock | merged (ADR-0001, ADR-0004) |
| Authorization | `Janiform::check(caller, action, resource, facts)`, Cedar policies | merged (ADR-0007) |
| Audit | `tracing` events, plus `AuditSink` under `AuditMode::Required` | merged (ADR-0006; at check, ADR-0007) |

**Policy.** Policies are Cedar (`cedar-policy`). `Policies::parse`
validates them strictly against the host's schema, a host-supplied
`PolicyStore` holds them, and `Janiform::check` evaluates them and returns
`Result<Checked, CheckError>`. The host enforces the decision (ADR-0007;
`docs/design.md`, "Policy"; `src/check.rs`, `src/policy.rs`). The
invariants a host relies on are in §2.5.

Status and history: `docs/status.md`, `CHANGELOG.md`, and the merge
commits for PRs 1, 2a, 2b, 3, 4a and 4b in `git log`.

## 2. Invariants

These are the contract janiform offers a host. If a change weakens one, it is
a design change: it needs an ADR (new or amended) and the maintainer's
agreement, and it cannot be slipped in as a refactor.

### 2.1 Identity

1. **A handler only ever sees a principal that the layer authenticated.**
   `PrincipalService` removes any `VerifiedPrincipal` already on the
   request before it resolves the session or the bearer token (ADR-0001,
   "The layer owns the `Principal` extension", read as `VerifiedPrincipal`
   since janiform#243; `src/layer.rs`; tests
   `unresolved_inner_session_drops_an_outer_principal` in
   `tests/principal_layer.rs`,
   `a_principal_attached_before_janiforms_layer_does_not_get_through` in
   `tests/require_principal.rs`).
2. **The principal layer never rejects a request.** On a missing,
   ambiguous, unknown, revoked or expired session, or a store error, it
   attaches nothing. Access is enforced by the `VerifiedPrincipal`
   extractor, which answers 401, or in bearer mode the challenge of 36
   (ADR-0001, ADR-0011). A protected handler must take
   `VerifiedPrincipal`; `Principal` is not an extractor. The
   type system cannot catch one that forgets, so tests should hit protected
   routes without a session (ADR-0001, Consequences). For a whole subtree,
   nested services included, a host adds `require_principal()` with
   `route_layer`, as the last call on the assembled subtree (a route added
   after it is open), inside `layer()`: it refuses a request with no
   `VerifiedPrincipal` with the extractor's own rejection, from the same function
   (ADR-0009; `attached` in `src/layer.rs`; `tests/require_principal.rs`).
3. **How a principal is encoded and handed over.** `Principal { subject,
   issuer, session }` (`src/principal.rs`), inside a `VerifiedPrincipal`
   (`src/principal/verified.rs`, janiform#243):
   - The layer attaches a `VerifiedPrincipal`, the extractor hands it to
     the handler, and `Janiform::check` takes it as the caller. Its fields
     are private to its module and its two constructors are `pub(crate)`:
     `by_session`, called only on the session path after the live-session
     check (`resolve` in `src/layer.rs`), and `by_token`, only on the
     bearer path after every check and the identity mapping
     (`Bearer::verify_with_peer` in `src/bearer.rs`). It reads as its `Principal` (`Deref`,
     `principal()`, `into_principal()`); nothing converts a `Principal`
     into one.
   - `Principal`'s fields are public and building one verifies nothing.
     A host builds one to name a person: `Actor::Person` (ADR-0020 D86),
     an owner through `Facts::entity_of`, a `Probe`.
     `SessionRecord::principal` returns a plain `Principal`. Doc-tests on
     `VerifiedPrincipal` hold that a plain `Principal` does not compile as
     a check's caller (E0308) and does not convert (E0277).
   - `subject` is the ID token's `sub`, verbatim, or in bearer mode the
     access token's `sub` (ADR-0010).
   - `issuer` is always a configured issuer, chosen by a claim janiform
     signed itself where there is a choice, never a value copied from the
     token (ADR-0017, which amends this entry). For a session, and for a
     bearer token from an external authorization server, it is
     `ProviderConfig::issuer_url`, verbatim (`src/oidc.rs`, `discover` and
     `callback`; `src/bearer.rs`). For a token janiform's own authorization
     server issued (D22): a user's token, which carries `jf_idp`, gives the
     configured upstream issuer that claim names (today only
     `ProviderConfig::issuer_url`; any other value is refused with
     `upstream`), and a client's token, which carries none, gives the
     authorization server's issuer, `AuthorizationServerConfig::issuer`
     (`Bearer::verify_with_peer` in `src/bearer.rs`).
   - `session` is `Some` for a principal from a session and `None` for one
     from a bearer access token, which has no session (ADR-0010).
   - A subject means something only together with its issuer: the field doc
     reads "Who the caller is, according to `issuer`."
   - The client a token was issued to is on the `VerifiedPrincipal`, not
     here (after 36).
   - `Principal` carries "no protocol claim types and no tenant: tenant
     membership is a host fact" (`src/principal.rs`; `docs/design.md`,
     "Identity").
   - No OIDC token or claim type may appear in the application-facing API.
     The boundary is protocol-independent so that a later SAML adapter can
     map into it (`docs/design.md`, "Identity").
4. **One request sees exactly the principal of the one session its cookie
   names.** Two cookies with the same name are ambiguous whatever they hold,
   so they yield nothing, and so does an empty value (`src/cookie.rs`
   `single_cookie`; invariants listed in `tests/session_model.rs`).
5. **The session id is a bearer secret.** `SessionId`'s `Debug` output is
   redacted (`src/principal.rs`). `AuditRecord` never carries it
   (ADR-0006; `src/audit.rs`), and it never enters a Cedar request
   (ADR-0007, "Principal mapping"; unit test
   `case_10_the_session_id_never_enters_the_cedar_request` in
   `src/check.rs`). Session ids are 32 bytes from a CSPRNG,
   base64url (`random_token` in `src/oidc.rs`; ADR-0005 says "a fresh
   256-bit random id"). Ids are never reused (`tests/session_model.rs`
   module doc).

### 2.2 Sessions and time

6. **A session is live exactly while `now < expires_at`.** It is dead at
   that instant (`SessionRecord::is_live_at` in `src/session.rs`; ADR-0004).
   The `<=` mutant must fail the tests. A live session whose issuer is not
   the configured provider authenticates no one and reaches no consent page
   (#318; `tests/provider_change.rs`, `tests/principal_layer.rs`).
7. **The host clock is the only source of time** for session expiry,
   ID-token and access-token time checks, audit timestamps
   and the signing key refetch interval (ADR-0008, ADR-0010). Production
   code never calls `SystemTime::now()` directly outside `SystemClock`
   (ADR-0004, Decision and Consequences; `src/oidc.rs` passes `clock.now()`
   to `set_time_fn`). Anything time-dependent added later reads the same
   clock (ADR-0004, Consequences).
   Pending-row expiry instead belongs to the store's clock, including
   `LOGIN_TTL` (ADR-0024 Q2): on SQLite the clock of the machine that
   holds the file (`SystemClock` in `src/sqlite/pending.rs`; a
   `ManualClock` only in janiform's own tests, held by
   `the_pending_store_s_clock_is_set_only_in_janiform_s_tests`), on
   Postgres the database's `now()` in the call's transaction
   (`src/postgres/pending.rs`; a `ManualClock` only in janiform's own
   tests, held by the test of the same name in `src/postgres.rs`), and in
   the memory store the host's `Clock`. Freshness at the consent page and
   answer is measured at the request's creation, on the host clock, which
   the pending authorization holds (D18b; `PendingAuthorization::created`
   in `src/pending.rs`, set by `authorize` in `src/consent.rs`).
8. **A revoked session never authenticates again** (`SessionStore::revoke`
   docs in `src/session.rs`; `tests/session_model.rs`).

### 2.3 OIDC (ADR-0002, ADR-0005)

9. **PKCE is S256 only.** There is no setting that selects `plain`. If
   discovery lists `code_challenge_methods_supported` without `S256`,
   `routes()` fails with `OidcError::PkceS256Unsupported`, and it never
   falls back (ADR-0002; `supports_s256` in `src/oidc.rs`). The PKCE
   verifier is kept only in server-side login state, never in a cookie or a
   URL (ADR-0002).
10. **The callback runs its checks in a fixed order:** state equals the
    login cookie, then `PendingStore::take` by its digest consumes a live
    login within `LOGIN_TTL` on the store's clock (ADR-0024). For a login
    `/authorize` started, the handle must have composed an authorization
    server (`ConsentRoutes` in `src/oidc.rs`) before the exchange; no
    other routing is checked, and none is held in memory.
    Then there is no provider error,
    then the code is redeemed with this login's verifier, then the ID token
    verifies and carries this login's nonce (ADR-0005, numbered list). The
    position of each check is tested (ADR-0005, Consequences). After the
    `Callback` record and before the session is saved, such a login's
    pending authorization is bound in the store, and the browser goes to
    the consent route of the composition the bound row names if the handle
    composed it, else to the handle's latest, whose page refuses it
    (ADR-0005, "As built"; ADR-0024 Q3).
11. **Only asymmetric ID-token signatures are accepted**, whatever discovery
    advertises (`ASYMMETRIC_ALGS` in `src/oidc.rs`; ADR-0005 step 6; test
    `a_symmetric_token_is_refused_even_when_advertised`). An external
    authorization server's bearer access tokens use the same list, whatever
    the key set holds (ADR-0010; test
    `an_hmac_token_is_refused_even_with_a_published_symmetric_key`), and
    `ML-DSA-65` and `ML-DSA-87` beside it, which an ID token may not name
    even when the provider publishes the key (ADR-0027 D119; test
    `an_id_token_signed_with_a_published_ml_dsa_key_is_refused_for_its_algorithm`). For
    janiform's own tokens the key decides (34).
12. **Input callback refusals answer 400 (baseline status, see the note after 16) with no detail** and emit an audit
    event with a stable reason tag (ADR-0005). The tags in use are
    `missing_state`, `state_mismatch`, `unknown_state`, `login_expired`,
    `provider_error`, `missing_code`, `code_rejected`, `no_id_token` and
    `id_token_invalid`. Error and other tags are `no_token_endpoint`,
    `token_exchange`, `session_store`, `pending_store`, `too_many_pending`, `cross_origin`,
    `no_session` and `audit_write` (all in `src/oidc.rs`).
    A failed pending take, a row of the wrong kind, a handle that composed
    no authorization server for a login `/authorize` started, or a failed
    bind of its pending authorization instead answers 503 with
    `pending_store` (ADR-0024 and ADR-0005).
    **Recommendation:** treat these strings as public API. Hosts match on
    them, so a rename belongs in `CHANGELOG.md` under Breaks.
13. **Cookies are host-bound.** They carry the `__Host-` prefix, `Secure`,
    `Path=/`, no `Domain`, `HttpOnly` and `SameSite=Lax` (ADR-0005; `cookie`
    in `src/oidc.rs`; test `every_cookie_is_host_bound_secure_and_http_only`).
14. **Logout is POST-only, and a forged one changes nothing.**
    - A foreign `Origin` gets 403 (baseline) before any state changes.
    - A request with no session cookie gets a redirect with no `Set-Cookie`.
    - Logout revokes the session before it clears the cookie.
    - A revoke failure answers 500 (baseline) rather than pretend the user is signed
      out.

    (ADR-0005; `logout` in `src/oidc.rs`.)
15. **The pending store is bounded**, by default at `MAX_PENDING_LOGINS`
    and `MAX_PENDING_AUTHORIZATIONS` (10,000 each), across every handle
    sharing it. Entries are never evicted early. At the cap, `/login`
    answers 503 (baseline), and `/authorize` 503 on its error page, each
    with a record tagged `too_many_pending` (ADR-0005, ADR-0024 Q1).
16. **Redirects from the provider are never followed** by the HTTP client,
    so a token endpoint cannot redirect the code elsewhere (comment in
    `Oidc::discover`, `src/oidc.rs`). Requests to the provider carry
    `connect_timeout` and `request_timeout`, and a hung token exchange
    answers 502 (baseline) (ADR-0005).

**Note on the statuses in 12 and 14 to 16.** They are baseline statuses.
Under `AuditMode::Required`, a failed audit write lets the host's
`OnAuditFailure::Reject(status)` replace the status (18, 21; ADR-0006).
The state and cookie guarantees in those entries hold either way: nothing
here weakens what a refusal, a forged logout or a full table may change.

### 2.4 Audit

17. **Permitted is not completed.** A janiform decision event, or a sink's
    acknowledgement, does not claim that the application's operation
    happened. `AuditSink::write` is documented as: "`Ok` means the sink
    acknowledged the record. It does not mean the application's operation
    committed." (`src/audit.rs`). `docs/design.md`, "The audit boundary:
    permitted is not completed": Allowed is janiform's claim; attempted and
    completed are the app's; no outcome reported means "unreported", not
    failure. The same holds for `Decision::Allow`: it says the caller may
    perform the operation, not that it was performed or committed (ADR-0007,
    "Permitted is not completed"; `Checked` docs in `src/check.rs`).
18. **The host chooses the audit mode; a check fails closed.** It is
    either `DiagnosticOnly` (`tracing` only) or `Required { sink, on_fail }`.
    When a required write fails at login, callback or logout, the host's
    `OnAuditFailure` decides between `Proceed` and `Reject(status)`, and
    that decision holds (ADR-0006; `src/audit.rs`; `docs/design.md`, "The
    host chooses the audit mode"). Janiform does not pick a fail-open or
    fail-closed policy for the host at those routes. At a check,
    `OnAuditFailure` is not consulted and janiform fails closed itself: an
    unacknowledged Allow is `CheckError::AuditUnacknowledged` (32;
    ADR-0007; ADR-0006, "No timeout").
19. **The audit points are login, callback, logout, check, the token
    endpoint** (`AuditPoint::Token`, D27; it writes before it signs)
    **and the consent answer** (`AuditPoint::Authorize`, D27; it writes
    before it creates the code). The
    principal layer is not one (ADR-0001; `AuditPoint` in `src/audit.rs`;
    test `the_principal_layer_never_writes_audit_records`). Each point
    follows the failure contract of its own operation (ADR-0001).
20. **Write order per audit point** (ADR-0006, and ADR-0007 for check):
    - Login: put the pending row, then write. On Reject removal is awaited;
      failed removal or request cancellation leaves an orphan until expiry
      (ADR-0024 Q3), never a browser redirect or cookie.
    - Callback: verify the token, then write, then bind a pending
      authorization the login was started for, then save the session. If
      the bind fails, a second `Error`/`pending_store` record follows and
      no session is saved (ADR-0024 Q3); if the save fails, a second
      `Error`/`session_store` record follows.
    - Logout: revoke, then write.
    - Check: evaluate, then write and await the sink, then return.
    - Token, client credentials: validate (`use_assertion` included), then
      write, then sign and answer. If signing then fails, a second
      `Error` record follows, tagged by what failed (`key_store`, `random`,
      `clock` or `expired`, or, should an invariant the endpoint checked
      break, that check's tag; `IssueError::reason` in `src/issuer.rs`).

    Moving a write across its state change breaks what `Reject` can promise.
21. **What `Reject` does to a response.** A rejected request never gains a
    cookie. A cookie that janiform's own response clears is still cleared. A
    rejected callback clears the login cookie once `PendingStore::take` has
    answered `Ok`, `Expired` and `Unknown` included. It keeps the cookie,
    even on audit Reject, when the take failed (ADR-0024 Q3) or was never
    called, as for `missing_state` and `state_mismatch` (ADR-0005; test
    `a_callback_for_another_login_leaves_the_newer_one_usable`).
    ADR-0006; `overrule`, `spent` and `rejected_callback` in `src/oidc.rs`.
22. **One record per outcome, and the `tracing` stream agrees with the
    sink.** On a host Reject at login or callback, the event reports
    `outcome = "rejected"`, `reason = "audit_write"` (ADR-0006,
    Consequences; `CHANGELOG.md`).
23. **Janiform puts no timeout on audit writes**, at a check either. A sink
    that can stall bounds its own writes (ADR-0006; ADR-0007, "Required
    delivery withholds an unacknowledged Allow").
24. **Janiform installs no global `tracing` subscriber.** Audit events go to
    target `janiform::audit`, and the host's subscriber routes them
    (`docs/design.md`, "The audit boundary: permitted is not completed";
    `docs/settings.md`; `trace` in `src/oidc.rs`).

### 2.5 Policy (ADR-0007)

25. **Deny by default, and a forbid beats a permit.** The answer is `Allow`
    only when a policy permits the request and none forbids it (`check` and
    `Decision` docs in `src/check.rs`; tests `case_2_*` and `case_3_*` in
    `tests/check_decide.rs`).
26. **An evaluation error makes the decision `Deny`.** Cedar's own default,
    skipping the erroring policy, would let a `permit` through an erroring
    `forbid`, and was rejected (ADR-0007, "Deny on error" and Alternatives;
    `evaluate` in `src/check.rs`; tests `case_6_*` in
    `tests/check_decide.rs`). The check's audit event carries reason
    `policy_error`. The erroring policies are logged at `warn` by their
    positional ids (`policy0`, ...), not by Cedar's messages, which can
    quote fact values (ADR-0007).
27. **Errors are not decisions.** No store attached (`NotConfigured`), a
    store failure (`PolicyStore`) and a request that does not fit the schema
    (`InvalidRequest`) return `Err(CheckError)`, never `Allow` or `Deny`
    (ADR-0007, "Errors are not decisions"; `CheckError` in `src/check.rs`;
    tests `case_8_*` and `case_9c_*`). A host treats each as a refusal
    (ADR-0007, Consequences). A missing store is an error, not a silent
    deny-all (ADR-0007, Alternatives).
28. **Only validated policies reach a check.** `Policies::parse(policy_src,
    schema_src)` is the only constructor. It validates in strict mode, there
    is no schema-less mode, and a `PolicyStore` hands out only `Policies`
    (ADR-0007, "Schema required, validated at construction"; `src/policy.rs`;
    `tests/policy_parse.rs`). The `Janiform` namespace and every namespace
    under it are reserved for janiform, and `Policies::parse` refuses a host
    schema that declares anything there (ADR-0007, "Principal mapping";
    `schema` in `src/policy.rs`). A policy template, and a policy with an
    `in`, `has` or tag test that needs a parent, a tag or an entity a check
    does not load, is refused too: Cedar would answer it `false` with no
    error, and a `forbid` resting on it would never apply (ADR-0007, "Only
    tests a check can answer"; `src/policy/answerable.rs`;
    `tests/policy_answerable.rs`).
29. **Every principal entity in a check is janiform's.** A principal is the
    Cedar entity `Janiform::Principal` with attributes `issuer` and
    `subject`, and its id is the issuer's byte length, `:`, the issuer, then
    the subject, so the mapping is injective (ADR-0007, "Principal mapping";
    `principal_ref` in `src/check.rs`). The caller's entity comes from the
    verified issuer and subject of the `VerifiedPrincipal` `check` takes, and a principal resource from what its uid
    decodes to. A fact can name a principal (`Facts::entity_of`) but cannot
    set its attributes: resource facts for a `Janiform::Principal`
    resource, or a principal resource whose id is not a principal uid, fail
    with `InvalidRequest` (ADR-0007, "Principal entities are janiform's";
    `cedar_request` in `src/check.rs`; tests `case_9d_*` in
    `tests/check_facts.rs`).
30. **One snapshot per check; a change takes effect at the next check.**
    `PolicyStore::current()` is read once per check, and the check decides
    on that snapshot of policies and schema. `MemoryPolicyStore::replace`,
    and `PolicyStore::replace` on every store janiform ships, affects the
    next check, never one already reading, on every instance (ADR-0022
    D95), and needs no new login (ADR-0007, "One snapshot per check" and
    Consequences; `with_policies` docs in `src/check.rs`; `docs/design.md`,
    "Policy"; tests `case_5_*` and `case_5b_*` in `tests/policy_store.rs`).
31. **The probe gate.** `replace` refuses a candidate when a probe's request
    does not fit its schema, a probe raises an evaluation error, or a
    probe's required decision is not met, and the live set is then
    unchanged. `MemoryPolicyStore::with_probes` runs the same gate on the
    set the store already holds; `SqlitePolicyStore::with_probes` and
    `PostgresPolicyStore::with_probes` do not, since reading the stored set
    is a call on the store, and every store gates only the replacements
    made through the handle that holds the probes (ADR-0022 D97). The gate
    reads Cedar's raw errors before the decision is normalized, so a
    candidate that reaches `Deny` only by erroring does not pass a probe
    that expects `Deny` (ADR-0007, "Probe gate"; `gate` in
    `src/policy.rs`; tests `case_5d_*` to `case_5f_*`,
    `probes_are_checked_against_the_initial_policies_too`, and
    `a_probe_refuses_a_candidate_and_the_set_in_force_stays` in
    `tests/sqlite_store.rs` and `tests/postgres_store.rs`).
32. **A check is an audit point, and an unaudited Allow is never
    returned.** Each check emits one `janiform::audit` event with
    `point = "check"`, carrying the caller, the action and resource ids and
    the decision, never a fact value or the session id. Under
    `AuditMode::Required` it writes its record after evaluation and awaits
    the sink, with no timeout, before it returns. An Allow the sink did not
    acknowledge is returned as `Err(CheckError::AuditUnacknowledged {
    decision, error })`; a Deny is returned as a decision with the write's
    result in `Checked.audit`. `OnAuditFailure` is not consulted, every
    failed write is logged at `warn`, and there is no opt-in to receive the
    unaudited Allow (tests `case_13_*` in `tests/check_audit.rs`). Under
    `DiagnosticOnly`, `Checked.audit` is `None`. A check that fails writes
    one `Error` record with reason `not_configured`, `policy_store` or
    `invalid_request`, and a failed write of that record is only logged
    (ADR-0007, "A check is an audit point" to "A check that fails writes an
    `Error` record"; `check` in `src/check.rs`; `tests/check_audit.rs`).
    **Recommendation:** treat these reason tags, and `policy_error`, as
    public API, as in 12.

### 2.6 Signing keys (ADR-0008)

33. **At sign-in, signing keys are refetched only for an unknown header
    `kid`, and a refetch replaces them.** (A resource server also refetches
    them by age: 34.) The callback fetches the provider's key set
    again only when the ID token's header names a `kid` the cached set
    lacks, never on the error variant, and only after the token's
    algorithm and unverified issuer, audience, expiry and nonce pass a
    reject-only precheck; full verification still runs after it. Fetches
    go to the discovered `jwks_uri` with the provider client, at most one
    per `ProviderConfig::jwks_refetch_interval` (default 60 s) on the host
    clock, failed or not, one at a time under a `tokio::sync::Mutex`, and
    each attempt is stamped before it starts. A fetch runs in a task of its
    own, so a dropped request does not stop it. The fetched set replaces the
    cached one. Verification is retried once, refusals keep
    `id_token_invalid`, and the refetch's `tracing` event (`info`, or `warn`
    when it fails) carries the outcome, key counts and why it failed, never a
    key id. It is not an audit point (`src/jwks.rs`; `tests/oidc_jwks_refresh.rs`).

### 2.7 Bearer access tokens (ADR-0010)

ADR-0026's first slice adds certificate binding: both issuer modes enforce
every present `cnf` after signature, claims and revocations, before scope and
identity mapping. A token with absent confirmation is ordinary unless the
resource requires binding. Only the host's connection-specific `PeerLeaf`
supplies proof, never a header. Static `private_key_jwt` clients alone may opt
in; public-client binding and certificate client authentication are deferred.
See ADR-0026 for rollout, refresh and replay ordering.

34. **A bearer request yields a principal exactly when its token passes
    every check, in order.** The layer from `Janiform::resource_server(resource)` reads only
    the one `Authorization: Bearer` header (scheme in any case, one or
    more spaces, a `b64token`; two `Authorization` headers yield nothing), never the query string, a
    cookie or the session cookie. The token's header must name `typ`
    `at+jwt` or `application/at+jwt` (any case), and carry no `crit` or
    `cty`, with any value. An external authorization server's token must
    name an algorithm in `ASYMMETRIC_ALGS`, `ML-DSA-65` or `ML-DSA-87`, and
    exactly one published key must fit it, its own algorithm included, and
    verify its signature, refetched on an unknown `kid`
    under ADR-0008's rules. That key set also has an age (D28), counted on
    `Clock::monotonic` from before the last fetch that succeeded: from
    `ProviderConfig::jwks_refresh_age` (5 min) one request refetches it, on
    a stamp of its own, which any successful fetch clears (the
    unknown-`kid` one stays), and at
    `ProviderConfig::jwks_deadline` (15 min) every token is refused until a
    fetch succeeds. A failed fetch never resets the age. Within the deadline a
    request whose key is known never waits for another's fetch; past it, it
    does, and then fetches nothing itself, however that one ended
    (`KeySet::fresh` in `src/jwks.rs`; `tests/bearer_key_age.rs`). For one of janiform's own tokens the key comes
    first: it is the ring's key with the token's `kid`, which must be
    there, and the token's `alg` must be one that key accepts, `EdDSA` or
    `Ed25519` for an Ed25519 key, its algorithm's own name for an ML-DSA
    one, `RS256` alone for an RSA one (ADR-0027). A token whose `alg` no key
    of janiform's accepts is refused before the key store is read (`verify_own` in
    `src/bearer.rs`; `SigningAlgorithm` in `src/keys.rs`;
    `src/issuer/round_trip.rs`, `src/issuer/algorithms.rs`). Then `iss`
    equals the configured
    issuer, `aud` contains `resource` verbatim, the host clock is before
    `exp` and not before `nbf`, and `sub` is non-empty. The header and the
    claims set must be JSON objects, and a member given twice in either is
    malformed. The `typ` check is what refuses an ID token with the same
    claims; it is not optional (`src/bearer.rs`; `tests/bearer.rs`,
    `tests/bearer_model.rs`, `tests/bearer_keys.rs`).
35. **The token never reaches the host.** In bearer mode the layer removes
    the `Authorization` header before the inner service runs, valid or
    not. A refusal is logged at `debug` as a reason tag, never with the
    token or anything read from it, and the bearer layer, like the cookie
    layer, never rejects and is not an audit point (`src/layer.rs`;
    `tests/bearer.rs`, `tests/bearer_trace.rs`).
36. **A bearer-mode refusal names the metadata, and only the innermost
    layer's answer counts** (ADR-0011). Under a bearer layer, the
    extractor and `require_principal()` answer from one
    `PrincipalRejection`: `WWW-Authenticate: Bearer
    resource_metadata="<url>"`, then `scope="<scope>"` when one is
    required, then `error`: none with no bearer token (401),
    `invalid_token` for a refused token (401), `insufficient_scope` for a
    token that passes every check of 34 but whose `scope` string lacks the
    required scope as a whole entry (403). The scope check runs last and
    outside the refetch precheck. Every principal layer removes a
    challenge it did not set, as it removes a `VerifiedPrincipal`; cookie mode
    answers a bare 401. The metadata (`resource` verbatim, the configured
    issuer, `bearer_methods_supported: ["header"]`, the scope if any) is
    served only at the metadata URL's path: the well-known path followed
    by the resource's path, or the well-known path alone (the root) only
    for a resource named by a bare origin (RFC 9728, section 3.1). A
    required scope is one scope token and never `offline_access`
    (`src/resource.rs`, `src/bearer.rs`, `src/layer.rs`;
    `tests/bearer_challenge.rs`, `tests/bearer_challenge_model.rs`,
    `tests/resource_metadata.rs`).

**One layer takes a token or a session, and only by name** (ADR-0010's
amendment). `ResourceServer::layer_or_session` judges a request that has an
`Authorization` header, whatever it holds, exactly as 34 to 36 say, and never
reads its cookie, also when a bearer layer further out removed that header
(`HeaderTaken`). Only with no such header does it read the session cookie,
as `Janiform::layer` does, and not when `Origin` is other than the app's own
(`is_foreign_origin` in `src/oidc.rs`, which logout uses too). With no such
header and no live session the answer is the challenge for a missing token.
A session is not asked for the required scope, and a resource that requires
certificate binding has no such layer. Never let a refused token fall back
to the cookie, and never make `ResourceServer::layer` take one
(`src/layer.rs`; `tests/token_or_session.rs`).

A bearer caller carries the scopes its token grants
(`VerifiedPrincipal::scopes`, ADR-0015's amendment), and the required scope
is looked up in that same set, so the two cannot disagree. They belong to
the request: never put them on `Principal`, on the `Janiform::Principal`
entity, or in anything kept per person. A session's caller has none, which
is not an empty set (`verify_with_peer` in `src/bearer.rs`;
`src/issuer/verified_scopes.rs`, `tests/verified_scopes.rs`).

A bearer caller also carries the client its token was issued to
(`VerifiedPrincipal::client`, ADR-0017's amendment): the pair of the token's
checked `iss` and its `client_id`, a `TokenClient`. The issuer is the
token's, not the principal's, which on janiform's own tokens can be the
person's upstream. Like the scopes it belongs to the request, and a
session's caller has none. Never document a public client's id as proof:
it is a claim (ADR-0016). Never document any client's id as saying who
presents the token now (`verify_with_peer` in `src/bearer.rs`; `src/issuer/verified_clients.rs`,
`tests/verified_clients.rs`, `tests/verified_client_policy.rs`).

## 3. Repo map

```
src/lib.rs        Janiform handle: new(), with_clock(), layer(), resource_server(),
                  routes();
                  BoxFut; re-exports
                  (with_policies() and check() are on the handle, in check.rs)
src/principal.rs  Principal, SubjectId, IssuerId, SessionId (redacted Debug);
                  src/principal/verified.rs: VerifiedPrincipal, its private fields
                  and its two crate-private constructors; TokenClient, which has
                  none
src/session.rs    SessionStore trait (keyed by SessionDigest, never the id; ADR-0021
                  D92; sessions_of, the lookup by person, D90; export and import,
                  the whole store in one step, ADR-0023 D105), SessionRecord
                  (is_live_at, principal(&id)), StoreError,
                  MemorySessionStore (in-process; tests and examples);
                  src/session/contract.rs: session_store_contract
src/sign_in.rs    SignInSettings (secret redacted in Debug) and its check(mode), which
                  gives a SignIn (Config, ProtectedResource, RoutesAt) or a
                  SignInSettingsError; SignInMode, SignInSetting, DEFAULT_SESSION_TTL (ADR-0031)
src/layer.rs      PrincipalLayer/PrincipalService (session or bearer source, or
                  bearer then session), SESSION_COOKIE,
                  VerifiedPrincipal extractor (PrincipalRejection), require_principal():
                  RequirePrincipalLayer/RequirePrincipalService (ADR-0009)
src/bearer.rs     Bearer: the Authorization header, access-token checks in order, the
                  required scope, refusal tags (ADR-0010, ADR-0011); Janiform::resource_server()
                  is in lib.rs
src/resource.rs   ProtectedResource, ResourceServer, RESOURCE_METADATA_PATH, the metadata
                  document and router, the WWW-Authenticate challenge, PrincipalRejection
                  (ADR-0011)
src/cookie.rs     single_cookie(): exactly one cookie by name, or none
src/clock.rs      Clock trait (now, monotonic), SystemClock (default), ManualClock
                  (set moves the wall time only; advance moves both)
src/scopes.rs     Scope, Scopes (new, satisfies, effective), DefaultScopes, ScopeError
                  (ADR-0015)
src/keys.rs       SigningAlgorithm (Ed25519, ML-DSA-65, ML-DSA-87, RS256), PublicKey
                  (crate-private: a ring key's public half, which verifies), KeyRing,
                  SigningKey and its stored form, KeyState,
                  SigningKeyStore, MemorySigningKeyStore,
                  CompareAndSet, KeyStoreError; lazy rotation (plan), the host's
                  rotation (rotate_away), the PKCS#8 wrapper and RFC 7638 key ids
                  (ADR-0012, ADR-0014, ADR-0027)
                  src/keys/rs256.rs: RSA keys, 3,072 bits and through aws-lc-rs
                  alone (D123, D124)
src/key_maker.rs  KeyMaker: a handle's new private keys; an RSA one is generated on
                  tokio's blocking pool, shared by the callers that wait and kept
                  for the next when they give up; it tells which keys may have
                  been begun before a compromise rotation (ADR-0027 D125)
src/issuer.rs     AuthorizationServer: config checks, the signer's ring read with the
                  30 s budget, rotate, crate-internal issue (D26), the RFC 8414
                  metadata as a value, SigningKeyError;
                  src/issuer/ holds its in-crate tests (models, oracle, round trip)
src/spiffe.rs     SpiffeTrust: host-fed JWT-SVID trust bundles and verification (ADR-0025)
src/clients.rs    Client (private_key_jwt, jwt_svid; scopes, resources, client_credentials),
                  Clients, ClientError: pre-registered clients (ADR-0016)
src/grants.rs     GrantStore (use_assertion, charge_issuance; put_code, take_code,
                  activate_grant, revoke_grant, consents; export and import, the
                  whole store in one step), AssertionUse,
                  IssuanceLimit, IssuanceBucket, IssuanceCharge,
                  InstanceId, TokenDigest, GrantId, GrantState, CodeRecord,
                  GrantStoreError, MemoryGrantStore and its admission caps
                  (ADR-0012, D21, D35, D38, D47, D49, D54); charge_step,
                  grant_forget and grant_entry, the crate-internal rules every
                  store janiform ships shares; src/grants/digest.rs holds key
                  (Kind, compiled in every build) and the public SubjectDigest,
                  ConsentDigest and AssertionDigest made with it, which every
                  shipped store keys those records by (ADR-0023 D105);
                  src/grants/export.rs holds GrantExport and its records,
                  StoreImport, and the memory store's export and import
                  (ADR-0023 D100, D105); src/grants/contract/ the contract's
                  case files (export.rs: the export and import cases)
src/export.rs     Janiform::export() and import() (ADR-0023 D99 to D104), audited
                  acts at AuditPoint::Export and Import; ExportScope
                  (with_signing_key_seeds, with_sessions, without_workspaces: an
                  export carries no workspaces, and is refused when a store's
                  holds_workspaces says yes), Export (encode, decode,
                  contents; Debug shows Contents only), Contents, GrantCounts,
                  SigningKeyCounts, ExportSection, ExportError, ImportError,
                  PartialCause, Imported; src/export/format.rs: the bytes (D103),
                  a JSON header line then the body, strict decoding, DecodeError
src/postgres.rs   the `postgres` feature, off by default (#25 increment 6):
                  PostgresConfig (URL, schema, pool, timeouts; migrate),
                  PostgresError, one transaction per call (Db::transact);
                  src/postgres/ holds PostgresGrantStore, PostgresSigningKeyStore,
                  PostgresSessionStore, PostgresPolicyStore, PostgresPendingStore
                  (the database's now(); a ManualClock only under cfg(test)), with
                  the feature `workspaces` PostgresWorkspaceStore (the same, but
                  clock_timestamp(), read after its locks; the locks are in its
                  module doc; its tests in src/postgres/tests/workspaces.rs, and two calls
                  that overlap, held in a known order, in overlaps.rs) and
                  the schema, versions 1 to 8 (ADR-0012, ADR-0021 D90, ADR-0024)
src/sql_encode.rs  the value shapes every SQL store shares (invariant 55):
                  instants as seconds and nanoseconds, keys as SHA-256 digests
                  (grants::digest::key),
                  ids as their UTF-8 bytes (id_text), scopes as JSON text,
                  the key ring's generation as its 64 bits; a session's columns, its
                  person digest (person_key, the grant stores' principal key) and
                  a policy store's parsed copy (PolicyCache); a pending row's
                  columns and JSON fields (sql_encode/pending.rs); a workspace
                  store's keys and JSON, and a u64 that SQL can order and add to
                  (sql_encode/workspaces.rs); Undecodable, a stored value
                  that can't be read, and OutOfRange, one that can't be
                  written. Compiled under either SQL store's feature, `postgres` or `sqlite`
src/sqlite.rs     the `sqlite` feature, on by default (#72, increment 6b; ADR-0019 D78):
                  SqliteConfig (path, deadlines; open, migrate), SqliteStore (one
                  connection, no pool; close), SqliteError, one BEGIN IMMEDIATE
                  transaction per call (Db::transact); src/sqlite/ holds
                  SqliteGrantStore, SqliteSigningKeyStore, SqliteSessionStore,
                  SqlitePolicyStore, SqlitePendingStore and, with the feature
                  `workspaces`, SqliteWorkspaceStore (both on the machine's clock; a
                  ManualClock only under cfg(test)), the schema, versions 1 to 8,
                  and the unit tests that need the crate's insides
src/token.rs      the authorization server's routes for compose(), built through
                  a route table of cookie-free and cookie routes (D45): /token
                  (client credentials, private_key_jwt, the issuance charge and
                  its 503, D35; the authorization code grant), /jwks, the RFC
                  8414 metadata route, the Token audit point (#25 increments 2, 3)
src/tls.rs        explicit per-client AWS-LC TLS configuration for provider
                  and CIMD HTTP; TlsPolicy (default hybrid preference,
                  opt-in hybrid-only TLS 1.3 with no resumption; ADR-0028)
src/consent.rs    /authorize, its PendingStore calls (put, bind, mark_stale,
                  unmark_stale, take, remove; ADR-0024), GET and POST
                  /consent, ConsentRenderer and the default page, remembered
                  consent, freshness (the row holds the request's creation),
                  custody (key_of: a row keyed by its composition's issuer
                  and id, D3), the Authorize audit point (#25 increment 3)
src/own_keys.rs   OwnKeys: the validator's copy of the key ring, its monotonic
                  deadline and reloads (D28)
src/published_keys.rs  PublishedKeys: the snapshot /jwks serves, refreshed at most
                  once per refresh period (interval, at most half the lead and
                  half the deadline, at least 1 s), served while younger than the
                  key ring deadline and the lead, and its Cache-Control max-age
                  (#45)
src/config.rs     Config, ProviderConfig (with_secret, with_timeouts,
                  with_jwks_refetch_interval, with_jwks_refresh_age,
                  with_jwks_deadline; secret redacted in Debug), ConfigError,
                  their defaults; AuthorizationServerConfig
                  and its defaults
src/audit.rs      AuditMode, AuditPoint, AuditOutcome, AuditRecord, AuditSink,
                  OnAuditFailure, OnFail, AuditError
src/jwks.rs       KeySet: the cached signing key set (ArcSwap) and its refetch on an
                  unknown header kid (ADR-0008), and for bearer tokens its age
                  limit (D28); Keys: ID token verification over it
src/remote_keys.rs  RemoteKeys: the KeySet of an external server's bearer tokens,
                  openidconnect's keys and the ML-DSA ones it can't read, from one
                  response (ADR-0027 D119)
src/oidc.rs       discovery (once per handle, SharedOidc), /login and Oidc::start,
                  /callback (and its continuation to consent, D17), /logout,
                  PendingStore login calls and the callback's bind,
                  ConsentRoutes (the consent route of each composition the
                  handle made, D17), audit write and trace,
                  OidcError, LOGIN_COOKIE, LOGIN_TTL, MAX_PENDING_LOGINS; unit
                  tests that need crate internals
src/check.rs      Action, Resource, EntityRef, FactValue, Facts (entity_of), Decision,
                  Checked, CheckError; principal-to-Cedar mapping, evaluate (deny on
                  error); Janiform::with_policies(), Janiform::check() and its audit
                  event and record
src/pending.rs    PendingStore trait (put, take, bind, mark_stale, unmark_stale, remove;
                  no call given a clock reading), PendingKey (a kind and a SHA-256
                  digest, never the bearer value), PendingRow (PendingLogin,
                  PendingAuthorization), its answers, PendingStoreError,
                  MemoryPendingStore (the host clock, with_caps, every call removes
                  the dead) (ADR-0024 Q1, Q2, Q4)
                  src/pending/contract.rs: pending_store_contract,
                  PendingContractCaps
src/workspaces.rs  the `workspaces` feature, off by default (ADR-0030): WorkspaceStore
                  trait, each call one step on the store's clock; nothing uses it
                  yet. src/workspaces/rows.rs: what it holds; answers.rs: what each
                  call answers; memory.rs: MemoryWorkspaceStore; contract.rs:
                  workspace_store_contract, its case files in contract/;
                  odd_texts.rs: a walk the SQL stores' tests share
src/policy.rs     Policies (parse: strict validation, reserved Janiform namespace;
                  policy_source, schema_source), PolicyError, PolicyStore trait
                  (current, replace), PolicyStoreError, MemoryPolicyStore (ArcSwap;
                  replace, with_probes), Probe, ReplaceError, the probe gate;
                  src/policy/contract.rs: policy_store_contract
tests/common/     shared harness: mod.rs (host App, Browser, counting Store),
                  dex.rs (pinned Dex process), fake_idp.rs (controlled provider for
                  negatives and key rotation; mints access tokens), bearer.rs (a
                  resource server in bearer mode), keys.rs (RSA and P-256 keys
                  made in the test), audit.rs (recording Sink, Gate,
                  Decide), trace.rs,
                  policy.rs (a host Cedar schema, policies, names (person) and
                  callers signed in through a real principal layer (caller) for
                  check tests),
                  export.rs (a source host holding one of everything an export
                  carries, targets on memory or SQLite stores, a read of a target's
                  four stores, an edit of an export's bytes)
tests/*.rs        integration tests, one file per concern (names say which)
docs/design.md    design direction: concerns, host/janiform split, audit boundary, policy
docs/authorization-server.md  design for #25 (janiform issues access tokens);
                  built through increment 6b, and the first slice of increment 7
docs/runbooks/    operator and integrator runbooks, one per deployment shape
docs/log-messages.md  what each WARN and ERROR line means, for operators; a new or
                  changed `warn!` or `error!` changes its row (tests/log_messages.rs)
docs/adr/         ADR-0001 to ADR-0011 (accepted); ADR-0012 to ADR-0018 (proposed, #25);
                  ADR-0019 to ADR-0023 (proposed: the SQLite store, the management
                  surface, what a shipped store keeps, the policy store's write side,
                  backup export and import); ADR-0024 (accepted and built,
                  #150 to #158: pending logins and authorizations in one
                  pending store every instance shares, so no route needs
                  sticky routing; the trait, its memory, SQLite and Postgres
                  stores, its contract suite, the model as its oracle, and the
                  OIDC and authorization routes on it); ADR-0025 to ADR-0028
                  (proposed: SPIFFE JWT-SVID client authentication, built;
                  certificate-bound tokens, first slice built; more than one
                  signature algorithm, built; outbound hybrid TLS, built);
                  ADR-0029 (proposed, #280: a service acts for a user by
                  token exchange, not built);
                  ADR-0030 (proposed, #341: workspaces, members and
                  invitations; its store trait and memory store built, #356, and
                  its SQLite and Postgres stores, #361);
                  ADR-0031 (proposed, #375: an app's sign-in settings checked
                  together, built)
models/pending/   janiform-pending-model, a workspace member: the checked model of
                  pending logins and authorizations in a shared store (ADR-0024),
                  no dependencies and none on janiform; tests/checked.rs runs it
                  under Stateright (a dev-dependency of this crate only). A
                  dev-dependency of janiform: agrees_with_the_model, in
                  tests/common/pending_model.rs, drives a PendingStore against its
                  Store, one call per backend, from tests/ or, with #[path], from a
                  unit test (the crate names itself janiform under cfg(test));
                  tests/pending_store_model.rs runs it on the memory store and on
                  the broken stores of tests/common/pending.rs, most of which the
                  contract test fails too; src/sqlite/tests.rs and src/postgres.rs
                  run it on the SQLite and Postgres stores, on a ManualClock, over
                  fewer sequences
models/workspaces/  janiform-workspace-model, a workspace member like the one above:
                  the checked model of a workspace's members, blocks, invitations
                  and offers (ADR-0030). agrees_with_the_model, in
                  tests/common/workspace_model.rs, drives a WorkspaceStore against
                  its Store; tests/workspace_store_model.rs runs it on the memory
                  store and on the broken stores of tests/common/workspaces.rs, and
                  src/sqlite/tests/workspaces.rs and
                  src/postgres/tests/workspaces.rs on the SQLite and Postgres
                  stores, over fewer sequences
scripts/fetch-dex.sh  fetches the digest-pinned Dex binary for the OIDC tests
.githooks/pre-commit  fmt, clippy, doc warnings, gitleaks
.forgejo/workflows/ci.yml  CI
deny.toml         cargo-deny policy
CHANGELOG.md      public API changes, newest first, with a Breaks section
```

### 3.1 Public seams

- **Host-supplied traits**: `SessionStore`, `AuditSink`, `OnAuditFailure`,
  `Clock`, `PolicyStore`, `SigningKeyStore`, `GrantStore`, `PendingStore`
  and, with the `workspaces` feature, `WorkspaceStore`. Janiform holds them as `Arc<dyn Trait>`, so
  they must stay dyn-compatible. Async methods return `BoxFut<'_, T>`, not `async fn`
  (`src/lib.rs` doc on `BoxFut`). `tests/dyn_compat.rs` "failing to compile
  is the failure". Every host trait is `Send + Sync + 'static`.
- **Builders.** `Janiform::new(cfg, sessions, audit)` returns
  `Result<Self, ConfigError>`. Optional settings arrive as consuming
  `with_*` methods with defaults: `Janiform::with_clock` (default
  `SystemClock`, ADR-0004), `ProviderConfig::with_secret`,
  `ProviderConfig::with_timeouts`,
  `ProviderConfig::with_jwks_refetch_interval` (default 60 s, ADR-0008),
  `ProviderConfig::with_jwks_refresh_age` (default 5 min, D28) and
  `ProviderConfig::with_jwks_deadline` (default 15 min, D28)
  (`src/config.rs`).
  `Janiform::with_policies` has no default store: without it, `check`
  returns `CheckError::NotConfigured` (`src/check.rs`; ADR-0007).
- **No `#[non_exhaustive]`.** Public enums and structs are plain, so a
  host's `match` is exhaustive and its compiler names every new variant.
  Adding a field or variant is a breaking change: take it deliberately and
  record it under **Breaks** in the CHANGELOG. `AuditRecord::new` and
  `ProviderConfig::new` remain the documented way to build those structs;
  `Checked` is built by janiform.
- **`MemorySessionStore`** is for tests and examples. Its sessions do not
  survive a restart and are not shared between processes
  (`src/session.rs`).
- **`ManualClock`** is public and not feature-gated, on purpose (ADR-0004).
  Do not move it behind a feature.

## 4. Commands

All of these were run on this branch's base (`e1a4ce9`) and passed.

```sh
cargo build
export JANIFORM_DEX_BIN="$(scripts/fetch-dex.sh)"   # needed by the OIDC tests (README.md)
cargo test                                            # or, as CI does:
cargo nextest run --workspace --no-fail-fast
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo doc --no-deps                                   # must print no "warning:"
cargo deny check                                      # advisories, bans, licenses, sources
```

- The Postgres stores (#25 increment 6) build only with `--features
  postgres`. Their tests (`tests/postgres_store.rs`) then need
  `JANIFORM_POSTGRES_URL`, a disposable database whose role may create
  schemas and roles, and fail without it, as the Dex tests fail without their
  binary. CI runs them against a pinned Postgres 18 service. Lint the
  feature too: `cargo clippy --workspace --all-targets --features
  postgres -- -D warnings`.
- The SQLite store (#72) is the one default feature (ADR-0019 D78), so
  the commands above build, test and lint it; its tests need no service.
  Lint without it too, as CI does: `cargo clippy --workspace
  --all-targets --no-default-features -- -D warnings`, and with
  `--no-default-features --features postgres` for the Postgres stores
  alone.
- `WorkspaceStore` and its tests build only with `--features workspaces`
  (ADR-0030 D137): without it their test files compile to nothing. They need
  no service, but for the Postgres store's, which build with `--features
  postgres,workspaces`. Lint the feature too.
- Without `JANIFORM_DEX_BIN`, the Dex-backed tests panic, and the message
  tells you how to set it (`tests/common/dex.rs`). `scripts/fetch-dex.sh`
  downloads a linux/amd64 Dex v2.41.1 layer by digest, checks the sha256
  of both the layer and the binary, and caches the binary in
  `${XDG_CACHE_HOME:-$HOME/.cache}/janiform/dex-v2.41.1`, or in a directory
  given as `$1`. It needs network access to ghcr.io.
- The full suite takes about 25 seconds. The slowest test is
  `oidc_model::lifecycle_matches_the_model` (about 15 to 17 seconds).
- `cargo test` at the root runs janiform's tests only. The pending-row
  model (ADR-0024) is a second workspace member: `cargo test -p
  janiform-pending-model` runs it (about 15 seconds in a debug build),
  and so does any command with `--workspace`, as CI's are. The workspace
  model (ADR-0030) is a third, `janiform-workspace-model`.
- **CI** (`.forgejo/workflows/ci.yml`) runs on every pull request and on
  pushes to `main`, using stable Rust: `cargo fmt --all -- --check`, then
  `cargo clippy --workspace --all-targets -- -D warnings`, then fetch Dex,
  then `cargo nextest run --workspace --no-fail-fast`, then
  `cargo test --workspace --doc`, since nextest runs no doc tests, then
  `cargo-deny check`. All of them must pass. Third-party actions are pinned
  by commit SHA, and the nextest tarball is checked by sha256. Keep that
  pinning when editing the workflow. CI does not run `cargo doc`. The
  pre-commit hook does.
- **Pre-commit hook** (`.githooks/pre-commit`): fmt check, `cargo clippy --
  -D warnings`, `cargo doc --no-deps` with no warnings allowed, and
  `gitleaks protect --staged` when gitleaks is installed. **Recommendation:**
  enable it with `git config core.hooksPath .githooks`. The hook's clippy
  omits `--all-targets`, so run the CI form as well, or warnings in tests
  will fail CI.
- **MSRV** is declared as `rust-version = "1.95"` (`Cargo.toml`). CI tests
  only stable, so nothing checks the MSRV automatically.

## 5. How work is shaped here

### 5.1 Design first

- Before code, write down the public signatures, a host-facing example, and
  the acceptance cases: testable "passes when" statements (`docs/design.md`,
  "How work is scoped": "the public Rust signatures, one host example, and
  the acceptance cases"; its "Acceptance cases" section is the model).
  **Recommendation:** put that scope in the PR description, as a short card
  with done-when cases, before the first code commit.
- Each change that adds or alters behaviour states the invariants it
  preserves or alters, and which test tier it is in and why. Tier-1
  invariants get property or model tests (proptest) and recorded mutants;
  the rest may be pinned by example tests. ADR-0003 is the source of this
  rule and lists the tier-1 areas.
- A decision that fixes behaviour, chooses between alternatives, or accepts
  a limit is recorded as an ADR in `docs/adr/`. Number them in sequence.
  Each has sections Status, Context, Decision, Alternatives considered and
  Consequences (the shape of ADR-0001 to ADR-0007). When code changes what
  an ADR says, amend the ADR in the same PR, as PR 3 did with ADR-0004,
  ADR-0006 and `README.md` (commit `783d1cb`).

### 5.2 Tests (ADR-0003, and the conventions in `tests/`)

- **Risk-led.** ADR-0003 holds the rule: tier-1 invariants are tested by
  model or property tests with recorded mutants, the rest may be tested by
  examples, and every test is permanent and runs in CI. What follows are
  the conventions that apply it here.
- **Model-based tests.** A model-based test drives the real component through
  its public API and an in-process router, with random operation sequences,
  and compares every step against a small model (`tests/session_model.rs`,
  `tests/oidc_model.rs`). `tests/check_model.rs` compares generated
  callers, facts and policy sets with a hand model of Cedar's rules.
- **The oracle never calls the code under test.** Expected values are
  computed independently. For example, `expected_principal` in
  `tests/session_model.rs` is "written out field by field so that it does
  not go through `SessionRecord::principal`". `dex::subject` computes Dex's
  `sub` encoding itself (`tests/common/dex.rs`).
- **Mutants are recorded for tier 1.** For each tier-1 invariant, a mutant
  is applied, the test is seen to fail, and the mutant is reverted. The
  model test's module doc lists one mutant per invariant (see the header of
  `tests/session_model.rs`). A new tier-1 invariant adds its line there.
- **Tests are named by the case they pin**, as sentences:
  `a_callback_is_single_use`, `logout_revokes_before_its_write_and_a_reject_still_clears_the_cookie`.
  Each test file opens with a `//!` paragraph saying what it covers. A
  comment states the property a test protects, not who asked for it
  (commit `36e39f2`: "say why each regression test exists, not who asked").
- **Positive OIDC flows run against real Dex**. Tokens that Dex will not
  produce (wrong issuer, audience or nonce, unpublished key, a known key id
  under the wrong algorithm, symmetric signature, a hung token endpoint)
  come from `tests/common/fake_idp.rs`, and so do key rotations and key set
  requests that fail or hang (ADR-0008). Each negative there has a
  control showing that a correct token signs in
  (`control_a_correct_token_signs_in`; ADR-0005, Consequences;
  `docs/design.md`, "Acceptance cases": "a successful Dex login does not
  prove rejection").
- **Bearer tests mint their own tokens** with `FakeIdp::mint`, which signs
  whatever header and claims a test gives, so they need no running server
  beyond the in-process provider. Each refusal in `tests/bearer.rs` runs
  beside an accepted token in the same test (ADR-0010).
- **Time.** Use `ManualClock`. Never sleep. Where nothing needs the real
  time, pin a fixed `t0()` far from it, "so a test that accidentally reads
  `SystemTime::now()` cannot pass by luck" (`tests/principal_layer.rs`).
  Tests that go through a provider start the clock at the real time and
  only move it forward, because providers stamp tokens with real time
  (`tests/common/mod.rs`).
- **Shared harness.** Shared helpers live in `tests/common/`, and each
  helper file there carries `#![allow(dead_code)]`. Unit tests that need
  crate internals sit in `#[cfg(test)] mod tests` in the source file, and
  pull in harness files with `#[path = "../tests/common/..."]`
  (`src/oidc.rs`).
- **Tracing tests** install a subscriber in every test of the file, so that
  per-callsite interest is never cached as off (`tests/audit_trace.rs`
  module doc).
- **Fixtures are fictional.** The test provider uses "fictional users,
  isolated from real identities and production credentials"
  (`docs/design.md`, "Acceptance cases"). `APP_SECRET` in `tests/common/dex.rs` is a throwaway
  that only the test Dex sees. Never put a real credential in a test.
- **ID-token expiry:** `id_token_expiry_is_enforced_on_the_host_clock` in
  `tests/oidc_negative.rs` tests a correctly signed token before, at and
  after expiry, including refusal without a saved session or usable cookie.
  The audience check is covered: `bad_claims_with_a_known_kid_are_not_fetched`
  (`tests/oidc_jwks_refresh.rs`) sends a wrong audience, a wrong issuer and
  a wrong nonce through the controlled provider's callback, and expects
  each refused by the verifier. Its unknown-kid twin checks only that such
  tokens earn no key fetch. The nonce check is also tested against Dex, by swapping
  the expected nonce inside the crate
  (`an_id_token_minted_for_another_nonce_is_rejected`, `src/oidc.rs`).

### 5.3 Code conventions (from `src/`)

- **Errors** are `thiserror` enums, wrapping backend
  errors as `#[source] Box<dyn std::error::Error + Send + Sync>`
  (`StoreError`, `AuditError`). Public fallible functions carry a
  `# Errors` doc section (`Janiform::new`, `Janiform::routes`).
- **Responses carry no error detail.** Detail goes to `tracing` at `debug`
  or `warn` (ADR-0001, Alternatives; ADR-0005: 400 "with no detail";
  `src/oidc.rs`).
- **Mutex poisoning** is recovered with `PoisonError::into_inner`, and only
  where every critical section is a single operation. A comment says so at
  each site (`src/session.rs`, `src/clock.rs`, `src/oidc.rs`).
- **`expect`** is used only for invariants the code guarantees, with a
  message stating that invariant (`"cookie names and values are
  base64url"`, `"a reservation is committed at most once"`).
- **Secrets in `Debug`** are redacted by hand-written impls: `SessionId`,
  `ProviderConfig::secret` (test `provider_debug_redacts_the_secret` in
  `tests/config.rs`) and `SignInSettings::client_secret`
  (`tests/sign_in_settings.rs`). A new type holding a secret gets the same treatment.
  `AuditMode`'s `Debug` prints no sink internals (`src/audit.rs`).
- **Docs.** Every public item has a doc comment (`cargo doc` must stay
  warning-free, per `.githooks/pre-commit`). Prose is plain and declarative,
  and cites ADRs by number.

### 5.4 PRs, commits and the changelog

- **CHANGELOG.** Every change to the public API gets an entry under
  `## Unreleased` in `CHANGELOG.md`, under `### Added`, or `### Breaks` with
  what a host has to change ("Each release lists what it adds, and under
  **Breaks** what a host that built against the previous release has to
  change").
- **Keep `new()` stable** (Recommendation, from the pattern in §3.1 and
  ADR-0004's rejected "every host would have to supply one"). Add optional
  settings as defaulted `with_*` builders rather than new parameters to
  `Janiform::new` or `ProviderConfig::new`. A signature change that cannot
  be avoided is a Break in `CHANGELOG.md` and needs the maintainer's
  agreement first. History has one such change: `93f1821`, `feat!:`.
- **Commits** (Recommendation, from `git log`): small, atomic and
  bisectable, with each commit building and passing tests. Subjects use
  conventional prefixes (`feat:`, `fix:`, `test:`, `docs:`, `chore:`,
  `refactor:`, and `feat!:` for a break), and are written as a lowercase
  sentence stating the behaviour ("fix: a forged logout changes nothing").
  The body says why. Docs and ADR updates are separate commits within the
  same PR.
- **PRs** (the maintainer's rule): every commit on `main` is one logical
  change, atomic and bisectable. A PR should be one change, and is usually
  squashed when it merges. Where squashing would lose fidelity, it is merged
  with a merge commit or split into several PRs; a merge commit puts each of
  the PR's commits on `main`, so each must build and pass on its own. One
  increment of the plan per PR (PR 1, 2a, 2b, 3, 4a, 4b). The
  existing branches are named `<owner>/prN-topic`. When an increment is large,
  split it, as PR 2 was split into 2a and 2b, and PR 4 into 4a and 4b.

### 5.5 Dependencies (`deny.toml`, `Cargo.toml`)

- The crate is `MIT OR Apache-2.0` (`Cargo.toml`, `LICENSE-MIT`,
  `LICENSE-APACHE`). A new dependency's licence must be on the `deny.toml`
  allow list: MIT, Apache-2.0, Apache-2.0 WITH LLVM-exception,
  BSD-2-Clause, BSD-3-Clause, ISC, Unicode-3.0, Zlib, BSL-1.0, MPL-2.0. Run
  `cargo deny check` before pushing. CI runs it.
- Only crates.io is allowed. Unknown registries and git dependencies are
  denied (`deny.toml` `[sources]`).
- `tokio` is a normal dependency with the `sync`, `time` and `rt`
  features only: `sync` for the key refresh mutex (ADR-0008) and the
  key set owners' ask and answer, `time` for the revocation list's poll
  (#71), `rt` for the task a provider's key set is fetched in (ADR-0008),
  the task each reload of janiform's own ring runs in (#50, a stopgap),
  to generate an RSA signing key on the blocking pool (ADR-0027 D125)
  and, once built, to spawn and abort the key set owners that the host
  starts and stops (ADR-0018). `tokio` already reaches hosts through `reqwest`,
  and axum's `tokio` feature
  stays dev-only (ADR-0008). Do not widen its features in
  `[dependencies]` beyond these without an ADR. The SQL features' sqlx
  (`runtime-tokio`) turns on the tokio features its driver needs, in a
  build with `postgres` or `sqlite`, and so in the default build;
  janiform's own tokio line is unchanged (ADR-0012, as amended for #25
  increment 6).
- `sqlx` is optional, behind the `postgres` and `sqlite` features (each
  turns on its own driver; `sqlite` takes `sqlite-bundled`, a C build), with
  `default-features = false`: no macros (so no database at build
  time), no `migrate` (janiform writes its own schema), no `json`. A
  query string names the schema through `$S`, filled with the checked,
  quoted name (`src/postgres.rs`); every value is bound, never
  formatted into SQL.
- Duplicate versions are a warning, not an error (`multiple-versions =
  "warn"`). Do not add to them without reason.
- Advisory ignores need a written reason and a review date, both in
  `deny.toml`'s `[advisories] ignore` list, which is the one inventory of
  them. Each ignore there rests on janiform's own code (not its tests)
  doing only public-key operations with the affected crate, so a change
  that adds a private-key operation outside the tests reopens every ignore
  that names that reason.
  Never add an ignore just to turn CI green.
- Dependencies use `default-features = false` with explicit features where
  the crate allows it (`Cargo.toml`: axum, tower, openidconnect, reqwest,
  chrono, cedar-policy, proptest). **Recommendation:** follow that, and
  justify each new dependency in the commit body.
- **Outbound TLS (ADR-0028).** Both internal HTTP builders use `tls::configure`,
  never a global provider installation. Keep provider and CIMD policies
  independent and retain native trust, hostname checks and existing transport
  bounds. Strict mode refuses cleartext, including loopback. PostgreSQL uses
  SQLx's AWS-LC feature but cannot honor the HTTP strict policy; SQLx ring
  features elsewhere in the host graph take precedence, and native TLS
  takes precedence over either rustls backend. Hosts must explicitly select
  providers for their own rustls configs when features unify. Effective
  PostgreSQL `verify-ca` without a preinstalled host provider is refused
  before I/O, including on Unix sockets; Janiform never installs a provider.

## 6. Security-sensitive areas

Janiform is "security-critical code with a small surface" (ADR-0003). The
repo defines no separate security-review process. **Recommendation:** in a
PR that touches any of the areas below, say so in the description, name the
invariants from §2 that the change touches, and point to the tests that
hold them. The maintainer decides whether it needs a separate security
review. An agent should not decide that question alone.

- The callback checks and their order, state and nonce handling, PKCE, the
  ID-token verifier and its algorithm list (`src/oidc.rs`; ADR-0002,
  ADR-0005).
- Cookie names, attributes and parsing (`src/cookie.rs`, `cookie` in
  `src/oidc.rs`, `SESSION_COOKIE`; ADR-0005).
- The layer's ownership of the `VerifiedPrincipal` extension, and session
  expiry (`src/layer.rs`, `src/session.rs`; ADR-0001, ADR-0004).
- `VerifiedPrincipal`'s two constructors, each with its one caller, and the absence of
  any public way to make one (`src/principal/verified.rs`; janiform#243).
- `require_principal()`: its place inside `layer()`, and its rejection
  shared with the extractor (`src/layer.rs`; ADR-0009).
- Logout's origin check and revoke order (ADR-0005).
- Audit write order, `Reject` handling and pending-store removal
  (`src/oidc.rs`; ADR-0006).
- The pending-login bound and the provider timeouts (ADR-0005).
- Signing key refresh: the header-kid trigger, the unverified-claims
  precheck, the interval and its stamp before the fetch, the lock, the
  task that holds it until the fetch ends, and replacing the set (`src/jwks.rs`; ADR-0008). For bearer tokens, the set's
  age: where it counts from, its monotonic reading, the separate stamps and
  the refusal at the deadline (D28).
- Bearer validation: the header read, the algorithm list and `typ`
  check, key selection, the order of the claim checks, the removal of the
  `Authorization` header, and what is logged (`src/bearer.rs`, `src/layer.rs`;
  ADR-0010). The scope check, its place after every other check and
  outside the refetch precheck, the challenge on the request and its
  removal by each layer, and the quoting of the challenge
  (`src/resource.rs`; ADR-0011).
- Anything that produces or holds a secret: session ids, PKCE verifiers,
  nonces, the client secret.
- `deny.toml` advisory ignores, and CI action pins.
- Policy evaluation (§2.5; ADR-0007): deny on evaluation error and the
  raw-error read in the probe gate (`evaluate` in `src/check.rs`, `gate` in
  `src/policy.rs`); strict validation in `Policies::parse` and the reserved
  `Janiform` namespace (`src/policy.rs`); the principal mapping and the
  refusal of facts for a principal entity (`principal_ref`,
  `cedar_request` in `src/check.rs`); the one-snapshot read and `replace`
  (`src/policy.rs`); and the audit write at a check, after evaluation and
  before return (`check` in `src/check.rs`).

## 7. Never do

Each item cites the file that rules it out.

- **Never attach a `VerifiedPrincipal`, or call either of its constructors, except on
  the layer's own successful authentication**: in cookie mode a live session found by its
  cookie, in bearer mode an access token that passed every check of
  ADR-0010. Never let an earlier layer's value through (ADR-0001). Never make the layer reject a request, or make it an audit
  point (ADR-0001).
- **Never let host-supplied data stand in for verified identity.** The
  principal comes only from what janiform verified itself: a stored
  session, which the callback created from a verified ID token
  (`src/layer.rs`, `src/oidc.rs`), or a bearer access token verified on the
  request (ADR-0010; `src/bearer.rs`). Host facts such
  as tenant and ownership are inputs to a decision, not identity
  (`docs/design.md`, "What the host supplies and what janiform owns" and
  "Identity"; `src/principal.rs`). Never add a public constructor of
  `VerifiedPrincipal` or `TokenClient`, a `From<Principal>`, a `Principal`
  extractor, or any other way for a host's `Principal` to become a
  check's caller (janiform#243). In a check, a fact can name a principal
  but never set its issuer or subject: janiform builds every
  `Janiform::Principal` entity, and facts given for one fail with
  `InvalidRequest` (ADR-0007, "Principal entities are janiform's"; `Facts`
  docs in `src/check.rs`). Facts are the host's own records, never
  unverified request fields (ADR-0007, "Facts are the host's trusted
  state").
- **Never fail open on an error.** A store error yields no principal
  (ADR-0001). A revoke error yields 500, never a "signed out" response
  (ADR-0005). A PKCE-incapable provider stops `routes()` (ADR-0002). An
  unverifiable token is refused (ADR-0005). A policy that raises an error
  at evaluation makes the decision `Deny`, never `Allow`, and is never
  skipped (ADR-0007, "Deny on error"). A check that cannot be completed
  returns `Err(CheckError)`, never a decision: `check` returns
  `Result<Checked, CheckError>` (ADR-0007, "Errors are not decisions";
  `src/check.rs`; `docs/design.md`, "Policy").
- **Never add a way for an unvalidated policy set to reach a check**: no
  constructor of `Policies` besides `Policies::parse`, no schema-less mode,
  no store that accepts policy text (ADR-0007, Decision and Alternatives).
  Never weaken `Policies::parse`'s refusal of a host schema that declares
  anything in the `Janiform` namespace (ADR-0007, "Principal mapping").
- **Never add a `plain` PKCE option**, a configurable PKCE method, or a
  fallback that skips PKCE (ADR-0002). Never accept HMAC ID tokens
  (ADR-0005).
- **Never read `SystemTime::now()` for a decision or timestamp** outside
  `SystemClock`. Never add a global or thread-local test clock (ADR-0004).
- **Never put a session id, PKCE verifier, nonce, client secret or token in
  a log line, an audit record, an error message, a response body or a
  `Debug` output** (ADR-0006, "The session id in the record" under
  Alternatives; `SessionId` and `ProviderConfig` `Debug` impls; ADR-0002
  keeps the verifier out of cookies and URLs). Never commit real
  credentials. gitleaks runs in the pre-commit hook.
- **Never put OIDC claim or token types, or pali types, in the public API**
  (`docs/design.md`, "Identity" and "What janiform is": "no host
  application's types appear in its public API"). Cedar types stay inside
  janiform too (ADR-0007, "Cedar").
- **Never put a fact value in a check's audit event or record** (ADR-0007,
  "A check is an audit point" and "The record"). At an evaluation error,
  janiform logs the erroring policies' ids, not Cedar's messages, which can
  quote fact values (ADR-0007, "Deny on error"); keep it that way.
- **Never add an audit write timeout inside janiform** (ADR-0006). Never
  write the logout record before revoking, or the callback record after
  saving (ADR-0006, Alternatives).
- **Never evict live pending logins early**, and never remove the table
  bound (ADR-0005).
- **Never weaken an invariant test to make a change pass.** If a test in §2
  fails, the change is wrong or the invariant needs an ADR change first
  (ADR-0003).
- **Never accept a bearer token without `typ` `at+jwt`**, from the query
  string or a cookie, or with an algorithm its key does not accept: for an
  external authorization server's token, any but those in `ASYMMETRIC_ALGS`,
  `ML-DSA-65` and `ML-DSA-87`; never
  pass the token on to the host or log it (ADR-0010).
- **Never let the key refresh loosen verification or its bounds.** Never
  refetch on the error variant instead of an unknown header `kid`, let the
  precheck's claims stand in for verified ones, merge fetched keys into
  the cached set, stamp the interval after the fetch, re-run discovery,
  or log a key id (ADR-0008).
- Do not "fix" limits that are documented as accepted: the default memory
  pending store is lost on restart, there is no RP-initiated logout and no
  `return_to` (ADR-0005, Consequences and Alternatives). Each of those is
  a design change with its own ADR. (Keys fetched once was such a limit
  until ADR-0008.)

## 8. Review and merge

- Agents open PRs and respond to review. **Merge authority is the
  maintainer's, who may delegate it.** Never merge unless the maintainer
  has delegated merge authority to you, and never merge a PR before the
  merge rule below is met. Never push to `main`.
- **The merge rule in use:** two approvals and green CI at the exact head
  commit, and the merge is pinned to that head. A push after the approvals
  needs them again.
  **Recommendation:** do not force-push someone else's branch, and do not
  resolve a review thread you were asked to address.
- **Recommendation:** answer each review point with a commit or a reason. When a reviewer's
  point changes behaviour, the test comment states the property, not the
  review (commit `36e39f2`).
- If the work is blocked by a design question, stop and ask in the PR
  rather than choosing for the maintainer. The design page marks host-owned
  and maintainer-owned choices (for example `docs/design.md`, "The host
  chooses the audit mode": "a choice for the host, not one policy
  janiform imposes on every application").
