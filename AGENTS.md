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
tower layer, and its handlers receive a verified `Principal` instead of
tokens or claims (`README.md`, `src/lib.rs`). It is a library inside the
host process, not a service (`docs/design.md`, "What janiform is").
`publish = false` (`Cargo.toml`).

The design page splits the work into four concerns (`docs/design.md`,
"Four concerns"):

| Concern | In janiform | State on `main` |
|---|---|---|
| Authentication | OIDC code flow with PKCE S256, `Principal` | merged (ADR-0002, ADR-0005) |
| Sessions | `SessionStore`, `PrincipalLayer`, expiry against a host clock | merged (ADR-0001, ADR-0004) |
| Authorization | `check(principal, action, resource, facts)` | **not merged** (see below) |
| Audit | `tracing` events, plus `AuditSink` under `AuditMode::Required` | merged (ADR-0006) |

**Policy work in progress.** The maintainer has selected Cedar
(`cedar-policy`) as the policy engine, and PR 4 (`check()` backed by Cedar)
is in progress; ADR-0007 will record the selection. Until it merges, that
status comes from the maintainer, not from an ADR or code here:
`docs/design.md`, "Policy (planned)", states it as direction ("Nothing in
this section is merged"), and `README.md` says "Policy checks are not here yet".
Before you touch policy, read `main` and the open PRs for the current state.
Do not write code, docs or tests that treat PR 4's API (`check`, `Checked`,
`Decision`, `Action`, `Resource`, `Facts`) as merged. The design page
describes `check` as planned, and says "The exact signature is not
settled."

Status and history: `README.md` ("Status:"), `CHANGELOG.md`, and the merge
commits for PRs 1, 2a, 2b and 3 in `git log`.

## 2. Invariants

These are the contract janiform offers a host. If a change weakens one, it is
a design change: it needs an ADR (new or amended) and the maintainer's
agreement, and it cannot be slipped in as a refactor.

### 2.1 Identity

1. **A handler only ever sees a principal that the layer authenticated.**
   `PrincipalService` removes any `Principal` already on the request before
   it resolves the session (ADR-0001, "The layer owns the `Principal`
   extension"; `src/layer.rs`; test
   `unresolved_inner_session_drops_an_outer_principal` in
   `tests/principal_layer.rs`).
2. **The principal layer never rejects a request.** On a missing,
   ambiguous, unknown, revoked or expired session, or a store error, it
   attaches nothing. Access is enforced by the `Principal` extractor, which
   answers 401 (ADR-0001). A protected handler must take `Principal`. The
   type system cannot catch one that forgets, so tests should hit protected
   routes without a session (ADR-0001, Consequences).
3. **How a principal is encoded.** `Principal { subject, issuer, session }`
   (`src/principal.rs`):
   - `subject` is the ID token's `sub`, verbatim.
   - `issuer` is the configured `ProviderConfig::issuer_url`, verbatim, not
     a value read from the token (`src/oidc.rs`, `discover` and `callback`).
   - A subject means something only together with its issuer: the field doc
     reads "Who the caller is, according to `issuer`."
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
   (ADR-0006; `src/audit.rs`). Session ids are 32 bytes from a CSPRNG,
   base64url (`random_token` in `src/oidc.rs`; ADR-0005 says "a fresh
   256-bit random id"). Ids are never reused (`tests/session_model.rs`
   module doc).

### 2.2 Sessions and time

6. **A session is live exactly while `now < expires_at`.** It is dead at
   that instant (`SessionRecord::is_live_at` in `src/session.rs`; ADR-0004).
   The `<=` mutant must fail the tests.
7. **The host clock is the only source of time** for session expiry, the
   login lifetime, ID-token time checks and audit timestamps. Production
   code never calls `SystemTime::now()` directly outside `SystemClock`
   (ADR-0004, Decision and Consequences; `src/oidc.rs` passes `clock.now()`
   to `set_time_fn`). Anything time-dependent added later reads the same
   clock (ADR-0004, Consequences).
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
    login cookie, then the state is in the table (and removed on first use),
    then the login is within `LOGIN_TTL`, then there is no provider error,
    then the code is redeemed with this login's verifier, then the ID token
    verifies and carries this login's nonce (ADR-0005, numbered list). The
    position of each check is tested (ADR-0005, Consequences).
11. **Only asymmetric ID-token signatures are accepted**, whatever discovery
    advertises (`ASYMMETRIC_ALGS` in `src/oidc.rs`; ADR-0005 step 6; test
    `a_symmetric_token_is_refused_even_when_advertised`).
12. **Every callback refusal answers 400 (baseline status, see the note after 16) with no detail** and emits an audit
    event with a stable reason tag (ADR-0005). The tags in use are
    `missing_state`, `state_mismatch`, `unknown_state`, `login_expired`,
    `provider_error`, `missing_code`, `code_rejected`, `no_id_token` and
    `id_token_invalid`. Error and other tags are `no_token_endpoint`,
    `token_exchange`, `session_store`, `too_many_pending`, `cross_origin`,
    `no_session` and `audit_write` (all in `src/oidc.rs`).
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
15. **The pending-login table is bounded** at `MAX_PENDING_LOGINS` (10,000).
    Entries are never evicted early. When the table is full, `/login`
    answers 503 (baseline) (ADR-0005).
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
    failure.
18. **The host chooses the audit contract.** It is either `DiagnosticOnly`
    (`tracing` only) or `Required { sink, on_fail }`. When a required write
    fails, the host's `OnAuditFailure` decides between `Proceed` and
    `Reject(status)`, and that decision holds (ADR-0006; `src/audit.rs`;
    `docs/design.md`, "The audit contract is the host's choice"). Janiform does not pick a fail-open or
    fail-closed policy for the host.
19. **The audit points are login, callback and logout.** The principal layer
    is not one (ADR-0001; `AuditPoint` in `src/audit.rs`; test
    `the_principal_layer_never_writes_audit_records`). ADR-0001 says that
    policy `check` becomes an audit point when policy lands.
20. **Write order per route** (ADR-0006):
    - Login: record the pending login, then write. On Reject the entry is
      removed through the `Reserved` drop guard.
    - Callback: verify the token, then write, then save the session. If the
      save fails, a second `Error`/`session_store` record follows.
    - Logout: revoke, then write.

    Moving a write across its state change breaks what `Reject` can promise.
21. **What `Reject` does to a response.** A rejected request never gains a
    cookie. A cookie that janiform's own response clears is still cleared. A
    rejected callback always clears the login cookie (ADR-0006; `overrule`,
    `spent` and `rejected_callback` in `src/oidc.rs`).
22. **One record per outcome, and the `tracing` stream agrees with the
    sink.** On a host Reject at login or callback, the event reports
    `outcome = "rejected"`, `reason = "audit_write"` (ADR-0006,
    Consequences; `CHANGELOG.md`).
23. **Janiform puts no timeout on audit writes.** A sink that can stall
    bounds its own writes (ADR-0006).
24. **Janiform installs no global `tracing` subscriber.** Audit events go to
    target `janiform::audit`, and the host's subscriber routes them
    (`docs/design.md`, "The audit boundary: permitted is not completed";
    `README.md`; `trace` in `src/oidc.rs`).

## 3. Repo map

```
src/lib.rs        Janiform handle: new(), with_clock(), layer(), routes(); BoxFut; re-exports
src/principal.rs  Principal, SubjectId, IssuerId, SessionId (redacted Debug)
src/session.rs    SessionStore trait, SessionRecord (is_live_at, principal), StoreError,
                  MemorySessionStore (in-process; tests and examples)
src/layer.rs      PrincipalLayer/PrincipalService, SESSION_COOKIE, Principal extractor (401)
src/cookie.rs     single_cookie(): exactly one cookie by name, or none
src/clock.rs      Clock trait, SystemClock (default), ManualClock (set/advance)
src/config.rs     Config, ProviderConfig (with_secret, with_timeouts; secret redacted
                  in Debug), ConfigError, default timeouts
src/audit.rs      AuditMode, AuditPoint, AuditOutcome, AuditRecord, AuditSink,
                  OnAuditFailure, OnFail, AuditError
src/oidc.rs       discovery, /login, /callback, /logout, pending-login table, Reserved
                  guard, audit write and trace, OidcError, LOGIN_COOKIE, LOGIN_TTL,
                  MAX_PENDING_LOGINS; unit tests that need crate internals
tests/common/     shared harness: mod.rs (host App, Browser, counting Store),
                  dex.rs (pinned Dex process), fake_idp.rs (controlled provider for
                  negatives), audit.rs (recording Sink, Gate, Decide), trace.rs
tests/*.rs        integration tests, one file per concern (names say which)
docs/design.md    design direction: concerns, host/janiform split, audit boundary, planned policy
docs/adr/         ADR-0001 to ADR-0006
scripts/fetch-dex.sh  fetches the digest-pinned Dex binary for the OIDC tests
.githooks/pre-commit  fmt, clippy, doc warnings, gitleaks
.forgejo/workflows/ci.yml  CI
deny.toml         cargo-deny policy
CHANGELOG.md      public API changes, newest first, with a Breaks section
```

### 3.1 Public seams

- **Host-supplied traits**: `SessionStore`, `AuditSink`, `OnAuditFailure`
  and `Clock`. Janiform holds them as `Arc<dyn Trait>`, so they must stay
  dyn-compatible. Async methods return `BoxFut<'_, T>`, not `async fn`
  (`src/lib.rs` doc on `BoxFut`). `tests/dyn_compat.rs` "failing to compile
  is the failure". Every host trait is `Send + Sync + 'static`.
- **Builders.** `Janiform::new(cfg, sessions, audit)` returns
  `Result<Self, ConfigError>`. Optional settings arrive as consuming
  `with_*` methods with defaults: `Janiform::with_clock` (default
  `SystemClock`, ADR-0004), `ProviderConfig::with_secret` and
  `ProviderConfig::with_timeouts` (`src/config.rs`).
- **`#[non_exhaustive]`** is on `AuditPoint`, `AuditOutcome`, `AuditRecord`,
  `ProviderConfig` and every error enum (`StoreError`, `AuditError`,
  `OidcError`, `ConfigError`). Those types are built through constructors
  (`AuditRecord::new`, `ProviderConfig::new`). `Config`, `Principal`,
  `SessionRecord`, `AuditMode` and `OnFail` are not non-exhaustive, so
  adding a field or variant to them breaks hosts that build or match them
  with literals.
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
cargo fmt -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo doc --no-deps                                   # must print no "warning:"
cargo deny check                                      # advisories, bans, licenses, sources
```

- Without `JANIFORM_DEX_BIN`, the Dex-backed tests panic, and the message
  tells you how to set it (`tests/common/dex.rs`). `scripts/fetch-dex.sh`
  downloads a linux/amd64 Dex v2.41.1 layer by digest, checks the sha256
  of both the layer and the binary, and caches the binary in
  `${XDG_CACHE_HOME:-$HOME/.cache}/janiform/dex-v2.41.1`, or in a directory
  given as `$1`. It needs network access to ghcr.io.
- The full suite takes about 25 seconds. The slowest test is
  `oidc_model::lifecycle_matches_the_model` (about 15 to 17 seconds).
- **CI** (`.forgejo/workflows/ci.yml`) runs on every pull request and on
  pushes to `main`, using stable Rust: `cargo fmt -- --check`, then
  `cargo clippy --workspace --all-targets -- -D warnings`, then fetch Dex,
  then `cargo nextest run --workspace --no-fail-fast`, then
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
- Each change that adds or alters behaviour first states the invariants it
  relies on or establishes, then tests them with property-based or
  model-based tests (proptest). Example tests follow (ADR-0003).
- A decision that fixes behaviour, chooses between alternatives, or accepts
  a limit is recorded as an ADR in `docs/adr/`. Number them in sequence.
  Each has sections Status, Context, Decision, Alternatives considered and
  Consequences (the shape of ADR-0001 to ADR-0006). When code changes what
  an ADR says, amend the ADR in the same PR, as PR 3 did with ADR-0004,
  ADR-0006 and `README.md` (commit `783d1cb`).

### 5.2 Tests (ADR-0003, and the conventions in `tests/`)

- **Invariant-led.** A model-based test drives the real component through
  its public API and an in-process router, with random operation sequences,
  and compares every step against a small model (`tests/session_model.rs`,
  `tests/oidc_model.rs`).
- **The oracle never calls the code under test.** Expected values are
  computed independently. For example, `expected_principal` in
  `tests/session_model.rs` is "written out field by field so that it does
  not go through `SessionRecord::principal`". `dex::subject` computes Dex's
  `sub` encoding itself (`tests/common/dex.rs`).
- **Mutants are recorded.** For each invariant, a mutant is applied, the
  test is seen to fail, and the mutant is reverted. The model test's module
  doc lists one mutant per invariant (ADR-0003; see the header of
  `tests/session_model.rs`). A new invariant adds its line there.
- **Tests are named by the case they pin**, as sentences:
  `a_callback_is_single_use`, `logout_revokes_before_its_write_and_a_reject_still_clears_the_cookie`.
  Each test file opens with a `//!` paragraph saying what it covers. A
  comment states the property a test protects, not who asked for it
  (commit `36e39f2`: "say why each regression test exists, not who asked").
- **Positive OIDC flows run against real Dex**. Tokens that Dex will not
  produce (wrong issuer, unpublished key, symmetric signature, a hung token
  endpoint) come from `tests/common/fake_idp.rs`. Each negative there has a
  control showing that a correct token signs in
  (`control_a_correct_token_signs_in`; ADR-0005, Consequences;
  `docs/design.md`, "Acceptance cases": "a successful Dex login does not
  prove rejection").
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
- **Known gaps:** two parts of ADR-0005 step 6, the audience check and
  ID-token expiry, have no test of their own. They rely on openidconnect's
  defaults (ADR-0005). A PR that adds those tests is welcome. Do not claim
  coverage that does not exist.

### 5.3 Code conventions (from `src/`)

- **Errors** are `thiserror` enums, `#[non_exhaustive]`, wrapping backend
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
  and `ProviderConfig::secret` (test `provider_debug_redacts_the_secret` in
  `tests/config.rs`). A new type holding a secret gets the same treatment.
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
- **PRs** (Recommendation, from the merged PRs #1, #2, #4 and #6): one
  increment of the plan per PR (PR 1, 2a, 2b, 3), each a series of commits
  merged with a merge commit. Fixes made after review are added as new
  commits (the `fix:` commits in PR 2b and PR 3), not squashed away. The
  existing branches are named `<owner>/prN-topic`. When an increment is large,
  split it, as PR 2 was split into 2a and 2b.

### 5.5 Dependencies (`deny.toml`, `Cargo.toml`)

- The crate is `MIT OR Apache-2.0` (`Cargo.toml`, `LICENSE-MIT`,
  `LICENSE-APACHE`). A new dependency's licence must be on the `deny.toml`
  allow list: MIT, Apache-2.0, Apache-2.0 WITH LLVM-exception,
  BSD-2-Clause, BSD-3-Clause, ISC, Unicode-3.0, Zlib, BSL-1.0, MPL-2.0. Run
  `cargo deny check` before pushing. CI runs it.
- Only crates.io is allowed. Unknown registries and git dependencies are
  denied (`deny.toml` `[sources]`).
- Duplicate versions are a warning, not an error (`multiple-versions =
  "warn"`). Do not add to them without reason.
- Advisory ignores need a written reason and a review date. The only one is
  RUSTSEC-2023-0071 (`rsa`, Marvin): janiform only verifies with public
  keys, review by 2027-04-17 (`deny.toml`, commit `661ada3`). Never add an
  ignore just to turn CI green.
- Dependencies use `default-features = false` with explicit features where
  the crate allows it (`Cargo.toml`: axum, tower, openidconnect, reqwest,
  chrono, proptest). **Recommendation:** follow that, and justify each new
  dependency in the commit body.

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
- The layer's ownership of the `Principal` extension, and session expiry
  (`src/layer.rs`, `src/session.rs`; ADR-0001, ADR-0004).
- Logout's origin check and revoke order (ADR-0005).
- Audit write order, `Reject` handling and the `Reserved` guard
  (`src/oidc.rs`; ADR-0006).
- The pending-login bound and the provider timeouts (ADR-0005).
- Anything that produces or holds a secret: session ids, PKCE verifiers,
  nonces, the client secret.
- `deny.toml` advisory ignores, and CI action pins.
- Policy evaluation, once PR 4 lands (see §1).

## 7. Never do

Each item cites the file that rules it out.

- **Never attach a `Principal` from anything except a successful session
  lookup by the layer**, and never let an earlier layer's value through
  (ADR-0001). Never make the layer reject a request, or make it an audit
  point (ADR-0001).
- **Never let host-supplied data stand in for verified identity.** The
  principal comes only from the stored session, which the callback created
  from a verified ID token (`src/layer.rs`, `src/oidc.rs`). Host facts such
  as tenant and ownership are inputs to a decision, not identity
  (`docs/design.md`, "What the host supplies and what janiform owns" and
  "Identity"; `src/principal.rs`).
  **Recommendation** for policy work: no host-supplied fact may override
  the principal's subject or issuer in a check.
- **Never fail open on an error.** A store error yields no principal
  (ADR-0001). A revoke error yields 500, never a "signed out" response
  (ADR-0005). A PKCE-incapable provider stops `routes()` (ADR-0002). An
  unverifiable token is refused (ADR-0005).
  **Recommendation** for policy: an evaluation error must never come back
  as Allow. The planned `check` returns a `Result`, so an evaluation error
  is distinct from a decision (`docs/design.md`, "Policy (planned)").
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
  application's types appear in its public API").
- **Never add an audit write timeout inside janiform** (ADR-0006). Never
  write the logout record before revoking, or the callback record after
  saving (ADR-0006, Alternatives).
- **Never evict live pending logins early**, and never remove the table
  bound (ADR-0005).
- **Never weaken an invariant test to make a change pass.** If a test in §2
  fails, the change is wrong or the invariant needs an ADR change first
  (ADR-0003).
- Do not "fix" limits that are documented as accepted: JWKS keys are not
  refreshed, the login table is in-process and lost on restart, there is
  no RP-initiated logout and no `return_to` (ADR-0005, Consequences and
  Alternatives). Each of those is a design change with its own ADR.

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
  and maintainer-owned choices (for example `docs/design.md`, "The audit
  contract is the host's choice": "a choice for the host, not one policy
  janiform imposes on every application").
