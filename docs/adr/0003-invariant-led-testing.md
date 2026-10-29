# ADR-0003: Property and model-based tests over stated invariants, led by risk

## Status
Accepted. Amended 2026-10-25 in the #30 design thread: the rigor is led by
risk, not applied to every change. "Tests follow risk" replaces the first
entry, which required property or model tests for every change that adds
or alters behaviour. The mutant entries now apply to tier-1 invariants.
Six entries are added: the unit of rigor, oracle citations, what a mutant
shows, storage contracts, interop, and permanent tests.

## Context
Janiform is security-critical code with a small surface: a layer, an extractor,
and a few routes. The bugs that matter in this kind of code are rarely "the
happy path is broken". They hide in the corners: a comparison off by one at
the expiry instant, a cookie header with two session cookies, a login state
that can be replayed, one caller's request seeing another caller's principal.
Example tests cover the corners someone thought of. A property test samples
corners nobody wrote down.

The design states its guarantees as invariants: a session is live exactly
while `now < expires_at`, a request only sees the principal of its own
session, a revoked session never authenticates again, login state is
single-use, logout invalidates the session. These are the contract janiform
offers a host. A test suite that is organised around them is a direct check
that the contract holds.

## Decision
- **Tests follow risk.** Tier 1 is identity and principal mapping, replay,
  authorization decisions, expiry, revocation, token and cookie
  validation, audit ordering, and concurrency and atomicity guarantees
  (code redemption, refresh rotation, grant activation). Invariants in
  tier 1 are tested with property-based or model-based tests
  ([proptest](https://docs.rs/proptest)), and each has a recorded mutant.
  Everything else may be established by deterministic example tests. A
  change states which tier it is in and why. (Amended 2026-10-25: this
  entry first read that every change that adds or alters behaviour states
  its invariants and tests them with property or model tests, followed by
  example tests.)
- **The unit of rigor is the invariant, not the commit.** A change shows
  how it preserves or alters the invariants it touches, with stronger
  evidence for tier 1. A new property and a new mutant for every
  behavioural change is not required.
- **The oracle cites its source.** Each rule of a model names the RFC
  section or ADR entry it encodes, so that a reviewer checks the oracle
  against the specification, not against the code. A rule with no
  citation is marked as the implementation's interpretation. The bearer
  model had no rule for RFC 9068 section 2.2, so model and code both
  accepted tokens without `iat`, `jti` or `client_id` (ADR-0010;
  janiform#32 closes it).
- A model-based test drives the real component, through its public API and
  an in-process router, with a random sequence of operations. After every
  step it compares the result with a small, obviously correct model, such as
  a clock value and a set of revoked sessions.
- The model computes its expected values from its own state. It never
  computes them through the code under test: an oracle that calls the
  production conversion agrees with that conversion even when the
  conversion is wrong.
- Tests are shown to fail first. For each tier-1 invariant there is a
  mutant (a flipped comparison, a skipped call, a wrong lookup) that the
  test catches. The mutant is applied, the test is seen to fail, and then
  the mutant is reverted. (Amended 2026-10-25: this entry first read "for
  each invariant".)
- The test suite records which mutant each tier-1 invariant was seen to
  fail under. One line per invariant in the doc comment of the model test
  is enough, so that a reader can check the claim by applying the mutant.
- **Mutants are evidence, not a completeness score.** A killed mutant shows
  that the tests catch that one defect, nothing more. A mutant is chosen to
  discriminate: it fails under the intended check and passes under the
  weaker one. A test of a non-canonical `S` for `verify_strict` would not
  discriminate, because ed25519-dalek's plain `verify` already refuses it.
- **Storage contracts run against every backend.** The same contract
  suite, with controlled interleavings for the atomic steps, runs against
  each store implementation, not only the in-memory one.
- **Interop with outside parties.** There is one interoperability test per
  outside party janiform claims to work with, against a real
  implementation: Dex for upstream login, and an outside RFC 9068 issuer
  (Authelia, planned) for external authorization server mode. A model and
  an implementation that agree can share one misreading of an RFC. An
  independent implementation is the check.
- **Every test is permanent.** Tests are part of the suite and run in CI.
  Nothing is an ad-hoc check.
- "Lead" describes the order of design, not of commits. The invariants and
  their tests are written before or together with the code. They may land in
  the same commit as the code, so the history alone does not show red-first.
  The mutants listed in the test do.
- Test harnesses stay plain. When a harness becomes hard to read, it is
  simplified, because an obscure test does not show that the code is correct.

## Alternatives considered
- **Example tests only.** These are cheaper to write, but they cover only the
  corners the author imagined, and a boundary mutant can survive them.
- **Coverage targets.** Line coverage measures which code ran, not which
  behaviour was checked. A mutant survives at 100% coverage.
- **Full mutation testing in CI.** It is valuable, but slow on every push.
  Mutating the code by hand for each new invariant gives most of the
  confidence for little cost. A scheduled mutation run can come later.
- **A property and a mutant for every change** (this ADR's first form).
  It asked the same evidence of every change, whatever its risk. The unit
  of rigor is the invariant, and the strongest evidence goes to tier 1.

## Consequences
- Every invariant has an executable statement in `tests/`, next to the
  example tests. For tier 1 it is a property or model test; elsewhere it
  may be an example test.
- Time-dependent invariants need a controllable clock, which is why the host
  supplies one (ADR-0004).
- Property tests run more cases than example tests. They stay fast because
  they run in-process against an in-memory store.
