# ADR-0003: Property and model-based tests over stated invariants lead each change

## Status
Accepted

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
- Each change that adds or alters behaviour first states the invariants it
  relies on or establishes, then tests them with property-based or
  model-based tests ([proptest](https://docs.rs/proptest)). Example tests
  follow, to pin specific cases and document usage.
- A model-based test drives the real component, through its public API and
  an in-process router, with a random sequence of operations. After every
  step it compares the result with a small, obviously correct model, such as
  a clock value and a set of revoked sessions.
- Tests are shown to fail first. For each invariant there is a mutant (a
  flipped comparison, a skipped call, a wrong lookup) that the test catches.
  The mutant is applied, the test is seen to fail, and then the mutant is
  reverted.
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

## Consequences
- Every invariant has an executable statement in `tests/`, next to the
  example tests.
- Time-dependent invariants need a controllable clock, which is why the host
  supplies one (ADR-0004).
- Property tests run more cases than example tests. They stay fast because
  they run in-process against an in-memory store.
