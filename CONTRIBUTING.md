# Contributing to janiform

Thank you for your interest in janiform. Contributions of many kinds are
useful: bug reports with a reproduction, tests that pin down an invariant
or a corner case, fixes, documentation corrections, and review of open pull
requests. janiform handles identity, sessions and audit, so a report of a
security weakness is especially welcome, even without a fix.

Automated and AI-assisted contributors: see AGENTS.md.

## Design changes start as a discussion

Changes to behaviour, public API or security properties should start as an
issue on the repository before any code is written. Small fixes and
documentation changes can go straight to a pull request.

Design decisions are recorded as Architecture Decision Records in
[`docs/adr/`](docs/adr/). Each record is a numbered file
(`NNNN-short-title.md`) with the sections Status, Context, Decision,
Alternatives considered and Consequences. If your change makes or reverses
a design decision, add a new ADR, or update the existing one, in the same
pull request. Read the existing ADRs before proposing a change in an area
they cover.

## How decisions are made

- **Design first for large features.** A large feature starts as one pull
  request holding a design page and its proposed ADRs. Each open choice is
  marked **Decision for review (Dn)**, with a recommendation.
- **One decision at a time.** The maintainer walks the open decisions one
  by one. Each settled one is marked **Decided (Dn)** in the page and in
  its ADR, with what was decided. Rulings are folded into the design pull
  request, which is kept rebased on `main`, so its head is always a full,
  current picture.
- **Review findings are folded in** to the same pull request, with the
  reviewer named.
- **Specifications are cited by section.** Security-relevant
  specifications (RFC 8725, RFC 9068, ...) are cited by section.
  Conformance is written down as a table whose rows name the invariant
  and the test that hold each requirement. A row with no test is open.
- **Tests** follow [ADR-0003](docs/adr/0003-invariant-led-testing.md)
  and are permanent: they run in CI.
- **Pull requests are atomic and bisectable.** Unrelated changes, such as
  a CORS change and an interop CI job, go in separate pull requests.

## Building and testing

The minimum supported Rust version is 1.95 (`rust-version` in
`Cargo.toml`). CI builds with the current stable toolchain. Work from
a checkout: the published crate leaves out the local model that the
pending-store tests use.

    cargo build
    cargo fmt -- --check
    cargo clippy --workspace --all-targets -- -D warnings

The OIDC tests run against a real identity provider: a pinned Dex binary,
started as a local process. Fetch it once and point the tests at it, then
run the tests:

    export JANIFORM_DEX_BIN="$(scripts/fetch-dex.sh)"
    cargo test

`scripts/fetch-dex.sh` downloads the Dex image layer by digest, checks the
layer and the extracted binary against pinned SHA-256 hashes, and caches
the binary under `$XDG_CACHE_HOME/janiform` (or `~/.cache/janiform`). It
needs `curl`, `tar` and `sha256sum`. The binary is built for linux/amd64.
Without `JANIFORM_DEX_BIN` set, the Dex-backed tests fail with a message
saying so; they are not skipped. Such a run can also leave a
`tests/*.proptest-regressions` file recording the missing binary as a
failure; delete it rather than commit it.

### What CI runs

CI is defined in [`.forgejo/workflows/ci.yml`](.forgejo/workflows/ci.yml)
and runs on every pull request and on pushes to `main`. In order, it:

1. checks formatting with `cargo fmt -- --check`;
2. lints with `cargo clippy --workspace --all-targets -- -D warnings`,
   whose default features are `sqlite` (ADR-0019 D78), and again with
   `--no-default-features --features postgres`, with
   `--features workspaces` and with `--no-default-features`;
3. builds with `--no-default-features`, and checks that
   `libsqlite3-sys` is then not in the build;
4. fetches the pinned Dex binary with `scripts/fetch-dex.sh`;
5. runs the tests with `cargo nextest run --workspace --no-fail-fast
   --features postgres,sqlite,workspaces`, against a Postgres 18 service container
   pinned by digest, at `JANIFORM_POSTGRES_URL`;
6. runs the documentation examples, which nextest leaves out, with
   `cargo test --workspace --doc`;
7. runs `cargo deny check`.

The Postgres store's tests (`tests/postgres_store.rs`) build only with
the `postgres` feature, and then need `JANIFORM_POSTGRES_URL`, a
database whose role may create schemas: each case makes a schema of
its own and leaves it, so point them at a disposable database. With
the feature on and the variable unset they fail, saying so; they are
not skipped. Without the feature they are not built.

You can run the same test command locally if you have
[cargo-nextest](https://nexte.st) installed; plain `cargo test` covers the
same tests.

### Dependencies and licences

[`deny.toml`](deny.toml) configures [cargo-deny](https://github.com/EmbarkStudios/cargo-deny).
It checks dependencies against the RustSec advisory database, allows only
the permissive licences listed under `[licenses]`, and accepts crates only
from crates.io. Run it locally with `cargo deny check`. A new dependency
must pass it. Any advisory you add to the ignore list needs a written
reason and a date by which it will be reviewed again, as the existing entry
has.

## Git hooks

The repository ships a pre-commit hook in [`.githooks/`](.githooks/).
Enable it once per clone:

    git config core.hooksPath .githooks

Before each commit it runs `cargo fmt -- --check`, `cargo clippy -- -D
warnings`, and `cargo doc --no-deps`, failing on any rustdoc warning. If
[gitleaks](https://github.com/gitleaks/gitleaks) is installed it also scans
the staged changes for secrets; otherwise it prints a warning and goes on.
The hook's clippy run does not include `--all-targets`, so run the CI
command above as well before you push.

## Tests

[ADR-0003](docs/adr/0003-invariant-led-testing.md) describes how janiform
is tested, and is the one place the rule is written down. In short:
testing is led by risk. A change states the invariants it preserves or
alters, and which tier it is in. Tier-1 invariants (the ADR lists the
areas) get property-based or model-based tests using
[proptest](https://docs.rs/proptest), and the doc comment of the model
test names the mutant each was seen to catch. Other behaviour may be
pinned by example tests. See `tests/session_model.rs` and
`tests/oidc_model.rs` for the pattern. Shared test helpers live in
`tests/common/`.

## Pull requests

- Keep each pull request to one concern. Unrelated fixes go in separate
  pull requests.
- Keep commits atomic: each commit builds and passes the tests on its own,
  so the history stays bisectable.
- Commit subjects follow the style already in the history: a prefix such as
  `feat:`, `fix:`, `docs:`, `test:`, `refactor:` or `chore:`, then a plain
  statement of what changed. A breaking change is marked `feat!:`.
- In the description, say in plain words what the pull request changes and
  what it does not. Name the tests that cover the change.
- Behaviour changes come with tests, as described above.
- If the change affects the public API, add an entry under `## Unreleased`
  in [`CHANGELOG.md`](CHANGELOG.md), under `### Added` for new behaviour or
  `### Breaks` for anything a host built against the previous release has
  to change. Write the entry for a host author: what they can now do, or
  what they must change.

The maintainer reviews pull requests and merges them. Expect review
comments to be addressed with further commits on the same branch.

## Publishing janiform

Forgejo is the source of truth. Its mirror pushes release tags to
`butterflyskies/janiform` on GitHub, where [release.yml](.github/workflows/release.yml)
publishes to crates.io. A published version stays published: never move or
recreate its tag, or try to publish it again. (`v0.1.0` was tagged after
`0.1.0` was published by hand.)

Both sides need this:

1. Protect `main` and release tags on Forgejo and GitHub. Limit creation of
   `v*` tags to release maintainers on Forgejo and the mirror on GitHub.
   Prevent moving or deleting them. Check that the mirror sends tags and
   that its pushes trigger GitHub Actions.
2. In GitHub's repository settings, create the `release` environment.
   Allow deployments only from tags matching `v*`, not branches. Review
   changes to the workflow on Forgejo: the tagged commit supplies it.
3. In the settings for `janiform` on crates.io, add a
   [trusted publisher](https://crates.io/docs/trusted-publishing) for
   GitHub Actions: owner `butterflyskies`, repository `janiform`, workflow
   filename `release.yml`, environment `release`. No API token secret is needed.

Review the release on Forgejo, including the workflow, the new version
in `Cargo.toml`, its lockfile and a nonempty `## X.Y.Z` section in the
changelog. Preflight rejects notes over GitHub's 125,000-character limit
before publishing to crates.io. After the reviewed change merges and CI
passes, check that GitHub has the same commit on `main`.

**Two people decide, and a third pushes the tag.**

1. Two of the people who review pull requests here each comment on the
   release's issue that this version ships, naming the commit by its full ID.
   A different commit needs new votes.
2. A release maintainer who isn't one of the two reads the issue for
   objections. They check that the commit is on `main` on both forges, with
   its CI green, that the version and the changelog match, and that
   crates.io doesn't have the version yet. For each forge, after a fetch:
   `git merge-base --is-ancestor <the voted commit> <remote>/main`.
3. They push a signed, annotated `vX.Y.Z` tag on that commit, with a link to
   the issue in its message, and post the result there.

If no release maintainer is around, an ordinary release waits.

The tag starts the release and can't be taken back. It has to match the
manifest version exactly. The mirrored tag
starts a read-only check and a locked dry run. Publishing then proceeds
automatically, without a second approval on GitHub. The publish job
rechecks the tag and ancestry and uses a short-lived crates.io token
without rebuilding. Both jobs use Rust 1.98.0.

After publication, a separate job creates a draft GitHub Release with
that changelog section. It refuses a yanked version. It downloads
`janiform-X.Y.Z.crate` from crates.io, checks its SHA-256 against the
registry index and its packaged Git revision against the tag, and
attaches the crate and a `.sha256` file. It checks
both uploads and the tag before making the release public. GitHub decides
which release is latest by date and version (`make_latest=legacy`), rather
than promoting an older release just because it was retried. This job alone
has repository write access and cannot request a crates.io token.

If only the GitHub Release failed, use **Re-run failed jobs** on the same
run, not **Re-run all jobs**. The job resumes a matching draft, adds only
missing files and accepts an already complete release. If the notes, tag
or assets disagree, investigate the mismatch rather than replacing files
or moving the tag. A re-run uses the script at the tagged commit. If the
fault is in the script, fix it on `main`, and have someone who can write to
the GitHub repository run it once from a clean checkout of the fix, where the
changelog's section has to be as it was tagged:

```
GITHUB_REF_NAME=vX.Y.Z GITHUB_SHA=<the tagged commit> python3 scripts/release.py
```

If an interrupted upload left an empty `starter` asset,
verify the draft and remove only that incomplete upload before retrying.
Check crates.io before retrying any failed publish:
a version already published cannot be published again.

## Licensing of contributions

janiform is licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
