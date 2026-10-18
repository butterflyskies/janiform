# janiform

janiform (working name) is an embedded Rust crate for identity, sessions,
policy and audit in MCP apps: a host app mounts its layer, and its
handlers receive a verified `Principal` instead of tokens or claims.

Plan: [lacuna/docs `content/guides/janiform.html`](https://forgejo.svc.echoes/lacuna/docs/src/commit/c997bd3c/content/guides/janiform.html)
(slides `plan-scope` through `plan-acceptance`).

Design decisions are recorded in [`docs/adr/`](docs/adr/).

Status: types, session layer, extractor, host-supplied clock, OpenID
Connect login/callback/logout (authorization code + PKCE S256) via
`Janiform::routes()`, and Cedar policy checks via `Janiform::check`
(ADR-0007). `Decision::Allow` says the operation is permitted, not that it
was performed or committed. Audit events go to `tracing` (target
`janiform::audit`); with `AuditMode::Required` each one is also written to
the host's `AuditSink` (ADR-0006, ADR-0007).

The OIDC tests run against a real provider, a pinned Dex binary started as
a local process:

    export JANIFORM_DEX_BIN="$(scripts/fetch-dex.sh)"
    cargo test

Licensed under either of MIT or Apache-2.0, at your option.
