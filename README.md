# janiform

janiform (working name) is an embedded Rust crate for identity, sessions,
policy and audit in MCP apps: a host app mounts its layer, and its
handlers receive a verified `Principal` instead of tokens or claims.

Plan: [lacuna/docs `content/guides/janiform.html`](https://forgejo.svc.echoes/lacuna/docs/src/commit/c997bd3c/content/guides/janiform.html)
(slides `plan-scope` through `plan-acceptance`).

Design decisions are recorded in [`docs/adr/`](docs/adr/).

Status: PR 1: types, session layer, extractor; no OIDC yet.
`AuditMode::Required` is refused until increment 2.

Licensed under either of MIT or Apache-2.0, at your option.
