# janiform

janiform is a Rust library that gives an MCP application identity,
sessions, policy and audit, embedded in the application's own process. The
host mounts janiform's routes and layer, and from then on its
handlers receive a verified `Principal` instead of tokens or claims, and ask
janiform for allow-or-deny decisions about the operations they guard.

There is no janiform server to deploy. It is a library with clear
boundaries: janiform owns the protocol work, the session lifecycle and the
policy decision; the host owns its storage, its domain facts, the
enforcement of each decision and its audit pipeline.

janiform is meant to be reusable by any MCP application, so each new Rust
server can embed it instead of building its own sign-in, token checks and
policy.
[`docs/design.md`](docs/design.md) sets out what it is for and where it is
headed.

## What it does

- **Sign-in.** OpenID Connect login, callback and logout routes, using the
  authorization code flow with PKCE (S256 only), served as an axum
  `Router` to mount.
- **Sessions.** A tower layer attaches a typed `Principal` to any request
  that carries a live session, and an extractor hands it to a handler, or
  answers 401 when there is none; a second layer gives the same answer
  for a whole subtree, nested services included. Sessions expire and can be revoked;
  storage sits behind a `SessionStore` trait, which janiform ships in
  memory, SQLite and Postgres and a host may implement itself.
- **Bearer tokens.** For an MCP endpoint or another OAuth resource server,
  `resource_server(resource)` gives a layer that attaches the same `Principal` from an
  `Authorization: Bearer` access token instead of a session: a JWT with
  `typ: at+jwt`, signed by the provider's published keys, from the
  configured issuer, for this resource, and unexpired. Service clients
  with no user are accepted the same way. The token never reaches the
  handler. `resource_server` also serves the resource's protected
  resource metadata, so an MCP client can find where to sign in, and its
  refusals carry the `WWW-Authenticate: Bearer` challenge, with 403 for a
  token that lacks a required scope.
- **Policy.** `Janiform::check` evaluates [Cedar](https://www.cedarpolicy.com/)
  policies, validated against a schema, for a principal, an action, a
  resource and the facts the host supplies. A policy that errors denies,
  and a missing store or a request outside the schema returns an error,
  never an allow. A policy change applies on the next check, with no new
  login.
- **Issuing tokens** (built through increment 6 of #25; see Status). With an authorization server
  configured and mounted by `compose`, janiform issues its own access
  tokens: to pre-registered service accounts that authenticate with a
  signed JWT (`private_key_jwt`), and, by the authorization code flow
  with PKCE, to clients acting for a person who signs in at the upstream
  provider and consents. A client is pre-registered or named by its
  client ID metadata document. Refresh tokens rotate, and grants can be
  revoked. Its own `resource_server` accepts these tokens.
- **Audit.** Every login, callback, logout, check, token request, consent
  answer and revocation emits a `tracing`
  event. A host that needs durable records can require each one to be
  written to its own `AuditSink`, and decide what a failed write means at
  login, callback, logout, the token endpoint, the consent answer and a
  revocation made over HTTP. At a check, an Allow whose record was not
  acknowledged is returned as an error, never as a decision.

No OpenID Connect type appears in the application-facing API, and no host
application's types appear in janiform's.

## In outline

A host builds one `Janiform` handle, mounts its routes and layer, requires
a session for a subtree, and guards an operation with `check`:

```rust
use std::sync::Arc;
use axum::{extract::{Path, State}, http::StatusCode, routing::post, Router};
use janiform::{
    require_principal, Action, AuditMode, Config, Decision, Facts, Janiform,
    MemoryPolicyStore, MemorySessionStore, Policies, Principal, ProviderConfig, Resource,
};

async fn edit(
    State(jf): State<Arc<Janiform>>,
    who: Principal, // 401 if the request has no live session
    Path(note): Path<String>,
) -> StatusCode {
    // Facts come from the host's own data; here, who owns the note.
    let facts = Facts::new().attr("owner", Facts::entity_of(&owner_of(&note)));
    let resource = Resource::new("Notes::Note", note);
    match jf.check(&who, &Action::new("edit"), &resource, &facts).await {
        Ok(c) if c.decision == Decision::Allow => {
            // The host performs the operation and records its outcome.
            StatusCode::OK
        }
        Ok(_) => StatusCode::FORBIDDEN,
        Err(_) => StatusCode::SERVICE_UNAVAILABLE, // an error is a refusal
    }
}

async fn app(policy_src: &str, schema_src: &str) -> Router {
    let provider = ProviderConfig::new(
        "https://idp.example.com",
        "my-client-id",
        "https://app.example.com/auth/callback",
    );
    let config = Config { provider, session_ttl: std::time::Duration::from_secs(3600) };
    let policies = Policies::parse(policy_src, schema_src).expect("valid policies");
    let jf = Janiform::new(config, Arc::new(MemorySessionStore::default()), AuditMode::DiagnosticOnly)
        .expect("valid config")
        .with_policies(Arc::new(MemoryPolicyStore::new(policies)));
    let routes = jf.routes().await.expect("provider discovery");
    let layer = jf.layer();
    // Nothing under /mcp is served without a session, though the MCP
    // service never asks for a Principal. route_layer goes last: it wraps
    // only the routes already added.
    let guarded = Router::new()
        .nest_service("/mcp", mcp_service())
        .route_layer(require_principal());
    Router::new()
        .route("/notes/{note}/edit", post(edit))
        .with_state(Arc::new(jf))
        .merge(guarded)
        .nest("/auth", routes)
        .layer(layer)
}
```

`owner_of` stands for the host's own lookup, and `mcp_service` for the
host's MCP endpoint, a tower service.

A handler that takes `Principal` is protected by the extractor, but a
route that never asks for one, such as a nested service, is served to
anyone: janiform's layer attaches a principal and never refuses a request,
so public routes like `/auth` need no allowlist. `require_principal()`
closes that gap for a whole subtree. It answers the extractor's 401 to any
request without a live session. Assemble the subtree completely, add
`route_layer(require_principal())` as the last call on it, then merge it
under `jf.layer()`, as above. A route added to the subtree after
`route_layer` is not guarded, nor is a fallback set on the subtree, and
the guard placed outside `jf.layer()` would refuse everyone. See ADR-0001
and ADR-0009.

A resource server, such as an MCP endpoint that clients reach with an
access token, builds
`let rs = jf.resource_server(&ProtectedResource::new("https://mcp.example.com/mcp")).await?`
and mounts `rs.layer()` in place of `jf.layer()` on that subtree, with
`require_principal()` inside it as before. It reads only the `Authorization: Bearer` header, never a
cookie or the query string, and refuses an ID token presented as an access
token. See ADR-0010. The test
`tests/check_host.rs` runs the same shape end to end against a
controlled fake OpenID Connect provider, with required audit delivery.

To let MCP clients discover where to sign in, the resource server
optionally requires a scope with `.with_scope(scope)` on its
`ProtectedResource`, and merges `rs.metadata()` at the root of the router,
outside the guard. The metadata is served at the well-known path followed by the
resource's path (at the well-known path alone only for a resource named
by a bare origin), and the guard and the extractor answer with a
`WWW-Authenticate` challenge that names it. See ADR-0011.

`Decision::Allow` says the operation is permitted, not that it was
performed: whether it happened is the host's to record.

## Status

Early, and not yet published to crates.io (version `0.0.0`). Each part
below is either built, meaning it is on `main` with its tests, or
planned, meaning it is designed or tracked and does not exist on `main`.

| Part | Status | Where |
|---|---|---|
| OpenID Connect sign-in, callback and logout routes | built | ADR-0005 |
| Sessions: the principal layer, the extractor, `require_principal()` | built | ADR-0001, ADR-0009 |
| Bearer access tokens for a resource server, with protected resource metadata | built | ADR-0010, ADR-0011 |
| More than one required scope for a resource | planned | ADR-0015 |
| Cedar policy checks, with probes on a policy replacement | built | ADR-0007 |
| Audit: diagnostic and required delivery | built | ADR-0006 |
| Audit: retrying and buffering in the sink | planned | design.md, open questions |
| Authorization server, increments 1 to 5: signing keys, client credentials, authorization code with consent, Client ID Metadata Documents, refresh and revocation | built | #25, authorization-server.md |
| Authorization server, increment 6: the backend-neutral store contract | built | #73 |
| Postgres grant and signing-key stores, behind `postgres` | built | #88 |
| Embedded SQLite grant and signing-key stores, behind `sqlite`, on by default | built | #72, ADR-0019 |
| Durable (SQLite and Postgres) stores for sessions and policies: sessions keyed by the cookie's digest, and the policy store's write side | built | #108, ADR-0021, ADR-0022 |
| A lookup of a person's sessions by issuer and subject, answering digests a host revokes one by one (card P2) | built | #122, ADR-0021 D90 |
| An audited act on the handle that ends every session of a person (`end_sessions`), separate from `revoke_subject` | built | #126, ADR-0020, ADR-0021 D90 |
| Pending logins and pending authorizations in the stores: one pending store every instance shares, so no route needs sticky routing | built | #147, ADR-0021 D93, ADR-0024 |
| Backup: export and import over the store traits (`export`, `import` on the handle), which also moves an instance between backends | built | #109, #128, ADR-0023 |
| An owner task that refreshes each key set | planned | #50, ADR-0018 |
| Authorization server, increment 7: mTLS and certificate-bound tokens | planned | authorization-server.md |
| A management API and admin router | planned | #90, ADR-0020 |
| Every administrative act on the handle names its actor (`Actor`), asserted by the host | built | #143, ADR-0020 D86 |

All five stores (sessions, policies, grants, signing keys, and pending
logins and authorizations) sit behind traits, and janiform ships each in
memory, in an embedded SQLite file behind `sqlite`, and on Postgres
behind `postgres` (ADR-0021 D90, ADR-0024).

The repository is to be public, at
[github.com/butterflyskies/janiform](https://github.com/butterflyskies/janiform).

## Documentation

- [`docs/design.md`](docs/design.md): what janiform is for, how the work
  divides between janiform and its host, and where it is headed.
- [`docs/authorization-server.md`](docs/authorization-server.md): the
  design for janiform issuing its own access tokens (#25), with its
  increment plan.
- [`docs/runbooks/`](docs/runbooks/): one runbook per deployment shape,
  starting with
  [several instances on a shared store](docs/runbooks/multi-instance.md).
- [`docs/spec-matrix/`](docs/spec-matrix/): every normative sentence of
  the specs janiform rests on, one row each, and
  [`docs/spec-validation.md`](docs/spec-validation.md), the proposal for
  checking decisions against them.
- [`docs/adr/`](docs/adr/): the design decisions, each with its status:
  accepted, or proposed with what of it is built so far.
  Where the design page and an ADR disagree, the ADR is right.
  - [0001](docs/adr/0001-non-rejecting-principal-layer.md): the principal
    layer never rejects and is not an audit point.
  - [0002](docs/adr/0002-pkce-s256-only.md): PKCE uses S256 only.
  - [0003](docs/adr/0003-invariant-led-testing.md): property and
    model-based tests over stated invariants, led by risk.
  - [0004](docs/adr/0004-host-supplied-clock.md): session expiry is judged
    against a host-supplied clock.
  - [0005](docs/adr/0005-oidc-routes-and-login-state.md): OIDC routes,
    login state and cookies.
  - [0006](docs/adr/0006-required-audit-delivery.md): required audit
    delivery at login, callback and logout.
  - [0007](docs/adr/0007-check-and-cedar.md): policy checks with Cedar,
    denying by default and on error.
  - [0008](docs/adr/0008-jwks-refresh-on-unknown-kid.md): refetch the
    signing keys for an unknown key id.
  - [0009](docs/adr/0009-require-principal-for-a-subtree.md): a layer
    that requires a principal for a whole subtree.
  - [0010](docs/adr/0010-bearer-resource-server-mode.md): bearer access
    tokens for a resource server.
  - [0011](docs/adr/0011-resource-metadata-and-bearer-challenge.md):
    protected resource metadata and the bearer challenge.
  - [0012](docs/adr/0012-host-supplied-authorization-server-stores.md):
    authorization-server state lives behind host-supplied stores.
  - [0013](docs/adr/0013-access-token-format-and-audience.md): issued
    access tokens are RFC 9068 JWTs for exactly one resource.
  - [0014](docs/adr/0014-signing-key-rotation.md): Ed25519 signing keys,
    rotated through the key store with overlap.
  - [0015](docs/adr/0015-host-declared-scopes.md): the host declares its
    scopes; janiform ships none.
  - [0016](docs/adr/0016-client-registration-order.md): pre-registered
    clients first, then Client ID Metadata Documents.
  - [0017](docs/adr/0017-principal-of-an-issued-token.md): an issued
    token names the same principal its session would.
  - [0018](docs/adr/0018-key-set-owner-tasks.md): an owner task refreshes
    each key set.
  - [0019](docs/adr/0019-embedded-sqlite-store.md): an embedded SQLite
    store, for one instance.
  - [0020](docs/adr/0020-management-surface.md): every administrative act
    goes through the handle, names its actor, and is audited.
  - [0021](docs/adr/0021-what-a-shipped-store-keeps.md): what a shipped
    store keeps, and what it loses on purpose.
  - [0022](docs/adr/0022-policy-store-write-side.md): the policy
    store's write side: a replaced set is read at the next check, an
    unreadable store decides nothing, and probes gate the replacements
    made where they are held.
  - [0023](docs/adr/0023-backup-export.md): backup export and import
    over the store traits, the same on every backend, with private keys
    and sessions left out unless asked.
  - [0024](docs/adr/0024-pending-state-in-the-store.md): pending logins
    and pending authorizations in one pending store, with a cap counted
    across the deployment, a lifetime the store enforces, and no start
    on a failed write.
- [`docs/operator-stories.md`](docs/operator-stories.md): operator tasks,
  failure and recovery outcomes, and the decisions still needed before
  those outcomes can be promised.
- [`CHANGELOG.md`](CHANGELOG.md): what changed, release by release.

## Building and testing

The minimum supported Rust version is 1.95.

    cargo build

The sign-in tests run against a real identity provider, a pinned
[Dex](https://dexidp.io/) binary started as a local process:

    export JANIFORM_DEX_BIN="$(scripts/fetch-dex.sh)"
    cargo test

## Contributing

Contributions are welcome: bug reports with a reproduction, tests, fixes,
documentation and review. A report of a security weakness is especially
welcome, even without a fix. See [CONTRIBUTING.md](CONTRIBUTING.md);
automated and AI-assisted contributors should also read
[AGENTS.md](AGENTS.md).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
