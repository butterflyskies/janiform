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

## What it does

- **Sign-in.** OpenID Connect login, callback and logout routes, using the
  authorization code flow with PKCE (S256 only), served as an axum
  `Router` to mount.
- **Sessions.** A tower layer attaches a typed `Principal` to any request
  that carries a live session, and an extractor hands it to a handler, or
  answers 401 when there is none; a second layer gives the same answer
  for a whole subtree, nested services included. Sessions expire and can be revoked;
  storage sits behind a `SessionStore` trait the host implements.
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
- **Issuing tokens** (in progress, #25). With an authorization server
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

Early, and not yet published to crates.io (version `0.0.0`). Identity,
sessions, the OpenID Connect routes, bearer access tokens for a resource
server with its protected resource metadata, Cedar policy checks and
both audit modes are built and tested, and so are increments 1 to 5 of
janiform's own authorization server (#25). Still open: more than one
scope for a resource; a durable store shipped with janiform (the
sessions, policies, grants and signing keys sit behind traits, and
janiform ships only in-process stores for them; a Postgres store is in
review, janiform#88, and an embedded SQLite store is proposed,
janiform#72); retrying and buffering in the audit sink; and a management
API, whose shape is not yet designed (janiform#90).

The repository is to be public, at
[github.com/butterflyskies/janiform](https://github.com/butterflyskies/janiform).

## Documentation

- [`docs/design.md`](docs/design.md): what janiform is for, how the work
  divides between janiform and its host, and where it is headed.
- [`docs/adr/`](docs/adr/): the design decisions, each with its status:
  accepted, or proposed with what of it is built so far.
  Where the design page and an ADR disagree, the ADR is right.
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
