# How a request is decided

Take a small notes app. Each note has a public read link
and an **Edit** button. Alice and Bob are two users of the app. Four
requests show what each part of Janiform does.

## 1. Alice opens the link signed out

Alice can still read the note. The app wraps its router in Janiform's
*layer*, `jf.layer()`. The layer looks for a caller on every request.
When the layer finds a live session, the layer attaches the caller to
the request. When the layer finds none, the layer attaches nothing and
lets the request through. The read handler doesn't ask for a caller, so
the read handler serves Alice signed out.

> **A layer alone leaves a route public.** The layer identifies a
> caller. Only the extractor or the guard, below, requires one.

## 2. Alice clicks Edit

The edit handler takes a `VerifiedPrincipal` argument. Axum fills that
argument with Janiform's *extractor* before the handler runs. Signed
out, Alice gets 401 Unauthorized, and the edit handler doesn't run.
Signed in, Alice reaches the edit handler, and she can edit her own
note. The app checks that she owns the note before it lets her edit.

A `VerifiedPrincipal` names Alice by *issuer* and *subject*. The issuer
is the identity provider that vouched for Alice. The subject is the id
that provider gave her. Janiform uses the issuer **and** subject to
identify the caller in Cedar. A matching username alone is not enough.

## 3. Bob clicks Edit on Alice's note

Bob signs in, and his login is good. Bob doesn't own the note, so the
app refuses the edit with 403 Forbidden. Three questions decide the
request:

- **Who's asking?** Janiform verifies Bob's login. That check is
  *authentication*. The `VerifiedPrincipal` the edit handler receives
  says Bob.
- **Whose note is it?** The app looks up the note's owner in its own
  records: Alice. The app names Alice with a plain `Principal`, one the
  app builds to name someone in the facts, through `Facts::entity_of`.
- **Can Bob edit Alice's note?** The app calls Janiform's `check` with
  Bob as the caller and Alice as the owner. The owner-only policy in
  [the example below](#the-check-in-code) says no. That check is *authorization*.

Janiform does the authentication. The app writes the authorization as
Cedar policy, and the app enforces the decision that `check` returns.
Only Janiform's layers make a `VerifiedPrincipal`, and `check` takes
nothing else as the caller. A `Principal` verifies nothing, so a
`Principal` doesn't compile as a caller.

<details open>
<summary>Editing Alice’s note (19-second screencast)</summary>

![Anyone can read the note. A signed-out edit gets 401. Alice saves her edit. Bob gets 403 and her edit stays.](notes.gif)

[Replay the screencast](notes.gif)

</details>

## 4. An MCP client calls `edit_note`

The app also serves its tools, `edit_note` among them, from an MCP
service. The *guard*, `require_principal()`, puts every tool behind the
same sign-in requirement, with no change to the MCP service. The guard
refuses any request that carries no `VerifiedPrincipal`, with the
extractor's own response. The MCP client presents a bearer access token
instead of a cookie. The bearer layer, `rs.layer()`, verifies the token
and attaches a `VerifiedPrincipal` for the token's subject, under an
issuer Janiform is configured to trust. A bearer principal has no
session ([ADR-0017](adr/0017-principal-of-an-issued-token.md)).
The `edit_note` tool calls `check` with that caller, and the same edit
policy decides.

> **A guard alone lets any signed-in caller in.** The guard can turn
> away an anonymous request. The guard can't tell whose note Bob is
> editing. `edit_note` must still call `check` and refuse to edit
> Alice's note for Bob.

### If your app hands out an id

A tool may give the caller an id to send back later: a shopping cart, a
running job, the next page of a list. **Knowing the id doesn't prove that the
caller may use it.** Bob could send the id of Alice's cart, and Janiform would
say only that Bob is signed in.

So when you make the id, store who it was for. Store the issuer and the
subject, because two issuers can each have a subject called `alice`. When the
id comes back, compare both:

```rust
use janiform::{IssuerId, SubjectId, VerifiedPrincipal};

struct Cart {
    issuer: IssuerId,
    subject: SubjectId,
    // what is in it
}

fn may_use(who: &VerifiedPrincipal, cart: &Cart) -> bool {
    who.issuer == cart.issuer && who.subject == cart.subject
}
```

Give Bob the same answer for Alice's cart as for one that doesn't exist, so
that he can't find out which ids are real. Make ids random and long enough
that nobody can guess one.

The MCP specification asks for this too, under
[state handle hijacking](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices).
Its 2026-07-28 version has no sessions of its own. If your app still serves
clients on an older version, treat their `Mcp-Session-Id` the same way.

## What to mount

| Entry point | What to mount | What the caller presents |
|---|---|---|
| [Browser sign-in](sign-in-diagrams.md) | `jf.routes().await?` under your auth path and `jf.layer()` around the router | A live session after OpenID Connect sign-in with PKCE (S256) |
| [MCP resource server](adr/0010-bearer-resource-server-mode.md) | `rs.layer()` around the protected subtree and `rs.metadata()` at the root outside the guard | A signed JWT access token for this resource in the `Authorization: Bearer` header |
| [Both on one path](adr/0010-bearer-resource-server-mode.md#amendment-a-layer-that-takes-a-token-or-a-session) | `rs.layer_or_session()?` around the protected subtree, `rs.metadata()` at the root outside the guard, and `jf.routes().await?` under your auth path | An access token as above, or, only with no `Authorization` header, a live session |

For example, given a configured `Janiform` handle `jf` and your own
Tower service `mcp_service`, mount the bearer endpoint like this:

```rust
use axum::Router;
use janiform::{require_principal, ProtectedResource};

let resource = ProtectedResource::new("https://mcp.example.com/mcp");
let rs = jf.resource_server(&resource).await?;
let protected = Router::new()
    .nest_service("/mcp", mcp_service)
    .route_layer(require_principal())
    .layer(rs.layer());
let app: Router = protected.merge(rs.metadata());
```

Assemble every protected route **before** calling `route_layer`. It
doesn't cover later additions or a fallback. Keep the identity layer
outside the guard, as above, so it runs first
([ADR-0009](adr/0009-require-principal-for-a-subtree.md)).

The bearer layer checks the signature, issuer, audience and time limits,
rejects ID tokens as credentials and strips the authorization header
before the handler runs. It doesn't use cookies or query parameters.
On refusal, the guard's [challenge](adr/0011-resource-metadata-and-bearer-challenge.md)
points clients to the metadata. If you set a required scope with
`with_scope`, a valid token without it gets a 403. Tokens from Keycloak
need [extra settings](runbooks/keycloak.md) before they are accepted.

### A token or a session on one path

`rs.layer()` takes tokens only. Use `rs.layer_or_session()?` when people in
a browser and MCP clients call the same path. A request with an
`Authorization` header is judged on that header alone, so a refused token
never falls back to the cookie. A session is let in without the scope that
`with_scope` requires, because that scope limits apps, not a person's own
login.

A browser sends the session cookie by itself, also for a page on a sibling
domain, which `SameSite=Lax` lets through. The layer doesn't read the cookie
when the request has an `Origin` other than your app's own, the origin of
`redirect_url`. Don't serve your pages with `Referrer-Policy: no-referrer`:
a browser then posts their forms with `Origin: null`, and a signed-in person
gets a 401. `same-origin` works. Two things are left to your app:

- **Never change anything on a `GET` or `HEAD`.** A link on any site sends
  the cookie, usually with no `Origin`.
- **Refuse a write that came by cookie and has no `Origin`.** The caller's
  `session` is `Some` only when they came by cookie. Put this inside the
  layer:

```rust
use axum::{extract::Request, middleware::Next, response::{IntoResponse, Response}};
use http::{header::ORIGIN, StatusCode};
use janiform::VerifiedPrincipal;

async fn writes_name_their_origin(req: Request, next: Next) -> Response {
    let by_cookie = req
        .extensions()
        .get::<VerifiedPrincipal>()
        .is_some_and(|who| who.session.is_some());
    if by_cookie && !req.method().is_safe() && !req.headers().contains_key(ORIGIN) {
        return StatusCode::FORBIDDEN.into_response();
    }
    next.run(req).await
}
```

Defining the guard does nothing until you install it. The layer you add last
runs first, so add them in this order:

```rust
use axum::{middleware::from_fn, Router};
use janiform::require_principal;

let guarded = Router::new()
    .nest_service("/mcp", mcp_service)
    .route_layer(from_fn(writes_name_their_origin)) // third: refuses the write
    .route_layer(require_principal()); // second: refuses a request with no caller
let app = Router::new()
    .merge(rs.metadata())
    .merge(guarded)
    .layer(rs.layer_or_session()?); // first: finds out who is calling
```

Add `jf.routes().await?` as well, so people can log in. It goes where
`redirect_url` points: `.nest("/auth", routes)` for `/auth/callback`, or
`.merge(routes)` for `/callback`.

### If janiform issues the tokens

If janiform issues the tokens itself
([`with_authorization_server`](authorization-server.md#host-facing-surface)),
start its revocation refresher too, before you serve. Until the refresher
has read the grant store once, this handle answers 503 to every token it
issued whose signature and claims verify, unless it already holds that
token's revocation, which is a 401:

```rust
use std::time::Duration;

tokio::spawn(jf.revocation_refresher()?.run());
tokio::time::timeout(Duration::from_secs(30), jf.revocations_ready()).await??;
```

## The check in code

This is the [example host](../tests/check_host.rs), which runs as an
integration test. It signs in against a local test provider and counts
edits. It requires an audit record for each decision.

    cargo test --locked --test check_host

| Request | Response from the example | Edit performed? |
|---|---|---|
| Owner edits their note | 200 OK | Yes |
| Same user tries to edit someone else’s note | 403 Forbidden | No |
| No session | 401 Unauthorized | No |
| Policy store fails | 503 Service Unavailable | No |
| Owner has permission, but the audit sink fails to acknowledge it | 503 Service Unavailable | No |

Here's the entire policy:

```cedar
permit(principal, action == Action::"edit", resource is Notes::Note)
when { resource.owner == principal };
```

The [schema](../tests/common/policy.rs) gives each note an owner and a
numeric level. The host supplies both from its own records, never from
the request. In the handler, `who` is the verified caller. Here is the
check from the example, with a counter standing in for the actual edit:

```rust
let facts = Facts::new()
    .attr("owner", Facts::entity_of(&host.owner(&note)))
    .attr("level", 1);
let checked = host
    .jf
    .check(
        &who,
        &Action::new("edit"),
        &Resource::new("Notes::Note", note),
        &facts,
    )
    .await;
// The host reads only the decision; it never looks at `audit`.
match checked {
    Ok(c) if c.decision == Decision::Allow => {
        host.edits.fetch_add(1, Ordering::SeqCst);
        StatusCode::OK
    }
    Ok(_) => StatusCode::FORBIDDEN,
    Err(_) => StatusCode::SERVICE_UNAVAILABLE,
}
```

**What if the audit sink goes down?** In `AuditMode::Required`,
`check` returns an error if the sink fails to acknowledge an allow.
The same error branch that handles a broken policy store catches it.
In either audit mode, permission to edit is distinct from a successful
edit. Your app enforces the decision and records what actually happened.
