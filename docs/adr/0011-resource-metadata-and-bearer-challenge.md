# ADR-0011: Protected resource metadata and the bearer challenge

## Status
Accepted. Adds to ADR-0010, whose checks stand, and to ADR-0009, whose
single rejection now carries a challenge in bearer mode. ADR-0001 stands:
the principal layer never rejects.

Note (janiform#243): the layer now attaches a `VerifiedPrincipal`, which
holds the `Principal` and which only janiform's authentication makes, and
the extractor is `VerifiedPrincipal`; `Principal` is no longer an
extractor. Where this ADR names the `Principal` extractor or extension,
read `VerifiedPrincipal`. The decision is unchanged.

## Context
Under ADR-0010 a resource server accepts an MCP client's access token,
but tells a client without one nothing: the refusal is a bare 401. A
client that meets an MCP server for the first time knows only its URL. It
must learn from the server which authorization server issues tokens for
it, and which scope to ask for, before it can sign in.

The MCP authorization specification makes this the server's duty. The
server publishes OAuth 2.0 Protected Resource Metadata (RFC 9728): a JSON
document naming the resource and its authorization servers. Revision
2025-06-18 finds the document through the `resource_metadata` parameter
of a `WWW-Authenticate: Bearer` challenge on the 401, so the header is
required there. Revision 2026-07-28 accepts the header, or probes the
well-known locations directly: the one RFC 9728 defines
(`/.well-known/oauth-protected-resource` inserted between the host and
the resource's path) and, as a fallback, the root one
(`/.well-known/oauth-protected-resource` alone). It also asks the server to name the required scope in the
challenge, to answer a valid token that lacks a scope with 403 and
`error="insufficient_scope"`, to account for scope hierarchies, and never
to list `offline_access`, which asks for a refresh token rather than for
access to the resource.

Two parts of janiform constrain the answer. The principal layer never
rejects (ADR-0001), so the challenge cannot come from it. And the
`Principal` extractor and `require_principal()` give one answer from one
function (ADR-0009), which must stay true when the answer grows a header.

## Decision
- **A resource server is configured as a `ProtectedResource`**: its
  canonical URI, and optionally one scope (`with_scope`).
  `Janiform::resource_server(&resource)` discovers the provider and
  returns a `ResourceServer` with three parts: its bearer-mode
  `PrincipalLayer` (`layer()`), a router serving its metadata
  (`metadata()`), and its metadata URL (`metadata_url()`). It is the one
  way to build bearer mode: a layer-only constructor would answer with a
  challenge naming metadata the host does not serve.
- **The resource URI must have a metadata URL.** It must be an `https`
  URL with a host and no user information, query or fragment, with no
  whitespace around it and no tab or newline in it, which parsing would
  drop while `aud` kept it (janiform#225); otherwise building fails with
  `OidcError::InvalidUrl { field: "resource" }`. The metadata URL is the
  URI's scheme and authority, then
  `/.well-known/oauth-protected-resource`, then its path, a path of `/`
  counting as none (RFC 9728, section 3.1). It is built from the parsed
  URL, so its path is percent-encoded. The resource URI itself is still
  used verbatim, against `aud` and in the document. Two more rules hold
  the metadata URL to what the challenge and the router can carry:
  - It must be visible ASCII with no `"` or `\`. Parsing keeps a `"` in a
    host, where it would end the challenge's quoted string and add a
    parameter of the configuration's choosing. Such a URI is refused
    rather than escaped: no client could use a URL that needs escaping.
    The challenge renderer escapes `"` and `\` as quoted pairs as well, so
    a value the checks missed stays inside its parameter.
  - No path segment may begin with `:` or `*`, or hold `{` or `}`. The
    metadata path is registered as an axum route, axum reads those as
    route syntax (it panics on the first two and captures on braces), and
    it has no way to register such a segment literally. Parsing already
    percent-encodes braces; they are checked anyway.
- **A path that ends in `/` is kept.** `https://mcp.example.com/mcp/`
  and `https://mcp.example.com/mcp` are distinct URIs, and which one is
  the resource only the host knows: it is the URL its clients connect
  to. A client compares the metadata's `resource` with that URL (RFC
  9728, section 3.3), and `aud` is compared verbatim (ADR-0010), so the
  URI is published as written and its metadata is served at the
  well-known path with the same trailing slash
  (`/.well-known/oauth-protected-resource/mcp/`). RFC 9728, section 3.1,
  removes only a slash that comes straight after the host, so a bare
  origin may be written with or without its terminating slash and is
  served at the root.
- **`https`, except on loopback.** RFC 9728 defines a resource identifier
  as a URL with the `https` scheme, and a client sends its token to that
  URL, so plain `http` would put the token on the network in the clear.
  `http` is accepted only when the host is this machine: the name
  `localhost`, an IPv4 address in `127.0.0.0/8`, or `[::1]`, for local
  development, where the token never leaves the machine. Any other `http`
  URI is refused, a name that merely starts with `localhost`, such as
  `localhost.example.com`, included. `https` on a loopback host is
  accepted too.
- **The metadata document** is served with `GET`, as
  `application/json`, with 200: `resource` (the configured URI,
  verbatim), `authorization_servers` (the configured `issuer_url`,
  verbatim, alone), `bearer_methods_supported` (`["header"]`, the one
  method janiform reads) and, when a scope is required, `scopes_supported`
  (that scope alone). The host merges the router at its root, outside
  `require_principal()`, since a client fetches it before it has a token.
- **It is served at the metadata URL's path, and nowhere else.** RFC
  9728, section 3.1, forms the well-known URI by inserting the well-known
  segment between the host and the path of the resource identifier. For
  a resource with a path, such as `https://mcp.example.com/mcp`, that is
  `/.well-known/oauth-protected-resource/mcp`, and the root location is
  not its metadata: janiform does not serve it there. The root location
  `/.well-known/oauth-protected-resource` is the metadata of a resource
  identified by a bare origin, such as `https://mcp.example.com`, and only
  such a resource is served there. An MCP client that falls back to the
  root for a path resource finds nothing there, but it has the
  `resource_metadata` URL from the 401's challenge, which names the
  path-suffixed location.
- **The challenge travels on the request.** In bearer mode the layer, when
  it attaches no principal, attaches instead the challenge the refusal is
  to answer with, in a type private to janiform. As with the `Principal`,
  every principal layer first removes any challenge already there, so the
  answer is always the innermost layer's: under a cookie layer it is the
  bare 401, whatever a bearer layer further out decided.
- **One rejection, now a type.** The extractor's rejection becomes
  `PrincipalRejection`, built from the request's extensions by the same
  function `require_principal()` uses. It is a bare 401 in cookie mode,
  and in bearer mode the status and `WWW-Authenticate` value below, with
  no body in either.
- **The challenge.** `Bearer`, then the auth-params, each a quoted
  string, each at most once (RFC 6750, section 3), in this order:
  `resource_metadata` (the metadata URL), `scope` (when one is required),
  `error`:
  - no bearer token (no `Authorization` header, another scheme, two
    `Authorization` headers, or a header that is not `Bearer` followed by
    a `b64token`): 401, with no
    `error`, as RFC 6750, section 3.1, asks for a request with no
    credential;
  - a bearer token refused by any check of ADR-0010: 401 with
    `error="invalid_token"`;
  - a token that passes every check of ADR-0010 but does not grant the
    required scope: 403 with `error="insufficient_scope"`.

  For example, with scope `mcp:tools` required:
  `Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp", scope="mcp:tools", error="insufficient_scope"`.
- **The scope check.** With a scope required, a token is accepted only
  when its `scope` claim is a string whose space-separated entries
  include the scope, compared as a string (RFC 9068, section 2.2.3; RFC
  6749, section 3.3). A `scope` of another shape, such as a list, grants
  nothing; it does not make the token malformed. With no scope required,
  none is checked; the caller still carries what the token grants
  (ADR-0015's amendment). The check runs after every
  check of ADR-0010, so 403 always means the token is otherwise valid. It
  is not part of the reject-only precheck before a key refetch (ADR-0008):
  a token whose only fault is its scope may still be signed by a new key,
  and is fetched for and answered 403. Its refusal is logged with the tag
  `scope`.
- **The scope is checked when the resource server is built.** It must be
  one RFC 6749 scope token (visible ASCII, no space, `"` or `\`, not
  empty), and not `offline_access`; otherwise building fails with
  `OidcError::InvalidScope`. So it can be quoted as it is.
- **One scope, so no hierarchy.** The specification requires a broader
  scope to satisfy a narrower one. With a single required scope janiform
  knows no relation between scopes, so the comparison is exact; a host
  whose authorization server issues a broader scope requires that scope.
  Several scopes, per-operation scopes and a hierarchy are not part of
  this decision.

## Alternatives considered
- **Let the principal layer answer the 401 itself.** That is the
  rejecting layer ADR-0001 turned down; it would also challenge the
  routes outside the guarded subtree, the metadata among them.
- **Challenge only from `require_principal()`, leaving the extractor's
  bare 401.** The two would then drift, which ADR-0009 rules out: a
  handler that takes `Principal` would refuse a client without telling it
  where to sign in.
- **Keep `StatusCode` as the extractor's rejection** and add the header
  elsewhere. A `StatusCode` cannot carry a header. `PrincipalRejection`
  keeps one answer for both, at the cost of a break for a host that named
  the rejection type.
- **The same challenge for a missing and a refused token**, with no
  `error`. Simpler, and enough for discovery, but RFC 6750 asks for
  `invalid_token` when a token was refused, and a client can tell an
  expired token from a missing one only by it.
- **A required scope that refuses with 401.** 401 tells the client its
  token is no good; 403 with `insufficient_scope` tells it to ask for more
  scope, which is the step-up flow the specification describes.
- **Serve a path resource at the root location as well**, for clients
  that probe the root first. The root then claims to describe a resource
  it does not name, which RFC 9728's construction does not allow, and two
  path resources on one origin would both claim it, so their metadata
  routers could not be merged into one router. The 401's challenge
  already gives every client the right URL.
- **Normalize the resource URI**, for example by removing a trailing
  slash. `aud` is compared verbatim (ADR-0010), and RFC 9728 requires the
  document's `resource` to be identical to the URI the client used, so a
  normalized URI may name a resource no client uses. The URI is kept
  exactly as the host writes it.
- **Refuse a path that ends in `/`.** It would avoid a pair of URIs that
  differ only by a slash, but RFC 9728 permits such a path, and keeping
  the URI exactly serves it with no normalization. Refusing it would be a
  product limit with no protocol reason.

## Consequences
- An MCP client with nothing but the server's URL can find the metadata,
  from the 401's challenge or from the well-known URL it forms from the
  resource, and from it the authorization server and the scope to ask
  for. The discovery test in `tests/resource_metadata.rs` follows both
  routes with no `Authorization` header, and checks that the root is not
  a path resource's metadata.
- **Break:** the `Principal` extractor's rejection is
  `PrincipalRejection`, not `StatusCode`. A host that names
  `Result<Principal, StatusCode>` reads `PrincipalRejection::status()`
  instead. Its response is unchanged in cookie mode.
- **Break:** a resource URI with a query or user information, one that
  is not an `http` or `https` URL with a host (a URN, for example), an
  `http` one whose host is not loopback, one
  whose host holds `"` or `\`, and one with a path segment that begins
  with `:` or `*` are refused at build, since no
  metadata URL that the challenge and the router can carry can be derived
  from it.
- **Break:** the layer-only constructor ADR-0010 named is removed. A
  host builds
  `resource_server(&ProtectedResource::new(resource))` and mounts its
  `layer()`, and merges its `metadata()` so that the URL its challenges
  name is served.
- **Several resources on one origin.** Resources with different paths on
  one origin, each with its own audience, have different metadata paths,
  so their metadata routers merge into one host router, beside at most
  one bare-origin resource. Two bare-origin resources on one origin are
  one origin named twice: their routes overlap, and merging both panics in
  axum, as any overlapping route does. One origin is one bare-origin
  resource.
- **One audience is not one permission set.** A host that wants one
  audience across several paths names one resource by its bare origin,
  and every token for that audience passes the audience check on every
  path under it. Paths can still need different scopes or different
  application policy: passing the audience check alone must not open a
  privileged path, which the host guards with `check()` or a separate
  resource server.
- The metadata is not served with CORS headers. A client running in a
  browser on another origin cannot read it unless the host adds them.
- A token that lacks the required scope yields no principal on any route
  under the bearer layer, guarded or not: an unguarded route sees no
  caller, as for a refused token.
- Tests. Unit properties in `src/resource.rs` parse every accepted
  resource's challenge back to exactly the parameters meant, and build
  and fetch every accepted resource's metadata route.
  `tests/bearer_challenge.rs` pins each challenge as an exact
  string, beside an accepted token in the same test, through both the
  guard and the extractor. `tests/bearer_challenge_model.rs` compares
  random requests against a model that writes the expected status and
  header out, with and without a required scope (ADR-0003); its module
  doc lists the mutants it was seen to catch. Unit tests in
  `src/resource.rs` pin the header grammar, the metadata URL and the
  checks on the resource and the scope.
