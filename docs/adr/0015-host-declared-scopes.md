# ADR-0015: The host declares its scopes once; janiform ships none

## Status
Proposed (#25, with #26 folded in). When built, it amends ADR-0011
(janiform#29, merged as `70a7c38`), "One scope, so no hierarchy".
Increment 1 built the declaration: `Scope`, `DefaultScopes`,
`Scopes::new` with its validation, and `Scopes::satisfies`
(`src/scopes.rs`). Issuance refuses an undeclared name, the
authorization server metadata value lists every name, and with an
authorization server `resource_server` requires a declared scope,
checks it with `satisfies` and lists the advertised names. The token
endpoint, the consent page and the defaults' use at a request are not
built.

## Context
Scopes are named in five places in an authorization server and the
resource server beside it: the consent page (what the user is asked), the
token endpoint (what may be granted), the authorization server metadata
(`scopes_supported`, RFC 8414 section 2), the protected resource metadata
(`scopes_supported`, RFC 9728) and the bearer challenge (`scope`, and 403
`insufficient_scope`, RFC 6750 section 3.1). If each reads its own list,
they drift: a scope the consent page describes that the token endpoint
refuses, or a challenge naming a scope no client can obtain.

ADR-0011 (janiform#29, merged as `70a7c38`) builds the resource-server half: a
`ProtectedResource` may require one scope (`with_scope`), checked by exact
string comparison after every check of ADR-0010, listed alone in the
protected resource metadata and named in the challenge. It refuses
`offline_access` as that scope. It says that with one scope "janiform
knows no relation between scopes, so the comparison is exact", and leaves
hierarchy and several scopes out.

Only the host knows what its operations are. The MCP specification
(revision 2026-07-28) requires servers to "account for scope hierarchies,
where a broader scope implies narrower ones".

## Decision
- **One declaration.** The host builds one `Scopes` value (new API, names
  provisional) when it wires janiform in. Each entry has:
  - a name, an RFC 6749 section 3.3 `scope-token`;
  - a description for the consent page, plain text;
  - the names it implies;
  - whether it is advertised in protected resource metadata (the minimal
    set the MCP specification wants there).
- **Validated at construction**, as `Policies::parse` validates policies
  (ADR-0007): `Scopes::new` refuses an empty or malformed name, a name
  given twice, an implied name that is not declared, a cycle among
  implications, and `offline_access`, as ADR-0011 refuses it for a
  resource. There is no other constructor.
- **Hierarchy semantics.** The closure of a set is the set with everything
  reachable through `implies`. A grant `G` satisfies a requirement `R`
  exactly when `R` is a subset of the closure of `G`.
  `Scopes::satisfies(granted, required)` is the one function that decides
  it.
- **Every reader takes the same value:**
  - the consent page lists each requested scope with its description, and
    under it the scopes it implies;
  - the token endpoint refuses a requested name that is not declared with
    `invalid_scope` (**Decided (D10)**: an unknown name is a configuration
    or protocol mismatch, and the client's intent cannot be known), and
    grants no scope outside the declaration;
  - `scopes_supported` in the authorization server metadata is every
    declared name;
  - a `ProtectedResource` whose required scope is set on a janiform with a
    declaration must name a declared scope, or building it fails; its
    check becomes `satisfies(granted, [required])` in place of ADR-0011's
    exact comparison, so a token granting a broader scope passes. Its
    metadata lists the advertised scopes, and its challenge still names the
    one required scope.
- **Tokens carry what was granted, not the closure.** **Decided (D8):** the `scope` claim lists the granted names. The validator
  expands them with the declaration in force when the request arrives, so
  narrowing a hierarchy applies to tokens already issued.
- **An empty request.** **Decided (D9):** a request with no
  `scope` receives the host's declared default set. With
  `DefaultScopes::None`, the token carries an empty scope and
  authenticates its holder only where no scope is required.
  The default is a required choice, `DefaultScopes::None` or
  `DefaultScopes::Some(names)`, given to `Scopes::new`, so no host gets
  "none" by omission (maintainer, #30 design thread: "Required enum").
  `Some` with an empty list is refused, since `None` says that.
- **Janiform declares nothing.** It reserves no name beyond refusing
  `offline_access`, and does not interpret `openid`: refresh tokens follow
  the client's registered grant types (design, D11), and janiform issues
  no ID tokens.

## Alternatives considered
- **Janiform-defined scopes** (`mcp:read`, `mcp:write`). They would mean
  nothing in a particular host, and every host would map them to its own
  operations anyway.
- **A list per reader.** The drift above.
- **Keep ADR-0011's exact comparison** and require the host to name the
  broadest scope. It contradicts the MCP requirement once the host
  declares more than one scope, and the declaration already holds the
  relation.
- **Expanding the closure into the token.** Third-party resource servers
  could check membership without the declaration, but a hierarchy change
  would not reach tokens already issued, and the token grows with the
  hierarchy.
- **Silently dropping unknown scopes** (RFC 6749 lets an authorization
  server issue less than requested). A misspelt scope would yield a token
  that fails later at the resource, far from the cause.
- **Allowing cycles** as equivalences. Nothing needs them, and refusing
  them keeps the closure a simple reachability.

## Consequences
- A host writes its scopes once, next to its Cedar schema.
- The consent page, both metadata documents and the challenge cannot name
  a scope the token endpoint refuses.
- Third-party resource servers that do not know the declaration see only
  the granted names; a host that has them should not rely on hierarchy
  there.
- Scope stays a property of the resource server, as in ADR-0011: one
  required scope per `ProtectedResource`, enforced in the layer.
  Per-operation scopes, which would need the granted scopes on the
  request, are not part of this decision. `Principal` is not
  `#[non_exhaustive]` (AGENTS.md section 3.1), so they would arrive as a
  separate request extension, not a field.
- Tests: a property test of `satisfies` against a model that computes the
  closure by its own graph walk; a test that the consent page, the token
  endpoint and both metadata documents agree for random declarations; and
  ADR-0011's challenge model extended with a hierarchy.
