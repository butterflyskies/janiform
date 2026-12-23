# ADR-0009: A layer that requires a principal for a whole subtree

## Status
Accepted. Adds to ADR-0001, whose decision stands: the principal layer
never rejects.

Note (janiform#243): the layer now attaches a `VerifiedPrincipal`, which
holds the `Principal` and which only janiform's authentication makes, and
the extractor is `VerifiedPrincipal`; `Principal` is no longer an
extractor. Where this ADR names the `Principal` extractor or extension,
read `VerifiedPrincipal`. The decision is unchanged.

## Context
Under ADR-0001, access is enforced where it is needed: a handler that
requires a caller takes `Principal` as an extractor, which answers 401 when
none is attached. Protection is therefore opt-in, handler by handler.
ADR-0001 accepted the cost: a protected handler that forgets the extractor
is unprotected, and the type system cannot catch it.

Some of what a host mounts never asks for a `Principal` at all. An MCP
endpoint, for example, is often a tower service mounted with
`Router::nest_service`, whose requests never pass through an axum
extractor. Under ADR-0001 alone, such a service is served to anyone, and
nothing in the host's code shows that it is open. A host should not be
able to forget a route.

## Decision
- **`require_principal()` returns `RequirePrincipalLayer`**, a tower layer
  a host puts on a subtree of its router. For a request with no `Principal`
  in its extensions, it answers with the `Principal` extractor's rejection
  and does not call the inner service. Every other request passes through
  unchanged.
- **One rejection.** The layer and the extractor take their answer from the
  same function, so they cannot drift: a request the extractor would refuse
  is refused by the layer with the same response, and a request it would
  accept is passed on. In cookie mode that response is 401 with no body
  and no detail. In bearer mode it is the challenge of ADR-0011: 401 when
  the token is missing or refused, and 403 with `insufficient_scope` when
  a valid token lacks the required scope.
- **It goes inside `Janiform::layer()`.** It reads the principal that the
  principal layer attached, so it must run after it. Because the principal
  layer strips any `Principal` it did not authenticate (ADR-0001), a value
  attached further out never reaches the guard.
- **The assembly order is the contract.** With axum, a host assembles the
  protected subtree completely, adds `route_layer(require_principal())` as
  the last call on that builder, and then merges or nests the subtree into
  the router that `layer()` wraps. axum 0.8's `route_layer`, like `layer`,
  wraps only the routes present when it is called: a route added to the
  same builder afterwards is served to anyone. The rustdoc on
  `RequirePrincipalLayer` and the README say so.
- **The principal layer is unchanged.** It still never rejects, and is
  still not an audit point. The new layer is not an audit point either: it
  makes the same decision the extractor makes, which ADR-0001 does not
  audit.

## Alternatives considered
- **Make the principal layer reject.** This is the alternative ADR-0001
  rejected: it needs an allowlist of public routes, which drifts from the
  router. The guard needs no allowlist. Which routes it covers is the
  router's own structure: the subtree it wraps.
- **Leave it to the host**, with a route-scoped guard of its own, as
  ADR-0001 allows. Each host would then write the same check, and could
  answer differently from the extractor. Janiform owns the answer to "is
  there a principal", so it owns the guard as well.
- **A method on `Janiform`.** The guard needs nothing from the handle: it
  reads only the request's extensions. A free function says so, and can be
  called where the handle is not in scope.

## Consequences
- A host can protect a whole subtree, nested services included, with one
  layer. It does not protect a route added to the subtree after
  `route_layer` is called: such a route is open (test
  `hazard_a_route_added_after_route_layer_is_not_guarded` in
  `tests/require_principal.rs` pins axum's behaviour, so a change in it is
  noticed; `every_route_in_a_subtree_assembled_before_route_layer_is_guarded`
  pins the documented order). An API that makes a later addition
  impossible would be a separate design choice, not made here.
- Order matters. Placed outside `layer()`, the guard runs before any
  principal is attached, so it refuses every request, a live session
  included (test `outside_janiforms_layer_it_refuses_everyone` in
  `tests/require_principal.rs`). That fails closed only as long as nothing
  further out attaches a `Principal`: if something did, the guard would let
  the request through, the principal layer would then strip the value, and
  the inner service would be served with no principal. The rustdoc on
  `RequirePrincipalLayer` says where the guard goes.
- With `Router::layer` instead of `route_layer`, axum guards the subtree's
  fallback as well, and `Router::merge` carries that fallback into the
  whole router: every unmatched path then answers 401 instead of 404 (test
  `a_path_no_route_matches_is_still_404` pins the documented shape). That
  fails closed, but it reaches beyond the subtree.
- The guard covers the subtree's routes, not its fallback. A fallback set
  on the subtree is served without a principal, and `merge` carries it
  into the whole router. A host that needs a guarded fallback wraps the
  fallback service itself, `fallback_service(require_principal().layer(svc))`
  (test `a_subtree_fallback_is_guarded_only_when_wrapped_itself`).
- Routes outside the guarded subtree are public, as under ADR-0001. The
  guard does not make a forgotten route protected unless that route is in
  the subtree, so hosts should mount everything that needs a caller inside
  it.
- The extractor stays. A handler inside the guarded subtree still takes
  `Principal` to learn who the caller is, and that extraction then always
  succeeds.
