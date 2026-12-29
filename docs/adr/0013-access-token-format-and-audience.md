# ADR-0013: Issued access tokens are RFC 9068 JWTs for exactly one resource

## Status
Proposed (#25). Increment 1 built issuance, crate-internal (D26): the
header and claims below, exactly, for one configured resource
(`AuthorizationServer::issue_bound`, `src/issuer.rs`), and the round trip
through `resource_server`'s validator for janiform's own tokens (D22),
which also refuses an `exp` more than the access token lifetime plus 60 s
after the host clock (D28). Increment 2 issues them at the token endpoint for the client
credentials grant, one allowed resource per token (D7, D23), with
`jf_gen` 0 until increment 5 makes a subject generation. The
validator requires a valid `iat` (its shape only, not against the host
clock), a non-empty `jti` and a non-empty `client_id` (janiform#32).

## Context

The first slice of [ADR-0026](0026-certificate-bound-tokens.md) adds exactly
`"cnf":{"x5t#S256":"..."}` to tokens issued for an opted-in static
assertion client. Its value is canonical unpadded base64url of SHA-256 over
the current request's proven DER leaf. This applies to client credentials,
code redemption and confidential refresh, without changing subject, issuer,
audience or revocation claims. Other registrations keep the existing format.

Janiform already validates JWT access tokens as a resource server
(ADR-0010, `src/bearer.rs`): an asymmetric algorithm from
`ASYMMETRIC_ALGS` (or, since ADR-0027, ML-DSA), `typ` `at+jwt`, no `crit`
or `cty`, one fitting key,
then `iss`, `aud` containing the resource verbatim, `exp` and `nbf` on the
host clock, and a non-empty `sub`. As an authorization server it now
issues them. The two halves have to agree exactly, and a token for one
resource must not be usable at another (RFC 8707; the MCP specification,
revision 2026-07-28, requires servers to accept only tokens issued for
them).

## Decision
- **Format.** Every access token is a compact JWS. Its header is exactly
  `alg` (the signing key's: `ML-DSA-65`, `ML-DSA-87`, `EdDSA` or `RS256`,
  ADR-0027), `typ` `at+jwt` and `kid`. Its claims are the
  ones RFC 9068 section 2.2 requires: `iss`, `exp`, `aud`, `sub`,
  `client_id`, `iat`, `jti`; plus `scope`, for a user's token the
  upstream claim of ADR-0017, and the two revocation claims of D12:
  `jf_grant` (user tokens only, the grant's id) and `jf_gen` (the
  subject's generation). No `nbf`, no `crit`, no `cty`, no other claim.
  - `iss` is the configured authorization-server issuer, verbatim.
  - `aud` is one string: the resource the request named.
  - `client_id` is the client that made the token request.
  - `jti` is 16 bytes (128 bits) from a CSPRNG, base64url. It is
    required but not tracked: janiform keeps no record of the `jti`s it
    issues. Only a revoked one is listed, in the revocation list (D12).
  - `iat` is the host clock at issuance; `exp` is `iat` plus the access
    token lifetime, a host setting.
- **One resource per token.** **Decided (D7):** an
  authorization or token request must name exactly one `resource` (RFC
  8707, section 2), equal, as a string, to one of the resources the host
  configured. None, several, or an unknown one is refused with
  `invalid_target`, including at the client-credentials grant
  (**Decided (D23)**). There is no default audience.
- **The resource is compared verbatim**, as ADR-0010 compares it with
  `aud`. When the host configures it, it is checked as a resource server
  checks it: with `check_resource` (ADR-0011, janiform#29, merged as
  `70a7c38`), applied whole: `https`, or `http` only for a loopback
  host, a trailing slash kept as written (D29), as well as yielding a metadata URL.
- **The round trip is the contract.** Every token janiform issues is
  accepted by janiform's own bearer validator (ADR-0010) for its resource,
  and refused for any other. That validator is the same code in
  `src/bearer.rs`, with an in-process key source (ADR-0014), not a second
  validator. All seven RFC 9068 section 2.2 claims are required by the
  validator (janiform#32), for janiform's own tokens and
  an external authorization server's alike: a token missing one is
  refused, and the challenge says `invalid_token`.
- **Lifetimes are host settings with defaults.** **Decided
  (D6):** access token 5 minutes. Janiform refuses a zero lifetime, as
  `Janiform::new` refuses a zero `session_ttl`.
- **No `nbf`.** Janiform's validator allows no clock skew (ADR-0010). An
  `nbf` equal to `iat` would make a resource server whose clock runs a
  little behind refuse a fresh token; leaving it out costs nothing, since
  `iat` already marks the start.

## Alternatives considered
- **Opaque tokens with introspection (RFC 7662).** Every request would
  need a store read or a call to the authorization server. ADR-0010
  validates locally and rejected introspection for now.
- **`aud` as a list of every requested resource.** A token for several
  resources can be replayed at any of them, which is the replay audience
  binding exists to stop.
- **A default audience when `resource` is missing.** It accepts clients
  that ignore RFC 8707, which the MCP specification requires them to
  send, and it hides the mistake.
- **Normalizing resource URIs** (case, default port, trailing slash).
  ADR-0010 compares verbatim; the issuer must agree with it, or a token
  would be issued that janiform's own validator refuses.
- **`nbf` set to `iat`.** See above.
- **ID tokens as well.** Janiform would become an OpenID Provider. Nothing
  in #25 asks for it, and issuing only `at+jwt` keeps ADR-0010's typ check
  sufficient to separate the two.

## Consequences
- A token is usable at one resource. A client that talks to two of the
  host's resources holds two tokens.
- An access token is revoked through janiform's revocation list, held
  in memory at each instance (design, D12 and D24). A validator that
  cannot see the list, or whose list is past its trusted age, has the
  short default lifetime as its bound.
- Increment 1's model test issues tokens from random inputs and checks
  that each is accepted for its resource with the expected principal, and
  that each one-field change (typ, alg, kid, iss, aud, exp at the
  boundary, sub, a signature byte, an unpublished key) is refused with
  ADR-0010's tag for it.
- Third-party resource servers must support the signing key's algorithm to
  verify janiform's tokens: ML-DSA-65 for a new key ring, unless the host
  selects another (ADR-0027).
- RFC 8725: the format meets section 3.2 (ML-DSA, EdDSA or RS256), 3.8 (`iss`
  the configured issuer), 3.9 (exactly one `aud`), 3.11 (`typ: at+jwt`) and
  3.12 (no ID tokens issued; `aud` a resource, never a client id); the
  design page's table in Security invariants maps every section.
