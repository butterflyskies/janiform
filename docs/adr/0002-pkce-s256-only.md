# ADR-0002: PKCE uses S256 only; `plain` is refused

## Status
Accepted

## Context
Janiform signs users in with the OpenID Connect authorization code flow, and
it protects that flow with PKCE (Proof Key for Code Exchange,
[RFC 7636](https://www.rfc-editor.org/rfc/rfc7636)). At login, janiform
generates a fresh secret, the *code verifier*, and sends the identity
provider a *code challenge* derived from it. When janiform redeems the
authorization code, it presents the verifier, and the provider checks that it
matches the challenge. Someone who intercepts the authorization code (in a
redirect, a log, a referrer header, or through a malicious app registered for
the same redirect) cannot redeem it without the verifier.

RFC 7636 defines two ways to derive the challenge:

- `S256`: the challenge is `BASE64URL(SHA256(verifier))`. Seeing the
  challenge does not reveal the verifier.
- `plain`: the challenge *is* the verifier. Anyone who sees the
  authorization request learns the secret that PKCE relies on.

`plain` exists for clients that cannot compute SHA-256. Janiform is a Rust
server-side library, so that constraint never applies. The OAuth 2.0 Security
Best Current Practice ([RFC 9700](https://www.rfc-editor.org/rfc/rfc9700),
section 2.1.1) says clients should use S256.

## Decision
This decision governs the OIDC login flow, which does not exist yet when
this record is written. When the flow is built:

- Janiform will always send `code_challenge_method=S256`. There will be no
  setting that selects `plain`.
- The verifier will be 32 bytes from a cryptographically secure generator
  seeded by the operating system, base64url encoded (43 characters, within
  RFC 7636's 43–128 range). It will be new for every login attempt and kept
  only in server-side login state, never in a cookie or a URL.
- If the provider's discovery document lists
  `code_challenge_methods_supported` and leaves out `S256`, janiform will
  refuse to start. It will not fall back to `plain` or skip PKCE.
- If the discovery document does not list `code_challenge_methods_supported`
  at all, janiform will still use S256. The field is optional
  ([RFC 8414, section 2](https://www.rfc-editor.org/rfc/rfc8414#section-2)),
  and many providers that support S256 leave it out. This is not a guarantee
  of PKCE: RFC 7636 section 7.2 allows a server that does not implement PKCE
  to ignore `code_verifier`, so against such a provider the login would
  succeed without PKCE protection. When the metadata is absent, the host must
  establish separately that the provider enforces S256 (from its
  documentation, or by checking that a token request with a wrong verifier is
  refused) before relying on PKCE.

## Alternatives considered
- **Accept `plain` when the provider supports nothing else.** This would turn
  PKCE into a protection that only appears to work: the secret travels in the
  same front-channel request it is supposed to protect. Failing loudly at
  startup is better than quietly downgrading.
- **Make the method configurable with S256 as the default.** A setting that
  only weakens security will eventually be set, often to "fix" a provider
  quirk. Leaving the option out keeps the API small and the guarantee
  unconditional.
- **Leave PKCE out because the client is confidential.** A client secret
  authenticates the client but does not bind a code to the login attempt that
  requested it. PKCE also guards against code injection, and current best
  practice recommends it for confidential clients too.

## Consequences
- Identity providers that do not support S256 cannot be used with janiform.
  Mainstream providers support it.
- A test can check this property directly: every authorization URL janiform
  builds carries `code_challenge_method=S256`, and its challenge is the
  SHA-256 of the verifier that the same login presents at the token endpoint.
