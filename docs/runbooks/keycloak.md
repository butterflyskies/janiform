# Keycloak

For a janiform resource server
([ADR-0010](../adr/0010-bearer-resource-server-mode.md)) that takes
access tokens from Keycloak.

## Keycloak sign-in succeeds, but MCP returns 401

**Check the access token, not the ID token.** Janiform takes JWT access
tokens as [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html) defines
them. By default, Keycloak's are missing at least two things it requires. At debug
level, janiform logs `bearer token refused` with a `reason` that says
which:

| `reason` | What the token lacks | What to change in Keycloak |
|---|---|---|
| `type` | the header `typ` of `at+jwt` (section 2.1) | on the client, turn on *Use "at+jwt" as access token header type* (since Keycloak 26.2.0) |
| `client_id` | the claim `client_id` (section 2.2); Keycloak sends the client's id as `azp` | add the mapper below |

Janiform does not read `azp` in its place. Any other `reason`, such as
`audience`, is a different problem, and this page does not cover it.

### Add `client_id` to the access token

In the client's own **dedicated** scope, add a **Hardcoded claim** mapper:

| Setting | Value |
|---|---|
| Token claim name | `client_id` |
| Claim value | the client's own ID, such as `notebook-mcp` |
| Claim JSON type | `String` |
| Add to access token | on |
| Add to ID token, and any other token or response | off |

Then sign in again: a token issued before the change still lacks the claim.

- **Do this for each client.** Never put the mapper in a scope clients
  share: every one of them would then claim the same `client_id`, and a
  policy that reads it (`VerifiedPrincipal::client`) could not tell them
  apart.
- **If you change the client's ID, change the value too.** Nothing keeps
  the two in step.
- Keycloak's built-in *Client ID* mapper is in the `service_account`
  scope, so it does not cover a person's sign-in.

### Where this has been seen

- **26.4.7:** reproduced on 2026-12-23, with authorization code and PKCE.
  Tokens with `at+jwt` and no `client_id` got a 401. With the mapper added
  and nothing else changed, the same sign-in got a 200.
- **26.8.0:** [reported to Keycloak](https://github.com/keycloak/keycloak/discussions/8646),
  with the same workaround.

No release is known to fix it. If you find one that sends `client_id`
without the mapper, add it here.
