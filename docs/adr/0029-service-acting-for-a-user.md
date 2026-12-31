<!-- design-meta: status=proposed; last-updated=2026-12-29; phase=architecture -->
# ADR-0029: A service acts for a user by token exchange

## Status

Proposed for [#280](https://forgejo.svc.echoes/lacuna/janiform/issues/280),
part of [#96](https://forgejo.svc.echoes/lacuna/janiform/issues/96). Nothing
here is built. It is for after 0.1.0. Two points need the maintainer's
decision: see "Questions for the maintainer".

## Context

A service talks to people in Slack. When a person sends it an instruction,
it should use that person's access, not its own. It proves itself with its
SPIFFE identity. An API must see both: whose access this is, and who acts.

[ADR-0025](0025-spiffe-workload-identity.md) put token exchange off until
someone needed delegation. Three things are missing:

- An SVID authenticates client credentials only. Code redemption, refresh
  and `/revoke` refuse it, so the service would need a second key.
- `/token` has no exchange grant, and issued tokens have no `act` claim.
- The validator ignores `act`, so a host and its policies can't see it.

The maintainer's condition is that we follow the specs:
[RFC 8693](https://www.rfc-editor.org/rfc/rfc8693.html) (exchange),
[RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html) (resource),
[RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html) (token format),
[RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html) (best practice) and
[the SPIFFE draft, version 03](https://www.ietf.org/archive/id/draft-ietf-oauth-spiffe-client-auth-03.txt).
Below, a rule quotes its clause. **Ours** marks a choice the specs leave open.

## Decision

### The flow

1. **Link, once.** The person signs in at `/authorize` and approves what the
   service may do for them. The service redeems the code with its SVID.
2. **Refresh.** The service renews the linked token, again with its SVID.
3. **Exchange, for each request.** The service sends the linked token and
   its SVID to `/token`. It gets a short token for one API that names the
   person as `sub` and the service as `act.sub`.

### SPIFFE login for the link

Accept the `jwt-spiffe` assertion for code redemption, refresh and
`/revoke`, with ADR-0025's verification unchanged. The draft's method
serves "requests to the token endpoint" (§3), and its §3.2.1 example is a
code redemption. For revocation, "the same values should be included in
revocation_endpoint_auth_methods_supported" (§4). PKCE, rotation and reuse
detection stay as they are. Without `/revoke` the service could not unlink
one person.

### The linked token is for the exchange only

**Ours:** its `aud` is the issuer identifier with a fragment:
`https://app.example/oauth#token-exchange`. No API can have that name. A
resource "MUST NOT include a fragment component" (RFC 8707 §2), and
janiform refuses one with a fragment wherever a handle takes its resources:
for its own issuer, and as a resource server on its own. So an API refuses
the linked token for its audience, whether or not it mounts `compose`, and
the service can't skip the exchange. RFC 9068 §5 asks for this separation:
servers "MUST use a distinct identifier as an "aud" claim value to uniquely
identify access tokens issued by the same issuer for distinct resources".

The bare issuer URL would not do. `compose` refuses a resource at that
path, but a second handle with the same issuer and stores can list it as an
API and never call `compose`.

The audience is never an ordinary resource. For a client registered for
exchange:

- `/authorize`, code redemption and refresh take no `resource`, and refuse
  one with `invalid_target`. The server MAY then use "a predefined default
  resource value" (RFC 8707 §2), and "MUST use a default resource indicator
  in the "aud" claim" (RFC 9068 §3): this audience.
- The grant records it as its audience. Issuance and refresh accept it for
  such a client alone, and never look for it in the configured resources.
- This is an exception to ADR-0013, which has no default audience and says
  janiform's own bearer validator accepts every token janiform issues. Only
  `/token` accepts this one, as a `subject_token`.

A validator that isn't janiform's must compare `aud` whole, and never list
this value or strip its fragment.

A client registered for exchange gets user grants for this audience only.
Otherwise it could link straight to an API and hold a token without `act`.
Its own client credentials are unaffected. The scopes in the linked token
are the most an exchange may ask for (RFC 9068 §2.2.3 requires scopes to
"have meaning for the resources indicated").

### The APIs are fixed when the person approves

The host registers the APIs a service may act at (names provisional):

```rust
Client::jwt_svid("slack-agent", "spiffe://example.org/slack-agent", trust)
    .redirect_uris(["https://agent.example/linked"])
    .refresh_token()
    .scopes(["expenses:read", "expenses:draft"])
    .exchange_for(["https://app.example/expenses"])
```

The consent page lists them all, and the grant records them. An exchange
needs the API to be in the grant **and** still in the registration. Adding
an API later needs a new link. RFC 9700 §4.14.2: refresh tokens "MUST be
bound to the scope and resource servers as consented by the resource owner".
**Ours:** a link always shows the page. A remembered consent holds scopes
but no APIs, so it can't answer for them.

### The exchange request

One person has linked, and asks for their open expenses. Line breaks are for
display:

```http
POST /oauth/token HTTP/1.1
Host: app.example
Content-Type: application/x-www-form-urlencoded

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange
&client_id=slack-agent
&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-spiffe
&client_assertion=<JWT-SVID of spiffe://example.org/slack-agent>
&subject_token=<linked access token>
&subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token
&actor_token=<JWT-SVID of spiffe://example.org/slack-agent>
&actor_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Ajwt
&resource=https%3A%2F%2Fapp.example%2Fexpenses
&scope=expenses%3Aread
```

The same SVID may fill both fields. Checks run in this order, and the first
failure answers. As today, errors carry no description.

| Check | Failure |
|---|---|
| Client authentication, then one issuance charge | `invalid_client`; 503 over the limit |
| The client is registered for exchange | `unauthorized_client` |
| `requested_token_type` is absent or `access_token` | `invalid_request` |
| `actor_token` and its type `jwt` are present, and it verifies as an SVID of **this client's** registered SPIFFE ID | `invalid_request` |
| `subject_token` and its type `access_token` are present; it is janiform's, live, unrevoked, for the exchange audience, for this client, and has no `act` | `invalid_request`; 503 if the revocation list can't answer |
| The grant is live in the store | `invalid_request` |
| Exactly one `resource`, in the grant and the registration; no `audience` | `invalid_target` |
| `scope` is present, and within the linked token and the registration | `invalid_scope` |

- **The error code is fixed.** For a subject or actor token "invalid for any
  reason, or … unacceptable based on policy", the error "MUST be the
  "invalid_request" error code" (RFC 8693 §2.2.2). So an expired or revoked
  link is not `invalid_grant` here. The audit tag says which it was.
- **`actor_token` is required. Ours.** RFC 8693 §2.1 makes it optional, and
  §1.1 leaves a token naming both parties to "the discretion of the
  authorization server". Appendix A.1.1 says "delegation is impossible with
  only a "subject_token" and no "actor_token"". We refuse such a request,
  and never answer it with a token that names only the person. A type
  without a token is refused too: it "MUST NOT be included otherwise" (§2.1).
- **The client and the actor are one workload. Ours.**
- **One API, and scopes named outright. Ours.** RFC 8693 lets a request name
  several targets and omit `scope`. RFC 8707 §3 says a single `resource`
  "is encouraged".

### The response and the issued token

```http
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-store
Pragma: no-cache

{
  "access_token": "<exchanged access token>",
  "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
  "token_type": "Bearer",
  "expires_in": 240,
  "scope": "expenses:read"
}
```

There is no refresh token: the service exchanges again. The claims, with
`act` as the one addition to [ADR-0013](0013-access-token-format-and-audience.md):

```json
{
  "iss": "https://app.example/oauth",
  "sub": "user-1042",
  "aud": "https://app.example/expenses",
  "client_id": "slack-agent",
  "act": { "sub": "spiffe://example.org/slack-agent" },
  "scope": "expenses:read",
  "iat": 1800000060,
  "exp": 1800000300,
  "jti": "q0Zr3mXK1vYt8bNwLh5s2A",
  "jf_idp": "https://idp.example",
  "jf_grant": "<the link's grant id>",
  "jf_gen": 0
}
```

**Lifetime. Ours:** `exp` is the earliest of the normal access token
lifetime, the linked token's `exp` and the actor SVID's `exp`. The second
cap also makes revocation sound. The store keeps a revoked grant's entry
until the last token it knows of is dead. A longer exchanged token would
outlive that entry and be accepted again. The linked token itself is not
capped by the SVID, since using it takes a live one.

### What `act` holds

- **For a SPIFFE client: `sub` is the verified SPIFFE ID, with no `iss`.**
  RFC 8693 §4.1 says `iss` and `sub` together "might be necessary to
  uniquely identify an actor". A SPIFFE ID already contains its trust domain.
  `client_id` stays the registered app. An audit then shows which app the
  person approved and which workload used it, even if the registration
  changes later.
- **For a client that signs in with a key: `iss` is janiform's issuer and
  `sub` is the client id**, which means something only under that issuer.
  The shape is reserved. Such a client can't register for exchange yet: what
  it would send as `actor_token` is undecided.

### What the host and its policies see

`VerifiedPrincipal::actor()` gives the current actor: its `sub`, its `iss`
when the token has one, and the issuer of the token that says so. It is
`None` only when the token has no `act`. As with the client's name
([ADR-0017](0017-principal-of-an-issued-token.md)'s amendment), the host
passes it to the check as a required context fact, empty when there is none.
Janiform adds nothing to the Cedar request.

RFC 8693 §4.1: a consumer "MUST only consider the token's top-level claims
and the party identified as the current actor by the "act" claim". So
earlier actors are not exposed at all.

**What the actor proves depends on who issued the token.**

- *Janiform's own token:* `act.sub` is a SPIFFE ID that janiform verified.
- *An external issuer's:* it is that issuer's word. A name that looks like a
  SPIFFE ID proves no SPIFFE login. The same `sub` under two actor issuers
  may be two parties, so a policy compares both.
- *An external token with no `act`* may be a person's or a service's own.
  Neither `sub` nor `client_id` tells which
  ([ADR-0010](0010-bearer-resource-server-mode.md)), and janiform doesn't
  guess.

**Ours: an `act` that can't be read refuses the token**, from any issuer:

- `act` is `null` or not an object;
- its `sub` is missing, or not a non-empty string;
- its `iss` is present, and not a non-empty string. A missing `iss` is fine:
  the actor then has none.

Ignoring such an `act` would make an agent look like the person. RFC 8693
does not require `sub` there, so this is stricter than the spec. It is a
**breaking change for a host with an external issuer**, even one that never
turns exchange on: see "Upgrading".

| Fact for a policy | Supplied by |
|---|---|
| A browser session | janiform: `client()` is `None` |
| The app, its token issuer, scopes now | janiform, from the token: `client()` and `scopes()` today |
| The current actor, its issuer, and who says so | janiform, from the token: `actor()`, new |
| The actor's SPIFFE ID and trust domain, as verified | janiform, for its own exchanged tokens only |
| Person or service, for a token with no `act` | janiform's own tokens: ADR-0017. External: unknown, unless that issuer's contract says |
| Certificate binding (`cnf`) | janiform enforces it but doesn't report it; SPIFFE clients can't have it yet |
| Scopes approved; the link's id and age | in the store in part (it keeps no creation time); not reported |
| `auth_time`, `acr`, `amr` | nobody today; not added here |
| Which Slack user wrote; live or queued; channel and readers; confirmation; tenant, owner, amount | the host, from its own records |

Checking every reader's own policy in one batch is separate work, out of
scope here. A reader list works today: see
[sharing with an audience](../sharing-with-an-audience.md).

### Unlinking

To unlink, revoke the link's refresh token at `/revoke`, or all the
person's grants with `revoke_subject`. Every exchanged token carries the
link's `jf_grant`, so it is refused with the grant. This is **ours**: an
exchange "does not create a tight linkage between the input and output
tokens", but it "may still be appropriate or desirable to propagate
token-revocation events" (RFC 8693 §2.1). Revoking only the linked *access*
token stops its further use, not tokens already exchanged from it.

| Verifier | Refuses the revoked link's tokens |
|---|---|
| `/token`, on any instance | at the next exchange or refresh: it reads the store |
| The handle that revoked | from its next request |
| Another handle, its polls succeeding | from the end of its first successful poll that reads the revocation: within one interval (10 s by default) plus that poll, when each poll ends within the interval |
| Another handle, its polls failing, for a revocation its list doesn't hold | once its list is 30 s old (default) it answers 503 with `FailClosed`; with `FallBackToExp`, **the default**, it accepts the token until `exp` |
| A handle with no successful poll yet, for a revocation its list doesn't hold | it answers 503 to every valid token, with either choice |
| Anything that reads only signature and expiry | never: `exp` is the bound |

A revocation the list already holds is refused whatever the list's age. A poll
that began just before the revocation can miss it, and a slow one delays the
poll that finds it by as much as it is slower than the interval.

A janiform without this authorization server configured is in the last row.

### Questions for the maintainer

1. **May the target be an API the link did not name?** Recommended: no, as
   above. This needs a decision because it changes the grant store, its
   schema and the export format, and adding an API means linking again.
2. **Does the case need third-party APIs?** Recommended: leave them out.
   They accept their own issuer's tokens, not janiform's. Holding those
   tokens for people is a different design. The specs can't answer whether
   the case has one.

Two more are settled here unless the maintainer objects: `act` as above, and
**only janiform's own access tokens as `subject_token`**. An upstream ID
token has no grant, so there is no approval to check and nothing to revoke.

## Alternatives considered

- **Client credentials with the user's id in a header.** The API would trust
  the service's word for whose access it is.
- **The linked token used directly at the API.** `client_id` would name the
  app. But one stolen token carries the whole link, and it doesn't say which
  workload acted.
- **Client authentication in place of `actor_token`.** It proves the same
  SVID, and the RFC's main text allows it. The request would then not say
  that it wants delegation.
- **The bare issuer, or a separate URL, as the exchange audience.** A
  handle could be given either one as an API's resource by mistake.
- **Treating an unreadable `act` as no actor.** No host breaks on upgrade,
  but a delegated token then passes as the person's own.
- **`may_act` in the linked token** (RFC 8693 §4.4). The `client_id` check
  already says who may exchange it.
- **Chained exchange**, with nested `act`. Not until a case needs it. An API
  that calls another API acts as itself for now.

## Consequences

**What an attacker gets.** An SVID is replayable: whoever obtains one "can
use it for client authentication until it expires" (draft §8.1). Alone it
gets no person's access. With a linked token it can exchange until either
expires. A stolen exchanged token works at one API, with its few scopes,
until `exp`. Form bodies now hold three credentials: redact them all.

**What the host must do.** The guide says:

- Match the Slack sender to a link by Slack's signed request, never by
  message text. Janiform can't check this.
- Store the service's own record of the link with each queued job, and make
  a new record at each link. The service can't read the grant id: a client
  "MUST NOT inspect the content of the access token" (RFC 9068 §6). Revoke
  the old link before linking again, or both stay live.
- Refresh each link from one place. Two workers that refresh with the same
  token look like theft, and the link is revoked.
- Size the client share: each exchange and refresh is a charge, and the
  default is 10 a second for the whole service.

**Upgrading.** ADR-0010, 0013, 0016, 0017 and 0025 are amended as each step
lands.

- *Before upgrading a host with an external issuer:* decode a sample of its
  tokens. Safe: no `act`; or an `act` whose `sub` is a non-empty string, with
  no `iss` or one that is a non-empty string. Any other `act` will be
  refused. The guide has one fixture of each kind.
- *Before turning exchange on, at every API:* upgrade the validator, then
  add the actor to the host's facts, its Cedar schema and its policies. A
  new validator is not enough: a host that doesn't pass `actor()` on still
  decides as if the person acted alone. The guide's check is one request
  with an exchanged token that the person may make and the agent may not. It
  must be refused before the service goes live.

**Build order**, one PR each:

1. SVID login for code redemption, refresh and `/revoke`, with metadata.
2. Read `act` in both validator modes; add `actor()`. Breaking, with the
   upgrade check in the changelog.
3. The grant store: record the APIs, read a grant by id, schema, export and
   contract tests on every backend.
4. `exchange_for`, the exchange audience and the consent page's API list.
5. The exchange grant, its audit fields and its metadata.
6. The host guide, with the policy case below as a test.

**Acceptance cases.** Each starts from an exchange that works and changes
one fact:

- *Actor:* no `actor_token`; a type alone; a second valid SVID,
  `build-worker`, from the same trust domain; an expired one. All refused.
- *Subject:* expired; revoked; another client's; an ID token; one that
  already has `act`. All `invalid_request`.
- *Width:* an API not in the grant; one added to the registration after the
  link; two APIs; a scope the person did not approve; one since removed from
  the registration. All refused.
- *Audience*, each with no required scope:

  | Validator's resource | Linked token | Exchanged `/expenses` token |
  |---|---|---|
  | `/expenses` | refused | accepted |
  | The bare issuer, on a second handle that shares the issuer, keys and grant store and never calls `compose` | refused | refused |
  | The exchange audience | the handle can't be built | the handle can't be built |

  Linking and refresh work with the exchange audience in no resource list,
  and refuse a `resource`.
- *Time:* the exchanged token ends with the normal access token lifetime,
  the linked token or the SVID, whichever is first: three cases, each cap the
  earliest in one. A cached SVID works twice, and is charged twice.
- *Revocation:* revoke between the exchange and the call. The API refuses,
  and so does a second handle that accepted the token before, once a poll that
  read the revocation has succeeded. With that handle cut off after one good
  poll that came before the revocation, each stale choice does what the table
  says. Cut off after a poll that read it, the handle still refuses.
- *People and apps:* one person installs the app and another writes: the
  writer's access or none. No link: asked to sign in. Two issuers with a
  client of the same name are two apps. People of two identity providers who
  use one app share that app.
- *Queue:* unlink and link again before the worker runs: the old job gets
  nothing.
- *External `act`:* nested, only the outermost is visible. The same `sub`
  under two actor issuers gives two actors, and with no `iss` a third. A
  `sub` that isn't a SPIFFE ID is kept as it is. Refused: `null`, a string,
  `{}`, a `sub` that is empty or a number, and a good `sub` beside an `iss`
  that is `null`, empty or a number. No `act` is accepted, with no actor.
- *Policy:* the person approves an expense in the browser. Through the agent
  they can read and draft but not approve, even with `expenses:approve`.
