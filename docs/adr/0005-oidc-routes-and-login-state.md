# ADR-0005: OIDC routes, login state, and cookies

## Status
Accepted

## Context
Janiform signs users in with the OpenID Connect authorization code flow
([OIDC Core 1.0, section 3.1](https://openid.net/specs/openid-connect-core-1_0.html#CodeFlowAuth))
and PKCE (ADR-0002). Each login runs in two halves. Between them the browser
is away at the identity provider. When it comes back, janiform must know that
the response belongs to a login this browser started, and it must hold the
secrets that finish the login: the PKCE verifier and the nonce the ID token
has to carry. Getting this wrong opens a known set of attacks:

- **Login CSRF.** An attacker signs in as themselves and gets the victim's
  browser to load the attacker's callback URL. The victim then works inside
  the attacker's account.
- **Replay.** A captured callback URL is used a second time.
- **Code injection.** A code obtained elsewhere is spliced into a legitimate
  callback.
- **ID token substitution.** A valid ID token minted for a different login
  is presented.

## Decision
- **Routes.** `Janiform::routes()` discovers the provider and returns an
  axum `Router` with `GET /login`, `GET /callback` and `POST /logout`. The
  host chooses where to mount it, for example `nest("/auth", ...)`.
  `ProviderConfig::redirect_url` must name the callback where the browser
  actually reaches it.
- **Login state lives on the server.** `/login` generates a random `state`,
  a nonce and a PKCE verifier. It keeps them in an in-process table keyed by
  `state` and sets a `janiform_login` cookie that holds the `state`.
- **The callback checks, in order:**
  1. The `state` in the query equals the one `janiform_login` cookie
     (defeats login CSRF).
  2. The table holds that `state`. The entry is removed on first use, so a
     replay fails (single use).
  3. The login is younger than `LOGIN_TTL` (10 minutes) on the host clock.
  4. The provider reported no error.
  5. The provider accepts the code redeemed with this login's verifier
     (defeats code injection).
  6. The ID token verifies (signature, issuer, audience, expiry on the host
     clock) and carries this login's nonce (defeats token substitution).

  Only then is a session created, with a fresh 256-bit random id. Every
  refusal answers 400 with no detail and emits an audit event with a stable
  reason tag.
- **Cookies.** Both cookies are `HttpOnly; Secure; SameSite=Lax; Path=/`.
  `Lax` is the strictest setting that still sends the login cookie on the
  provider's top-level redirect back to the callback. The session cookie's
  `Max-Age` is the session lifetime.
- **Logout is POST-only.** It revokes the session in the store before it
  clears the cookie. If the store fails, logout answers 500 rather than
  pretend the user is signed out.
- **The table is bounded.** Login is unauthenticated, so at most 10,000
  logins may be pending. When the table is full, expired entries are purged.
  If it is still full, `/login` answers 503.
- After login and logout the browser is redirected to `/`.

## Alternatives considered
- **Login state in a signed or encrypted cookie.** This would need no server
  table and would work across instances. It needs a key the host manages,
  and single use cannot be enforced without server state anyway, because the
  same cookie can be replayed. It may come back together with a
  host-supplied store.
- **A host-supplied login-state store now.** This is needed when one login
  can start on one instance and finish on another. It adds a trait to the
  public API before anyone needs it. The in-process table keeps this
  increment small. Multi-instance hosts need sticky sessions for the
  ten-minute login window until the store exists.
- **GET logout.** Any page could sign a user out with an `<img>` tag. A
  `SameSite=Lax` session cookie is not sent on cross-site POSTs, so POST
  logout cannot be forged across sites.
- **A configurable post-login redirect (`return_to`).** It is useful, but it
  is also an open-redirect risk that needs its own validation rules. It is
  deferred.

## Consequences
- A host gets a complete login with three lines: `routes()`, `nest`, and
  `layer()`. Handlers see only a `Principal`, never tokens or claims.
- Every check above has a test that fails when the check is removed. The
  lifecycle tests run against a real provider: a pinned Dex binary started
  as a local process.
- Pending logins are lost on restart, so users who were mid-login try again.
- Provider-side logout (RP-initiated logout) is not covered. Janiform's
  logout ends the janiform session only.
