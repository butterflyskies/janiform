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
  `state` and sets a `__Host-janiform_login` cookie that holds the `state`.
- **The callback checks, in order:**
  1. The `state` in the query equals the one `__Host-janiform_login` cookie
     (defeats login CSRF).
  2. The table holds that `state`. The entry is removed on first use, so a
     replay fails (single use).
  3. The login is younger than `LOGIN_TTL` (10 minutes) on the host clock.
  4. The provider reported no error.
  5. The provider accepts the code redeemed with this login's verifier
     (defeats code injection).
  6. The ID token verifies (an asymmetric signature by a key the provider
     published, issuer, audience, expiry on the host clock) and carries this
     login's nonce (defeats token substitution). Only asymmetric algorithms
     are accepted, whatever discovery advertises. An HMAC token is keyed
     with the client secret, so anyone holding that secret could mint one.

  Only then is a session created, with a fresh 256-bit random id. Every
  refusal answers 400 with no detail and emits an audit event with a stable
  reason tag.
- **Cookies are host-bound.** Both cookies are named with the `__Host-`
  prefix and set `Secure; Path=/` with no `Domain`, plus `HttpOnly` and
  `SameSite=Lax`. Browsers accept a `__Host-` cookie only with exactly
  those attributes, so a page on a sibling domain cannot plant one for this
  host. Without the prefix, a sibling could set a login cookie for the
  parent domain carrying the state of the attacker's own login, then send
  the victim the matching callback: PKCE and the nonce would validate the
  attacker's transaction, and the victim would end up signed in as the
  attacker. `Lax` is the strictest setting that still sends the login
  cookie on the provider's top-level redirect back to the callback. The
  session cookie's `Max-Age` is the session lifetime.
- **Logout is POST-only, and a forged one changes nothing.**
  - A request whose `Origin` header names another origin is refused with
    403 before anything happens. A sibling domain is same-site, so its POST
    still carries the `Lax` session cookie; the origin is what gives it away.
  - A request without a session cookie gets a redirect and no `Set-Cookie`.
    A cross-site POST arrives without the `Lax` cookie, but the browser
    would still apply a clearing `Set-Cookie` to the real one.
  - Otherwise logout revokes the session in the store before it clears the
    cookie. If the store fails, logout answers 500 rather than pretend the
    user is signed out.
- **The table is bounded.** Login is unauthenticated, so at most
  `MAX_PENDING_LOGINS` (10,000) logins may be pending. When the table is
  full, expired entries are purged; if it is still full, `/login` answers
  503. Entries are never evicted early, so a flood cannot push out a real
  login that is already under way. It can block new ones, though: about 17
  requests a second keep the table full, and `/login` then answers 503 to
  everyone for as long as the flood lasts. Hosts that face the internet
  should put per-client rate limiting in front of `/login`.
- **Requests to the provider time out.** Discovery and the token exchange
  use `ProviderConfig::connect_timeout` (default 5 s) and `request_timeout`
  (default 10 s). A callback whose token exchange times out answers 502.
- **Signing keys are fetched at discovery, and again on an unknown key
  id.** Discovery fetches the provider's JWKS when `routes()` builds the
  router. A callback whose ID token names a key id the cached set lacks
  fetches it again, at most once per refetch interval, and the fetched set
  replaces the cached one (ADR-0008, which amends this entry: it first read
  that keys were fetched once and never refreshed).
- After login and logout the browser is redirected to `/`, or to the
  consent route when the login was started by an authorization (amended
  by #25 increment 3, D17 in [the authorization server
  design](../authorization-server.md): it first read that the browser is
  always redirected to `/`). The continuation is an id janiform holds,
  never a URL from the request, so this is not the `return_to` deferred
  below. As built: `/authorize` starts the login through the same code
  path as `/login` (`Oidc::start`), with the pending authorization's id
  and the consent route in the pending login, and, when the host requires
  freshness, OIDC `max_age` (D18a). The callback runs the checks above
  unchanged and creates the session as before, recording the ID token's
  signed `auth_time`; finding the id, it tells the pending authorization
  who signed in (bound to that principal, or discarded if it was started
  under another) and redirects to `{issuer}/consent`. The handle discovers
  the provider once and shares that one client, and its table of pending
  logins, between every router `routes()` returns and the authorization
  server, so the callback finds a login `/authorize` started in the same
  process (janiform#31 for several).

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
- **GET logout.** Any page could sign a user out with an `<img>` tag.
- **POST logout relying on `SameSite=Lax` alone.** This was the first
  design. It misses the two forgeries described above: a same-site sibling
  domain, and a cross-site POST whose clearing `Set-Cookie` still reaches
  the browser.
- **One login cookie per tab.** A second login started in another tab
  replaces the single login cookie, so the first tab's callback is then
  refused and that user starts again. Keying the cookie by state would
  allow parallel logins but lets one browser hold an unbounded number of
  cookies. A single cookie is the simpler trade.
- **A configurable post-login redirect (`return_to`).** It is useful, but it
  is also an open-redirect risk that needs its own validation rules. It is
  deferred.

## Consequences
- A host gets a complete login with three lines: `routes()`, `nest`, and
  `layer()`. Handlers see only a `Principal`, never tokens or claims.
- Each numbered check, the provider-error check's place in the order, the
  cookie attributes, the logout guards and the table bound has a test that
  fails when that piece is removed or moved. ID token expiry has a dedicated
  callback test before, at and after expiry on the host clock, with no
  session or usable cookie on refusal (`tests/oidc_negative.rs`). Positive flows run against a
  real provider, a pinned Dex binary started as a local process. Negative
  tokens (wrong issuer, audience or nonce, unpublished key, symmetric
  signature) and a hung token endpoint come from a small provider
  controlled by the test, because a real provider does not produce them.
  The audience and nonce checks are tested through that provider's
  callback (`bad_claims_with_a_known_kid_are_not_fetched`,
  `tests/oidc_jwks_refresh.rs`); its unknown-kid twin checks that such
  tokens earn no key fetch. The nonce check is also tested against
  Dex, by swapping the expected nonce inside the crate.
- Pending logins are lost on restart, so users who were mid-login try again.
- Provider-side logout (RP-initiated logout) is not covered. Janiform's
  logout ends the janiform session only.
- Key rotation at the provider no longer requires a restart: keys are
  refetched on an unknown key id (ADR-0008).
