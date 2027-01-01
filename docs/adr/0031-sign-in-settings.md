# ADR-0031: An app's sign-in settings are checked together

## Status
Proposed (#375). Built: `src/sign_in.rs`, tests in
`tests/sign_in_settings.rs`.

## Context
Janiform takes finished values: a `Config`, a `ProtectedResource`, and a
router that the app merges or nests. Where those values come from is up to
the app, so each app wrote its own code to read its settings and check that
they fit together.

Most of those checks are the same in every app, and an app that misses one
gets no error:

- The operator fills in the issuer and forgets the on/off switch. The app
  runs open.
- The path in the redirect URL is not the path the routes are at. Every
  sign-in ends in a 404.
- The redirect URL is plain `http` on a public host. Every cookie janiform
  sets is `Secure` (ADR-0005), so the browser does not send the login cookie
  back, and every sign-in ends in a 400.

## Decision
- **Janiform holds the settings type and the checks.** An app fills in
  `SignInSettings` and calls `check` with a `SignInMode`, which it takes from
  its own switch. It gets the values janiform needs, or an error.
- **A setting the mode does not use is an error, never ignored.** With
  sign-in off, that is every setting, and the error lists all that are set.
  In `Login` it is the audience.
- **Janiform reads no environment variable, file or flag.** The error names
  a setting by an enum, so the app can print the name it gave it.
- **An empty string counts as not set,** for the secret too. A secret that
  failed to load therefore makes a public client. The field's documentation
  tells the app to check for that.
- **The redirect URL says where the routes go:** `RoutesAt::Root` for
  `/callback`, or `RoutesAt::Nested` with the path before it. axum does not
  nest at `/`, so the two are separate variants. A URL that a parser and the
  sign-in service could read differently is refused.
- **The redirect URL is `https`, or `http` with a loopback host.** The host
  rule is the one a resource URI has (`is_loopback` in `src/resource.rs`).
- **A session lasts 8 hours when the app does not say.** `Config` still has
  no default.
- **The audience must differ from the client id,** since an ID token names
  the client id as its audience.
- **One error at a time, in a fixed order:** a setting the mode does not use,
  then a missing one in field order, then the redirect URL, the session
  lifetime, and last the audience that equals the client id.

**Test tier.** These checks run once, at startup, on values from the
operator. They authenticate nobody, and every tier-1 check still runs behind
them, so ADR-0003 allows example tests. The refusal while sign-in is off
matters most, since it keeps an app from running open. Its input is small
enough to test each setting alone and all of them together, in place of a
property test.

## Alternatives considered
- **Leave it to each app.** An app that forgets a check is not told. The
  first app to need these wrote about the same checks that the next one
  would.
- **Read environment variables, with a prefix the app picks.** No app needs
  it yet: the first one reads its settings through its own command-line
  parser. It can be added later without changing `check`.
- **Refuse a callback at the root.** Simpler for janiform, but a working
  setup would be refused only because axum has another call for it.
- **Require a session lifetime.** Each app would then pick a number, with
  nothing to go by.
- **Check the audience against the client id in `resource_server()`.** No app
  could skip it there, but one that has them equal today would stop starting
  after an upgrade. ID tokens are already refused by their type, so the gap
  is too small for that.
- **Check the issuer and the audience as URLs here.** `routes()` and
  `resource_server()` already do, and a second copy could drift.

## Consequences
- An app that builds `Config` by hand still works, and gets none of these
  checks.
- `check` sees only the settings in its struct. An app with a sign-in setting
  of its own has to refuse it while sign-in is off.
- `RoutesAt` is the path the browser asks for. Behind a proxy that removes a
  prefix, the app sees a shorter path and has to place the routes itself.
- An app on plain `http` on any other host, such as a test server on a home
  network, is refused at startup. Signing in there failed before this too.
- A later setting is a new field. With `..Default::default()` an app keeps
  compiling and is not told about it; without it, the compiler names it.
