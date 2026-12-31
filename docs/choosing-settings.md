# Choosing your settings

This page is for the developer adding Janiform to an app. Your app works on
your computer, and now other people will use it. These are the choices you
make in code before that, and the reasons to go one way or the other. The
defaults and exact names are in [Settings and defaults](settings.md).

If you run an app that somebody else built, start with the
[runbooks](runbooks/README.md) instead.

## Where should Janiform keep things?

If Janiform keeps its sessions in memory, everyone is signed out when your
app restarts. That's fine for tests.

- **One copy of your app:** use [SQLite](runbooks/one-instance.md). It's one
  file, with no server to run.
- **Several copies:** use [PostgreSQL](runbooks/multi-instance.md). Someone
  can start signing in on one copy and come back to another, so the copies
  have to share the sign-ins that aren't finished yet, as well as the
  sessions. Read the status at the top of that runbook first: it doesn't
  call this setup ready for production yet.
- **Something else:** write your own store against
  [the same traits](settings.md#stores).

## Who issues access tokens?

Other programs, such as an AI assistant using your app's tools, show an
access token instead of signing in with a browser. Someone has to issue it.

If you already have a service that issues tokens, use it. Janiform checks
them, and you have no signing keys to look after.

If you don't, Janiform can issue them, with its optional
[authorization server](authorization-server.md). It covers:

- people who approve an app's access (authorization codes with PKCE and a
  consent page);
- services that act for themselves, which prove who they are with a signed
  assertion (`private_key_jwt`) or a
  [SPIFFE JWT-SVID](adr/0025-spiffe-workload-identity.md);
- refresh tokens that change at every use, and revocation.

## Which signature should your tokens use?

This matters only if Janiform issues your tokens.

A large enough quantum computer could forge the signatures most tokens use
today. On a new key store Janiform signs with ML-DSA-65, which is made to
resist that (it is *post-quantum*). It costs you two things:

- **Bigger requests.** Each one carries [several more kilobytes](settings.md#access-tokens-janiform-signs),
  and more if the token has many scopes. Every proxy on the way has to
  accept a header that long.
- **Fewer servers can check it.** Every server that checks your tokens has
  to support ML-DSA.

If either is a problem, choose Ed25519 with
`AuthorizationServerConfig::with_signing_algorithm`. Do it before the first
token is issued if you can: a later change can take two key rotations to
reach the key that signs.

If a server can't check Ed25519 either, choose RS256 the same way. Neither
resists a quantum computer.

If your store already has only Ed25519 keys, nothing changes until you
choose another. Before you choose ML-DSA or RS256, upgrade every copy of your
app. An older one can't read the store once such a key is in it.
[ADR-0027](adr/0027-signature-algorithms.md) has the steps, both ways.

## Should people sign in again before they approve an app?

By default, someone who is already signed in goes straight to the page where
they approve the app, however long ago that was, as long as their session is
still open. If whoever is at an unlocked computer shouldn't be able to give
an app access, set `AuthorizationServerConfig::with_max_auth_age`. Five
minutes, say, means the person signed in no more than five minutes before
the app asked.

It depends on your sign-in service. If you set this and that service doesn't
tell Janiform when the person signed in, nobody can approve anything.
[Settings and defaults](settings.md#how-long-access-lasts) says how
to find out before your users do.

## How strict should outgoing connections be?

Someone can record encrypted traffic now and decrypt it years later, if
quantum computers get good enough. *Hybrid key exchange* protects against
that. By default Janiform asks for it, and still connects to servers that
don't have it. So the default is no proof that a connection was protected.

You can require it. Then Janiform refuses to connect without it. Before you
do, check that:

- your sign-in service supports it, over TLS 1.3;
- you don't need a plain `http://` sign-in service, even on your own
  computer.

The setting for your sign-in service or outside issuer doesn't cover
fetching client metadata documents. Set
[each one](settings.md#outgoing-connections) you need. PostgreSQL and the
connections into your app are set up separately. The
[outbound TLS](runbooks/outbound-tls.md) runbook covers setup, building
and rollout.

## How will you change a policy safely?

A policy can fit your schema and still lock out the wrong person. Janiform
can catch that if you give it examples first: "Alice can edit her own note",
"Bob can't". These are *probes*. A new policy set that gets one wrong is
refused, and the old set stays.

Probes belong to the store handle you add them to. Replace policies through
that handle, or they don't run.
[ADR-0022](adr/0022-policy-store-write-side.md) explains why.

## Where should audit events go?

Janiform reports sign-in attempts and permission decisions as `tracing`
events. If a gap in your logs is acceptable, choose
`AuditMode::DiagnosticOnly` and send the `janiform::audit` target wherever
your other logs go.

If you must not allow something without a record of it, choose
`AuditMode::Required` and give Janiform your own
[`AuditSink`](adr/0006-required-audit-delivery.md). `check` then never
returns `Allow` until your sink has the record. For sign-in and the other
routes, you decide what happens when a write fails. The cost is that
requests wait for the sink. Janiform sets no time limit, so give your sink
one, or a stuck sink will hold requests open.

## What if someone copies a token?

Normally whoever holds an access token can use it. You can tie a service's
tokens to its TLS certificate, so a copy is useless without that
certificate's private key.

It's more work than the other choices:

- Your own server has to handle the TLS connection and pass Janiform the
  proof. A proxy in front can't do it for you with a header.
- A service that renews its certificate needs a new token, even if the key
  is the same. If it has a refresh token, it can get one with the new
  certificate, without a new sign-in.
- **Upgrade every server that issues or checks these tokens before you turn
  it on for a client.** An older one ignores the binding.

Your other clients' ordinary tokens keep working. Require binding on a
resource only once everything that calls it has bound tokens.

[Settings and defaults](settings.md#certificate-bound-access-tokens) says
which clients can use this and what isn't included. The
[rollout notes](adr/0026-certificate-bound-tokens.md#first-implementation-slice)
cover the limits, revocation and going back.
