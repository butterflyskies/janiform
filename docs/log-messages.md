# Warnings and errors in the log

This page is for the person who runs an app built on Janiform. Find a line
from your log here to learn what it means, whether anyone must act, and
where to look next. You don't need to know Rust.

## How to find your line

1. Check that the line comes from Janiform. Most logs show a source, called
   the *target*, and Janiform's start with `janiform`. This page covers no
   others.
2. Copy the text of the message without the values around it, and search
   this page for it. For example, in
   `WARN janiform::oidc: session store save failed operation="save"`, search
   for `session store save failed`.
3. If the target is `janiform::audit`, the line has no message text. Look
   for its `point` in [Audit lines](#audit-lines).

Your app decides how its log lines look, so yours may be laid out
differently.

`WARN` and `ERROR` do not tell you how urgent a line is. The column "Does
anyone need to act?" does. "If it repeats" means that one line alone needs
nothing: Janiform tries again by itself, or the person can.

The status codes on this page are Janiform's own. If your app requires
audit records and one can't be written, the app may answer with a status
that its developer chose instead.

### Words used here

- **Provider:** the service where people sign in, such as Keycloak.
- **Client:** another program that uses your app with an access token.
- **Copy:** one running instance of your app.
- **Grant:** the record that a person approved a client. Its tokens come
  from it.
- **Store:** where Janiform keeps things. There are five: sessions, unfinished
  sign-ins and approvals (the pending store), grants, signing keys, and
  policies. They may all be in one database.

### When a store fails

Many lines below say that a store failed. Janiform leaves the store's own
error out of the log, because its text may hold secrets. The `operation`
field says what Janiform was trying to do. Look for the cause in the
database's own log, or check that the app can reach the database and that
its disk is not full.

Most of these problems end when the store works again. There is one
exception: a SQLite store that lost its connection keeps failing until you
restart the app. See "Errors at run time" in
[the SQLite store](runbooks/one-instance.md#the-sqlite-store).

For PostgreSQL, [The store is
unavailable](runbooks/multi-instance.md#the-store-is-unavailable) lists what
stops working, and when.

## Signing in and out

| Message | What it means | Does anyone need to act? | Where to look |
|---|---|---|---|
| WARN `token exchange failed` | A person signed in at the provider, but your app could not get or read the provider's answer. They see a 502 and are not signed in. `error` says why: a network problem, `the provider's token answer is empty or not JSON`, or `the provider's token answer does not parse`, with the place in the answer. | If it repeats. Check that the app can reach the provider. The person can sign in again. | No page covers this in general. If your app requires hybrid TLS, [Outbound TLS](runbooks/outbound-tls.md#require-hybrid-for-http) says what the provider must support. |
| WARN `pending store failed holding a pending login` | The pending store did not confirm that it saved a new sign-in (`operation="put"`). The person sees a 503. If the store saved it all the same, it takes up one place until it expires, after 10 minutes. If they were approving a client, that stops too. | If it repeats. The person can start again. | [When a store fails](#when-a-store-fails) |
| WARN `a fresh pending login id is already held` | Janiform made a new random id for a sign-in, and the pending store said that the id is already in use. The person sees a 503. With a working store this should never happen. | Yes. Report it to whoever wrote the store. For Janiform's own SQLite and PostgreSQL stores, that is Janiform's maintainers. | No page covers this. |
| WARN `callback: pending store failed` | A person came back from the provider, but Janiform could not read the sign-in they had started (`operation="take"`). They see a 503 and are not signed in. | If it repeats. The person has to start again, unless reloading the page works: the store may or may not have used up the sign-in before it failed. | [When a store fails](#when-a-store-fails) |
| WARN `callback: the pending store answered an authorization` | A person came back from the provider, and the pending store returned an approval where a sign-in should be. Janiform did not use it. The person sees a 503 and has to start again. With a working store this should never happen. | Yes. Report it to whoever wrote the store. For Janiform's own SQLite and PostgreSQL stores, that is Janiform's maintainers. | No page covers this. |
| WARN `session store load failed; no principal attached` | Janiform could not look up who is signed in (`operation="load"`). The request went on as if nobody was signed in, so a page that needs a sign-in answers 401. The person's session is not lost. | If it repeats. The next request tries again. | [When a store fails](#when-a-store-fails) |
| WARN `session store save failed` | A person signed in at the provider, but the session could not be saved (`operation="save"`). They see a 500 and are not signed in. | If it repeats. The person has to sign in again. | [When a store fails](#when-a-store-fails) |
| WARN `session store revoke failed` | A person tried to sign out, but the session could not be ended (`operation="revoke"`). They see a 500 and may still be signed in. | Yes. The person has to sign out again once the store works. | [When a store fails](#when-a-store-fails). To sign them out yourself, [Revoke a person](runbooks/multi-instance.md#revoke-a-person) |
| WARN `pending store bind failed` | A person signed in as a step in approving a client, but Janiform could not connect the sign-in to the approval (`operation="bind"`). They see a 503 and are not signed in. | If it repeats. The person has to start again from the client. | [When a store fails](#when-a-store-fails) |
| WARN `a login /authorize started reached a handle with no authorization server` | A sign-in began on a copy that issues access tokens, and came back to one that is not set up to. The person sees a 503 and has to start again. | Yes. Ask the developer to give every copy that shares the pending store the same setup. | [Before the first deploy](runbooks/multi-instance.md#before-the-first-deploy), item 1 |
| WARN `pending login removal failed after audit rejection` | The audit record of a new sign-in could not be written, and your app is set to refuse in that case. The person was refused. Then Janiform could not delete the unfinished sign-in. It takes up one place until it expires, after 10 minutes. | Not for this line. Act on the `audit write failed` line logged just before it. | [Audit records](#audit-records), and [When a store fails](#when-a-store-fails) |

## Approving a client

These lines come from `/authorize`, where a client sends a person to ask for
access, and from the consent page, where the person allows or denies it.

| Message | What it means | Does anyone need to act? | Where to look |
|---|---|---|---|
| WARN `provider discovery failed` | A person had to sign in first, but Janiform could not read the provider's published settings. They see a 503. `error` says why: the provider can't be reached, its answer can't be used, or the app's settings for it are wrong. | If it repeats. The next request tries again, but that does not help if a setting is wrong. | No page covers this in general. If your app requires hybrid TLS, [Outbound TLS](runbooks/outbound-tls.md#require-hybrid-for-http) says what the provider must support. |
| WARN `the provider's claims_supported does not list auth_time: with a maximum authentication age every sign-in needs a signed auth_time, so compatibility is unconfirmed, and sign-ins without one are refused as stale (D52)` | Your app accepts an approval only if the person signed in recently, within `max_auth_age_secs` seconds. To check that, it needs the time of the sign-in from the provider (`auth_time`), and the provider does not say that it sends it. Nothing has failed yet. If the provider does not send it, every approval is refused with a 400. This is logged once, when Janiform first reads the provider's settings. | Yes, once. Approve a client as a test. If it is refused, set up the provider to send `auth_time`, or ask the developer to remove the age limit. | No page covers this. |
| WARN `session store load failed; the person counts as signed out` | At `/authorize` or on the consent page, Janiform could not look up who is signed in (`operation="load"`). The person counts as not signed in: `/authorize` sends them to sign in again, and the consent page answers 400. Their session is not lost. | If it repeats. The person can open the page again. If they had clicked Allow or Deny, that approval is used up, and they have to start again from the client. | [When a store fails](#when-a-store-fails) |
| WARN `authorize: state over MAX_STATE_BYTES` | A client sent a `state` value longer than Janiform accepts. The person sees an error page (400). `client_id` names the client, `state_len` is the length it sent, and `max` is the limit, in bytes. | Yes, if you know the client: its developer has to send a shorter `state`. It fails every time until then. | No page covers this. |
| WARN `too many pending authorizations: /authorize answers 503` | Too many approvals have been started and not finished. New ones get a 503. The limit is 10,000 unless your app sets another, and all copies that share the store count together. Each unfinished approval expires after 10 minutes. | Yes, unless it stops by itself. Look for a flood of requests to `/authorize`. If they are real people, ask the developer to raise the limit. | [Settings](runbooks/multi-instance.md#settings), the row "Pending logins, and pending authorizations" |
| WARN `pending store failed holding a pending authorization: /authorize answers 503` | Janiform could not save a new approval (`operation="put"`). The person sees a 503. | If it repeats. The person has to start again from the client. | [When a store fails](#when-a-store-fails) |
| WARN `a fresh pending authorization id is already held: /authorize answers 503` | Janiform made a new random id, and the pending store said that the id is already in use. The person sees a 503. With a working store this should never happen. | Yes. Report it to whoever wrote the store. For Janiform's own SQLite and PostgreSQL stores, that is Janiform's maintainers. | No page covers this. |
| WARN `pending store failed removing a pending authorization; it dies at LOGIN_TTL` | A sign-in needed for an approval could not be started, and then the unfinished approval could not be deleted (`operation="remove"`). It takes up one place until it expires, after 10 minutes. The person already has an error for the first problem. | Not for this line. Look for what stopped the sign-in, in the lines just before it. | [When a store fails](#when-a-store-fails) |
| WARN `consent page: pending store failed` | The consent page could not be shown, and the person sees a 503. `operation="bind"` means that Janiform was reading the approval. `operation="mark_stale"` means that it was noting that the person's sign-in is too old. | If it repeats. After `bind`, the person can reload the page while the approval is less than 10 minutes old. After `mark_stale`, they have to start again from the client. | [When a store fails](#when-a-store-fails) |
| WARN `consent page: the pending store answered another composition's row` | The pending store returned an approval that belongs to another token issuer. Janiform did not use it. The person sees a 503. A `consent page: pending store failed` line follows. With a working store this should never happen. | Yes. Report it to whoever wrote the store. For Janiform's own SQLite and PostgreSQL stores, that is Janiform's maintainers. | No page covers this. |
| WARN `consent page: pending store failed clearing the stale mark` | The person's sign-in was too old, and they were refused. The audit record of the refusal could not be written, and Janiform could not arrange to write it later (`operation="unmark_stale"`). That refusal stays out of your audit records. | Yes, if your audit records must be complete. Also act on the `audit write failed` line just before it. | [Audit records](#audit-records), and [When a store fails](#when-a-store-fails) |
| WARN `consent answer: pending store failed` | A person clicked Allow or Deny, but Janiform could not read the approval (`operation="take"`). They see a 503 and nothing was approved. | If it repeats. The person can send the answer again. If that fails too, they start again from the client. | [When a store fails](#when-a-store-fails) |
| WARN `consent answer: the pending store answered another composition's row` | A person answered, and the pending store returned an approval that belongs to another token issuer. Janiform did not use it. The person sees a 503 and has to start again. With a working store this should never happen. | Yes. Report it to whoever wrote the store. For Janiform's own SQLite and PostgreSQL stores, that is Janiform's maintainers. | No page covers this. |
| WARN `consent answer: the pending store answered a login` | A person answered, and the pending store returned a sign-in where an approval should be. Janiform did not use it. The person sees a 503 and has to start again. With a working store this should never happen. | Yes. Report it to whoever wrote the store. For Janiform's own SQLite and PostgreSQL stores, that is Janiform's maintainers. | No page covers this. |
| WARN `grant store failed storing a code` | A person clicked Allow, but the one-time code for the client could not be saved (`operation="put_code"`). They go back to the client with the error `server_error`, and the client gets no access. | If it repeats. The person has to start again from the client. | [When a store fails](#when-a-store-fails) |
| WARN `grant store failed reading a consent` | Janiform could not check whether the person approved this client before (`operation="consent"`). The approval still works. If this happened before the consent page, the person may be asked when they need not be. If it happened after they clicked Allow, the choice was not remembered, and they will be asked again next time. | If it repeats. | [When a store fails](#when-a-store-fails) |
| WARN `grant store failed remembering a consent` | A person clicked Allow and the client got access, but the choice was not remembered (`operation="add_consent_scopes"`). They will be asked again next time. | If it repeats. | [When a store fails](#when-a-store-fails) |
| WARN `grant store failed revoking the grants of a client whose document changed` | A client describes itself in a document at its own web address (`client_id`). That document now names a different client, so Janiform tried to end all access given to the old one, and could not (`operation="revoke_client"`). The person sees a 500. The client's old access may still work. | Yes. Fix the store. Janiform tries again the next time someone starts an approval for that client and the document is still wrong. | [When a store fails](#when-a-store-fails) |
| WARN `client metadata document fetch: no HTTP client` | Janiform could not set up its web client for reading clients' documents. `reason` says why. Every person sent by a client that describes itself this way gets a 503. Clients registered in the app's code still work. | Yes. This does not end by itself: the web client is made once, when the app starts. Give the `reason` to the developer. | No page covers this. |

## Issuing and revoking tokens

These lines come from `/token` and `/revoke`, which clients call without a
person present. They appear only if your app issues its own access tokens.

| Message | What it means | Does anyone need to act? | Where to look |
|---|---|---|---|
| WARN `grant store failed` | A request to `/token` or `/revoke` got a 500 because the grant store failed. The field is `operation="use_assertion"`, `operation="charge_issuance"`, `operation="take_code"`, `operation="activate_grant"`, `operation="refresh"`, `operation="rotate_refresh"`, `operation="issue_service"`, `operation="revoke_grant"` or `operation="revoke_token"`. See [what each one leaves](#operations-of-grant-store-failed) below. | **If this was a request to `/revoke`, yes, now:** access that should have ended may still work. In the log, it was `/revoke` if an audit line with `point="revoke"` and `reason="grant_store"` follows. `operation="revoke_token"` is always `/revoke`. With `operation="revoke_grant"`, act whichever it was. If you can't tell, ask whoever sent the request. For `/token`, only if it repeats. | [When a store fails](#when-a-store-fails). To end the access yourself, [Revoke one OAuth grant](runbooks/multi-instance.md#revoke-one-oauth-grant) |
| WARN `access token could not be issued` | A request to `/token` was allowed, but the token could not be made. The client gets a 500. If a person's approval was being used, it is ended, and they have to approve the client again. `reason="key_store"` means that the signing key store failed. Otherwise `error` says why. See [the errors](#errors-of-access-token-could-not-be-issued) below. | It depends on the error. | [The errors](#errors-of-access-token-could-not-be-issued) below |
| WARN `grant store failed revoking a grant that issued nothing; it stops counting at its expiry (D47)` | A request to `/token` was refused or failed, and Janiform could not then delete the unused grant (`operation="revoke_grant"`). No token came from that request. The grant counts toward the limit on grants until it expires. | If it repeats. Also look for an earlier line about the same request. | [When a store fails](#when-a-store-fails) |
| WARN `issuance clock disputed: this instance's clock is more than 60 s behind the grant store's, so token requests answer 503 (D35)` | This copy's clock and the grant store's clock differ by more than 60 seconds. `behind_secs` is the difference. This copy answers token requests with a 503. Requests to `/revoke` can get the same 503, and then nothing is revoked. The wrong clock may be another copy's, not this one's. At most one line a minute is logged for each copy. | Yes. Correct the clock that is wrong. You don't need to restart. It can take a minute or more to recover. | [`/token` or `/revoke` answers 503](runbooks/multi-instance.md#token-or-revoke-answers-503) |
| WARN `SPIFFE snapshot is empty or has domains with no JWT-SVID candidate keys` | Your app gave Janiform a new set of keys for services that sign in with SPIFFE, and the set has gaps. Of `supplied_domains` domains, `domains_without_keys` have no usable key. The set replaced the old one, so services in a domain without keys can't get a token. `supplied_domains=0` means that no service can. | Yes, unless the app removed the keys on purpose. Check the source of the keys, such as SPIRE. A complete set from the app fixes it. | [ADR-0025](adr/0025-spiffe-workload-identity.md) says what the app has to supply. No page covers finding the fault. |

### Operations of `grant store failed`

| Value | What Janiform was doing | What the failure leaves |
|---|---|---|
| `use_assertion` | Checking that a client's proof of identity was not used before | At `/token`, no token was issued. At `/revoke`, nothing was revoked |
| `charge_issuance` | Counting the request against the limit on tokens | At `/revoke`, nothing was revoked. At `/token`, no token was issued. If a public client was exchanging a one-time code, the code is used up, and the person has to approve the client again |
| `take_code` | Using a one-time code | No token was issued. The person may have to approve the client again |
| `activate_grant` | Starting a new grant | No token was issued. The person has to approve the client again |
| `refresh` | Looking up a refresh token | At `/token`, no token was issued. At `/revoke`, nothing was revoked |
| `rotate_refresh` | Replacing a refresh token | No token was issued. The old refresh token may be used up. If it is, using it again ends the grant, and the person has to approve the client again |
| `issue_service` | Preparing a token for a service that acts for itself | No token was issued |
| `revoke_grant` | Ending a grant, because the client asked or because a code or refresh token was used twice | The grant may still work |
| `revoke_token` | Ending one access token at the client's request | The token may still work until it expires, 5 minutes after it was issued unless your app sets another time |

### Errors of `access token could not be issued`

| Value | What it means | What to do |
|---|---|---|
| `key_store` | In `reason`: the signing key store failed. A `signing key store failed` line comes just before | See [When a store fails](#when-a-store-fails) |
| `the key ring could not be updated within` | The log goes on with `8 attempts`. Each try to read or change the signing keys was lost to another copy, or took more than 30 seconds | If it repeats, look for a slow key store |
| `no signing key could be made` | The operating system could not supply random numbers for a new key, or the generation of an RSA key failed. More text follows | Check the machine |
| `the host clock reads before 1970` | The machine's clock is wrong | Correct the clock |
| `the token expired before it could be answered` | The key store took longer than the token lives, the clock moved forward, or the SPIFFE credential the client used ran out | If it repeats, check the clock and the speed of the key store |
| `the resource is not configured` | A check that passed earlier failed here. The same is true of `a scope is not declared`, `the upstream issuer is not configured` and `an identifier is empty` | Report it to Janiform's maintainers |

## Signing keys

An access token is signed with a key. The first four lines are about the
keys of an app that issues its own tokens. The last two are about the
provider's keys.

| Message | What it means | Does anyone need to act? | Where to look |
|---|---|---|---|
| WARN `signing key store failed` | Janiform needed a key to sign a new token, and could not read the keys (`operation="load"`) or save a new one (`operation="replace"`). The client gets a 500. An `access token could not be issued` line follows. | If it repeats. | [When a store fails](#when-a-store-fails) |
| WARN `signing key store load failed` | Janiform could not read its keys again to check incoming tokens (`operation="load"`), or reading them took more than 15 seconds. It goes on with the keys it has until they are 5 minutes old, unless your app sets another limit. Then every access token is refused with a 401. A copy that has just started has no keys, so it refuses every token at once. | If it repeats. A later request tries again, at most about once a minute by default. | [The store is unavailable](runbooks/multi-instance.md#the-store-is-unavailable), and [When a store fails](#when-a-store-fails) |
| WARN `key set could not be refreshed` | Janiform could not read its keys again to publish them at `/jwks` (`operation="load"`), or reading them took more than 15 seconds. It publishes the keys it has until they are 5 minutes old by default. Then `/jwks` answers 500, and other servers can't fetch the keys to check your tokens. | If it repeats. A later request tries again, at most about once a minute by default. | [When a store fails](#when-a-store-fails) |
| WARN `signing key load panicked` | The signing key store's code crashed while Janiform read the keys (`operation="load"`). The app keeps running. The effect is that of `signing key store load failed` or `key set could not be refreshed`, and neither of those lines is logged. | Yes. This is a bug in the store. Report it to whoever wrote it. A later request tries again. | No page covers this. |
| WARN `signing key set could not be fetched` | Janiform tried to fetch the provider's keys and failed (`outcome="failed"`). It goes on with the keys it has. If the provider has started to use a new key, sign-ins with it get a 400 and access tokens signed with it get a 401. If your app checks access tokens from the provider, it refuses all of them with a 401 once the keys are 15 minutes old, unless your app sets another limit. `error` says why: a network problem, `the provider answered with HTTP status` and a number, `the provider's key set is not sent as JSON`, or `the provider's key set does not parse`. | If it repeats. Check that the app can reach the provider. A later request tries again, at most about once a minute by default. | [Settings](runbooks/multi-instance.md#settings), the rows on the external key set, for the time limits. No page covers finding the fault. |
| WARN `signing key set fetch did not finish` | A fetch of the provider's keys stopped before it ended. `panicked=true` means that the code crashed. `panicked=false` means that it was stopped, for example because the app was shutting down. The effect is that of `signing key set could not be fetched` above. | Yes for `panicked=true`: report it to Janiform's maintainers. No for `panicked=false` during a shutdown. | No page covers this. |

## Revoked tokens

Each copy of an app that issues its own tokens keeps a list of revoked
tokens, and reads it again from the grant store every 10 seconds by default.

| Message | What it means | Does anyone need to act? | Where to look |
|---|---|---|---|
| WARN `the revocation list's poll failed; the next tick tries again` | The list could not be read (`operation="revocations_since"`). After 30 seconds without success, by default, this copy may accept a token that was revoked on another copy, until the token expires. If your app is set to refuse instead, it answers 503 to tokens it would otherwise accept. A copy that has never read the list does that whatever the setting. | If it repeats. The next try is automatic. | [The store is unavailable](runbooks/multi-instance.md#the-store-is-unavailable), and [When a store fails](#when-a-store-fails) |
| ERROR `the revocation list holds more entries than the issuance limits allow while every clock agrees (D12a)` | The list has more entries (`entries`) than Janiform expects to be possible (`bound`). No request is refused because of it, and revoked tokens are still refused. `bound` is for copies whose clocks agree. The line does not say why the list is over it: the clocks differ, or a limit in Janiform failed, which is a bug. | Yes. Check the clock of every copy first. Clocks less than 60 seconds apart can cause it too, and then up to 129,000 entries are normal at the defaults. If the clocks agree, report it to Janiform's maintainers. | [What to watch](runbooks/multi-instance.md#what-to-watch), and "Revocation list" in [Numbers at the defaults](runbooks/multi-instance.md#numbers-at-the-defaults) |

## Permissions

| Message | What it means | Does anyone need to act? | Where to look |
|---|---|---|---|
| WARN `policy store failed; no decision` | Your app asked whether someone may do something, and Janiform could not read the policies (`operation="current"`). It gave the app an error, not a yes. What the person sees depends on the app. This also happens if no policies were ever put in the store. | Yes for a new store: put the policies in it. Otherwise, if it repeats. | [When a store fails](#when-a-store-fails). For a new store, "Policies" in [the SQLite store](runbooks/one-instance.md#the-sqlite-store), or item 5 of [Before the first deploy](runbooks/multi-instance.md#before-the-first-deploy) for PostgreSQL. |
| WARN `policy evaluation raised an error; the decision is deny` | A policy could not be worked out for a request, so the answer was no, even if another policy would allow it. `policies` lists the policies at fault by their place in the policy text, starting at 0: `policies=["policy0"]` is the first. | Yes. Whoever writes the policies has to correct them. It fails for every similar request until then. | No page covers finding the fault. |

## Audit records

This line appears only if your app requires audit records.

| Message | What it means | Does anyone need to act? | Where to look |
|---|---|---|---|
| WARN `audit write failed` | Your app's own audit store did not confirm a record (`operation="write"`), so the record may be missing. `point` says which kind. See [the points](#points-of-audit-write-failed) below for what happened to the request. | Yes. Fix the audit store. It is part of your app, not of Janiform, so ask its developer where it keeps records. | [Settings: audit](settings.md#audit). For an administrator's act, OP-10 in [Operator stories](operator-stories.md). |

### Points of `audit write failed`

| `point` | What happened to the request |
|---|---|
| `Login`, `Callback`, `Logout`, `Authorize`, `Token` | The app's own setting decides: the request went on, or it was refused with a status that the developer chose. A sign-out has already happened in either case |
| `Revoke` | The access was already ended, unless another line says that ending it failed. If a client asked for it, the app's own setting decides what the client is told |
| `Check` | With `withheld=true`, the policies said yes, and Janiform withheld it: the app got an error. With `withheld=false`, the answer was no, and it still is. With no `withheld`, the check had failed for another reason |
| `RotateSigningKey`, `EndSessions`, `Import` | The act is finished. Don't repeat it because of this line. If the act itself failed, an `ERROR` audit line says so |
| `Export` | The app got no export. Take the export again once the audit store works |

## Audit lines

Lines with the target `janiform::audit` record what people and clients did.
They have fields but no message text, for example:

`WARN janiform::audit: point="logout" outcome="rejected" reason="no_session"`

- **WARN** nearly always means that a request was refused, not that
  something is broken. A person who clicks Deny causes one, for example. You
  need to act only if there are many, or if people report a problem.
- **ERROR** means that Janiform, or something it needs, failed. Often a
  line with a message, listed above, comes just before it and says more.

This section explains the reasons that mean something failed. It does not
list every reason for a refusal.

| Audit line | What it means | Does anyone need to act? | Where to look |
|---|---|---|---|
| WARN, ERROR `point="login"` | Starting a sign-in. WARN: the audit record could not be written, and the app refused the sign-in. ERROR: the person sees a 503. `reason="too_many_pending"`: too many sign-ins are unfinished. No other line is logged for this one. `reason="pending_store"`: the pending store failed, and a line with a message says more. | ERROR: if it repeats. For `too_many_pending`, look for a flood of requests, or ask the developer to raise the limit. WARN: see `audit write failed`. | [Settings](runbooks/multi-instance.md#settings), the row "Pending logins, and pending authorizations", and [When a store fails](#when-a-store-fails) |
| WARN, ERROR `point="callback"` | Coming back from the provider. WARN: the sign-in was refused. ERROR: `reason="pending_store"`: the pending store failed, or this copy is not set up like the one where the sign-in began. A line with a message says which. `reason="session_store"`: see `session store save failed`. `reason="token_exchange"`: see `token exchange failed`. `reason="no_token_endpoint"`: the provider's settings name no address for the exchange. | ERROR: if it repeats. WARN: only if people can't sign in. | [When a store fails](#when-a-store-fails), and [Debug lines](#debug-lines-that-explain-a-refusal) for a refusal |
| WARN, ERROR `point="logout"` | Signing out. WARN: the request came from another site, or nobody was signed in. ERROR: `reason="session_store"`: see `session store revoke failed`. | ERROR: yes. WARN: no. | [When a store fails](#when-a-store-fails) |
| WARN, ERROR `point="authorize"` | Approving a client. WARN: the approval was refused, or the person clicked Deny. ERROR: `reason="too_many_pending"`, `reason="pending_store"` or `reason="grant_store"`. A line with a message says more. | ERROR: see that line. WARN: only if people can't approve a client. | [Approving a client](#approving-a-client) |
| WARN, ERROR `point="token"` | A request to `/token`. WARN: it was refused. ERROR: `reason="grant_store"`: see `grant store failed`. Any other reason: see `access token could not be issued`. | ERROR: see that line. WARN: only if a client can't get a token. | [Issuing and revoking tokens](#issuing-and-revoking-tokens). For a 503, [`/token` or `/revoke` answers 503](runbooks/multi-instance.md#token-or-revoke-answers-503). |
| WARN, ERROR `point="revoke"` | Ending access: a client's request to `/revoke`, an administrator's act (`act="revoke_subject"`), or a client whose document changed. WARN: a client's request was refused. ERROR: `reason="grant_store"`: the grant store failed, and the access may still work. For an administrator's act there is no other line. | ERROR: yes. An administrator's act has to be done again. WARN: only if a client can't revoke. | [Revoke a person](runbooks/multi-instance.md#revoke-a-person), and [When a store fails](#when-a-store-fails) |
| WARN, ERROR `point="check"` | A permission check. WARN: a policy could not be worked out (`reason="policy_error"`), and the answer was no. ERROR: there was no answer, and the app got an error. `reason="policy_store"`: see `policy store failed; no decision`. `reason="not_configured"`: the app was given no policy store. `reason="invalid_request"`: what the app asked does not fit its own policy schema. | Yes. For `policy_error`, correct the policy. For `not_configured` and `invalid_request`, tell the app's developer. | [Permissions](#permissions) |
| ERROR `point="rotate_signing_key"` | An administrator tried to replace the signing key, and the call failed. `reason="key_store"`: the key store failed, or other copies changed the keys at the same time. The key may have changed all the same. `reason="random"`: the operating system could not supply random numbers. | Yes. Find out whether the key changed before you try again. | [A signing key is compromised](runbooks/multi-instance.md#a-signing-key-is-compromised) |
| ERROR `point="end_sessions"` | An administrator tried to sign a person out everywhere, and the session store failed (`reason="session_store"`). `ended` is how many sessions were ended before that. | Yes. Do it again once the store works. | [Revoke a person](runbooks/multi-instance.md#revoke-a-person) |
| WARN, ERROR `point="export"` | An export of the stores failed, and there is none. WARN: `reason="out_of_range"`: the grant store holds a number too large to export. `reason="workspaces_left_out"`: the stores' database also holds workspaces, which an export doesn't carry; the app has to ask for an export without them, and they need a backup of the database. ERROR: `reason="grant_store"`, `reason="key_store"`, `reason="session_store"` or `reason="policy_store"` names the store that failed. `reason="unwritten_ring"`: the key store holds keys in a state that no Janiform store writes. | Yes. Take the export again once the cause is fixed. | [Taking a backup with an export](runbooks/multi-instance.md#taking-a-backup-with-an-export) |
| WARN, ERROR `point="import"` | An import into the stores failed. WARN: nothing was written. `reason="no_store"`: the app has no store for part of the export. `reason="not_empty"`: a store already holds something. `reason="refused"`: the policies failed one of the app's own tests. `reason="out_of_range"`: a number is too large. ERROR: `reason="partial"`: some stores were written (`written`), and one failed (`failed`). `reason="grant_store"`, `reason="key_store"`, `reason="session_store"` or `reason="policy_store"` names a store that failed earlier: only the policies may have changed. | Yes. After `partial`, don't use the target: start again with an empty one. | [Restoring the store from a backup](runbooks/multi-instance.md#restoring-the-store-from-a-backup) |

## Debug lines that explain a refusal

When Janiform refuses someone, its answer gives little away on purpose. The
reason goes to the log at the level `DEBUG`, which most apps don't show.

**To see these lines,** ask the app's developer how to change its log
level. Janiform has no setting for this: the app decides what is shown. If
the app reads the `RUST_LOG` environment variable, as many Rust apps do, set
`RUST_LOG=info,janiform=debug` and restart it. This shows Janiform's debug
lines only. Other parts of the app may log secrets at that level. Change it
back afterwards, because Janiform logs a line for every refused request.

These are the most useful ones:

| Debug line | What was refused | What the fields say |
|---|---|---|
| DEBUG `bearer token refused` | A request with an access token. It got a 401, a 403 for `scope`, or a 503 for `revocations_stale` | `reason`: see the table below |
| DEBUG `multiple Authorization headers; ignoring all` | A request with more than one `Authorization` header. It counts as having no token | None |
| DEBUG `session cookie names no stored session` | A request with a session cookie. The session was ended, or never existed here | None |
| DEBUG `request from another origin; session cookie not read` | A request with no `Authorization` header, on a path under `layer_or_session()`. Its `Origin` is not the app's own, so it is answered as if nobody is signed in. If it came from the app's own form, check that the page isn't served with `Referrer-Policy: no-referrer` | None |
| DEBUG `stored session expired` | A request with a session cookie. The person has to sign in again | None |
| DEBUG `stored session is from another provider than the configured one` | A request with a session cookie. The app's provider setting changed since the person signed in, and they have to sign in again | None |
| DEBUG `multiple cookies with one name; ignoring all` | A request whose browser sent the same cookie twice. It counts as having no cookie | `cookie` is the cookie's name |
| DEBUG `token endpoint refused the code` | A sign-in. The provider did not accept the code it gave. The person got a 400 | `error` is the provider's error code, or `other` |
| DEBUG `ID token rejected` | A sign-in. The provider's proof of who signed in failed a check. The person got a 400 | `error`: `expired`, `issuer`, `audience`, `nonce`, `no_key`, `algorithm`, `signature`, `unsupported` or `other` |
| DEBUG `authorize: unknown client` | A client at `/authorize` that is not registered, or that sent no `client_id` | None |
| DEBUG `authorize: unregistered redirect URI` | A client at `/authorize` that asked for an address it did not register | None |
| DEBUG `authorize: client metadata document not resolved` | A client at `/authorize` whose own document could not be fetched or used | `reason` starts with `fetch_` for a failed fetch and `document_` for a bad document. `throttled` and `overloaded` mean too many fetches. `client_id` is the document's address |
| DEBUG `authorize: refused` | Any other request at `/authorize` | `error` is the standard OAuth error code, and `client_id` names the client |
| DEBUG `consent page: no live session` | The consent page, for a person who is not signed in | None |
| DEBUG `consent page: no live pending authorization` | The consent page, for an approval that expired or was already answered | None |
| DEBUG `consent page: authentication not fresh enough` | The consent page, for a person who signed in too long ago for this app | None |
| DEBUG `token request refused` | A request to `/token` | `reason` is the OAuth error code, or one of `code_reused`, `refresh_reused` and `grant_capacity` |
| DEBUG `client authentication failed` | A client at `/token` or `/revoke` that could not prove who it is. It got a 401 | `why` says which part of its proof was wrong |
| DEBUG `JWT-SVID refused` | A service at `/token` that uses SPIFFE. It got a 401 | `reason`: `stale_trust` means that the app has not supplied fresh keys. The others name the part of the credential that was wrong |
| DEBUG `issuance limit reached` | A request to `/token` or `/revoke`. It got a 503. See [`/token` or `/revoke` answers 503](runbooks/multi-instance.md#token-or-revoke-answers-503) | `client` names the client |

### Reasons of `bearer token refused`

For Keycloak, see also [its own page](runbooks/keycloak.md), which covers
`type` and `client_id`.

| Value | What is wrong |
|---|---|
| `malformed` | It is not a signed token Janiform can read. Some providers issue tokens of another kind |
| `type` | It is not marked as an access token (`typ` must be `at+jwt`). An ID token gets this reason |
| `algorithm` | It is signed in a way Janiform does not accept. See [the accepted algorithms](settings.md#tokens-janiform-accepts-from-others) |
| `header` | Its header has a field (`crit` or `cty`) that Janiform does not accept |
| `no_key` | No single published key fits it. The issuer's key may be new, or the token may be from somewhere else |
| `signature` | Its signature is wrong |
| `issuer` | It is from another issuer than the one the app is set up for |
| `audience` | It was made for another app or address |
| `expired` | It has expired, or has no expiry time |
| `not_yet_valid` | It is not valid yet. Check the clocks |
| `lifetime` | It would last longer than this app's own tokens may. Check the clocks: another copy's may be more than 60 seconds ahead |
| `subject` | It does not say who it is for (`sub`) |
| `issued_at` | It has no usable issue time (`iat`) |
| `token_id` | It has no id (`jti`) |
| `client_id` | It does not name the client (`client_id`) |
| `scope` | It is valid, but does not allow what this address needs |
| `binding` | It is tied to a TLS certificate that the request did not prove, or this address accepts only tokens tied to one |
| `upstream` | It names a provider that the app is not set up for |
| `revoked` | It was revoked |
| `revocations_stale` | The token may be good, but this copy's list of revoked tokens is too old. See [Revoked tokens](#revoked-tokens) |
| `stale_keys` | The token may be good, but this copy's signing keys are too old, or it has none. See [Signing keys](#signing-keys) |

## If your line is not here

This page has every `WARN` and `ERROR` line in the version of Janiform it
comes with, and a test in the repository checks that. If yours is missing,
your app may use another version: look at this page in that version's source.
