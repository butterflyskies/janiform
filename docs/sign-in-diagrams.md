# Janiform sign-in, at three altitudes

This page follows a person signing in to an app through janiform, and tells
it three times, each time from closer in. The first telling is the whole trip
in nine steps, and the one box where every way of stopping ends. The second
shows the messages that pass between the browser, the app, janiform and the
identity provider, and names the code that answers each one. The third follows
what janiform keeps in memory along the way, and the states each of those
things passes through. A table of the limits and timeouts comes near the end.

A few words come up again and again. The person is whoever is signing in, in
a browser. The client is the app they are signing in to, an MCP client for
example. Janiform is the authorization server in the middle, answering on
routes under its issuer path. The IdP, the identity provider, is the service
janiform asks to say who the person is, such as Dex or Google. The operator is
whoever runs janiform, and sees its audit records and log lines but never the
person's screen.

Everything here was read from the code at commit `fdac920`, and file paths
are relative to the repository root. Where the code does not show something,
the page says "not found in code".

---

## Altitude 1: what happens, end to end

Read top to bottom. Each box is one step; each arrow label says which way
the step went. Box numbers match the footnotes.

```mermaid
flowchart TD
    B1["1. Person asks the client to sign in.<br/>The client sends the browser to janiform's /authorize."]
    B2{"2. Janiform checks the client and its request:<br/>known client, registered return address,<br/>PKCE challenge, one resource, declared scopes."}
    B3{"3. Is the person already signed in to janiform,<br/>recently enough?"}
    B4["4. Janiform sends the browser to the IdP.<br/>The person signs in there."]
    B5["5. The IdP sends the browser back to janiform's /callback.<br/>Janiform checks the answer and starts a session."]
    B6["6. Janiform shows a consent page:<br/>which client, which resource, which scopes."]
    B7{"7. Person clicks Allow or Deny."}
    B8["8. Janiform makes a one-time code, alive 2 minutes,<br/>and sends the browser back to the client with it."]
    B9["9. The client trades the code at janiform's /token<br/>for an access token, and maybe a refresh token.<br/>If the trade succeeds, the person is signed in to the client."]
    B10["10. Stopped. Janiform's own error page,<br/>a bare status with no page,<br/>or back to the client carrying an error word."]

    B1 --> B2
    B2 -- "unknown client or return address: error page" --> B10
    B2 -- "other fault: back to client with an error" --> B10
    B2 -- "pending store full or failing: 503 error page" --> B10
    B2 -- "request accepted" --> B3
    B3 -- "no, or too long ago" --> B4
    B4 -- "IdP start fails: bare status" --> B10
    B4 --> B5
    B5 -- "checks fail: error status" --> B10
    B5 -- "session made" --> B6
    B3 -- "yes" --> B6
    B3 -- "yes, and this person already allowed these scopes for this client: page submits Allow itself" --> B7
    B6 -- "refused, auth_stale among them: error page" --> B10
    B6 --> B7
    B7 -- "Deny: access_denied" --> B10
    B7 -- "Allow, but a code cap is reached: temporarily_unavailable" --> B10
    B7 -- "checks fail: error page" --> B10
    B7 -- "store fails: server_error" --> B10
    B7 -- "audit write rejected: host's status" --> B10
    B7 -- "Allow" --> B8
    B8 --> B9
    B9 -- "code wrong, reused, expired, or limit reached" --> B10
```

**What the person sees, and what the operator sees, at each box**

Every audit record named in this table is written only when the host runs
janiform with audit required; otherwise there is no record and no host
decision at those points (`src/consent.rs:719`, `1180`; `src/oidc.rs:443`).

| Box | Person sees | Operator sees |
|---|---|---|
| 1-2 | A redirect, or janiform's bare error page: 400, or 503 when a client metadata document cannot be fetched now, when the pending store is at its cap, or when it fails | A `debug` or `warn` log line, except a CIMD document naming another id, which also writes a `Revoke` record (D74), and the pending store's cap or a failed write, which write an `Authorize` `Error` record tagged `too_many_pending` or `pending_store`, naming the client and no principal [A2, A10] |
| 3-5 | The IdP's own sign-in page, then a redirect; or a bare status with no page if the IdP start fails | Audit records at the `Login` and `Callback` points [A4, A5, A11] |
| 6 | The consent page, a 400 error page, or a 503 error page when the pending store fails | Nothing on success; an `Authorize` record tagged `auth_stale` if the sign-in is too old; an `Authorize` `Error` record tagged `pending_store` when the store's bind or stale mark fails, or its bind answers another composition's row [A6] |
| 7-8 | A redirect back to the client, a 400 or 403 error page, or the host's status | An `Authorize` record for every answer, allow or deny, with its tag; two when the code is then refused, the `Ok` record and the refusal [A7, A8, A11, S12] |
| 9 | Whatever the client shows | A `Token` record for every request, granted or refused [A9, A11] |

Footnotes (Altitude 1):

- **A1** (box 1): `/authorize` is a route of the issuer router, `src/token.rs:226`, handled by `consent::authorize`, `src/consent.rs:741`. The router is nested at the issuer's path in `compose`, `src/lib.rs:446`.
- **A2** (box 2): the client and redirect URI checks answer janiform's error page, `src/consent.rs:748-764`, its status 400 or, for a client metadata document, `err.status()`, `src/consent.rs:660` (503 for a transient fetch, a throttle or overload, `src/cimd/cache.rs:66-72`); an over-long `state` too, `src/consent.rs:766-777`. A repeated `client_id` or `redirect_uri` reads as missing, `src/consent.rs:312-315` and `322-324`, so it gets the error page too. Later faults redirect to the client: `invalid_request` (other repeated parameters, bad PKCE challenge or method), `src/consent.rs:782-797`; `unsupported_response_type`, `src/consent.rs:787`; `invalid_target`, `src/consent.rs:800`, `803`, `811`; `invalid_scope`, `src/consent.rs:808`, `814`. The pending authorization is then put in the pending store, `src/consent.rs:847-891` (ADR-0024). At the store's cap the answer is a 503 error page, no redirect and no cookie, with an `Authorize` record tagged `too_many_pending`, `src/consent.rs:854-868`; a failed write is a 503 error page too, with an `Authorize` record tagged `pending_store`, and sends nobody on, `src/consent.rs:869-890`. Each of those two records names the client the request names, and no principal.
- **A3** (box 3): the live-session read, `src/consent.rs:818`; "recently enough" is `fresh_enough` against the host's `max_auth_age`, `src/consent.rs:897`, defined at `src/consent.rs:549`. With no `max_auth_age` set, any live session counts, `src/consent.rs:550-552`; with one set, a missing `auth_time` is never fresh, `src/consent.rs:554`.
- **A3, remembered consent**: `remembered`, `src/consent.rs:944-976`, never for a public client, `src/consent.rs:952-954`; the self-submitting page, `src/consent.rs:899`, built at `src/consent.rs:484`, whose script is `SUBMIT_SCRIPT`, `src/consent.rs:131`. Its form carries only `decision=allow`, `src/consent.rs:494`.
- **A4** (box 4): `oidc.start`, called from `src/consent.rs:920` with the pending authorization's key, defined `src/oidc.rs:612-667`: PKCE to the IdP, `src/oidc.rs:625`, `max_age` when the host requires freshness, `src/oidc.rs:627`, the pending login put in the store, carrying that key, `src/oidc.rs:638`, redirect with the login cookie, `src/oidc.rs:663-666`. If the start fails, the person gets a bare status, no page and no redirect: discovery failure answers 503, `src/consent.rs:912-918`; the login store at its cap or a failed login write, `src/oidc.rs:645-650`, or a host `Reject` at the `Login` audit write, `src/oidc.rs:653-660`, returns `start`'s own non-303 answer. Either way the pending authorization is removed from the store before the answer, `src/consent.rs:921-931`, in `unwind`, `src/consent.rs:251-258`; if that removal fails it dies at `LOGIN_TTL` (ADR-0024 Q3).
- **A5** (box 5): `callback`, `src/oidc.rs:708-911`; when the login was started by `/authorize` it binds the pending authorization and continues to the consent route of the composition that holds it, `{issuer}/consent` for the issuer the bound row names, if the handle composed it, `src/oidc.rs:864-866`, else to the handle's latest, `src/oidc.rs:750` and `899-903` (`ConsentRoutes`, `src/oidc.rs:80`); and it sets the session cookie, `src/oidc.rs:907`.
- **A6** (box 6): `consent_page`, `src/consent.rs:995-1147`; its refusals are a 400 error page (no authorize cookie, no live session, pending gone or discarded, unknown client), `src/consent.rs:996-1027` and `1105-1106`; a failed bind, or a bind that answers another composition's row, and a failed stale mark are a 503 error page with an `Authorize` `Error` record tagged `pending_store`, `src/consent.rs:1030-1041` and `1056-1062` (ADR-0024 Q3); the stale-sign-in refusal and its record, `src/consent.rs:1044-1087`, where a host `Reject` at the write gives the host's status instead, `src/consent.rs:1086` and `1249-1260`; the page itself, `src/consent.rs:1144-1145`.
- **A7** (box 7): `consent_answer`, `src/consent.rs:1274`. Refusals before the decision is acted on are an error page: 403 for a foreign Origin, `src/consent.rs:1282-1291`; 400 for a forged form token, a bad decision, an unknown or expired pending authorization, no session, another person, or a stale sign-in, `src/consent.rs:1301-1382` and `1402-1407`. Deny, `src/consent.rs:1386-1399`. A host `Reject` at the `Ok` record's write answers the host's status, `src/consent.rs:1410-1413`, as it does at any refusal's record, `src/consent.rs:1249-1260`. The code-cap refusal, `src/consent.rs:1439-1453`, is any of three caps, the person's at this client, the person's across clients, or the client's across everyone, `src/grants.rs:1835-1840`; a store failure redirects with `server_error`, `src/consent.rs:1454-1466`.
- **A8** (box 8): the code, `src/consent.rs:1415`, alive `CODE_TTL`, `src/consent.rs:120` (120 s), expiry set `src/consent.rs:1425`; the redirect back with `code`, `state` and `iss`, `src/consent.rs:1469-1473` and `src/consent.rs:338-346`.
- **A9** (box 9): `/token`, `src/token.rs:223`, handler `src/token.rs:480`, the code grant at `src/token.rs:805-808` and `src/token.rs:1184-1281`; the answer body, `src/token.rs:642-653`.
- **A10** (box 2, operator): a CIMD document that names another `client_id` makes `authorize` revoke every grant of that id before it answers the error page, `src/consent.rs:657-659`, in `revoke_changed_client`, `src/consent.rs:677-738`, which writes a `Revoke` record, `src/consent.rs:722-724` (the point's doc, `src/audit.rs:59-63`). A store failure there answers a 500 error page, `src/consent.rs:700`, and a host `Reject` at the write its own status, `src/consent.rs:734`.
- **A11** (operator): audit points `Login`, `Callback`, `Token`, `Authorize`, `src/audit.rs:44-65`. `/token` writes at `Token`, `src/token.rs:1742-1748`; the consent answer at `Authorize`, `src/consent.rs:1169-1206`.

---

## Altitude 2: the authorization-code flow, as janiform implements it

Four parties. Arrows run left to right in time order, top to bottom. Each
message names the real route and the handler function in janiform that
answers it. Numbers in square brackets are footnotes.

```mermaid
sequenceDiagram
    autonumber
    participant C as Client app
    participant B as Browser
    participant J as janiform
    participant I as Upstream IdP

    C->>B: Redirect to /authorize with client_id, redirect_uri, S256 challenge, resource, scope, state [S1]
    B->>J: GET {issuer}/authorize, handler consent::authorize [S1]
    Note over J: Checks client, redirect_uri, state length, response_type=code, PKCE, one resource, scopes [S2]
    Note over J: Holds a pending authorization, sets cookie __Host-janiform_authorize, lifetime LOGIN_TTL [S3]

    alt No live session, or sign-in too old
        J->>B: 303 to the IdP authorization URL, sets cookie __Host-janiform_login, handler Oidc::start [S4]
        B->>I: Person signs in at the IdP
        I->>B: IdP redirects to janiform's callback with code and state. Not janiform code
        B->>J: GET /callback, handler oidc::callback [S5]
        Note over J: Checks login cookie equals state, takes pending login, checks LOGIN_TTL [S5]
        J->>I: Back-channel code exchange with janiform's own PKCE verifier [S6]
        I-->>J: ID token
        Note over J: Verifies ID token against the IdP keys and nonce, writes Callback audit, saves session with auth_time [S7]
        J->>B: 303 to {issuer}/consent, sets __Host-janiform_session, clears login cookie [S8]
    else Live session, fresh enough
        J->>B: 303 to {issuer}/consent, or the self-submitting page if consent is remembered [S9]
    end

    opt Consent not remembered
        B->>J: GET {issuer}/consent, handler consent::consent_page [S10]
        J->>B: 200 consent page, form posts decision and token [S10]
    end
    Note over B,J: A remembered consent's page posts straight to POST /consent [S9]
    B->>J: POST {issuer}/consent, decision=allow or deny, handler consent::consent_answer [S11]
    Note over J: Origin, form token equals cookie, pending taken once, under LOGIN_TTL, same person, fresh enough [S11]
    Note over J: Authorize audit written, then code made and stored by put_code, which may refuse at the caps [S12]
    J->>B: 303 to redirect_uri with code, state, iss [S13]
    B->>C: Client receives code at its redirect_uri

    C->>J: POST {issuer}/token, grant_type=authorization_code, code, code_verifier, redirect_uri, client auth, handler token then authorization_code [S14]
    Note over J: take_code reserves a Pending grant. Then client, redirect_uri, expiry, PKCE verifier, resource are checked [S15]
    Note over J: Public client charged to issuance limit only now [S16]
    Note over J: Token audit written, then activate_grant Pending to Active [S17]
    J-->>C: 200 JSON access_token, token_type Bearer, expires_in, scope, maybe refresh_token [S18]
```

Footnotes (Altitude 2):

- **S1**: route table, `src/token.rs:221-232`, `/authorize` at `src/token.rs:226`; handler `src/consent.rs:741-934`. What the client puts in the URL is the client's business; the parameters named are the ones the handler reads, `src/consent.rs:748`, `756`, `765`, `786`, `790-795`, `799`, `806`.
- **S2**: `src/consent.rs:746-815`. Redirect URI matching (exact, except a loopback IP literal's port), `src/consent.rs:264-290`.
- **S3**: the id, 32 random bytes, `random_token`, `src/consent.rs:819`; the `PendingAuthorization` built `src/consent.rs:821-845`, with this composition's issuer, `src/consent.rs:830`, and the request's creation time on the host clock, `src/consent.rs:833`, which the consent page and answer measure freshness at (D18b); put in the handle's pending store for `LOGIN_TTL` under the SHA-256 of the issuer and the id together, `key_of`, `src/consent.rs:240`, so it stays with this composition (D3), `src/consent.rs:847-891` (ADR-0024); cookie `src/consent.rs:892`; cookie name `src/consent.rs:103`; `LOGIN_TTL` `src/oidc.rs:47`.
- **S4**: `src/consent.rs:911-932` calls `Oidc::start`, `src/oidc.rs:612-667`; login cookie name `src/oidc.rs:44`. The IdP authorization URL comes from discovery (`src/oidc.rs:381`, the client built from its metadata at `401-406`); no fixed IdP path is in janiform's code.
- **S5**: route `/callback`, `src/oidc.rs:426`; handler `src/oidc.rs:708`; state-cookie check `src/oidc.rs:718`; single-use take from the pending store `src/oidc.rs:722-723`; expiry `src/oidc.rs:731-733`, judged by the store, `src/pending.rs:584-585`; IdP error `src/oidc.rs:765-767`.
- **S6**: `src/oidc.rs:772-799`. The IdP's token endpoint is from discovery; not named in code.
- **S7**: ID token verification `src/oidc.rs:803-818`; session record with `auth_time` `src/oidc.rs:820-833`; `Callback` audit write `src/oidc.rs:837-838`; session save `src/oidc.rs:885`.
- **S8**: pending authorization bound to the person in the pending store, before the session is saved, `src/oidc.rs:857-884`, by the store's `bind`, `bind_now`, `src/pending.rs:592-609`; a failed bind answers 503 and signs nobody in, `src/oidc.rs:872-882` (ADR-0024 Q3). The consent page binds it too, `src/consent.rs:1013-1017` (P3). Redirect and cookies `src/oidc.rs:899-910`.
- **S9**: `src/consent.rs:895-905`.
- **S10**: route `src/token.rs:227-230`; handler `src/consent.rs:995`; page `src/consent.rs:1144-1145`; form fields `decision` and `token`, `src/consent.rs:197-200` (`ConsentView`) and `src/consent.rs:1140-1141`.
- **S11**: `src/consent.rs:1274-1407`: Origin `1282-1291`, form token `1301-1309`, decision `1310-1319`, take `1327`, expiry `1339`, session `1370`, same person `1376-1382`, freshness `1402-1407`.
- **S12**: audit write before the code, `src/consent.rs:1410`; `CodeRecord` `src/consent.rs:1416-1436`; `put_code` `src/consent.rs:1437`. If `put_code` then refuses, the `Ok` record stands and a second record follows, `code_capacity` or `grant_store`, `src/consent.rs:1439-1466`. So counting `Ok` `Authorize` records overcounts the codes issued.
- **S13**: `src/consent.rs:1469-1473`; `iss` added in `to_client`, `src/consent.rs:343`.
- **S14**: route `/token`, `src/token.rs:223`; `token` `src/token.rs:480`; dispatch `src/token.rs:805-808`; `authorization_code` `src/token.rs:1184`; public or confidential client, `src/token.rs:1191-1196`.
- **S15**: `take_code` `src/token.rs:1205`; checks 3 to 7 `after_take`, `src/token.rs:1285-1320`; a refused check revokes the reserved grant, `src/token.rs:1225-1228`.
- **S16**: `src/token.rs:1238-1255`. A confidential client was charged at authentication instead, `src/token.rs:1670`.
- **S17**: `Token` audit `src/token.rs:527`; `activate_grant` `src/token.rs:578-598`.
- **S18**: `src/token.rs:642-653`.

---

## Altitude 3: the states a sign-in passes through

Four things have states: the **pending authorization** (janiform's memory
of the `/authorize` request), the **pending login** (janiform's memory of a
trip to the IdP), the **code**, and the **grant** (the lasting permission a
redeemed code creates). Each is drawn as its own box below. Every state
is a condition in the code; where its name is not an enum variant, the
list below says what it stands for. Transitions cite the line that makes them.

States are from the in-memory store (`src/grants.rs`). The SQLite and
Postgres stores share its forgetting rule (`grant_forget`,
`src/grants.rs:1436-1447`) and its caps; their own transitions were not
traced line by line for this page.

```mermaid
stateDiagram-v2
    direction TB
    state "Pending authorization (pending store)" as PA {
        [*] --> Unbound: /authorize accepts, signed out [P1]
        [*] --> Bound: /authorize accepts, signed in [P1]
        [*] --> NotHeld: store at its cap or failing, 503 [P2]
        Unbound --> Bound: callback or consent page names the person [P3]
        Bound --> Discarded: another person signs in or opens the page [P4]
        Unbound --> Gone: LOGIN_TTL passes [P5]
        Bound --> Gone: LOGIN_TTL passes [P5]
        Bound --> Taken: consent answer removes it, allow or deny [P6]
        Unbound --> Taken: consent answer removes it, then refused no_session or principal_mismatch [P6]
        Unbound --> Gone: IdP start fails [P7]
        Bound --> Gone: IdP start fails, stale session [P7]
    }

    state "Pending login (pending store)" as PL {
        [*] --> Reserved: Oidc start [L1]
        [*] --> LoginRefused: store at its cap or failing, too_many_pending or pending_store [L1]
        Reserved --> Held: Login audit write not rejected [L2]
        Reserved --> [*]: Login audit write rejected, removed [L2]
        Held --> Removed: first callback with its state and login cookie [L3]
        Held --> [*]: LOGIN_TTL passed, swept by any store call [L5]
        Removed --> SessionMade: all callback checks pass [L4]
        Removed --> CallbackRefused: login_expired, provider_error, id_token_invalid and so on [L4]
    }

    state "Authorization code (grant store)" as CODE {
        [*] --> Live: put_code Stored [C1]
        [*] --> RefusedByCaps: put_code AtCapacity [C2]
        Live --> Redeemed: take_code Fresh, reserves a Pending grant [C3]
        Live --> SpentAtGrantCap: take_code AtCapacity, code removed [C4]
        Live --> ForgottenByRevocation: revoke_subject or revoke_client [C5]
        Live --> Forgotten: expiry plus 60 s [C6]
        Redeemed --> Redeemed: replay, take_code answers Redeemed, its grant revoked [C7]
        Redeemed --> Forgotten: expiry plus 60 s [C6]
    }

    state "Grant (grant store)" as GRANT {
        [*] --> Pending: take_code Fresh [G1]
        Pending --> Active: activate_grant Activated [G2]
        Pending --> Revoked: check fails, replay, audit rejected, revoke_subject or revoke_client [G3]
        Active --> Revoked: replay, refresh-token reuse, /revoke, revoke_subject, revoke_client, or signing failed [G4]
        Pending --> ForgottenGrant: code expiry plus 60 s [G5]
        Active --> ForgottenGrant: after live_until and its absolute end [G5]
        Revoked --> ForgottenGrant: may be forgotten at once [G5]
    }
```

How to walk it: a sign-in that goes well goes PA `Bound` to `Taken`, PL
`Held` to `SessionMade` (only if the person had to sign in at the IdP),
CODE `Live` to `Redeemed`, GRANT `Pending` to `Active`. "Refused by caps"
is CODE `RefusedByCaps`: no code ever exists, and the person is sent back
to the client with `temporarily_unavailable`.

Names in the diagram that are not enum variants in the code, and what they
stand for: `Unbound` and `Bound` are `PendingAuthorization::principal` being `None` or
`Some`; `NotHeld`, `LoginRefused`, `RefusedByCaps` and `SpentAtGrantCap`
are refusals in which nothing is stored; `Gone`, `Discarded`, `Taken`,
`Removed`, `Forgotten`, `ForgottenByRevocation` and `ForgottenGrant` are
removals from a map or table. The enum variants proper are `PendingBind::Bound`,
`Gone` and `Discarded` (`src/pending.rs:286-295`), `CodeSlot::Live` and
`Redeemed` (`src/grants.rs:1352-1360`), and `GrantState::Pending`,
`Active` and `Revoked` (`src/grants.rs:1469-1473`).

There is no "expired" state for a code: an expired code stays `Live` in the
map until 60 s past its expiry, is not counted toward the caps once
expired (`src/grants.rs:1496`), and can still be taken `Fresh`, after which
check 5 refuses it and revokes the grant (`src/token.rs:1295-1298`,
`1225-1228`). The diagram shows this as the ordinary `Live` to `Redeemed`
path followed by `Pending` to `Revoked`.

Footnotes (Altitude 3):

- **P1**: the row built at `src/consent.rs:821-845`, `principal` from any live session at `src/consent.rs:834-836`, and put in the pending store, `src/consent.rs:848-852`; the field `src/pending.rs:218`, in `PendingAuthorization`, `src/pending.rs:201-227`.
- **P2**: the store's cap, counted across every handle sharing it and refused in the same step as the count, `put_now`, `src/pending.rs:545-577`, the count at `568` (default `MAX_PENDING_AUTHORIZATIONS`, `src/consent.rs:109`); answered a 503 error page with an `Authorize` record tagged `too_many_pending`, `src/consent.rs:854-868`. A failed write is `NotHeld` too, a 503 error page with an `Authorize` record tagged `pending_store`, `src/consent.rs:869-890`.
- **P3**: the store's `bind`, binding a row bound to no one, `bind_now`, `src/pending.rs:592-609`, at `605`; called from the callback with the key the pending login holds, `src/oidc.rs:858-863`, and from the page, `src/consent.rs:1013-1017`.
- **P4**: `bind_now` removes a row bound to another person and answers `Discarded`, `src/pending.rs:599-602`, whether the page (`src/consent.rs:1024-1027`) or the callback (`src/oidc.rs:867-869`) asked.
- **P5**: the store's clock and the row's `expires_at`, its put plus `LOGIN_TTL` (ADR-0024 Q2); every store call removes every dead row, `sweep`, `src/pending.rs:474-481`; a take that finds its own row dead answers `Expired`, `src/pending.rs:585`, refused as `pending_expired` by the answer, and one already swept `Unknown`, `pending_unknown`, `src/consent.rs:1338-1339`.
- **P6**: the store's `take`, `take_now`, `src/pending.rs:579-590`, called at `src/consent.rs:1327`. The `Unbound --> Taken` arrow is inferred from `src/consent.rs:1370-1382` (the answer takes first and checks the person after); not exercised.
- **P7**: `unwind`, `src/consent.rs:251-258`, called at `src/consent.rs:916` and `929`; a failed removal leaves the row to die at `LOGIN_TTL` (ADR-0024 Q3). A stale session reaches this path with a `Bound` entry: `principal` is set from any live session, `src/consent.rs:834-836`, and a session not fresh enough falls to `_ =>`, `src/consent.rs:911`.
- **L1**: `start`'s put in the pending store, `src/oidc.rs:636-644`; the store's cap, `MAX_PENDING_LOGINS`, `src/oidc.rs:51`, counted across every handle sharing the store and refused in `put_now`, `src/pending.rs:568`; at the cap or on a failed write `start` answers 503, `src/oidc.rs:645-650`.
- **L2**: `src/oidc.rs:651-661`. Only a host `Reject` drops the entry; a write that succeeds, no required audit, or a failed write the host answers `Proceed` all keep it, `src/oidc.rs:443-445` and `466-471`. The drop is the store's `remove`, `src/oidc.rs:657-659`.
- **L3**: login cookie equal to the state, `src/oidc.rs:718`; removal, the store's `take`, `src/oidc.rs:722-723`.
- **L4**: refusals `src/oidc.rs:731-818`; session `src/oidc.rs:820-910`.
- **L5**: the pending store removes every dead row at each call, `sweep`, `src/pending.rs:474-481` (P5); a callback whose take finds its own login dead gets `Expired`, `src/pending.rs:585`, refused `login_expired`, `src/oidc.rs:731-733`.
- **C1**: `src/grants.rs:1842-1843` (memory); `src/sqlite/grants.rs:680-709` (SQLite).
- **C2**: `src/grants.rs:1835-1840` (memory); `src/sqlite/grants.rs:672-677` (SQLite); `src/postgres/grants.rs:750` (Postgres); answered at `src/consent.rs:1439-1453`.
- **C3**: `src/grants.rs:1866-1912`, tombstone `src/grants.rs:1883-1889`.
- **C4**: `src/grants.rs:1874-1881`; answered `grant_capacity`, `src/token.rs:1208`.
- **C5**: `src/grants.rs:2095-2100` (subject) and `src/grants.rs:2138-2141` (client); a later take then finds `Unknown`, doc `src/grants.rs:293-296`.
- **C6**: `forget_dead`, `src/grants.rs:1478-1484`; the 60 s is `ASSERTION_KEPT_AFTER_EXP`, `src/grants.rs:36`, equal to `EXP_ALLOWANCE`, `src/bearer.rs:644`.
- **C7**: `src/grants.rs:1863-1865`; janiform revokes the first grant, `src/token.rs:1209-1218`, answered `code_reused`.
- **G1**: `src/grants.rs:1894-1907`, `until` = code expiry plus 60 s at `src/grants.rs:1900`.
- **G2**: `src/grants.rs:1931-1951`; called `src/token.rs:578-583`.
- **G3**: `abandon`, `src/token.rs:1330-1339`, called at `src/token.rs:530`, `595`, `1226`, `1248`; a replay, `src/token.rs:1214`; `revoke`, `src/grants.rs:1587-1604`. An activation finding `Revoked` answers `grant_revoked`, `src/token.rs:585-590`. `revoke_subject` and `revoke_client` revoke every grant of theirs not already `Revoked`, `Pending` included, `src/grants.rs:2082-2091` and `2130-2145`.
- **G4**: replay `src/token.rs:1214`; refresh-token reuse `src/token.rs:898-907`; `/revoke` with a refresh token `src/token.rs:1096`; signing failed `src/token.rs:660`; `revoke_subject` `src/grants.rs:2072-2120` (host call `src/lib.rs:599-609`); `revoke_client` `src/grants.rs:2122-2148`, called when a CIMD document names another id, `src/consent.rs:683`. The refresh-rotation reuse inside the store is documented at `src/grants.rs:368-370`; its store code was not traced.
- **G5**: `grant_forget`, `src/grants.rs:1436-1447`; swept by `forget_dead_grants`, `src/grants.rs:1520-1532`.

---

## The numbers

All defaults; the host can change most of them. "Store default" means the
grant store's constructor sets it, not `Config`.

| What | Value | Set at | Used or enforced at |
|---|---|---|---|
| Live codes per person at one client (D54) | 20 | `src/grants.rs:1282` `DEFAULT_PRINCIPAL_CODE_CAP` | memory `src/grants.rs:1677`, `1835`; SQLite default `src/sqlite/grants.rs:74`, check `672`; Postgres default `src/postgres/grants.rs:68`, check `750` |
| Live codes per person across all clients (D57) | 100 | `src/grants.rs:1290` `DEFAULT_PRINCIPAL_TOTAL_CODE_CAP` | memory `src/grants.rs:1681-1682`, `1836`; SQLite default `src/sqlite/grants.rs:75`; Postgres default `src/postgres/grants.rs:69` |
| Live codes per client, all people | 1,000 | `src/grants.rs:1275` `DEFAULT_CODE_CAP` | memory `src/grants.rs:1669`, `1837`; SQLite `src/sqlite/grants.rs:71`; Postgres `src/postgres/grants.rs:65` |
| Live grants: two separate caps, per person across all clients, and per client across all people; none per (person, client) pair | 100,000 each | `src/grants.rs:1295` `DEFAULT_GRANT_CAP` | memory `src/grants.rs:1669`, counted `1608-1625`, checked `1874-1875`; SQLite `src/sqlite/grants.rs:72`, `766`; Postgres `src/postgres/grants.rs:66`, `863` |
| Host override of the two person caps | setter | memory `src/grants.rs:1654`, `1663`; SQLite `src/sqlite/grants.rs:99`, `106`; Postgres `src/postgres/grants.rs:93`, `100` | a total cap below the per-client cap is allowed and binds first, `src/grants.rs:1661-1662` |
| Issuance rate, whole deployment (`I`) | 100 token requests per second | `src/config.rs:297` `DEFAULT_ISSUANCE_RATE` | applied `src/config.rs:394`; bucket `src/issuer.rs:599-602` |
| Issuance burst, whole deployment (`B`) | 1,000 at once | `src/config.rs:302` `DEFAULT_ISSUANCE_CAPACITY` | applied `src/config.rs:395`; bucket `src/issuer.rs:599-602` |
| Share of each client, or of each person for CIMD clients (D57) | 1/10 of rate and burst: 100 at once, 10 per second | `src/config.rs:308` `DEFAULT_CLIENT_SHARE = (1, 10)` | applied `src/config.rs:396`; computed `src/issuer.rs:586-588` and `603-609`; one bucket size for both kinds of share, `src/grants.rs:100-107`; which share is charged, `src/token.rs:1238-1246` |
| Code lifetime | 120 s | `src/consent.rs:120` `CODE_TTL` | `src/consent.rs:1425` |
| Pending authorization and pending login lifetime | 600 s | `src/oidc.rs:47` `LOGIN_TTL` | given to the pending store's `put`, `src/consent.rs:850`; enforced on the store's clock, `take_now`, `src/pending.rs:579-590`, and `sweep`, `src/pending.rs:474-481` (ADR-0024 Q2) |
| Kept after expiry (code tombstone, Pending grant) | 60 s | `src/bearer.rs:644` `EXP_ALLOWANCE`, as `src/grants.rs:36` | `src/grants.rs:1478-1484`, `1900` |
| Pending authorizations at once, across every handle sharing the pending store | 10,000 | `src/consent.rs:109` `MAX_PENDING_AUTHORIZATIONS` | `put_now`, `src/pending.rs:568` (ADR-0024 Q1) |
| Pending logins at once, across every handle sharing the pending store | 10,000 | `src/oidc.rs:51` `MAX_PENDING_LOGINS` | `put_now`, `src/pending.rs:568` (ADR-0024 Q1) |
| Longest `state` | 512 bytes | `src/consent.rs:115` | `src/consent.rs:766` |
| Access token lifetime | 5 min | `src/config.rs:281` | expiry set `src/issuer.rs:533`; reported as `expires_in`, `src/token.rs:647` |
| Refresh token lifetime | 7 days | `src/config.rs:311` | `src/token.rs:576` |
| Grant absolute lifetime | 30 days | `src/config.rs:314` | `src/token.rs:575` |

Session lifetime (`session_ttl`, `src/config.rs:110`): no default constant
for `Config`, where it is a required field, from one second to 2^52
seconds. *Added later, with #375, and not in the code at `fdac920`:* an app
that fills in `SignInSettings` and leaves it out gets 8 hours
(`DEFAULT_SESSION_TTL`, `src/sign_in.rs`).

Where the earlier notes pointed: `src/config.rs:273-284` at `140ef09` is
the end of the `ConfigError` enum and the access-token and key-rotation
defaults, not the code caps; `src/token.rs:736-741` is `new_refresh`, the
refresh token's shape. The code caps live in `src/grants.rs:1272-1295`, and
the issuance defaults in `src/config.rs:290-308`.
