# Set up a sign-in service on your own computer

You want to build and test your app's login without signing up for
anything. This runs [Dex](https://dexidp.io/), a small sign-in service, with
two people already in it: Alice and Bob.

You need Docker. This is for your own computer only: the passwords are
printed below.

**1. Save this as `dex.yaml`:**

```yaml
issuer: http://127.0.0.1:5556/dex
storage:
  type: memory
web:
  http: 0.0.0.0:5556
oauth2:
  skipApprovalScreen: true
staticClients:
  - id: notes
    name: Notes
    secret: change-me
    redirectURIs: ["http://localhost:3000/auth/callback"]
enablePasswordDB: true
staticPasswords:
  - email: alice@example.com
    username: alice
    userID: alice
    hash: "$2a$10$2b2cU8CPhOTaGrs1HRQuAueS7JTT5ZHsHSzYiFPm1leZck7Mc8T4W"
  - email: bob@example.com
    username: bob
    userID: bob
    hash: "$2a$10$2b2cU8CPhOTaGrs1HRQuAueS7JTT5ZHsHSzYiFPm1leZck7Mc8T4W"
```

If your app isn't at `http://localhost:3000`, change that line in
`redirectURIs`. It's where Dex sends people after they sign in, and it has to
match your app's setting exactly.

**2. Start Dex** from the same folder:

```sh
docker run --rm -p 127.0.0.1:5556:5556 \
  -v "$PWD/dex.yaml:/etc/dex/cfg/config.yaml:ro" \
  ghcr.io/dexidp/dex:v2.41.1 dex serve /etc/dex/cfg/config.yaml
```

Leave it running. Ctrl-C stops it.

**3. Give your app the same values:**

| In your app | Value |
|---|---|
| the sign-in service's address | `http://127.0.0.1:5556/dex` |
| `client_id` | `notes` |
| `client_secret` | `change-me` |
| where to send people back | `http://localhost:3000/auth/callback` |

**4. Try it.** Start your app, then open
`http://localhost:3000/auth/login` in Chrome or Firefox. Sign in as
`alice@example.com` or `bob@example.com`. The password for both is
`password`. To be both at once, use a private window for the second.

## If it doesn't work

- **Dex stops at once, and its error ends in `config.yaml: permission
  denied`:** it can't read your file. Run `chmod 644 dex.yaml`, which lets
  anyone on your computer read it. Do that only for this demo file, because
  a real one has real secrets in it.
- **Your app won't start and says it can't reach the provider:** Dex isn't
  running. Start it first.
- **Dex says the redirect address isn't registered:** the address in your app and
  the one in `dex.yaml` differ, often by `localhost` against `127.0.0.1`.
- **You sign in, and land on a blank 400 page:** try Chrome or Firefox.
  Safari may refuse the login cookie on `http://localhost`.

## When your friend needs to sign in

Dex on your computer can't be reached from theirs. You'll need a sign-in
service on the internet, over `https`. That can be a hosted one, or your
own Dex or Keycloak on a server. Your code stays the same: only the
four values above change.
