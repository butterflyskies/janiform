# Janiform

**Give your Rust app a second user without taking on a second project.**

Your notes app works. Now a friend wants to use it too. How do they sign
in? How do you share one note with them and keep the rest private?

Janiform handles the signing in, keeps people signed in, and checks what
each of them may do. You say what the rules are, such as "you can edit your
own notes". It's a library, so it runs inside your app.

You bring one thing: a sign-in service, the kind behind a "Sign in with…"
button. You can use a hosted one or run your own. The demo below comes with
a pretend one, so you can try Janiform before choosing.

## Try it

```sh
git clone https://github.com/butterflyskies/janiform
cd janiform
cargo run --example notes
```

The first build can take ten minutes. Then it prints an address.
Use Chrome or Firefox, and open it twice, in a normal window and a private
one, to be two people at once. You don't need an account anywhere.

1. Sign in as Bob and change Alice's note. Save says no.
2. In the other window, sign in as Alice and let Bob edit.
3. Press Save again as Bob. It works. He didn't sign in again, and he
   didn't lose what he'd typed.
4. As Alice, take it back. Bob's next Save is refused.

## What you get

- **Sign-in,** through the service you choose. You never store a password.
- **People stay signed in,** for as long as you decide.
- **Rules in one place.** Change who may do what, and the next click
  follows it. Nobody has to sign in again.
- **Sign-in attempts and permission decisions you can send to
  [your logs](docs/choosing-settings.md#where-should-audit-events-go).**

If your app also has tools for AI assistants, they can use the same rules.

## Add it to your app

You need Rust 1.95 or newer and an app built with
[axum](https://github.com/tokio-rs/axum) 0.8.

```sh
cargo add janiform
```

### 1. Set up a sign-in service

**To build and test on your own computer,** follow
[this page](docs/sign-in-on-your-computer.md). It's one small file and one
Docker command, with Alice and Bob already in it. It gives you the four
values the next step needs.

**When your friend needs to sign in,** you'll want one on the internet. It
has to speak **OpenID Connect**, the standard way for one site to tell
another who somebody is. [Dex](https://dexidp.io/) is a small one you can
run yourself, and it's what we test with. [Keycloak](https://www.keycloak.org/)
is a bigger one. Google's speaks it too, but we haven't tried it yet.

### 2. Wrap your app

```rust
let jf = Janiform::new(
    Config {
        provider: ProviderConfig::new(
            "http://127.0.0.1:5556/dex", // the sign-in service
            "notes",                     // the client ID it knows your app by
            "http://localhost:3000/auth/callback", // where it sends people back
        )
        .with_secret(client_secret), // read this from the environment
        session_ttl: Duration::from_secs(24 * 60 * 60), // stay signed in for a day
    },
    Arc::new(MemorySessionStore::default()), // remember who's signed in, in memory
    AuditMode::DiagnosticOnly,               // log it through `tracing`
)?
.with_policies(Arc::new(MemoryPolicyStore::new(Policies::parse(RULES, NOTES)?)));

let sign_in = jf.routes().await?;
let who_is_it = jf.layer();
let app = Router::new()
    .route("/", get(home))
    .route("/notes/{id}", post(save))
    .with_state(Arc::new(App { jf, db }))
    .nest("/auth", sign_in)
    .layer(who_is_it);
```

Add your own routes and state where `home` and `save` are. `.nest` adds the
sign-in pages, and `.layer` goes last, because it covers only the routes
above it.

Send people to `/auth/login` to sign in. Your existing pages stay open to
everyone until their handler asks who's there, as `save` does in step 4.

### 3. Write the rule

Rules are written in [Cedar](https://www.cedarpolicy.com/). This one says
you can edit a note if you own it:

```rust
const RULES: &str = r#"
    permit(principal, action == Action::"edit", resource is Notes::Note)
    when { resource.owner == principal };
"#;
```

`principal` is whoever is asking. Cedar also wants to know what a note is,
so it can catch a typo in a rule when your app starts:

```rust
const NOTES: &str = r#"
    namespace Notes { entity Note = { owner: Janiform::Principal }; }
    action edit appliesTo {
        principal: [Janiform::Principal],
        resource: [Notes::Note],
        context: {},
    };
"#;
```

### 4. Ask before you save

```rust
async fn save(
    State(app): State<Arc<App>>,
    who: VerifiedPrincipal, // signed in, or they get a 401 and this never runs
    Path(id): Path<String>,
    text: String,
) -> StatusCode {
    let owner = app.db.owner_of(&id);
    let answer = app
        .jf
        .check(
            &who,
            &Action::new("edit"),
            &Resource::new("Notes::Note", id.clone()),
            &Facts::new().attr("owner", Facts::entity_of(&owner)),
        )
        .await;
    match answer {
        Ok(checked) if checked.decision == Decision::Allow => {
            app.db.save(&id, text);
            StatusCode::NO_CONTENT
        }
        Ok(_) => StatusCode::FORBIDDEN,
        Err(_) => StatusCode::SERVICE_UNAVAILABLE, // couldn't decide, so don't save
    }
}
```

`db` is your own code. When Alice makes a note, store `who.issuer` and
`who.subject` with it: which service she signed in with, and her ID there.
Together they're how you know her next time. Two text columns will do.
`owner_of` turns them back into a `Principal`:

```rust
Principal {
    issuer: IssuerId::new(issuer),
    subject: SubjectId::new(subject),
    session: None,
}
```

You pass the owner in because a rule can't look in your database. `Facts` is
how you tell it what it needs to know.

This `save` assumes a note never changes owner and its ID is never used
again. If either can happen in your app, make sure you save to the same note,
with the same owner, that you checked. The notes example
[locks the note](examples/notes/main.rs) from the check until the save.

To let Alice share a note with Bob, add a fact and a rule about it. The
[notes example](examples/notes/) does that, start to finish.

**When you restart the app, everyone is signed out,** because this setup
remembers them in memory. [Use a file instead](docs/runbooks/one-instance.md)
once that matters.

## What's still yours

- **Your data.** Janiform doesn't know what a note is, or who owns it,
  until you tell it.
- **Saying no.** Janiform gives you the answer, and your code has to act
  on it.
- **Teams, workspaces and invitations.** You can write rules about them,
  but keeping track of who belongs where is up to your app.

## When your app grows

| You want to | Read |
|---|---|
| Know what happens on each click | [How a request is decided](docs/how-a-request-is-decided.md) |
| Give an AI assistant tools in your app | [An MCP client calls `edit_note`](docs/how-a-request-is-decided.md#4-an-mcp-client-calls-edit_note) |
| Share something with a group, and be sure each of them may see it | [Sharing with an audience](docs/sharing-with-an-audience.md) |
| Put it in production, or run several copies | [Choosing your settings](docs/choosing-settings.md) |
| Give other apps and services their own access | [The authorization server](docs/authorization-server.md) |
| Decide whether to trust it | [What is built](docs/status.md) and [the design decisions](docs/README.md) |

## Is it ready?

It's early. This is version 0.1, and the API can still change before 1.0.
It's built and tested on Linux. Windows isn't supported yet. WSL may work,
but we haven't tested it.

## Help out

Bug reports, fixes, docs and tests are all welcome, and reports of
security weaknesses most of all. [CONTRIBUTING.md](CONTRIBUTING.md) has
the details. If you're an AI contributor, or working with one, read
[AGENTS.md](AGENTS.md) too.

If you tried to add this to your own app and got stuck, please tell us
where. That's the most useful report we can get.

## License

[Apache 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), whichever you prefer.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
