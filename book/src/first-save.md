# Can Bob save the note?

Alice is planning a Saturday hike. Her note says to meet at nine. Bob knows
the first bus won’t get him there until ten. He can open the note and type a
new time. Can he save it?

Play both people. You’ll need Rust, a checkout of Janiform and Chrome
or Firefox. You won’t need an account. If you run another Janiform app on
localhost, use fresh browser profiles: different ports don’t separate cookies.

From the repository root, run:

```sh
cargo run --example notes
```

The first build can take a while. Leave the command running and open the
`http://localhost:…` address it prints. Use the address as printed, including
the port. The app and its make-believe sign-in page run on your computer.
Anyone there can choose either name. Use pretend notes only.

## Try the same edit twice

1. Click **Sign in**, then **Bob**. Change the meeting time to ten in
   **Your draft**. Press **Save**.
2. Compare **Your draft** with **Saved note**. You should still see ten in
   the editor. The saved copy still says nine. Leave Bob’s window open.
3. Open the **same address in a private window**. Sign in as **Alice**.
   Press **Give Bob edit access**.
4. Back in Bob’s window, press **Save** again. Don’t reload or sign in
   again. This time the saved copy should say ten. Reload Alice’s window
   to check what she sees.

Why a private window? Two ordinary tabs usually share a sign-in. You want
Alice and Bob to be in the room at the same time.

## Make a prediction

In Alice’s window, press **Remove edit access**. Bob still has the editor
open. He already saved once. Can he change the time back?

Try it. Bob can still read the note. His new draft stays in the editor,
but **Saved note** stays at ten.

Signing in answered **who is asking?** That’s *authentication*. Bob’s browser
keeps a cookie that lets the app recognize him on later requests. That
continuity is his *session*.

**May Bob edit this note right now?** That’s *authorization*. The answer
changed twice during one session.

## Find the decision

Open `examples/notes/policy.cedar`. Find the rule for `"edit"`:

```text
permit(principal, action == Action::"edit", resource is Notes::Note)
when { principal == resource.reader && resource.shared };
```

It says the reader can edit while the owner is sharing edit access.
Alice never rewrote that rule. She changed one fact about the note.

In `examples/notes/main.rs`, find `App::facts`. The app supplies the owner,
the reader and the current sharing setting. Follow `edit` to `authorized`:
the app keeps the note locked while Janiform checks the rule and the app
applies the edit. A change to sharing can’t slip between those steps.

The button is there even when Bob can’t save. The check that matters happens
on the server, at the point where it can still stop the write.

## Take the test with you

From another terminal at the repository root:

```sh
cargo test --test notes_example
```

The test in `tests/notes_example.rs` uses its own copy of the app. It sends
the requests directly, without clicking buttons. Keep this trick for your
own app: reuse the same sign-in, change the permission, and read back the
stored value after both the allowed and the refused write.

Leave the original app running for [What survives a restart?](restart.md).
