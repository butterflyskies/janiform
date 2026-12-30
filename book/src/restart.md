# What survives a restart?

You’ve fixed a typo in the app. You need to stop it and start it again.
What will Alice and Bob have to redo?

At the end of [Bob’s first Save](first-save.md), his refused draft still
says **nine**. The saved note says **ten**. This time we want to discard
the draft. Reload Bob’s window and check that both copies say ten.

As Alice, give Bob edit access again. As Bob, add **Bring a flashlight**
and press **Save**. Reload Alice’s window. Check that she sees both the
ten o’clock meeting time and the flashlight, and that Bob can edit.

Before you stop the app, write down three guesses:

1. Will Bob still be signed in?
2. Will the flashlight still be on the packing list?
3. Will Bob still be able to edit?

## Stop the app

Press **Ctrl+C** in the terminal running the example. Look at Bob’s window.
You may still see the entire note. Where do you think those words are now?

Run the same command again:

```sh
cargo run --example notes
```

Open the **newly printed address** in the same ordinary browser window.
The port can change. An old tab can show you the last page it received,
even when nothing is listening at that address anymore.

You should see **Sign in**. Choose Bob again. The original packing list is
back. Add the flashlight and press **Save**. Bob is refused.

## Follow the three choices

Open `examples/notes/main.rs` and find `app()`. Each time it runs:

| What Bob noticed | What the app created |
| --- | --- |
| He had to sign in again. | A new, empty `MemorySessionStore`. The old cookie no longer identifies a live session. |
| The flashlight disappeared. | A new `Note` with the starting text. |
| He could read but couldn’t save. | The note started with `shared: false`. The rule for editing stayed the same. |

The first choice belongs to the way the app sets up Janiform. The other
two belong to the notes app itself. Changing how Janiform stores sessions
won’t bring back a single word of Alice’s note.

## Make it look like the app remembered

Stop the app. In `examples/notes/main.rs`, find the line that starts
with `text: "Meet at the trailhead`. Add **Bring a flashlight** inside
the quotes. Leave the meeting time at **9**.

Run `cargo run --example notes` again. Open the address it prints and
sign in as Bob. There’s the flashlight in **Saved note**. Did the app
recover Bob’s edit? What time does it say to meet?

Nine gives it away. Bob saved the flashlight with a meeting time of ten.
You’re looking at the new starting text. A good restart test saves
something you can tell apart from the defaults.

Stop the app and undo just the sentence you added in `main.rs`.

## Hand the app to someone else

Suppose you’re the person who has to keep this app running. Alice asks,
“Can you restart it without losing our work?” In this example the answer
is **no**. There’s no setting you can turn on to save the note to disk.

You might want to change just one thing: keep every saved note. Everyone
still has to sign in again after a restart. What about sharing?
Restoring the text from this morning and the permissions from last week
could give someone access Alice already took away.

Here’s a test to hand to whoever runs your app: save a recognizable change,
remove someone’s edit access, restart, and try another edit as that person.
Check both the saved words and the refused write. Record whether you had
to sign in again. The person doing the restart should know what to expect
without having to read your Rust.
