# The Janiform Book

Read the chapters right here on Forgejo or GitHub:

1. [Can Bob save the note?](src/first-save.md)
2. [What survives a restart?](src/restart.md)

You don't need mdBook to read along or run the examples. Run the commands
from the root of a Janiform source checkout, on the same revision as the
chapters. Adding the published crate to an app doesn't give you that checkout.

## Editing the book

Keep the [table of contents](src/SUMMARY.md) and the links above in step.
Link to other chapters by their relative `.md` paths so the links also
work in the HTML edition.

For a local preview, use [mdBook](https://rust-lang.github.io/mdBook/)
and run `mdbook serve book` from the repository root. Open the local address
it prints. To check a change without starting a server:

```sh
mdbook build book &&
  test -s target/book/index.html &&
  test -s target/book/first-save.html &&
  test -s target/book/restart.html
```

If the table of contents names a missing file, the build fails. Follow the
links and run the examples separately: building HTML doesn't check them.
Keep generated files in the ignored `target/book/` directory. Cargo can
package the book sources with the crate, but the rendered site stays out.
