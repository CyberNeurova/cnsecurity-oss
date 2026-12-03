# rustyline 17.0.2, patched for CN Security

A copy of [rustyline](https://github.com/kkawakam/rustyline) 17.0.2 (MIT,
see `LICENSE`), used by the CLI's line editor through `[patch.crates-io]` in
the workspace `Cargo.toml`. Only `src/`, `Cargo.toml` (example entries
removed: the examples aren't copied), `LICENSE` and `README.md` are kept.

Built as a path dependency, the copy would get full lint checks that Cargo
skips for crates.io dependencies; `src/lib.rs` allows them the same way
(`#![allow(warnings, unconditional_panic)]`).

## The change (src/tty/unix.rs, `select`)

With an external printer (output printed above the prompt), rustyline waits
on the terminal with `select()` without first looking at the bytes it already
read into its buffer. When two or more keys arrive in one read (a busy
machine, a paste without bracketed-paste markers) the rest of them wait until
the next key is pressed: an Enter can sit unhandled. The patch handles
buffered keys before waiting. 15.0.0, 17.0.2 and 19.0.0 all have the gap.

Drop this copy and the `[patch.crates-io]` entry once an upstream release
checks the buffer itself.
