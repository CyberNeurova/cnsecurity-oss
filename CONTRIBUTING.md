# Contributing

Thank you for helping. For anything large, please open an issue first.

## Before you send a change

```bash
npm --prefix ui ci && npm --prefix ui run build
cargo check --workspace --all-targets --locked
cargo test -p cn_core --lib --locked -- --test-threads=1
cargo test -p cn_security -p cn_web -p cn_cli -p cn_capabilities --locked
```

- Add a test that fails without your fix and passes with it.
- Keep each change small and about one thing.
- `cn_core` knows nothing about security or screens: that belongs in the crates
  above it.
- Don't weaken the approval step, the scope check or the sandbox.
- Never put keys, passwords or real targets' data in code, tests or issues.

Contributions are under the project's [AGPL-3.0 license](LICENSE).
