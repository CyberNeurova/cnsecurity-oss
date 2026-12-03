# CN Security

An open-source AI agent for authorized security testing, by CyberNeurova. It
comes as a desktop app and a command line, and runs on your own computer.

Give it a target you may test and a goal. It plans the work, runs the tools in a
Docker sandbox, checks what it finds, and writes a report.

> **Authorized testing only.** Test only systems you own or have written
> permission to test. Every target must be in the project's scope.

## What it does

- **Security testing:** websites, networks, source code and programs.
- **Code review:** reads a codebase and suggests patches.
- **Proof for each finding:** a finding must quote something the run really saw.
- **Asks first:** risky steps wait for your approval.
- **Stays in scope:** targets outside the project's scope are refused.
- **Your choice of model:** CyberNeurova models, your own key for another
  provider, or a model on your own computer.

## Quick start

You need [Rust](https://rustup.rs), Node.js 22 and
[Docker](https://docs.docker.com/get-docker/).

```bash
npm --prefix ui ci && npm --prefix ui run build
cargo build --release -p cn_cli --locked
docker build -t cn-sec-sandbox:v1 -f sandbox/Dockerfile sandbox

./target/release/cnsecurity doctor     # checks Docker, the sandbox and your keys
./target/release/cnsecurity serve      # opens http://127.0.0.1:7700
./target/release/cnsecurity chat       # or work in the terminal
```

Then add a model in **Settings → Models & keys**.

## Models

Our open models are on [Hugging Face](https://huggingface.co/cyberneurova). The
app lists them, and shows which ones fit your computer. It runs them with
[Ollama](https://ollama.com).

## Documentation

Start at [docs/](docs/README.md).

## What's in here

| Folder | What it holds |
|---|---|
| `crates/cn_core` | The engine: the agent loop, tools, sandbox and permissions |
| `crates/cn_capabilities` | Shared tools for looking at targets and programs |
| `crates/cn_security` | Testing methods, scope rules, findings and reports |
| `crates/cn_web` | The local server behind the app |
| `crates/cn_cli` | The `cnsecurity` command |
| `crates/cn_guest_agent` | Runs commands inside a small virtual machine (Linux) |
| `desktop` | The desktop app |
| `ui` | The pages you see |
| `sandbox`, `browser` | The Docker images the work runs in |
| `bench` | Practice targets for measuring results |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems in private:
[SECURITY.md](SECURITY.md).

## License

[AGPL-3.0](LICENSE)
