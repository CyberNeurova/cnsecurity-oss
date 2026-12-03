# Packaging: one executable for the user

`cnsecurity` is the user-facing binary. It contains the engine, the security
layer, the HTTP host and the local web UI. It does **not** need Node, a separate
server, or a database.

## Download / build

Release artifacts (tag `v*` or a manual Release run):

| Platform | Archive |
|---|---|
| Linux x86_64 | `cnsecurity-linux-x86_64.tar.gz` |
| macOS Intel | `cnsecurity-macos-x86_64.tar.gz` |
| macOS Apple Silicon | `cnsecurity-macos-aarch64.tar.gz` |
| Windows x86_64 | `cnsecurity-windows-x86_64.zip` |

Each archive contains the binary, `config.toml`, `profiles/`, the quickstart and
the config/CLI/sandbox docs. Build from source:

```bash
cargo build --release -p cn_cli --locked
./target/release/cnsecurity
```

## First run

1. Start the local app:

   ```bash
   ./cnsecurity serve              # opens http://127.0.0.1:7700
   ./cnsecurity serve --no-open    # print the URL only
   ```

   The local server is **single-user, loopback-only and database-free**. It
   refuses a non-loopback `--bind`, and it answers only pages on this computer:
   a request naming any other host is refused (DNS rebinding), and so is a
   change sent from another site's page.

2. In the app, **Settings → Models & keys**: add your CyberNeurova API key (or
   another provider's). It is checked, then kept encrypted under a key made in
   `~/.cnsecurity/` (`model_keys.key`, 0600). No config file is needed.

3. Or run a terminal mission. The terminal doesn't read the app's saved keys:
   give it a private `config.local.toml` (`[api] key = "sk-cnor-..."`,
   `chmod 600`) next to the binary or in `~/.cnsecurity/`, or use
   `--provider` with a provider key (see CLI.md):

   ```bash
   ./cnsecurity mission --objective "..." --workdir ./run
   ```

## Platform notes

- **macOS:** the release is not notarized. Gatekeeper may say "unidentified
  developer"; right-click → Open, or `xattr -d com.apple.quarantine cnsecurity`.
- **Windows:** SmartScreen may warn; "More info → Run anyway" until signed.
- **Linux:** no GUI libraries required; the UI is a browser page. `xdg-open`
  opens the browser; if unavailable, use `--no-open` and open the URL.
- **Docker:** the sandbox needs Docker Desktop (Windows/macOS) or Docker Engine
  (Linux). A release downloads its sandbox image on the first run
  (`ghcr.io/cyberneurova/cn-sec-sandbox:sha-<revision>`, a few GB, a few
  minutes) and again when a newer release needs a newer one;
  `CN_SANDBOX_PULL` / `CN_SANDBOX_REV` override where from. A build from
  source has no download and needs the image built:

  ```bash
  docker build -t cn-sec-sandbox:v1 -f sandbox/Dockerfile sandbox
  ```

  Without it, security missions fail closed; `CN_ALLOW_UNSANDBOXED=1` is a
  development-only override. The image is ~2 GB because it ships nmap,
  subfinder/httpx/nuclei, sqlmap, ffuf, gobuster, nikto, Go/Node/Ruby/Python and
  compilers; the local `serve` sandbox persists installed tools between jobs.
