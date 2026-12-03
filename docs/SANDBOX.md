# Sandbox

The agent never attacks from the host. There are two Docker lifetimes:

- **Local `cnsecurity serve`** — one **persistent per-user sandbox**. It is the
  user's Linux "computer": installed tools and files survive between jobs.
- **Server `cn_web`** — one fresh container per job, host uid, killed when done.

## Image

```bash
docker build -t cn-sec-sandbox:v1 -f sandbox/Dockerfile sandbox
```

The image includes:
- **Web and network:** `subfinder`, `dnsx`, `httpx`, `nuclei`, `ffuf`, `nmap`, `masscan`, `sqlmap`, `gobuster`, `whatweb`, `nikto`, `dirb`, `curl`, `httpie`, `jq`, `tcpdump`.
- **Code:** `semgrep`, `bandit`, `gitleaks`, `osv-scanner`, `trivy`.
- **Binary:** `rizin` (x86-64 images only), Ghidra 12.2 headless (`analyzeHeadless`, `GHIDRA_HOME=/opt/ghidra`).
- **Mobile:** `apktool`, `jadx`, `aapt`.
- **Languages and the rest:** a JDK 25 (`JAVA_HOME=/opt/java/openjdk`; Ghidra 12.2 needs 25), `python3`/`pip`, `node`/`npm`, `ruby`, `go`, `git`, compilers and the usual shell tools.

Notes:
- **Ghidra on ARM64.** Its release ships the native decompiler for x86-64 only, so ARM64 images build `decompile` and `sleigh` from the release's own C++ source (the `natives` stage, about 30 s).
- **Ghidra's settings.** `analyzeHeadless` is a wrapper that keeps Ghidra's settings in `/tmp/ghidra-<uid>`. Ghidra uses the XDG folders, and Java takes the home folder from the account, not `$HOME`, so without it Ghidra fails for the job's uid, or writes into the project.
- **semgrep** sends no metrics and runs no version check, and keeps its files in `/tmp/.semgrep`.
- **Image size.** About 5 GB with Ghidra and the JDK, against 2 GB before.

Agents may install anything else themselves.

Downloaded tools are pinned to a version and checked against the SHA-256 their release publishes. Change both together. `--build-arg WITH_GHIDRA=0` leaves Ghidra out (about 1 GB). The expected list is `cn_security::sandbox_tools`, and `cnsecurity doctor` checks the image against it.

**Where tools run.** When a run has a container, these all run inside it:
- `ShellExec` and the `cn_capabilities` recon tools;
- the typed tools that start a program: `GhidraDecompile`, `FunctionTable`, `DecompileFunction`, `FindRefs` and `ApkAnalyze`. They go through `cn_core::tools::contained`, which maps paths into the container's `/workspace` from `ContainerShell::mount()`. A path outside the shared folder is refused, and a container that can't say what it mounts is refused rather than bypassed.

`CodeMap` still runs on the host: it only reads source text. A new typed tool that starts a program must use `contained::place()` too.

**The agent's browser.** The `Browser` tool's browser is headless Chromium inside the run's container (`cn_core::sandbox::browser`). It starts on the first `Browser` call, one per run, and the host attaches to it through a loopback-only relay (`docker exec -i … socat`). It closes after 10 minutes idle and when the run ends. A run without a container gets no browser. `live_sandbox_browser_reads_a_page_through_the_job_container` (ignored) checks it against the real image.

**The browser's own container.** When `cn-browser:v1` exists (built from `browser/Dockerfile`: Debian's `chromium-headless-shell`, fonts and `socat`, 683 MB), the browser runs in `<sandbox>-browser` instead of the sandbox (`cn_core::sandbox::browser_box`). It uses the sandbox's network and labels, has no mounts, a read-only root, a private `/tmp`, every capability dropped, no-new-privileges, 1 GB and 256 processes. It is removed when the browser closes and with the sandbox. The startup self-test starts one and checks those walls (`browser_*` checks). `CN_BROWSER_IMAGE=none` keeps the browser in the sandbox.

**Lifecycle.**
- **`--init`.** Containers start with Docker's `--init`, so exited background processes are reaped instead of piling up as zombies against `--pids-limit`.
- **Server.** One container per run, removed when the run ends, plus a sweep every 10 minutes for containers of finished runs and for those left by a dead process.
- **Local app.** The persistent sandbox is **stopped** (not removed) after `[server] sandbox_idle_secs` without a run (default 900; `0` = never) and starts again on the next run.
- **Old volumes.** `cnsecurity doctor` lists sandbox home volumes no container uses, with the command to remove them.

`cargo test -p cn_core --lib live_sandbox_ghidra -- --ignored` checks Ghidra through a real job container. `CN_TEST_SANDBOX_IMAGE` picks the image and `CN_TEST_SANDBOX_MEMORY` the memory.

`CN_SANDBOX_IMAGE` overrides the image. `cn_web` refuses a job when the
container cannot start unless `CN_ALLOW_UNSANDBOXED=1` is set (development
only). That is deliberate: a security scan must not silently fall back to the
host.

## Local persistent sandbox

`cnsecurity serve` keeps **one container per project**, started on its first
run: `<app>-user-<hash of the project folder>` (for CN Security
`cnsecurity-user-…`), with:

- the project's folder → `/workspace` (nothing of the other projects); its
  `.cnsecurity/` folder (the brief, which is the scope) and
  `agent-output/findings.jsonl` mounted **read-only** on top, so only the app
  (FindingsWrite) changes them. Runs write their output under `agent-output/`
  (`cn_security::output`); the rest of the folder is the person's
- named volume `<app>-home-<hash>` → `/home/cnsec`, one per project: a program
  planted there in one engagement never reaches the next; the image's
  programs come first in `PATH`
- its own network `<app>-local-sandbox` (container-to-container traffic off),
  not Docker's default bridge where the person's other containers are
- root **inside** the container, so `apt-get`, `pip`, `go install` work;
  caps `NET_RAW`, `CHOWN`, `FOWNER`, `DAC_*`, `SETUID/GID` (no `NET_ADMIN`);
  `no-new-privileges`; 2 GB / 2 CPUs
- a container made with older settings (label `io.<app>.spec`) is made again
  at its next start; the home volume stays
- local mode runs **one job at a time**; a concurrent request gets HTTP 409

Runs outside a project work in `~/.cnsecurity/scratch`. Renaming or deleting
a project removes its container and home volume.

On Docker Desktop the sandbox can still reach the computer through
`host.docker.internal` (testing your own local app needs it). The local app
therefore answers only with this computer's key (`~/.cnsecurity/local.key`,
0600): the CLI sends it as `x-cn-local-key`, and the browser gets it once from
the link `cnsecurity serve` opens, as an HttpOnly cookie. The app's own folder
is never mounted into a sandbox, and the file tools refuse it
(`cn_security::app_home`).

```bash
docker ps --filter label=io.cnsecurity.user=true
docker rm -f cnsecurity-user-...       # explicit reset; home volume remains
```

## Server per-mission sandbox

`DockerSandbox::launch(mission_id, workdir)` mounts the job's workdir at
`/workspace`, runs as the host uid/gid (`HOME=/workspace`), limits
memory/CPU/PIDs, drops capabilities except `NET_RAW`/`NET_ADMIN`, and sets
`no-new-privileges`. `SandboxContainer` implements `ContainerShell`;
`with_container(...)` routes every `ShellExec` inside the scope through it.
`kill` removes it; `sweep_orphans` only removes this app's stale containers:
ones labelled with another session whose owner process (`owner-pid` label) has
exited. A live second host's containers and the persistent user sandbox (no
session label) are left alone.

A command's result is a `ContainerOutput` (`stdout`, `stderr`, `exit_code`,
`timed_out`), so a failing command reads as failed. The time limit is enforced
inside the container and kills the command's process group; a dropped call (a
user Stop) kills it too. `background: true` is not honoured in a container: the
command runs in the foreground, inside it. A spawned task keeps the container
only through `carry_container`; sub-agents get it that way.

Names/labels:

```
cnsecurity-<mission[:8]>        io.cnsecurity.managed=true
                                io.cnsecurity.session=<process session>
                                io.cnsecurity.mission=<mission id>
cnsecurity-user-<hash>          io.cnsecurity.managed=true
                                io.cnsecurity.user=true
```

## Recording proxy: every program's traffic, paced

Each sandbox runs a recording proxy (mitmproxy with `sandbox/cn_record.py`),
started by the engine (`cn_core::sandbox::recording`) when a run begins.

- **What it records:** the HTTP and HTTPS requests of curl, wget, sqlmap,
  httpx, ffuf, nuclei, Python requests and anything else that honours
  `HTTP(S)_PROXY`. Each one goes into the run's traffic with the browser's
  requests, numbered the same way. The Traffic tab's **Tools** filter shows
  them, a ShellExec result lists the ones its command made, and a finding can
  cite one as its proof.
- **Pacing:** at most `requests_per_second` (default 10) to one host, across
  every run in that sandbox. A 429 or 503 holds the host back for its
  `Retry-After`, or a doubling delay up to a minute.
- **Who can touch it:** the proxy runs as uid 65534. The commands it serves
  can't edit its CA bundle or read its key, and can't change what it reports
  (the report travels over the engine's own `docker exec` stream). In the
  local sandbox commands run as root, so this protects the record from
  mistakes, not from a determined local user.
- **Limits:**
  - A program that ignores the proxy settings is neither recorded nor paced:
    raw sockets (nmap, masscan), or a command that unsets them.
  - Package registries (PyPI, Debian, Go, npm, RubyGems) skip the proxy.
  - The proxy accepts any server certificate, so a program behind it sees a
    valid one. Check certificates with tools that don't use an HTTP proxy
    (`openssl s_client`, `sslscan`).
- **An older image** without the proxy runs as before, without this recording.
- **Live test:** `cargo test -p cn_core --test recording_proxy -- --ignored`.

## Operational notes

- **Docker Desktop** on Windows/macOS; **Docker Engine** on Linux.
- The container is not a boundary against a hostile *host*, but it is the
  boundary between a mission and the host filesystem (only `/workspace`).
- Root inside the local sandbox is intentional for package installs; it is not
  host root. Do not add host mounts beyond `/workspace`.
- Scope/authorization is separate: the container does not know the engagement's
  allowed targets. That belongs in the security pack and the tool gate.
- Firecracker remains an optional Linux-server tier for stronger isolation; the
  desktop/CLI uses Docker.
- Existing user containers keep their old image. Recreate the container after
  changing `sandbox/Dockerfile` (the home volume is preserved).
