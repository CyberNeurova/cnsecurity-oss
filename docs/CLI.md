# `cnsecurity` — user executable

## The terminal app (`cnsecurity chat`)

`cnsecurity` alone, in a terminal, opens it.

```bash
cnsecurity chat -p shop --target https://shop.test     # this computer's engine
cnsecurity login && cnsecurity chat -p shop --cloud     # CN Security's servers
cnsecurity status                                        # what's running, what waits for you
cnsecurity projects | sessions [-p shop] | findings -p shop | report -p shop [--json] [--cloud]
cnsecurity brief -p shop --target https://shop.test --out-of-scope https://shop.test/admin
cnsecurity findings -p shop 3                             # finding 3 in full
cnsecurity keys add cyberneurova                         # type the key (hidden) or pipe it in
cnsecurity keys | keys test 1 | keys remove 1
cnsecurity whoami | logout
```

- **Model keys:** `cnsecurity keys` is Settings → Models & keys in the
  terminal (`--cloud` for the account's keys). A key is typed hidden or piped
  in, never accepted on the command line, and only its last four characters
  are ever shown. A run that can't start for lack of a key says so and
  points here (a local engine also takes `CN_API_KEY`).

- **Where it runs:** a `cnsecurity serve` already on 127.0.0.1:7700, else
  an engine it starts inside itself (its runs stop when you quit); `--cloud`
  uses the account signed in with `login`, shared with the Lite app.
- **A session:** the first message starts one on the project's brief (or
  `--target` / `--scope`; with no scope, only the target); later messages
  are follow-up turns. `-s SESSION` continues one.
- **Sessions:** `/sessions` lists the project's; `/open N` shows its turns
  and last answer and continues it (following its run if one is going).
  On start, sessions anywhere with a card waiting for you are listed.
- **While it works:** a typed line is a note; `/stop`, `/ask <question>`.
  Ctrl-C stops the run; Ctrl-C again (or at the prompt) quits. `/quit`
  during a run on the CLI's own engine asks once, since quitting stops it;
  on `serve` or the cloud the run keeps going.
- **Typing:** in a terminal, the prompt stays at the bottom while the run
  prints above it, with arrow-key editing and history (Up recalls earlier
  lines; kept in `~/.cnsecurity/cli-history`, readable only by you). The
  editor is a patched rustyline (`vendor/rustyline/PATCHED.md`).
- **Project setup:** `/brief` shows the targets, out of scope and
  instructions; `/brief set` changes them one at a time (Enter keeps a part,
  `-` clears it). `cnsecurity brief` does the same from scripts.
- **Findings:** `/findings` numbers them; `/finding N` shows one in full:
  what it is, the proof, the evidence, the impact and the fix.
- **Answers and reports** show as formatted Markdown (plain when piped or
  with `NO_COLOR`).
  Cards: `y` allow, `a` always, `n` deny; anything else isn't an answer.
- **A dropped connection** (Wi-Fi, a proxy's timeout) while a run goes:
  the CLI reconnects for about a minute and carries on where it was; the
  events the server replays aren't shown twice.
- **Piped input** (`echo "…" | cnsecurity chat -p x`): the run is shown to
  its end; a card nobody can answer is refused (a question stops the run).
- `--run-mode ask|auto|plan|manual-edit` (default auto); never bypass.

## The other commands

- `cnsecurity serve` — starts the local web UI on loopback and opens the browser.
- `cnsecurity mission ...` — runs one durable mission in the terminal.
- `cnsecurity models` — a menu of every way to connect a model: your
  CyberNeurova account, a CyberNeurova API key, another provider, your own API,
  or models on this computer. `models list|local|check|pull|use|remove` do the
  same without the menu. `chat --model NAME`, or `/model` in a chat, picks one.
- `cnsecurity update [--check]` — installs the newest version, checked against
  CyberNeurova's signature (`--check` only looks). `cnsecurity --version` says
  which one this is.
- `cnsecurity doctor` — checks the key, gateway models, Docker/image and prints
  the L0–L3 readiness matrix. No completion tokens are spent.
- `cnsecurity bench --suite bench/juice-shop.toml` — runs missions against a
  target with known vulnerabilities and scores them ([BENCHMARK.md](BENCHMARK.md)).
- `cnsecurity approvals keygen|sign|check` — CyberNeurova support's tool for
  protected-site approvals ([PROTECTED_SITES.md](PROTECTED_SITES.md)); a
  mission takes them with `--approval <code>`.

Both mission surfaces use the same engine; the local UI is embedded in the
binary. `cnsecurity` with no arguments prints the launcher.

```bash
cargo build -p cn_cli --release

./target/release/cnsecurity doctor                # framework/layer readiness
./target/release/cnsecurity serve                 # web UI + browser
./target/release/cnsecurity serve --no-open       # print the URL
./target/release/cnsecurity mission --objective "Fix the failing test" --workdir ./run
```

`cnsecurity` with no arguments prints both commands. The old flag-only form
(`cnsecurity --objective ...`) still works.

`config.local.toml` is shared with the web host:

```toml
[api]
key = "sk-cnor-..."
```

`--config <path>` (or `CN_CONFIG`) selects a different file; otherwise the CLI
layers `config.toml` then `config.local.toml`, found next to the binary or in
`~/.cnsecurity/`. The current folder is not searched (see `CONFIG.md`). `--check` validates the key and
model discovery without starting a mission.

## Local web UI

`serve` binds **127.0.0.1:7700** by default, runs single-user with no database
and no login, and refuses a non-loopback `--bind`. `--no-open` is for headless
machines.

The page follows the cyberneurova.com look (light and dark, switchable; it
starts on your system's setting). You enter the target, scope, goal and
profile, and watch the mission in three tabs:

- **Activity**: the phases as steps, each tool call as it starts and ends, and
  what the agent is saying.
- **Findings**: one card per finding, most severe first, filterable by
  severity, with the evidence and the fix.
- **Report**: the Markdown report rendered in the page, with copy and download.

It is one file with nothing loaded from outside, and text from the model or a
target is never parsed as HTML.

Local jobs use a **persistent per-user sandbox**: `~/.cnsecurity/workspace` is
mounted at `/workspace`, tools installed with apt/pip/go survive between jobs,
and only one job runs at a time. Restarting `serve` reuses the container. See
[SANDBOX.md](SANDBOX.md).

## Packs

| Pack | Meaning |
|---|---|
| `generalist` (default) | core's own pack: any software/ops/research task |
| `offensive-web`, `offensive-network` | offensive security packs |
| `research-code` | codebase review / reverse engineering |
| `defensive-web`, `defensive-network`, `defensive-code` | hardening/assurance |
| `security:<mode>:<domain>` | explicit `offensive|defensive|research` × `web|network|code|os` |

Legacy names (`web-pentest`, `networking`, `reverse-engineering`, `code-analysis`)
are accepted as aliases.

## Options that matter

- `--workdir` — mission state at `<workdir>/.cnsecurity/mission.json`, report at
  `<workdir>/report.md`, findings at `<workdir>/findings.jsonl`.
- `--input` — repeatable; target, scope, files or constraints.
- `--max-tasks`, `--max-parallel`, `--max-steps`, `--time-budget-secs` — bounds.
- `--max-output-tokens` — per-call cap (default 4096; cost control).
- `--sandbox` / `--no-sandbox` — Docker sandbox. Security packs default **on**;
  the generalist pack defaults off. `--sandbox` is a **persistent per-workdir**
  user sandbox: tools installed in one mission are available to the next one in
  the same `--workdir`.
- `--require-verified` — a task whose check/verifier rejects it fails the run.
- `--allow-command-checks` — plans may emit `Check::Command` (runs in the
  sandbox when enabled; otherwise the check is rejected).
- `--resume` — continue the mission in `--workdir`; objective, inputs and pack
  come from the durable state.

Configuration: `config.local.toml` / `config.toml` (`--config`, `CN_CONFIG`),
then environment (`CN_API_KEY` or `CN_API_KEY_FILE`, `CN_MODEL`, `CN_PLAN_MODEL`,
`CN_API_BASE`, `CN_SANDBOX_IMAGE`). `--check` prints the effective models and
base without spending completion tokens.

## Your own model key

CyberNeurova models are the default. To run on another provider with your own
key, add `--provider` and name that provider's model:

```bash
ANTHROPIC_API_KEY=... cnsecurity --provider anthropic --list-models
ANTHROPIC_API_KEY=... cnsecurity --provider anthropic --model <model> --objective "..." --workdir ./run
```

| `--provider` | Key variable (or `CN_PROVIDER_KEY`) |
|---|---|
| `anthropic` (Claude, native API with prompt caching) | `ANTHROPIC_API_KEY` |
| `openai` | `OPENAI_API_KEY` |
| `google` (Gemini) | `GEMINI_API_KEY` |
| `xai` (Grok) | `XAI_API_KEY` |
| `mistral` | `MISTRAL_API_KEY` |
| `deepseek` | `DEEPSEEK_API_KEY` |
| `moonshot` (Kimi) | `MOONSHOT_API_KEY` |
| `qwen` (Alibaba Cloud, international) | `DASHSCOPE_API_KEY` |
| `zhipu` (GLM, Z.ai) | `ZAI_API_KEY` |
| `openrouter` | `OPENROUTER_API_KEY` |
| `custom` (any OpenAI-compatible server) | optional; needs `--provider-base` |

- `--list-models` lists what the key can use, with each model's context window
  and output cap, and doubles as a key check. `--check` does the same before a run.
- `--provider-base <url>` (`CN_PROVIDER_BASE`) points at another region (for
  example DashScope or Kimi in mainland China), a proxy, or a local server such
  as Ollama (`http://127.0.0.1:11434/v1`).
- `--plan-model` picks the planner from the same provider; `--max-output-tokens`
  overrides the provider's output cap.
- A rejected key stops the run with "The model provider rejected the API key".

## Sandbox

```bash
docker build -t cn-sec-sandbox:v1 -f sandbox/Dockerfile sandbox
./target/release/cnsecurity --pack security:research:code --sandbox --workdir ./eng ...
```

The container mounts the workdir at `/workspace`, runs as the host uid on Unix,
and is killed when the mission ends. Without the image, the CLI exits before
starting the mission. See [SANDBOX.md](SANDBOX.md).

## Output

Progress goes to stderr (`[phase]`, `[goal n/total]`, `[task]`, `[recover]`,
`[paused]`, `[note]`); the summary names the goal and task counts and the
report path. Exit codes: `0` done, `1` finished with goals it could not
complete, `2` usage/config/startup error, `3` paused (resume to continue).

## Modes, stopping and resuming

`--mode` sets how much the mission may do without asking:

| Mode | What asks |
|---|---|
| `plan` | Nothing runs: the plan is printed and waits for `--resume --approve`. |
| `ask` | Every change (edits and commands). Needs a terminal. |
| `manual-edit` | Every file edit; commands run. Needs a terminal. |
| `auto` (default) | Only destructive actions. With no terminal they are refused. |
| `bypass` | Nothing. |

Scope and other pack rules apply in every mode.

- **Ctrl-C** pauses the mission where it can continue; a second Ctrl-C quits.
- `--resume` continues a paused mission. There is no default time limit; if you
  set `--time-budget-secs` or hit `--max-steps`, the mission pauses and
  `--resume` carries on.
- `--resume --approve` starts the work of a mission waiting in plan mode.
- `--resume --retry` tries the uncompleted goals of a finished-but-failed
  mission again. Goals that were achieved are kept.

A task that fails is diagnosed before it is retried; `[recover]` lines show the
cause and what the harness decided. See [MISSION.md](MISSION.md).
