# Configuration

A tracked `config.toml` with a private, gitignored `config.local.toml` overlay;
environment variables still win. Unknown fields are errors, so a typo fails at
startup instead of being silently ignored.

## Who sets what

Config files are for the **operator** of a server (or the one person running
the local app). Everything a **user** sets is done in the app, on the web,
stored per person and never written to a config file. When a section is
added, its settings go on one side or the other by this rule.

| Set by | Where | What |
|---|---|---|
| Operator | `config.toml`, `config.local.toml`, environment | The model gateway and its service key (optional), the default models and the names customers see (`[models.names]`), run limits (`max_runs`, `max_runs_per_user`, time limits), the bind address, state folder, database, profiles folder |
| Operator | Environment or a secret file only | Master keys: `CN_KEYS_KEY` (model keys and platform tokens), `CN_ACCOUNTS_KEY` (saved logins); `DATABASE_URL` |
| User | Settings → Models & keys | Their own CyberNeurova API key and other providers' keys; company keys and the company's allowed providers (admins) |
| User | Settings → Saved logins | Accounts the agent's browser signs in with |
| User | Programs page | Their HackerOne token, for private programs |
| User | The composer, per session | Mode, focus, approvals, time limit and model for a run |
| User | Settings → General | Theme and display (kept in the browser) |

A server needs **no service key**: without one, each person runs CyberNeurova
models on their own CyberNeurova API key, added in Settings. With both, a
person's own key is used for their runs.

## Precedence

`environment > config.local.toml > config.toml > built-in defaults`

The local file overrides only the keys it sets; base `[server]`, `[models]` and
`[profiles]` settings survive.

## Where files are loaded from

1. `$CN_CONFIG` (or the CLI's `--config`) — one explicit path; startup fails if
   it is missing or unreadable. No local overlay is applied.
2. Otherwise `config.toml` and `config.local.toml` are each taken from the first
   folder that has them:

   | Host | Folders, in order |
   |---|---|
   | `cnsecurity` CLI and `cnsecurity serve` (your own machine) | next to the binary, then the app home (`~/.cnsecurity`, or `$CN_HOME`) |
   | `cn_web` server | next to the binary, then the working directory, then `crates/cn_web/` (dev) |

The CLI and `serve` **do not read config from the working directory**. They are
run from whatever folder you are in, and a `config.toml` there (in a project
you cloned, for example) could point `[api] base` at another server, which
would then receive your API key. If such a file is present it is reported as
not loaded; pass it with `--config` / `CN_CONFIG` if it is yours. A server keeps
the working directory because its operator chooses where it starts.

Merge order is base then local. The local file is gitignored.

## Secrets

Put the service key in **`config.local.toml`**, not the tracked `config.toml`:

```toml
# config.local.toml — chmod 600, gitignored
[api]
key = "sk-cnor-..."
```

```bash
chmod 600 config.local.toml
```

An inline `[api] key` is accepted only from a group/world-inaccessible file.
On Unix, a 0644 file is refused with a `chmod 600` message; the tracked
`config.toml` is checked out 0644, so a committed key fails rather than leaks.

Other supported sources, in precedence order:

- `CN_API_KEY` (or `[api] key_env` naming another variable)
- `CN_API_KEY_FILE` / `[api] key_file` — a mounted secret file, trimmed
- the inline `[api] key` above

The resolved key is redacted from `Debug`, never logged, and a group/world-
readable `key_file` logs a warning advising `0600`. For a deployed server,
prefer a mounted secret or an environment file over an inline key.

## Reference (web host)

```toml
[api]
base = "https://openroute.cyberneurova.com"
# key_env = "CN_API_KEY"
# key_file = "/run/secrets/cn_api_key"
# Prefer config.local.toml for a local inline key.

[models]
worker = "cyberneurova/glm5.3"
planner = "cyberneurova/qwen3.8-flash"
# Optional override. The host learns context_length / max_output_tokens from
# {base}/v1/models at startup; set this only for a gateway that omits them.
[models.windows]
# "cyberneurova/glm5.3" = 262144

[server]
bind = "127.0.0.1:7700"
subcall_permits = 5      # 1..=256, per job
max_scan_secs = 1800     # 60..=86400
sandbox_idle_secs = 900  # local app: stop the sandbox after this long without a run; 0 = never

[profiles]
dir = "profiles"
```

At startup the host calls `GET {base}/v1/models` with the service key and records
each model's `context_length`, `max_output_tokens`, vision and reasoning flags;
`[models.windows]` overrides a value if the gateway omits it. A failed discovery
is logged and non-fatal.

Validation: `base` must be https (http only on loopback), `DATABASE_URL` must be
`postgres://` or `postgresql://`, the profiles directory must exist, and each
model window must be `1..=10_000_000`. All problems are reported together.

Environment overrides: `CN_CONFIG`, `CN_API_KEY`, `CN_API_BASE`, `CN_MODEL`,
`CN_PLAN_MODEL`, `CN_BIND`, `CN_SUBCALL_PERMITS`, `CN_MAX_SCAN_SECS`,
`CN_SANDBOX_IDLE_SECS`, `CN_PROFILES_DIR`, `CN_UPDATE_CHECK` (0: the local app
never looks for updates by itself), `DATABASE_URL`, `CN_ALLOW_INSECURE_DEV`.

`cn_web` **server mode requires `DATABASE_URL`**. A configured-but-unreachable
database aborts startup; it is never treated as an auth bypass. The explicit
`CN_ALLOW_INSECURE_DEV=1` escape hatch runs the server without auth for local
development only. `cnsecurity serve` is local mode: loopback, single-user, no
database, no login.

In server mode, job reads and the SSE stream require the user's Bearer token.
`EventSource` cannot set headers, so `/v1/jobs/:id/stream` also accepts
`?token=<access-token>`; findings/report accept either. A job is visible only to
its owner (404 otherwise, so IDs do not leak across companies). The shipped
nginx config logs requests without their query string, so a stream token is
not written to the access log.

A job request is held to the server's limits: `time_limit_secs` must be within
`60..=max_scan_secs`, and in server mode `model` must be one the operator
declared (the configured worker or planner model, a `[models.windows]` entry,
or the profile's override). Local mode takes any model. With a database, every
user's target is checked against their company's allowed targets; no user id
is exempt.

## Where a server keeps its state

`cn_web` in server mode is not a user's app, so it keeps nothing in a home
folder (`~/.cnsecurity` belongs to the CLI and desktop). Everything goes under
one state folder: `[server] state_dir` (relative to the config file), or
`CN_STATE_DIR`; default `state/` next to the config file. It is created 0700.

```
state/
  jobs/<job id>/     one workspace per job, mounted into that job's sandbox
  engine/            the engine's own files (caches, per-project data)
  logs/              the platform log (below)
  accounts/          saved logins, encrypted (below)
```

`cnsecurity serve` (local, single-user) is unchanged: it uses
`~/.cnsecurity/workspace`, and keeps its log in `~/.cnsecurity/logs`.

## Saved logins

Accounts the agent's browser can sign in with (Settings → Saved logins) are
kept per person in `accounts/<user>.vault` (0600, folder 0700), encrypted with
AES-256-GCM; the person's id is bound into each file, so one person's file
can't be read as another's. The key:

- `CN_ACCOUNTS_KEY`: 32 bytes, base64 (`openssl rand -base64 32`). A server
  must set it, from its secret store; without it, saved logins are off there,
  since a key on the same disk as the vault protects nothing.
- Locally, without it, `cnsecurity serve` makes `~/.cnsecurity/accounts.key`
  (0600) once and keeps using it. Losing it loses the saved passwords (the
  sessions too): add them again.

The API never returns a password, a code secret or a session's contents. A
run sees only the accounts whose sign-in page its scope covers; the model gets
their names and user names, and the engine fills the password itself.

## Own model keys

CyberNeurova models are the default. People and companies may also add their
own keys for Claude, OpenAI, Gemini, Grok, Mistral, DeepSeek, Kimi, Qwen, GLM,
OpenRouter or an OpenAI-compatible server (`/v1/model-keys`); a run on a
`provider:model` model uses them.

**Where they are kept:**
- **Server with `DATABASE_URL`:** in `cnsecurity.model_keys`. Apply
  `db/migrations/002_model_keys.sql`.
- **Otherwise:** in `model_keys.json`, in the app's home folder locally or
  the state folder on a server, readable by this user only.

Every key is sealed with AES-256-GCM and bound to its record, owner and
provider. The master key:

- `CN_KEYS_KEY`: 32 bytes, base64 (`openssl rand -base64 32`). A server
  must set it, from its secret store, and back it up **apart from the
  database**: without it no stored key can be opened. Without `CN_KEYS_KEY`, own keys are off on a
  server.
- Locally, without it, `cnsecurity serve` makes `~/.cnsecurity/model_keys.key`
  (0600) once and keeps using it.

**What the API does:**
- **On save:** a key is checked by listing the provider's models. A rejected
  key isn't saved.
- **After that:** the API returns only a key's last four characters.
- **Company keys:** owners and admins manage them; members run on them but
  never see them. `PUT /v1/model-keys/policy` limits which providers a
  company's runs may use.
- **Provider addresses:** on a server, a custom address must be a public
  https address. Loopback, private, link-local and metadata addresses are
  refused; the local app may use `http://127.0.0.1` (Ollama, LM Studio).

## The platform log

What the platform does and why it fails is kept as JSON lines, one file per
day (`YYYY-MM-DD.jsonl`), for 14 days; a day's file stops taking `info`
records past 100 MB so warnings and errors always fit. The folder is created
0700. `CN_LOG_DIR` puts it elsewhere.

Each record names its `area` (run, model, tool, scope, approval, policy,
sandbox, browser, api, ui, server), an `event`, and where it happened (`run`,
`session`, `project`, `user`), with a duration in `ms` where there is one.
Kept: run start and end (with the outcome and why it paused or failed), every
model call (time, failures), every step (failures and refusals in full),
model slowdowns and retries, approvals, sandbox failures, API errors and slow
requests, errors in people's pages (at most 30 a minute), and panics.
Secrets (authorization headers, cookies, tokens, keys, passwords, passwords in
URLs) are removed before a record is written.

People read it in Settings → Diagnostics (a summary and the records) and as
"Why?" on a run that didn't finish. On a shared server each person sees only
their own records; the files hold everything, for the operator.

## Runs at once

Sessions run side by side: in one project, or across the offensive, defensive
and research sections. Each run has its own mission state and report
(`<project>/.cnsecurity/runs/<run>.mission.json` and `.report.md`); the
project's `report.md` shows the latest finished run's. A session's own turns
are one at a time.

| Setting | Env | Default | Meaning |
|---|---|---|---|
| `[server] max_runs` | `CN_MAX_RUNS` | 12 | Runs going at once on this host, everyone together |
| `[server] max_runs_per_user` | `CN_MAX_RUNS_PER_USER` | 3 | Runs going at once for one person |

A run over either limit is refused with a message saying so; it isn't queued.
Each run's sub-agents share `subcall_permits`, and the model service's own
limits still apply: several runs on CyberNeurova's API share the account's
background-request allowance.

# base   = "https://chat.cyberneurova.ai"         (default)
# scopes = "profile email subscription"           (default)
# cloud  = "https://cnsecurity.cyberneurova.ai"   (local app: where keys are saved)
```

- **Web:** a confidential client. Its secret comes only from
  `CN_SIGNIN_SECRET`, never a file, and is sent as HTTP Basic auth.
  Signing in sets an HttpOnly, Secure, SameSite=Lax session cookie;
  `/auth/login`, `/auth/callback` and `/auth/logout` handle it. API callers
  may send the account's own `cnat_…` token as a Bearer token, which is
  checked with `/userinfo` and cached for five minutes. A change from another
  site's page is refused.
- **Local app:** a public client with PKCE, on by default with CN Security's
  own client `cyberneurova_cnsecurity_desktop` (no secret, so it is safe in
  an open-source build); `client_id = ""` turns sign-in off. The redirect is
  `http://127.0.0.1:<port>/callback`. It stays single-user; signing in lets a
  person save their own keys to their account (**Save to my account** in
  Models & keys). A key is sent once, over https, to their account on `cloud`.
  A custom endpoint's key stays on the computer.
- **Sessions** are kept in memory for now, so a server restart signs people
  out.

## Backup models

```toml
[models]
fallbacks = ["glm5.3"]                # tried in order when a run's model fails
```

A person's own choice (Settings → Models & keys) replaces these for their
runs.

## Pacing the sandbox's programs

```toml
[server]
requests_per_second = 10              # to one host, from curl/sqlmap/nuclei…; 0 = no pacing
```

Env: `CN_REQUESTS_PER_SECOND`. The terminal runner takes
`--requests-per-second` or `[engine] requests_per_second`. See
[SANDBOX.md](SANDBOX.md#recording-proxy-every-programs-traffic-paced).

## Protected sites

Hospitals, schools and government sites are refused unless CyberNeurova
approved them (see [PROTECTED_SITES.md](PROTECTED_SITES.md)). A server's
operator may add public keys of their own; the local app accepts only the ones
built into the release.

```toml
[protected]
approval_keys = ""                    # base64 Ed25519 public keys, comma separated
```
