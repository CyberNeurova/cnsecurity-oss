# Architecture

How the code fits together.

---

## 1. Four layers

```
L3  HOSTS
    cn_cli (cnsecurity) · cn_web (cloud) · desktop
        │  auth, tenancy, rendering, packaging, API/SSE
        ▼
L2  SECURITY
    cn_security: research | offensive | defensive  ×  web | network | code | os
    packs: prompts · policy · scope · findings · report
        │  selects capabilities, interprets observations
        ▼
L1  CAPABILITIES
    cn_capabilities: shell/file/code intel · recon · web · browser
                     binary/mobile · runtime monitoring · evidence
        │  uses runtime primitives
        ▼
L0  CORE
    cn_core: mission state · model I/O · tool runtime · permissions
             context/compaction · sandbox lifecycle · identity
```

Rules:

- **L0 has no security words and no UI.**
- **L1 is reusable outside security** and carries no engagement policy.
- **L2 is security-specific** and is the only layer that knows modes, scope,
  severity, findings and reports.
- **L3 never reimplements the harness**; it supplies config, credentials,
  tenancy, transport and rendering.

---

## 2. Crates

| Crate | Layer | Responsibility |
|---|---|---|
| `cn_core` | L0 | Agent loop, mission harness, tool runtime, permissions, identity, sandbox lifecycle, model clients, context management. |
| `cn_capabilities` | L1 | Shared tools: `BinaryRecon`, `RuntimeMonitor`, `NetworkRecon`, `WebRecon`, `TlsRecon`, `CodeRecon`; Observation schema. |
| `cn_security` | L2 | Modes, domains, packs, prompts, findings tools, scope guard, report guidance, CN Security identity. |
| `cn_web` | L3 | Cloud/local HTTP host, auth, jobs, SSE, legacy three-pass pipeline. |
| `cn_cli` | L3 | `cnsecurity` executable: launcher, `doctor`, `mission`, `serve`; local runtime. |
| `cn_guest_agent` | L1/L3 | Guest agent for the Firecracker tier (Linux). |

Dependency direction:

```
cn_core  ←  cn_capabilities  ←  cn_security  ←  cn_web / cn_cli
```

`cn_core` must never depend on a product crate.

---

## 3. Mission lifecycle

The durable harness is `cn_core::mission`.

```
MissionSpec + MissionProfile + MissionAgent + MissionStore
        │
        ▼
   Plan ──► goal 1 ──► goal 2 ──► … ──► Review ──► Report
              │                            │
              │                            └── objective not met? add goals, go again
              ▼
        Execute ──► Verify ──► (failed / blocked / rejected)
                                   └──► Diagnose ──► retry · fix first · split · give up
```

The harness is goal-driven: it is finished when the objective is met, not when
a number of steps has run. A stop request, a time limit, the per-run call
backstop and an unavailable model service **pause** a mission; `run_mission`
continues it later. See [MISSION.md](MISSION.md).

Key types:

- `MissionSpec`: objective, workdir, pack id, inputs, limits, time budget,
  cancel flag, plan approval.
- `MissionState`: phase, goals/tasks with their attempt history, verification,
  results, and why it is paused if it is; persisted as
  atomic JSON under the identity project dir (`.neurova` desktop default,
  `.cnsecurity` for CN Security).
- `MissionProfile`: pack seam for preamble, plan/decompose/execute/verify/report
  guidance, tool tags, extra tools, tool guard.
- `MissionAgent`: one model step; `HeadlessAgent` is the real implementation.
- `MissionStore`: durable state; resumable.
- `run_mission`: orchestrator; emits `MissionEvent`.
- `Check`: deterministic file/command checks; command checks are opt-in.

Hosts call `run_mission`; they should not implement their own planner/worker
loop.

---

## 4. Tool execution

Tool registry = built-in core tools + host/pack `extra_tools`.

Flow for one model tool call:

```
model tool call
  → tool_guard.check(tool, args)          [L2 scope/authorization; every mode]
  → run mode: plan refuses changes
  → permission/approval gate              [ask · manual-edit · auto · bypass]
  → registry lookup
  → sandbox routing (container or host)
  → ToolResult
  → model context
```

Pack tool seam:

- `HeadlessConfig.extra_tools: Vec<Arc<dyn Tool>>`
- `SharedTool` adapts `Arc<dyn Tool>` into the `Box<dyn Tool>` registry.
- `MissionProfile::extra_tools()` supplies pack tools.
- `StepPolicy.extra_tools` carries them through the mission agent.
- `HeadlessAgent` merges base host tools with pack tools; planners get no extra
  tools.
- Extra tool schemas are added to the native tool array.

Tool guard:

- `cn_core::tools::ToolGuard::check(tool, args)`.
- `HeadlessConfig.tool_guard`; `MissionProfile::tool_guard(&spec)`;
  `StepPolicy.tool_guard`.
- Engine checks it before executing; a denial becomes a failed tool result.
- `cn_security::scope::ScopeGuard` implements domain/subdomain, URL, IP, CIDR,
  passive-only and ShellExec target checks.
- The scope text has sections: lines under
  "In scope:" are allowed; lines under "Out of scope:" are refused even under an
  allowed wildcard; lines under "Instructions:", "Program:", "Rules:", "Other
  assets in scope:" and the like are for the model and never become targets.
  Text with no headings works as before. A project's brief and a program's
  scope are written in this form, with instructions quoted ("> ") so they
  can't open a section.

Capability tags:

- `Tool::tags()` (default `tags_for(name)`).
- `HeadlessConfig.tool_tags` filters tagged tools per pack.
- Untagged tools stay available.
- `recon` marks shared L1 investigation tools.

---

## 5. L1 shared capabilities

`cn_capabilities` is the home for anything reusable across modes and outside
security. Current:

- `BinaryRecon` — reconkit decompiled-corpus hunt.
- `RuntimeMonitor` — Frida live-process trace.
- `NetworkRecon` — subfinder (passive subdomains), dnsx (resolution), nmap
  (ports/service versions).
- `WebRecon` — httpx JSON, curl fallback.
- `TlsRecon` — openssl certificate subject/issuer/dates/SAN.
- `CodeRecon` — languages, manifests, entry points, sensitive files.

All return the shared `Observation` schema:

```
Observation
  kind: asset | service | endpoint | tls | code-asset
  asset/service/endpoint/tls payload
  evidence: summary + command excerpt
  provenance: capability, tool, command, target, timestamps, active
  confidence: low | medium | high
```

An observation is **not** a finding. L2 decides severity, interpretation and
reporting.

Still in `cn_core` and targeted for L1: `CodeMap`, web/browser tools, binary
tools, and other shared primitives.

---

## 6. L2 security layer

`cn_security`:

- `Mode`: research / offensive / defensive.
- `Domain`: web / network / code / os.
- `SecurityProfile`: pack id `security:<mode>:<domain>`; implements
  `MissionProfile`.
- Packs in `cn_security/packs`:
  - offensive web
  - offensive network
  - offensive code / RE
  - research code
  - defensive code
- Generic fallback for domains without a detailed prompt pack.
- Findings tools (`FindingsWrite`, `FindingsRead`) supplied through
  `extra_tools`.
- `ScopeGuard` supplied through `tool_guard`.
- Report guidance targets `report.md`; findings are `findings.jsonl`.
- CN Security `AppIdentity` (data dirs, keyring, bridge :8788).

Modes are **not layers**. They are policy/interpretation columns over the same
capabilities. Recon is an L1 engine plus an L2 phase; the same engine serves
attack-surface mapping (offensive), exposure inventory (defensive) and
evidence/context gathering (research).


---

## 7. L3 hosts

### CLI / local (`cn_cli`)

- `cnsecurity` launcher.
- `doctor`: identity, config, key, gateway models, Docker, image, L0–L3 matrix,
  pack coverage.
- `mission`: pack, `--target`/`--scope`, inputs, limits, budgets, persistent
  `--sandbox`, resume.
- `serve`: embedded local UI, loopback only, single-user, no DB/login, persistent
  user sandbox, one job at a time.
- Split plan/work models; planner cheap.
- Local sandbox = `cn_core::sandbox::user::UserSandbox` (persistent per workdir).

### Web (`cn_web`)

Current:
- Axum, in-memory job store, in-process SSE.
- Per-job Docker container.
- Postgres for auth/companies/scope.
- `/v1/jobs`, `/v1/jobs/:id/{stream,findings,report}`, `/v1/profiles`,
  `/health`.
- Auth: server requires DB; start job auth; owner-scoped reads/stream; SSE
  `?token=`.
- Local mode: loopback, no DB, tokenless.
- Legacy planner → workers → reporter pipeline.

### Desktop

`desktop` opens the same local app in a window of its own.

---

## 8. Sandboxing

### Local / CLI

- `UserSandbox`: one persistent container per workdir.
- `/workspace` = host workdir; `/home/cnsec` = named volume.
- Root inside for package installs; host only through the bind mount.
- One job at a time; workspace ownership restored after the job.
- Caps: `NET_RAW`, `NET_ADMIN`, `CHOWN`, `FOWNER`, `SETUID`, `SETGID`,
  `DAC_OVERRIDE`, `DAC_READ_SEARCH`; `no-new-privileges`.
- Image includes recon tools, Go/Node/Ruby/Python/compilers.

### Server per job

- `DockerSandbox`: one container per job, host uid, ephemeral.
- Names/labels scoped to the app; sweep only own stale containers.
- Fail closed if Docker/image is unavailable.

### Egress gateway (Docker, local and server)

- Every sandbox (the local project sandbox and the server's per-run one) has
  no network of its own (`--network none`). An engine-run privileged helper
  joins it to its own gateway container (`<sandbox>-gw`, `sandbox/egress/`)
  with a veth cable (`link.sh`); the run's browser container gets a second cable.
- The gateway, outside the sandbox's reach, is the only way out:
  DNS answers only allowed names (dnsmasq); packets are forwarded only to allowed
  addresses (iptables `CN-ALLOW`); the recording proxy (`cn_record.py`, moved
  here from the sandbox) lets through allowed hosts with any method, package
  hosts with GET/HEAD only, and the browser's GET/HEAD to any host (page assets).
  Wrong source addresses on a cable are dropped.
- The host applies each run's policy (`cn_security::scope::egress_policy`:
  the scope, its out-of-scope list, `PACKAGE_HOSTS` read-only) before anything
  runs; if it can't, the run doesn't start. Without the `cn-egress` image a
  sandbox runs on its old network, as before, with a warning in the log.
- Residual: DNS lookups of allowed names only; no DNS tunnel to arbitrary names.

### Scope vs isolation

- Scope guard is policy (can be evaded by a crafted command).
- The egress gateway is enforcement (network boundary outside the sandbox).
- Firecracker adds the kernel boundary (a separate kernel per run).
- All are wanted for the online product.

---

## 9. Identity and configuration

`cn_core::identity::AppIdentity` is host-set:

- data/config/cache/logs names
- keyring service
- env prefix
- user-agent prefix
- browser bridge port
- native-host prefix
- project dir (`.neurova` / `.cnsecurity`)

Core default = CyberNeurova Desktop identity. `cnsecurity` sets CN Security
identity. This keeps data/keyring/bridge separate when both apps are installed.

Config:
- tracked `config.toml` (keyless)
- gitignored `config.local.toml` overlaid, key allowed only from a private
  (0600) file
- environment overrides
- `CN_HOME` test/scratch sandbox
- server requires `DATABASE_URL`; local `cnsecurity serve` has none.

Details: [CONFIG.md](CONFIG.md).

---

## 10. Model gateway

- OpenAI-compatible chat completions.
- Default OpenRoute; provider-agnostic.
- `/v1/models` discovery shared by CLI and web; context/output/vision/reasoning
  metadata.
- Host supplies completer; with an injected completer the keyring is not used.
- Planner uses a cheaper model in CLI/web.
- Context compaction uses the learned window, not a hardcoded 20K.

---

## 11. State and evidence

Mission state:
- atomic JSON under the identity project dir.
- resumable after restart.
- per-mission store, not a global.

Evidence:
- observations (L1)
- findings JSONL (L2)
- report markdown (L2/harness)
- artifacts


---

## 12. Security boundaries

- **Authorization**: operator must own/approve target and scope.
- **Approval gate**: risky tools require permission; no bypass.
- **Scope**: L2 guard before active tools; shell/url/host/CIDR checks.
- **Sandbox**: Docker now; Firecracker online.
- **Tenancy**: auth, company scope, owner checks; target queue/quotas.
- **Secrets**: local config; server env/secret mount; never in prompts/reports.
- **Findings/report**: evidence-backed; no fabricated checks.

---

## Findings need proof the run observed

Every finding except `info` carries a `proof_quote`: text copied exactly from
something a tool returned in the run (a command's output, a captured response,
a file it read, a recon result). `cn_security::proof::RunProof` keeps what the
run observed: the web host feeds it every tool result through the engine's
`tool_observer` (sub-agents included) and the run's browser traffic.
`FindingsWrite` refuses a finding whose quote isn't there, and records where it
was found (`proof_source`). Never proof: files the run wrote and reads of them,
notes, views, charts, and a quote that is only in a command that made no request
(`echo`). Info items are leads and facts; they need no quote and are reviewed
apart (Info review), never counted. Findings whose proof doesn't check out (old
ones, or from a host without the check) are shown under "Not proven" and left
out of every count.
