# Security packs

L2 owns the mode × domain packs. The prompt data lives in
`crates/cn_security/packs/` and is compiled into the binary (`include_str!`), so
the CLI/desktop do not need a profiles directory.

| Mode × domain | Pack | Status |
|---|---|---|
| offensive × web | `web-pentest.toml` | domain pack |
| offensive × network | `networking.toml` | domain pack |
| offensive × code | `reverse-engineering.toml` | domain pack |
| research × code | `code-analysis.toml` | domain pack |
| defensive × code | `code-analysis.toml` | domain pack |
| everything else | generic mode rule | generic |

A pack renders three things into the core mission:

- `preamble` — role, mode rule, target/scope
- `plan_guidance` — the domain planner prompt (plus the CVE-triage chain for
  offensive/research)
- `execute_guidance` — the worker preamble with target/scope, task, phase and
  findings schema
- `report_guidance` — the domain report shape; the harness writes `report.md`

Run from the CLI:

```bash
cnsecurity mission \
  --pack security:offensive:web \
  --input https://example.test \
  --input "Only example.test; authorized" \
  --objective "Assess the target" \
  --workdir ./engagement --sandbox
```

`cnsecurity doctor` prints which combinations have a domain pack and which are
generic.
