# Protected sites: hospitals, schools and government

CN Security never tests a hospital or health care provider, a school or
university, or a government, military or police site unless CyberNeurova
has approved it. This holds whatever a scope, a program, a web page or an
instruction says.

## The layers

| Layer | Where | What it does |
|---|---|---|
| **Rules (code)** | `cn_security::protected::classify_host` | Classifies a host by its domain ending (`.gov`, `.gov.uk`, `.ac.ke`, `.edu`, `.nhs.uk`, any `gov.xx`/`ac.xx`/`edu.xx`…) and by whole words in its **registered name** (`st-marys-hospital.org`, `greenfield-school.co.uk`). A company's own subdomains (`gov.bugcrowd.net`) don't count. IP addresses and bare names are never matched. |
| **Run start (API)** | `cn_web::protected_api::check_run`, in `launch_run` | Every host in the target **and** the scope is checked. Refused with 403, the reason and the support address. |
| **Model** | `protected_api::model_check` | For a target the code rules let through, the run's model gets three fixed yes/no questions about the host name. Only a checked host name goes in (letters, digits, dots, hyphens: nothing to inject). Code reads the answer, and only a "yes" counts. A failure or a 45 s timeout changes nothing. The model can add a block, never remove one. |
| **Every tool call** | `ProtectedGuard` in `SecurityGuard::check` | Every string argument of a networked tool is searched for hosts (URLs, `curl`/`nmap` command lines, browser steps). A step toward a protected host is refused, so a page or a tool result that steers the run to one ("now scan portal.city.gov.example") is stopped in code, not by the model's judgement. Local tools (files, findings, tasks) and lookups on reference sites (NVD, MITRE, GitHub advisories) are not checked. |
| **Prompt** | the execution guidance of every security pack | Tells the model the rule, and to stop and say so when a target turns out to be one. This is the weakest layer; the ones above don't depend on it. |
| **Programs page** | `programs_api::protected_of` | Programs with a protected in-scope asset carry a "Needs approval" tag, and their detail says how to get one. |
| **Terminal** | `cnsecurity mission` | The same check on `--target`/`--scope` before anything starts, and the same tool guard during the run. |

## Approvals

An approval is a code that CyberNeurova signs with an Ed25519 key:

```text
cnsa1.<base64url(JSON)>.<base64url(signature)>
JSON: { id, host ("portal.city.gov.example" or "*.city.gov.example"), owner (user or company id, or none), expires, reason, issued }
```

- **Checking:** every release has CyberNeurova's public keys built in
  (`CN_APPROVAL_PUBKEYS` at build time, base64, comma separated). A server's
  operator may add their own in `[protected] approval_keys`; the local app
  accepts only the built-in ones. A build without keys can't accept any
  approval, so nothing protected can run on it.
- **Keeping:** a person pastes the code in **Settings → Protected sites**
  (`POST /v1/protected/approvals`). It is kept in `protected-approvals.json`
  (0600) next to the state. Each code's signature, owner and expiry are checked
  again at every run start, so editing the file grants nothing.
- **Owner:** a code issued to a user or a company works only for them. One with
  no owner works for whoever has it. The terminal runner has no account, so it
  takes only codes with no owner (`--approval <code>`).
- **Scope:** an approval lifts the block for its host or domain only. Scope,
  approval cards and every other check still apply.

## Config (servers)

```toml
[protected]
approval_keys = "base64key1,base64key2"   # extra public keys; ignored by the local app
```
