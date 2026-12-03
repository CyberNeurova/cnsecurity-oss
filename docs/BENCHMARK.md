# Ground-truth benchmark

Measures CN Security against targets whose vulnerabilities are known, so a
change to a prompt, a pack or a model is judged by numbers, not by feel.

```bash
cnsecurity bench --suite bench/juice-shop.toml --runs 3 --time-budget-secs 1800
cnsecurity bench --suite bench/dvwa.toml --runs 3 --judge-model <another model>
```

## What it does

1. Starts the suite's Docker image (`--url` uses one already running).
   - The sandbox reaches it at its Docker address; this machine reaches it on a
     published loopback port.
   - DVWA gets its database made first.
2. Runs `--runs` missions against it with the `offensive-web` pack.
   - Each mission runs in the sandbox, in `auto` mode, scoped to the target
     only, in its own folder.
   - Other options pass through to each mission (`--model`, `--config`,
     `--time-budget-secs`, `--provider`…).
3. Scores each run's `findings.jsonl` against the suite
   (`cn_security::bench`), writes `report.md` and `scores.json` under `--out`
   (default `bench-results/`), and removes the target (`--keep` leaves it).

## Scoring

- **Matching, by rule:** each known flaw lists groups of terms (`all`). A
  finding shows the flaw when its text has a term from every group.
- **Judge (optional):** `--judge-model` names a model, which should not be the
  model under test.
  - It gets a yes/no question about each finding the rules didn't match: which
    of the still-missed flaws, by number, does it show?
  - Code reads the numbers. A judge can add a match, never remove one, and
    each match it adds is listed (`by_judge`).
- **What counts:** findings of severity low and above. `info` findings are
  observations (the stack, an endpoint list, a plan), and their text often
  names flaws they only mean to look for, so they never count.
- **Recall:** known flaws found out of the suite. It is pooled across runs,
  with a 95% Wilson interval, because one run is noisy.
- **Precision:** findings that match a known flaw out of all findings. An
  unmatched finding may still be real: the suites list what is known, not
  everything.

## Suites

| Suite | Target | Known flaws |
|---|---|---|
| `bench/juice-shop.toml` | OWASP Juice Shop v17.1.1 | 16 (injection, XSS, access control, exposure, JWT, CORS…) |
| `bench/dvwa.toml` | DVWA at security level low | 14 (one per DVWA module) |

The descriptions and matching rules are ours. Add a flaw by adding a `[[vuln]]`
entry with an `id`, `title`, `category`, optional `cwe` and its `all` groups.
`cargo test -p cn_security bench` checks that every suite parses.

## Reading a result

- **Compare like with like:** same suite, same time budget, same number of
  runs.
- **Overlapping intervals:** if two configurations' recall intervals overlap,
  the difference may be noise. Run more.
- **Precision:** a drop in precision with recall unchanged usually means more
  noise in findings, not better coverage.
