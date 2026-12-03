# Assets and coverage

Each project keeps `assets.json`: what its runs found to test, and which
checks were done on each. "What's left" is then a list, not a guess.

## How assets get in

The `Assets` tool (part of every security pack) reads scanner output the agent
saved in the project folder. The format is recognised from the content.

| Tool | Save it with | Becomes |
|---|---|---|
| nmap | `-oX scans/nmap.xml` | hosts that are up, and their open ports (service, product, version) |
| httpx | `-json -o scans/httpx.json` | live addresses with status, title, technologies |
| ffuf | `-of json -o scans/ffuf.json` | the paths it found, with status |
| nuclei | `-jsonl -o scans/nuclei.jsonl` | **leads** on the matched address, to confirm (never findings by themselves) |

`Assets add {asset}` records a URL the agent found another way. The same asset
seen twice is merged, and its sources are kept.

## Coverage

| Kind | Standard checks |
|---|---|
| Address (`url`) | injection, xss, access-control, auth, misconfig |
| Service | known-vulns, auth, misconfig |

- **Recording a check:** `Assets mark {asset, check, result, note}`. The result
  is `clean`, `finding`, `blocked` or `skipped`. Other check names are allowed
  too.
- **Gaps:** `Assets gaps` lists what isn't checked yet. Every security step is
  told to look at it before calling the work done.

## In the app

The project page shows **Assets and coverage**:
- counts of hosts, services and addresses;
- the share of standard checks done;
- the scanner leads;
- each asset's checks, done or still to do. "Still to test" is the default
  view.

API: `GET /v1/projects/:name/assets`.

## Limits

- **Formats:** only the four above for now. The nmap reader handles nmap's own
  XML, not hand-edited files.
- **Size:** files over 50 MB are refused, and a project keeps at most 20,000
  assets.
