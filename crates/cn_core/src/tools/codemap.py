#!/usr/bin/env python3
"""Polyglot code-map / symbol extractor + call-graph + interest ranking.

Pillar A of codebase comprehension, the reconkit method applied to SOURCE:
  1. inventory every symbol (function/class/struct) with file:line  ("what's where")
  2. approximate call graph (who-calls-whom) + fan-in                 ("how it connects")
  3. interest ranking — input sources × dangerous sinks × fan-in × size
     → a START-HERE shortlist of the functions most worth reading (review/security)

Zero deps (regex per language) so it runs anywhere Python does. Approximate, not
an AST — good enough to navigate by and to focus a review; a tree-sitter upgrade
can sharpen it later.

Usage:  python codemap.py <root> [--json out.json] [--top N]
"""
import sys, os, re, json, argparse, subprocess

def _p(*pats):
    return [(k, re.compile(p)) for k, p in pats]

LANGS = {
    ".py":  ("python", _p(("class", r"^\s*class\s+(?P<name>\w+)"),
                          ("func",  r"^\s*(?:async\s+)?def\s+(?P<name>\w+)"))),
    ".rs":  ("rust",   _p(("struct", r"^\s*(?:pub\s+)?struct\s+(?P<name>\w+)"),
                          ("enum",   r"^\s*(?:pub\s+)?enum\s+(?P<name>\w+)"),
                          ("trait",  r"^\s*(?:pub\s+)?trait\s+(?P<name>\w+)"),
                          ("impl",   r"^\s*impl(?:<[^>]*>)?\s+(?P<name>[\w:<>]+)"),
                          ("fn",     r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+(?P<name>\w+)"))),
    ".js":  ("js",     _p(("class", r"^\s*(?:export\s+)?class\s+(?P<name>\w+)"),
                          ("func",  r"^\s*(?:export\s+)?(?:async\s+)?function\s+(?P<name>\w+)"),
                          ("arrow", r"^\s*(?:export\s+)?const\s+(?P<name>\w+)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>"))),
    ".go":  ("go",     _p(("type", r"^\s*type\s+(?P<name>\w+)\s+(?:struct|interface)"),
                          ("func", r"^\s*func\s+(?:\([^)]*\)\s*)?(?P<name>\w+)"))),
    ".java":("java",   _p(("class",     r"^\s*(?:public|private|protected|\s)*class\s+(?P<name>\w+)"),
                          ("interface", r"^\s*(?:public|private|protected|\s)*interface\s+(?P<name>\w+)"),
                          ("method",    r"^\s*(?:public|private|protected|static|final|\s)+[\w<>\[\]]+\s+(?P<name>\w+)\s*\([^;]*\)\s*\{"))),
    ".c":   ("c",      _p(("func", r"^\s*(?:[\w\*]+\s+)+(?P<name>\w+)\s*\([^;{]*\)\s*\{"))),
    ".cpp": ("cpp",    _p(("class",  r"^\s*(?:class|struct)\s+(?P<name>\w+)"),
                          ("func",   r"^\s*(?:[\w:<>\*&]+\s+)+(?P<name>\w+)\s*\([^;{]*\)\s*(?:const\s*)?\{"))),
}
# Same symbol patterns, but the language named for what it is: a TypeScript
# project summarised as `js` gave the agent the wrong picture of the stack.
LANGS[".ts"] = LANGS[".tsx"] = ("ts", LANGS[".js"][1])
LANGS[".jsx"] = LANGS[".js"]
for e in (".h", ".cc", ".cxx", ".hpp"): LANGS[e] = LANGS[".cpp"]

# C/C++: the function pattern also matches `} else if (x) {`, `constexpr ... (`
# and annotation macros like `GUARDED_BY(mu)`, which then topped the fan-in and
# "start here" lists. Keywords and ALL_CAPS names (macros, by convention) aren't
# functions.
C_NOT_FUNCS = {"if", "for", "while", "switch", "return", "sizeof", "catch", "else", "do",
               "case", "constexpr", "consteval", "static", "virtual", "template", "typename",
               "operator", "decltype", "alignof", "alignas", "noexcept", "static_assert",
               "defined", "new", "delete", "throw", "using", "namespace", "explicit", "inline"}
C_MACRO = re.compile(r"[A-Z][A-Z0-9_]*")

SKIP_DIRS = {".git", "node_modules", "target", "build", "dist", "__pycache__",
             ".venv", "venv", "vendor", "third_party", ".neurova", "out", "coverage",
             "bin", "obj", "Pods", "DerivedData", "site-packages", "env"}
# A file this big is generated or minified (a bundle, a lockfile, a dump) — never
# a hand-written source worth mapping, and slow to read + regex line by line.
MAX_FILE_BYTES = 1_500_000


def _git_files(d):
    """Source files of the git repo at/above `d` — tracked + untracked-but-not-
    ignored (so every build/output dir in .gitignore is skipped for free). `None`
    when `d` isn't in a repo or git isn't available. Measured on the desktop repo:
    0.07s for its 568 files vs a 3.0s walk past ~117,000 files on disk."""
    try:
        # This script runs WITHOUT a console (the engine starts it CREATE_NO_WINDOW),
        # so a console child like git would get a fresh console window of its own:
        # a black window flashing up on every re-map. Keep git windowless too.
        flags = 0x08000000 if os.name == "nt" else 0  # CREATE_NO_WINDOW
        r = subprocess.run(["git", "-C", d, "ls-files", "-co", "--exclude-standard", "-z"],
                           capture_output=True, timeout=30, creationflags=flags)
    except Exception:
        return None
    if r.returncode != 0:
        return None
    out = []
    for rel in r.stdout.decode("utf-8", "ignore").split("\0"):
        # A repo that COMMITS vendor/, third_party/, build output... still skips it,
        # same as the walk. The last part is the file name (or a nested repo / an
        # untracked dir ending in "/"), so only the parent dirs are checked.
        parts = rel.rstrip("/").split("/")
        if rel and not any(p in SKIP_DIRS for p in parts[:-1]):
            out.append(os.path.join(d, rel))
    return out


def list_source_files(root, depth=0):
    """Every candidate file under `root`. A git repo is listed by git (fast; skips
    ignored output). A plain folder is walked, skipping tool/hidden dirs — and each
    NESTED repo inside it is listed by git instead of walked (a parent folder holding
    18 repos made the old full walk run past 120s).

    git reports a nested repo (and an untracked directory it won't descend into) as
    ONE entry ending in "/" — e.g. a workspace folder that is itself a repo holding
    18 product repos. Those entries are expanded here, or the map would silently
    leave every nested repo out."""
    files = _git_files(root)
    if files is not None:
        out = []
        for f in files:
            if f.endswith("/") or f.endswith("\\"):
                if depth < 3:
                    out.extend(list_source_files(f.rstrip("/\\"), depth + 1))
            else:
                out.append(f)
        return out
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        if dirpath != root and os.path.exists(os.path.join(dirpath, ".git")):
            nested = _git_files(dirpath)
            if nested is not None:
                out.extend(nested)
                dirnames[:] = []
                continue
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        out.extend(os.path.join(dirpath, fn) for fn in filenames)
    return out

# Dangerous "sink" operations — the verbs a reviewer/auditor cares about.
DANGER = re.compile(
    r"\beval\s*\(|\bexec(?:ve|l|lp)?\s*\(|\bsystem\s*\(|\bpopen\b|subprocess\.|os\.system|"
    r"pickle\.loads?|yaml\.load\b|marshal\.loads|__import__|\bcompile\s*\(|\bgetattr\s*\(|"
    r"\bmemcpy\b|\bstrcpy\b|\bstrcat\b|\bsprintf\b|\bgets\b|\bscanf\b|\bmalloc\b|\bmemmove\b|"
    r"Runtime\b.*exec|ProcessBuilder|\.execute\s*\(|\.executeQuery\s*\(|\.raw\s*\(|"
    r"deserialize|unserialize|dangerouslySetInnerHTML|innerHTML\s*=|document\.write|"
    r"\bunsafe\b|transmute|from_raw|\bdlopen\b", re.IGNORECASE)
# Attacker-input "sources".
SOURCE = re.compile(
    r"request\.|req\.|\bargv\b|sys\.argv|\binput\s*\(|\bstdin\b|\.recv\s*\(|\bparams\b|"
    r"\.query\b|\.body\b|environ|getenv|GET\[|POST\[|\$_(?:GET|POST|REQUEST)|"
    r"FromRequest|read_to_string|\.bytes\s*\(", re.IGNORECASE)
CALL = re.compile(r"\b([A-Za-z_]\w+)\s*\(")
# Generic names that collide across a repo (a name-based call graph can't scope),
# so their fan-in is meaningless noise — excluded from the centrality signal.
FANIN_STOP = {
    "new", "get", "set", "len", "size", "data", "begin", "end", "clone", "default", "from", "into", "to_string",
    "next", "name", "value", "iter", "unwrap", "expect", "fmt", "eq", "hash",
    "cmp", "ok", "err", "some", "none", "is_empty", "map", "filter", "collect",
    "push", "add", "finish", "build", "with", "as_ref", "as_str", "drop", "init",
    "call", "run", "to_vec", "contains", "insert", "remove", "self", "print",
}

# Bump when the per-file analysis changes (regexes, fields) so an old cache is
# never reused with different semantics.
CACHE_VERSION = 2


def analyze_file(full, spec):
    """Everything about ONE file that doesn't depend on the rest of the repo:
    its symbols, and per symbol the body size, the identifiers it calls, and its
    danger / input-source counts. `None` if unreadable or oversized. Cacheable by
    (mtime, size) — see `main`."""
    try:
        if os.path.getsize(full) > MAX_FILE_BYTES:
            return None
        # utf-8-sig strips a byte-order mark: a file saved with one (PowerShell,
        # Visual Studio) had its FIRST line start with U+FEFF, so its first
        # symbol never matched and silently dropped out of the map.
        with open(full, "r", encoding="utf-8-sig", errors="ignore") as f:
            lines = f.readlines()
    except Exception:
        return None
    syms = []
    for i, line in enumerate(lines, 1):
        if len(line) > 400:
            continue
        for kind, rx in spec[1]:
            m = rx.match(line)
            if m:
                name = m.group("name")
                if spec[0] in ("c", "cpp") and (name in C_NOT_FUNCS or C_MACRO.fullmatch(name)):
                    break
                syms.append({"kind": kind, "name": name, "line": i})
                break
    for idx, sym in enumerate(syms):
        start = sym["line"] - 1
        end = (syms[idx + 1]["line"] - 1) if idx + 1 < len(syms) else len(lines)
        body = "".join(lines[start:end])
        sym["size"] = end - start
        sym["raw_calls"] = sorted({c for c in CALL.findall(body) if c != sym["name"]})
        sym["danger"] = len(DANGER.findall(body))
        sym["source"] = len(SOURCE.findall(body))
    return syms


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root")
    ap.add_argument("--json")
    ap.add_argument("--top", type=int, default=15)
    args = ap.parse_args()
    root = os.path.abspath(args.root)

    # INCREMENTAL: per-file results are cached next to the JSON, keyed by the
    # file's (mtime, size). The engine re-maps the workspace after every batch of
    # edits; re-reading and re-regexing every file each time was the cost (~3s on
    # the desktop repo, minutes on a multi-repo workspace) — now only the files
    # that changed are analysed again.
    cache_path = (args.json + ".cache") if args.json else None
    cache = {}
    if cache_path:
        try:
            with open(cache_path, "r", encoding="utf-8") as f:
                c = json.load(f)
            if c.get("v") == CACHE_VERSION:
                cache = c.get("files", {})
        except Exception:
            cache = {}
    new_cache = {}

    def write_cache(files):
        # Atomic (temp file + replace): a scan killed mid-write must not leave a
        # truncated cache that makes the next run start from nothing.
        if not cache_path:
            return
        tmp = cache_path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"v": CACHE_VERSION, "files": files}, f, separators=(",", ":"))
            os.replace(tmp, cache_path)
        except Exception:
            pass

    # CHECKPOINTS: the engine stops a scan that's still running when its run
    # ends (so the CLI can exit and nothing keeps burning CPU). Saving progress
    # every so often means the next run resumes instead of starting over; the
    # old entries are kept until the final write, which prunes deleted files.
    import time
    fresh, last_checkpoint = 0, time.monotonic()

    files_map, totals = {}, {}
    all_names = set()
    for full in list_source_files(root):
        spec = LANGS.get(os.path.splitext(full)[1].lower())
        if not spec:
            continue
        rel = os.path.relpath(full, root).replace("\\", "/")
        try:
            st = os.stat(full)
        except Exception:
            continue
        key = [st.st_mtime_ns, st.st_size]
        ent = cache.get(rel)
        if ent and ent.get("k") == key and ent.get("lang") == spec[0]:
            syms = ent["syms"]
        else:
            syms = analyze_file(full, spec)
            if syms is None:
                continue
            fresh += 1
        new_cache[rel] = {"k": key, "lang": spec[0], "syms": syms}
        if fresh and (fresh % 3000 == 0 or time.monotonic() - last_checkpoint > 30):
            write_cache({**cache, **new_cache})
            last_checkpoint = time.monotonic()
        if not syms:
            continue
        files_map[rel] = {"lang": spec[0], "symbols": [dict(x) for x in syms]}
        totals[spec[0]] = totals.get(spec[0], 0) + len(syms)
        for x in syms:
            all_names.add(x["name"])

    write_cache(new_cache)

    # Global pass: resolve calls against the repo's known names → fan-in.
    fan_in = {}
    for rel, info in files_map.items():
        for sym in info["symbols"]:
            callees = [c for c in sym.pop("raw_calls", []) if c in all_names]
            for c in callees:
                # Only count fan-in for non-generic names (generic names collide
                # across the repo and would dominate the ranking with noise).
                if c not in FANIN_STOP:
                    fan_in[c] = fan_in.get(c, 0) + 1
            sym["calls"] = callees[:20]

    # Interest score (reconkit-style): input × danger × centrality × size.
    ranked = []
    for rel, info in files_map.items():
        for s in info["symbols"]:
            fi = 0 if s["name"] in FANIN_STOP else fan_in.get(s["name"], 0)
            s["fan_in"] = fi
            # Security/review ranking: a function that takes INPUT and reaches a
            # DANGEROUS sink is the prize. Fan-in (centrality) is a capped
            # tie-breaker — never the dominant term (it's the noisiest signal).
            score = s["danger"] * 5 + s["source"] * 3 + min(fi, 6) + s["size"] // 40
            s["interest"] = score
            # Shortlist only symbols with a real reason (don't pad with plain
            # big/central functions that have no input/danger signal).
            if s["danger"] > 0 or s["source"] > 0 or fi >= 6:
                why = []
                if s["danger"]: why.append(f"{s['danger']} dangerous sink(s)")
                if s["source"]: why.append(f"{s['source']} input source(s)")
                if fi >= 4: why.append(f"fan-in {fi}")
                if s["size"] >= 80: why.append(f"{s['size']} lines")
                ranked.append((score, rel, s, "; ".join(why)))
    ranked.sort(key=lambda r: -r[0])
    shortlist = [{"score": sc, "file": rel, "line": s["line"], "name": s["name"],
                  "kind": s["kind"], "why": why} for sc, rel, s, why in ranked[:args.top]]

    n_files, n_syms = len(files_map), sum(len(v["symbols"]) for v in files_map.values())
    summary = {"root": root, "files": n_files, "symbols": n_syms, "by_lang": totals}
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump({"summary": summary, "shortlist": shortlist, "map": files_map}, f, indent=1)

    print(f"CODE MAP: {n_syms} symbols across {n_files} files  by_lang={totals}")
    print(f"START HERE (top {len(shortlist)} by interest = input x danger x fan-in x size):")
    for it in shortlist:
        print(f"  [{it['score']:>3}] {it['file']}:{it['line']}  {it['kind']} {it['name']}  -- {it['why']}")

if __name__ == "__main__":
    main()
