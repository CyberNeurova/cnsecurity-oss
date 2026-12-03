"""Cross-version patch diff: compare two decompiled corpora by SYMBOL NAME.

Addresses, label names and Ghidra's var-numbering all churn between builds, so a raw
text diff is useless. We normalize that noise away but KEEP structure and constants, so
a real logic change — an ADDED bounds check / cap / branch (the patch signature) — pops out.

Use to localize a vendor security patch: diff a pre-patch corpus vs a post-patch corpus over
a cluster of functions; the ones whose normalized body changed are the patched functions =
the bug class. Then variant-hunt the unchanged siblings.
"""
import os, re, glob, difflib

_ADDR_SUFFIX = re.compile(r"_[0-9a-fA-F]+\.c$")

# noise tokens that differ build-to-build but carry no logic
_SUBS = [
    (re.compile(r"\b[a-zA-Z]*Var\d+\b"), "V"),                 # uVar1 iVar2 pcVar3 auVar4 ...
    (re.compile(r"\b[a-zA-Z]*Stack_[0-9a-fA-F]+\b"), "S"),     # uStack_38 aStack_10e8 ...
    (re.compile(r"\blocal_[0-9a-fA-F]+\b"), "L"),              # local_78 ...
    (re.compile(r"\bLAB_[0-9a-fA-F]+\b"), "LAB"),
    (re.compile(r"\bDAT_[0-9a-fA-F]+\b"), "DAT"),
    (re.compile(r"\bFUN_[0-9a-fA-F]+\b"), "FUN"),              # unnamed callees (named ones kept)
    (re.compile(r"\b0x[0-9a-fA-F]+\b"), lambda m: m.group(0)), # KEEP hex constants (caps/sizes matter)
]


def index_corpus(corpus_dir):
    """name -> filepath (first file per symbol name)."""
    idx = {}
    for p in glob.glob(os.path.join(corpus_dir, "*.c")):
        nm = _ADDR_SUFFIX.sub("", os.path.basename(p))
        idx.setdefault(nm, p)
    return idx


def normalize(text):
    out = []
    for ln in text.splitlines():
        s = ln.strip()
        if not s or s.startswith("//") or s.startswith("/*") or s.startswith("*"):
            continue
        for rx, rep in _SUBS:
            s = rx.sub(rep, s)
        s = re.sub(r"\s+", " ", s)
        out.append(s)
    return out


def diff_function(name, fileA, fileB):
    """Return (changed: bool, unified_diff_lines)."""
    a = normalize(open(fileA, encoding="utf-8", errors="replace").read())
    b = normalize(open(fileB, encoding="utf-8", errors="replace").read())
    if a == b:
        return False, []
    ud = list(difflib.unified_diff(a, b, fromfile=name + " [A/pre]", tofile=name + " [B/post]", lineterm=""))
    return True, ud


def changed_functions(corpusA, corpusB, names=None):
    """Yield (name, added_lines, removed_lines, diff) for functions present in BOTH whose
    normalized body differs. If `names` given, restrict to those."""
    ia, ib = index_corpus(corpusA), index_corpus(corpusB)
    common = (set(ia) & set(ib)) if names is None else (set(names) & set(ia) & set(ib))
    for nm in sorted(common):
        changed, ud = diff_function(nm, ia[nm], ib[nm])
        if changed:
            added = sum(1 for l in ud if l.startswith("+") and not l.startswith("+++"))
            removed = sum(1 for l in ud if l.startswith("-") and not l.startswith("---"))
            yield nm, added, removed, ud
