"""Loaders: build a CallGraph from a data source.

Each loader is the ONLY place that knows a given input format. Analysis code never
parses files. Add a new source (e.g. objdump) by writing one loader here.

Sources & trade-offs:
  load_corpus     decompiled-C directory (Ghidra ExportDecompiled.java output).
                  COMPLETE call graph -- the decompiler resolves switch/jump-table
                  dispatch by name, which Ghidra's getCalledFunctions misses. Primary.
  load_recondata  Ghidra ExportReconData.java pipe file. Address-keyed, richer numeric
                  signals (insn count, mem ops) but edges miss indirect dispatch.
"""
import os, re, glob
from .model import Function, CallGraph
from .signals import called_names, extract_signals

_ADDR_SUFFIX = re.compile(r"_[0-9a-fA-F]+\.c$")


def load_corpus(corpus_dir):
    """Build a CallGraph from a directory of per-function decompiled-C files
    named <Name>_<addr>.c. Edges = `ident(` tokens matching a known function name."""
    files = glob.glob(os.path.join(corpus_dir, "*.c"))
    if not files:
        raise FileNotFoundError(f"no .c files in {corpus_dir}")

    name2file, text = {}, {}
    for path in files:
        base = os.path.basename(path)
        name = _ADDR_SUFFIX.sub("", base)
        if name in name2file:
            continue                                # first file wins on name collision
        name2file[name] = path
        try:
            text[name] = open(path, encoding="utf-8", errors="replace").read()
        except OSError:
            text[name] = ""

    g = CallGraph()
    for name, path in name2file.items():
        addr_m = re.search(r"_([0-9a-fA-F]+)\.c$", os.path.basename(path))
        g.add_function(Function(
            name=name, addr=addr_m.group(1) if addr_m else "", file=path,
            signals=extract_signals(name, text[name]),
        ))
    known = g.names
    for name in known:
        for callee in (called_names(text[name]) & known):
            g.add_edge(name, callee)
    return g


def load_recondata(pipe_file):
    """Build a CallGraph from ExportReconData.java output:
        addr|name|insns|loops|storeInLoops|memOps|chkOps|wrapCalls|addrTaken|callers|callees(addr csv)
    Address-keyed (avoids C++ name collisions); edges are callee addresses."""
    by_addr = {}                                    # addr -> (name, signals, callee_addrs)
    with open(pipe_file, encoding="utf-8", errors="replace") as f:
        header = f.readline()
        for line in f:
            p = line.rstrip("\n").split("|")
            if len(p) < 11:
                continue
            addr, name = p[0], p[1]
            sig = {
                "insns": int(p[2] or 0), "loops": int(p[3] or 0),
                "storeInLoops": int(p[4] or 0), "raw": int(p[5] or 0),
                "chk": int(p[6] or 0), "wrap": int(p[7] or 0),
                "addrTaken": p[8] == "1",
            }
            from .signals import is_source, is_entry
            sig["is_source"], sig["is_entry"] = is_source(name), is_entry(name)
            by_addr[addr] = (name, sig, [c for c in p[10].split(",") if c])

    g = CallGraph()
    addr2name = {a: v[0] for a, v in by_addr.items()}
    for addr, (name, sig, _) in by_addr.items():
        g.add_function(Function(name=name, addr=addr, signals=sig))
    # edges by address, resolved to names
    for addr, (name, _, callee_addrs) in by_addr.items():
        for ca in callee_addrs:
            if ca in addr2name:
                g.add_edge(name, addr2name[ca])
    return g
