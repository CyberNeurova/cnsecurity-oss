"""Unified `recon` CLI. Subcommands map to the methodology lenses.

  recon callers <corpus> <Fn>                 bottom-up: who reaches Fn
  recon callees <corpus> <Fn>                 top-down:  what Fn reaches
  recon gate    <corpus> <Fn> --gate-fn a,b   are all chains to Fn validator-gated?
  recon flow    <corpus> [--min-sink N]       sources -> data-handling sinks (audit queue)
  recon rank    <corpus> [--top N]            rank every function by data-intensity
  recon inventory <corpus>                    FIRST LOOK: dump readable names + "start here"
  recon xref    <dir-of-.so/.ko> [--symbol F] cross-binary: who imports what another exports

`<corpus>` is a decompiled-C directory by default, or a Ghidra recon pipe file with
--from recondata.
"""
import argparse, os, sys
from .loaders import load_corpus, load_recondata
from .signals import is_entry, is_source
from .scoring import data_intensity, flow_score
from . import gating, names as namesmod, diffing, binxref, lifetime as lifetimemod


def _load(args):
    g = (load_recondata if args.source == "recondata" else load_corpus)(args.corpus)
    print(f"[*] {len(g.names)} functions, {g.edge_count} edges "
          f"({'Ghidra recon' if args.source == 'recondata' else 'decompiled-C resolved'})\n")
    return g


def _fmt_chain(chain, sep):
    return sep.join(p + ("*" if is_entry(p) else "") for p in chain)


def cmd_callers(g, a):
    for chain in g.chains(a.func, "up", a.depth):
        print("  " + _fmt_chain(chain, " <- "))


def cmd_callees(g, a):
    for chain in g.chains(a.func, "down", a.depth):
        print("  " + " -> ".join(chain))


def cmd_gate(g, a):
    chains, ungated = gating.analyze(g, a.func, a.gate_fn.split(","), a.depth)
    for chain in ungated:
        print("  UNGATED: " + " <- ".join(chain))
    print(f"\n  {len(chains)} chains to {a.func}; gate fns={a.gate_fn}; "
          f"UNGATED = {len(ungated)}")
    if chains and not ungated:
        print("  => every chain passes a gate (sink is gated).")


def cmd_flow(g, a):
    sources = [n for n in g.names if g.signal(n, "is_source") or is_source(n)]
    print(f"[*] {len(sources)} candidate data-SOURCE functions")
    best = g.reachable(sources, "down", a.depth)
    rows = []
    for fn, (hops, origin) in best.items():
        sig = g.funcs[fn].signals
        if sig.get("raw", 0) >= a.min_sink:
            rows.append((flow_score(sig, hops), fn, sig, hops, origin))
    rows.sort(reverse=True, key=lambda r: r[0])
    print(f"[*] {len(rows)} data-handling SINKs reachable from a SOURCE "
          f"(min raw {a.min_sink}); top {a.top}:\n")
    print(f"  {'score':>5} {'raw':>3} {'lp':>3} {'chk':>3} {'hop':>3}  sink  <=  source")
    for score, fn, sig, hops, origin in rows[:a.top]:
        print(f"  {score:>5} {sig.get('raw',0):>3} {sig.get('loops',0):>3} "
              f"{sig.get('chk',0):>3} {hops:>3}  {fn}  <=  {origin}")


def cmd_diff(a):
    """Cross-version patch diff between two corpora (pre vs post). No graph needed."""
    names = None
    if a.func:
        names = [a.func]
    elif a.category:
        ia = diffing.index_corpus(a.corpusA)
        names = [n for n in ia if a.category in namesmod.categorize(n)]
        print(f"[*] category '{a.category}': {len(names)} functions in corpus A")
    changed = list(diffing.changed_functions(a.corpusA, a.corpusB, names))
    print(f"[*] {len(changed)} functions changed (normalized) between\n    A={a.corpusA}\n    B={a.corpusB}\n")
    changed.sort(key=lambda r: -(r[1] + r[2]))
    for nm, added, removed, ud in changed:
        print(f"  +{added:<4} -{removed:<4}  {nm}")
    if a.show:
        for nm, added, removed, ud in changed[:a.show]:
            print(f"\n===== {nm}  (+{added} -{removed}) =====")
            for l in ud:
                print("  " + l)


def cmd_names(g, a):
    """Advance-view triage from symbol names: category histogram + ranked functions
    per category, cross-referenced with reachability (hops from a source) + data-intensity."""
    allnames = g.names
    hist = namesmod.histogram(allnames)
    print("[*] symbol-name category histogram (of %d functions):" % len(allnames))
    for cat in ["auth", "ipc", "ingest", "memdanger", "crypto", "suspect"]:
        print(f"    {cat:>10}: {hist.get(cat, 0)}")
    print("\n[*] vocabulary (most common name tokens):")
    print("    " + ", ".join(f"{t}({n})" for t, n in namesmod.token_frequency(allnames, 24)))

    # reachability from data sources, to annotate each function's distance from attacker input
    sources = [n for n in allnames if is_source(n)]
    reach = g.reachable(sources, "down", a.depth)

    cats = [a.category] if a.category else ["auth", "ipc", "suspect", "ingest"]
    for cat in cats:
        members = [n for n in allnames if cat in namesmod.categorize(n)]
        rows = []
        for n in members:
            sig = g.funcs[n].signals
            hop, origin = reach.get(n, (None, None))
            di = data_intensity(sig)
            # priority: reachable-from-source + data-intensity; unreached sink still listed
            score = (0 if hop is None else max(0, 20 - hop)) + di
            rows.append((score, n, di, hop, origin))
        rows.sort(reverse=True, key=lambda r: r[0])
        print(f"\n[*] category '{cat}': {len(members)} functions; top {a.top}:")
        print(f"    {'score':>5} {'data':>4} {'hop':>3}  function  <=  reached-from")
        for score, n, di, hop, origin in rows[:a.top]:
            h = "-" if hop is None else hop
            o = "(unreached)" if origin is None else origin
            print(f"    {score:>5} {di:>4} {str(h):>3}  {n}  <=  {o}")


def cmd_rank(g, a):
    rows = sorted(((data_intensity(f.signals), n, f.signals)
                   for n, f in g.funcs.items()), reverse=True, key=lambda r: r[0])
    print(f"  {'score':>5} {'raw':>3} {'lp':>3} {'chk':>3}  function")
    for score, name, sig in rows[:a.top]:
        print(f"  {score:>5} {sig.get('raw',0):>3} {sig.get('loops',0):>3} "
              f"{sig.get('chk',0):>3}  {name}")


def cmd_inventory(g, a):
    """FIRST LOOK after decompiling: report readable vs unnamed coverage, then a
    'START HERE' shortlist = functions that ingest attacker input (source/entry) and/or
    handle memory heavily, ranked, with their name-category tags. Answers 'where do I begin'."""
    allnames = sorted(g.names)
    readable = [n for n in allnames if not n.startswith(("FUN_", "_FUN", "thunk_FUN", "fcn."))]
    unnamed = len(allnames) - len(readable)
    print(f"[*] {len(allnames)} functions: {len(readable)} readable / {unnamed} unnamed (FUN_).")
    if allnames:
        print(f"    symbol coverage: {100*len(readable)//max(1,len(allnames))}%  "
              f"({'name-driven triage viable' if len(readable) >= len(allnames)//2 else 'mostly stripped -> lean on flow/rank graph lenses'})")
    hist = namesmod.histogram(allnames)
    print("    categories: " + ", ".join(f"{c}={hist.get(c,0)}"
          for c in ["ingest", "ipc", "memdanger", "auth", "crypto", "suspect"]))

    sources = [n for n in allnames if is_source(n) or g.signal(n, "is_source")]
    reach = g.reachable(sources, "down", a.depth)
    rows = []
    pool = readable if readable else allnames
    for n in pool:
        sig = g.funcs[n].signals
        di = data_intensity(sig)
        hop, origin = reach.get(n, (None, None))
        fan_in = len(g.callers.get(n, ()))
        src_bonus = (6 if (is_source(n) or sig.get("is_source")) else 0) + (4 if is_entry(n) else 0)
        reach_bonus = 0 if hop is None else max(0, 14 - 2 * hop)
        score = di + src_bonus + reach_bonus + min(fan_in, 6)
        cats = ",".join(sorted(namesmod.categorize(n))) or "-"
        rows.append((score, n, di, fan_in, hop, origin, cats))
    rows = [r for r in rows if r[0] > 0]
    rows.sort(reverse=True, key=lambda r: r[0])
    print(f"\n[*] START HERE -- top {a.top} (score = data-intensity + input-reachability + fan-in):")
    print(f"    {'scr':>4} {'data':>4} {'fan':>3} {'hop':>3}  function  [categories]")
    for score, n, di, fan_in, hop, origin, cats in rows[:a.top]:
        h = "-" if hop is None else hop
        print(f"    {score:>4} {di:>4} {fan_in:>3} {str(h):>3}  {n}  [{cats}]")
    print("\n    next: `recon flow <corpus>` for source->sink chains, "
          "`recon gate <corpus> <Fn> --gate-fn <validator>` to test a candidate.")


def cmd_lifetime(g, a):
    """Lifetime/async UAF lens: async callbacks (timer/work/IRQ) that may deref an object a
    teardown frees, without *_sync-cancel and without the freer's lock (the BigWave class)."""
    async_ctx, reg_sites, teardowns, candidates = lifetimemod.analyze(g)
    nolock = [n for n, lk in async_ctx if not lk]
    print(f"[*] async contexts: {len(async_ctx)} ({len(nolock)} take NO lock)  |  "
          f"async-registration sites: {len(reg_sites)}  |  teardown/free paths: {len(teardowns)}")

    print(f"\n[*] UAF CANDIDATES (teardown smell + a no-lock async context can fire on the freed obj):")
    if not candidates:
        print("    (none) -- no teardown frees-without-*_sync, or no no-lock async context.")
    for score, name, prim, why in candidates[:a.top]:
        print(f"  [{score:>2}] {name}   <{prim}>")
        print(f"        {why}")
    if candidates and nolock:
        print(f"\n    no-lock async contexts that could be the USE side (read these against the above):")
        for n in nolock[:a.top]:
            print(f"        {n}")

    print(f"\n[*] TEARDOWN / FREE paths (frees / sync-cancel? / UNSYNC-cancel; sync/unsync are effective "
          "over the fn + its direct callees):")
    print(f"    {'frees':>5} {'sync':>4}  UNSYNC                 function")
    for name, frees, td_sync, td_unsync, via in sorted(teardowns, key=lambda t: -(t[1] + (2 if t[3] else 0))):
        u = ("/".join(td_unsync) + ("*" if via else "")) if td_unsync else "-"
        flag = "  <== SMELL" if td_unsync or (frees and not td_sync and reg_sites) else ""
        print(f"    {frees:>5} {('yes' if td_sync else 'no'):>4}  {u:<20}  {name}{flag}")
    print("    (* = del_timer/cancel_work is in a callee of the teardown, not the teardown itself)")

    print(f"\n[*] ASYNC CONTEXTS (lock = takes a lock before deref; NO = unsynchronized):")
    for n, lk in sorted(async_ctx, key=lambda t: (t[1], t[0])):
        print(f"    {'lock' if lk else ' NO ':>5}  {n}")
    print(f"\n    next: read each CANDIDATE teardown's free vs the no-lock async ctx's deref; confirm "
          "whether the teardown del_timer_sync/cancel_work_sync's the async + shares its lock.")


def cmd_xref(a):
    """Cross-binary: scan a dir of .so/.ko and show who imports what another exports.
    No call graph -- this is the ELF symbol layer (see binxref.py)."""
    scan = binxref.scan_dir(a.dir)
    print(f"[*] {len(scan)} ELF binaries scanned in {a.dir}\n")
    if a.symbol:
        exp, imp = binxref.who_has(scan, a.symbol)
        print(f"  symbol '{a.symbol}':")
        print("    EXPORTED by: " + (", ".join(os.path.basename(p) for p in exp) or "(none)"))
        print("    IMPORTED by: " + (", ".join(os.path.basename(p) for p in imp) or "(none)"))
        return
    for p, (e, i) in sorted(scan.items()):
        print(f"  {os.path.basename(p):<40} exports={len(e):<5} imports={len(i)}")
    edges = binxref.build_edges(scan)
    edges.sort(key=lambda e: -len(e[2]))
    print(f"\n[*] cross-binary edges (consumer imports funcs that provider exports), top {a.top}:")
    for consumer, provider, shared in edges[:a.top]:
        sample = ", ".join(sorted(shared)[:6]) + (" ..." if len(shared) > 6 else "")
        print(f"  {os.path.basename(consumer)}  <-needs {len(shared)}-  {os.path.basename(provider)}")
        print(f"      {sample}")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="recon", description="Samsung native recon toolkit")
    ap.add_argument("--source", choices=["corpus", "recondata"], default="corpus",
                    help="input format (default: decompiled-C corpus)")
    ap.add_argument("--depth", type=int, default=8)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):                                   # shared opts usable after the subcommand
        p.add_argument("--depth", type=int, default=8)
        p.add_argument("--source", choices=["corpus", "recondata"], default="corpus")
        return p

    p = common(sub.add_parser("callers")); p.add_argument("corpus"); p.add_argument("func")
    p = common(sub.add_parser("callees")); p.add_argument("corpus"); p.add_argument("func")
    p = common(sub.add_parser("gate")); p.add_argument("corpus"); p.add_argument("func")
    p.add_argument("--gate-fn", default="")
    p = common(sub.add_parser("flow")); p.add_argument("corpus")
    p.add_argument("--min-sink", type=int, default=3); p.add_argument("--top", type=int, default=40)
    p = common(sub.add_parser("rank")); p.add_argument("corpus"); p.add_argument("--top", type=int, default=40)
    p = common(sub.add_parser("names")); p.add_argument("corpus")
    p.add_argument("--category", help="focus one category (auth/ipc/ingest/memdanger/crypto/suspect)")
    p.add_argument("--top", type=int, default=25)
    p = common(sub.add_parser("inventory")); p.add_argument("corpus"); p.add_argument("--top", type=int, default=40)
    p = common(sub.add_parser("lifetime")); p.add_argument("corpus"); p.add_argument("--top", type=int, default=25)
    p = sub.add_parser("diff"); p.add_argument("corpusA"); p.add_argument("corpusB")
    p.add_argument("--func"); p.add_argument("--category")
    p.add_argument("--show", type=int, default=0, help="print unified diff for the top N changed")
    p = sub.add_parser("xref"); p.add_argument("dir")
    p.add_argument("--symbol", help="trace one function name across all binaries")
    p.add_argument("--top", type=int, default=30)

    a = ap.parse_args(argv)
    if a.cmd == "diff":                              # two-corpus, no graph
        cmd_diff(a)
        return 0
    if a.cmd == "xref":                              # ELF symbol layer, no graph
        cmd_xref(a)
        return 0
    g = _load(a)
    {"callers": cmd_callers, "callees": cmd_callees, "gate": cmd_gate,
     "flow": cmd_flow, "rank": cmd_rank, "names": cmd_names,
     "inventory": cmd_inventory, "lifetime": cmd_lifetime}[a.cmd](g, a)
    return 0


if __name__ == "__main__":
    sys.exit(main())
