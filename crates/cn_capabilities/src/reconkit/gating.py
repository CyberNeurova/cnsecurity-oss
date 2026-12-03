"""Gate analysis: of all caller chains that reach a sink, which ones reach it
WITHOUT passing a validator (parser / bounds-checker)?

0 ungated chains  => sink is gated (likely a dead-end, e.g. WBMP-001).
>0 ungated chains => those are the attacker-reachable paths to pursue.
"""


def analyze(graph, target, gate_fns, depth=8):
    """Return (chains, ungated) where chains is the list of caller paths to `target`
    and ungated is the sublist whose members never call a gate function."""
    gate_fns = set(g for g in gate_fns if g)
    chains = graph.chains(target, direction="up", depth=depth)
    ungated = []
    for chain in chains:
        # a chain is gated if any function on it ALSO calls a gate fn
        gated = any(graph.callees.get(fn.replace("(cycle)", ""), set()) & gate_fns
                    for fn in chain)
        if not gated:
            ungated.append(chain)
    return chains, ungated
