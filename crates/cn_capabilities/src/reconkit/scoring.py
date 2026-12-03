"""Scoring policies. Pluggable: a policy maps a signal dict -> int.

Kept separate from the graph so we can tune ranking heuristics without touching
loaders/analysis. Higher score = more worth a human's time.
"""


def data_intensity(sig: dict) -> int:
    """How much raw, un-fortified data handling a function does on its own."""
    return sig.get("raw", 0) * 3 + sig.get("loops", 0) + \
        sig.get("storeInLoops", 0) * 2 + sig.get("wrap", 0) - sig.get("chk", 0)


def flow_score(sig: dict, hops: int) -> int:
    """Rank a sink reached from a source: raw copies dominate, FORTIFY discounts,
    closeness to the attacker entry (low hops) is a mild bonus."""
    return data_intensity(sig) + max(0, 6 - hops)


POLICIES = {"data": data_intensity}
