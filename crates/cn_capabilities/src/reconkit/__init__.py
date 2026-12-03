"""reconkit — Samsung native-binary recon framework.

A small, composable toolkit for call-graph reachability + data-flow triage over
decompiled binaries. Replaces the pile of one-off scripts (recon_rank, recon_rank2,
recon_callers, xref) with shared primitives:

    reconkit.signals   regexes + per-function signal extraction (sources/sinks/entries)
    reconkit.model     Function + CallGraph (reachability, chains)
    reconkit.loaders   build a CallGraph from a data source (decompiled-C / Ghidra pipe)
    reconkit.scoring   pluggable scoring policies (data-intensity, flow)
    reconkit.gating    gate analysis (which caller chains bypass a validator)
    reconkit.cli       unified `recon` CLI: callers / callees / gate / flow / rank

Methodology (see tools/recon/METHODOLOGY.md):
  * bottom-up  (callers/gate) — confirm a known bug is reachable & whether a chain
                                bypasses validation.
  * top-down   (flow/rank)    — find heavy data-handling sinks reachable from a source.
"""
from .model import Function, CallGraph
from .loaders import load_corpus, load_recondata

__all__ = ["Function", "CallGraph", "load_corpus", "load_recondata"]
__version__ = "1.0.0"
