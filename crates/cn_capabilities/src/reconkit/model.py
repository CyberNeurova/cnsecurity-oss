"""Core data model: Function + CallGraph with reachability/chain primitives.

The CallGraph is source-agnostic: loaders (decompiled-C, Ghidra pipe, objdump) all
populate the same structure, so analysis code is written once.
"""
import collections
from dataclasses import dataclass, field
from .signals import is_entry


@dataclass
class Function:
    name: str
    addr: str = ""
    file: str = ""
    signals: dict = field(default_factory=dict)


class CallGraph:
    def __init__(self):
        self.funcs = {}                                  # name -> Function
        self.callees = collections.defaultdict(set)      # name -> set(callee names)
        self.callers = collections.defaultdict(set)      # name -> set(caller names)

    # ---- construction ----------------------------------------------------
    def add_function(self, fn: Function):
        self.funcs[fn.name] = fn
        self.callees.setdefault(fn.name, set())
        self.callers.setdefault(fn.name, set())

    def add_edge(self, caller: str, callee: str):
        if caller == callee:
            return
        self.callees[caller].add(callee)
        self.callers[callee].add(caller)

    # ---- queries ---------------------------------------------------------
    @property
    def names(self):
        return set(self.funcs)

    @property
    def edge_count(self):
        return sum(len(v) for v in self.callees.values())

    def signal(self, name, key, default=0):
        fn = self.funcs.get(name)
        return fn.signals.get(key, default) if fn else default

    def _graph(self, direction):
        return self.callees if direction == "down" else self.callers

    def chains(self, start, direction="up", depth=8, stop=None):
        """All paths from `start` until an entry/leaf/depth. direction:
        'up' = walk callers (who reaches start), 'down' = walk callees (what start reaches).
        Returns a list of name-lists, each beginning with `start`."""
        graph = self._graph(direction)
        stop = stop or (lambda n: is_entry(n))
        out = []

        def dfs(node, chain, seen):
            nbrs = graph.get(node, set())
            if not nbrs or len(chain) >= depth or (node is not start and stop(node)):
                out.append(chain)
                return
            for nxt in sorted(nbrs):
                if nxt in seen:
                    out.append(chain + [nxt + "(cycle)"])
                    continue
                dfs(nxt, chain + [nxt], seen | {nxt})

        dfs(start, [start], {start})
        return out

    def reachable(self, starts, direction="down", depth=8):
        """Multi-source BFS. Returns {name: (hops, origin_start)} = shortest distance
        and which start reached it. Used by the flow lens (sources -> sinks)."""
        graph = self._graph(direction)
        best = {}
        dq = collections.deque()
        for s in starts:
            best[s] = (0, s)
            dq.append(s)
        while dq:
            node = dq.popleft()
            hops, origin = best[node]
            if hops >= depth:
                continue
            for nxt in graph.get(node, set()):
                if nxt not in best or best[nxt][0] > hops + 1:
                    best[nxt] = (hops + 1, origin)
                    dq.append(nxt)
        return best
