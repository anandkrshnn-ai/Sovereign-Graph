"""Policy-governed multi-hop traversal.

``InMemoryGraph`` is a dependency-free reference implementation of the traversal semantics that a
Neo4j-backed version must match. Authorisation is evaluated **per path step**, not cached per node:
the ``authorize`` callback is asked about a node *as reached over a specific edge*, so a node that one
path escalates or rejects is still visited when another fully authorised path reaches it.

* ALLOW    -> the node is returned (with a provenance path) and traversal continues through it
* ESCALATE -> reported in ``escalated`` only if **no** authorised path reaches it; not traversed through
* REJECT   -> pruned; never revealed. The result carries no count or other trace of rejected nodes
              unless the caller explicitly opts in with ``debug=True`` (admin / diagnostics only).

Determinism: the result is independent of edge insertion order. Traversal proceeds hop by hop; within
a hop every candidate step is evaluated in sorted ``(source, predicate, target)`` order, a node is
visited at the smallest hop count at which any ALLOW path reaches it, and its reported provenance path
is the lexicographically smallest such shortest path. ``visited`` is ordered by (hop, node id) and
``escalated`` by node id.

``authorize`` may take one argument (the :class:`Node`; node-level policy) or two (the node and a
:class:`Step` describing the edge and the path used to reach it; path-aware policy).
"""
from __future__ import annotations

import inspect
from dataclasses import dataclass, field
from typing import Callable, Optional, Union


@dataclass
class Node:
    id: str
    tags: list[str] = field(default_factory=list)
    attrs: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Step:
    """How a node is being reached: ``source -[predicate]-> target`` at the end of ``path``."""

    source: str
    predicate: str
    target: str
    hop: int
    path: tuple[str, ...]  # provenance path up to and including ``source``


@dataclass
class TraversalResult:
    visited: list[str] = field(default_factory=list)
    escalated: list[str] = field(default_factory=list)
    paths: dict[str, list[str]] = field(default_factory=dict)  # node id -> provenance path
    #: Only populated when ``traverse(..., debug=True)``; ``None`` otherwise so hidden nodes don't leak.
    rejected_count: Optional[int] = None


Authorizer = Union[Callable[[Node], object], Callable[[Node, Step], object]]


def _verdict(raw: object) -> str:
    v = str(getattr(raw, "value", raw)).upper()
    return v if v in ("ALLOW", "ESCALATE") else "REJECT"  # anything unexpected fails closed


class InMemoryGraph:
    def __init__(self) -> None:
        self.nodes: dict[str, Node] = {}
        self.edges: dict[str, list[tuple[str, str]]] = {}  # src -> [(predicate, dst)]

    def add_node(self, id: str, tags: Optional[list[str]] = None, **attrs) -> Node:
        self.nodes[id] = Node(id, tags or [], attrs)
        self.edges.setdefault(id, [])
        return self.nodes[id]

    def add_edge(self, src: str, predicate: str, dst: str) -> None:
        self.edges.setdefault(src, []).append((predicate, dst))

    def traverse(self, start: str, authorize: Authorizer, max_hops: int = 3, *,
                 debug: bool = False) -> TraversalResult:
        """Hop-by-hop BFS up to ``max_hops``. ``authorize`` returns "ALLOW" | "ESCALATE" | "REJECT"."""
        res = TraversalResult(rejected_count=0 if debug else None)
        if start not in self.nodes:
            return res
        try:
            n_params = len(inspect.signature(authorize).parameters)
        except (TypeError, ValueError):  # builtins / C callables
            n_params = 1
        path_aware = n_params >= 2

        def ask(step: Step) -> str:
            node = self.nodes[step.target]
            return _verdict(authorize(node, step) if path_aware else authorize(node))  # type: ignore[call-arg]

        visited_at: dict[str, int] = {start: 0}
        frontier: list[tuple[str, tuple[str, ...]]] = [(start, (start,))]
        escalation_candidates: set[str] = set()
        rejected: set[str] = set()
        for hop in range(1, max_hops + 1):
            # node -> lexicographically smallest ALLOW path found at this hop
            allowed: dict[str, tuple[str, ...]] = {}
            steps: list[Step] = []
            for src, path in frontier:
                for pred, dst in self.edges.get(src, []):
                    if dst in self.nodes and dst not in visited_at:
                        steps.append(Step(src, pred, dst, hop, path))
            steps.sort(key=lambda s: (s.target, s.source, s.predicate, s.path))
            for st in steps:
                if st.target in allowed:
                    continue  # already authorised at this hop via a smaller path
                verdict = ask(st)
                if verdict == "ALLOW":
                    allowed[st.target] = st.path + (f"-[{st.predicate}]->", st.target)
                elif verdict == "ESCALATE":
                    escalation_candidates.add(st.target)
                else:
                    rejected.add(st.target)
            if not allowed:
                break
            frontier = []
            for nid in sorted(allowed):
                visited_at[nid] = hop
                res.visited.append(nid)
                res.paths[nid] = list(allowed[nid])
                frontier.append((nid, allowed[nid]))
        res.escalated = sorted(escalation_candidates - set(visited_at))
        if debug:
            res.rejected_count = len(rejected - set(visited_at) - escalation_candidates)
        return res
