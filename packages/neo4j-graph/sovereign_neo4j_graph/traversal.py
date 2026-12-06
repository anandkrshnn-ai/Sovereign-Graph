"""Policy-governed multi-hop traversal.

``InMemoryGraph`` is a dependency-free reference implementation of the traversal
semantics that the Neo4j-backed version must match. Every node is passed through an
``authorize`` callback (typically wrapping ``sovereign_guardrails.PolicyEngine``):

* ALLOW    -> node is returned and traversal continues through it
* ESCALATE -> node is reported in ``escalated`` but traversal does NOT continue through it
* REJECT   -> node is pruned entirely and never revealed (its existence is not leaked)
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Optional


@dataclass
class Node:
    id: str
    tags: list[str] = field(default_factory=list)
    attrs: dict = field(default_factory=dict)


@dataclass
class TraversalResult:
    visited: list[str] = field(default_factory=list)
    escalated: list[str] = field(default_factory=list)
    rejected_count: int = 0
    paths: dict[str, list[str]] = field(default_factory=dict)  # node id -> provenance path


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

    def traverse(self, start: str, authorize: Callable[[Node], str], max_hops: int = 3) -> TraversalResult:
        """BFS up to ``max_hops``. ``authorize`` returns "ALLOW" | "ESCALATE" | "REJECT"."""
        res = TraversalResult()
        if start not in self.nodes:
            return res
        seen = {start}
        q: deque[tuple[str, int, list[str]]] = deque([(start, 0, [start])])
        while q:
            nid, depth, path = q.popleft()
            if depth >= max_hops:
                continue
            for pred, dst in self.edges.get(nid, []):
                if dst in seen or dst not in self.nodes:
                    continue
                seen.add(dst)
                raw = authorize(self.nodes[dst])
                verdict = str(getattr(raw, "value", raw))
                new_path = path + [f"-[{pred}]->", dst]
                if verdict == "ALLOW":
                    res.visited.append(dst)
                    res.paths[dst] = new_path
                    q.append((dst, depth + 1, new_path))
                elif verdict == "ESCALATE":
                    res.escalated.append(dst)
                else:
                    res.rejected_count += 1
        return res
