"""Bayesian attack graph for exposure ``E(a)``, target sets ``T(f)`` and blast radius.

After Frigault, Wang, Singhal and Jajodia (2008): nodes may carry their own exploit
probability, edges (trust links, reachability) carry the probability the attacker can use
them, ``AND`` means every precondition (a shared ``group`` on edges into one node) and
``OR`` means any enabling edge. Internet-facing assets are entries with an entry
probability of ``1``.

Inference is exact: every uncertain node/edge is a Bernoulli variable and the reached set is
computed in every possible world, up to ``exact_limit`` uncertain variables. Beyond that the
result falls back to the best single path (a true lower bound) and says so. The hop limit
bounds path length, and cycles cannot add reach, so they are harmless.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from decimal import Context, Decimal

from risk.expected_risk import ONE, ZERO, probability

_CTX = Context(prec=60)


@dataclass(frozen=True)
class Edge:
    """The attacker at ``src`` can reach ``dst`` with probability ``p``."""

    src: str
    dst: str
    p: Decimal = ONE
    kind: str = "reachability"
    evidence: str = ""
    group: str | None = None
    """Edges into one node sharing a group must all be reached (AND)."""

    def __post_init__(self) -> None:
        probability(self.p, f"edge {self.src}->{self.dst}")


@dataclass(frozen=True)
class Reach:
    probabilities: dict[str, Decimal]
    exact: bool
    """``False``: a lower bound (best single path) because the graph was too uncertain."""


@dataclass
class AttackGraph:
    nodes: frozenset[str]
    edges: tuple[Edge, ...]
    node_p: Mapping[str, Decimal] = field(default_factory=dict)

    @classmethod
    def build(
        cls,
        nodes: Iterable[str],
        edges: Iterable[Edge],
        node_p: Mapping[str, Decimal] | None = None,
    ) -> AttackGraph:
        edge_list = sorted(set(edges), key=lambda e: (e.src, e.dst, e.kind, e.group or ""))
        names = set(nodes) | {e.src for e in edge_list} | {e.dst for e in edge_list}
        return cls(frozenset(names), tuple(edge_list), dict(node_p or {}))

    # -- structure --------------------------------------------------------------------------
    def _structural(self, entries: Iterable[str], hop_limit: int) -> set[str]:
        reached = set(entries)
        frontier = set(reached)
        for _ in range(hop_limit):
            nxt = {
                e.dst
                for e in self.edges
                if e.src in frontier and e.p > ZERO and e.dst not in reached
            }
            if not nxt:
                break
            reached |= nxt
            frontier = nxt
        return reached

    # -- inference --------------------------------------------------------------------------
    def reach(
        self,
        entries: Mapping[str, Decimal],
        *,
        hop_limit: int,
        exact_limit: int,
    ) -> Reach:
        """Probability that the attacker reaches every node, starting from ``entries``."""
        entry_p = {n: probability(p, f"entry {n}") for n, p in entries.items() if n in self.nodes}
        entry_p = {n: p for n, p in entry_p.items() if p > ZERO}
        if not entry_p:
            return Reach({n: ZERO for n in self.nodes}, True)
        relevant = self._structural(entry_p, hop_limit)
        edges = tuple(
            e for e in self.edges if e.src in relevant and e.dst in relevant and e.p > ZERO
        )
        variables: list[tuple[str, str, Decimal]] = []
        for name in sorted(entry_p):
            if entry_p[name] < ONE:
                variables.append(("entry", name, entry_p[name]))
        for name in sorted(relevant - set(entry_p)):
            p = self.node_p.get(name, ONE)
            if ZERO < p < ONE:
                variables.append(("node", name, p))
        for i, edge in enumerate(edges):
            if edge.p < ONE:
                variables.append(("edge", str(i), edge.p))

        if len(variables) > exact_limit:
            return Reach(self._best_path(entry_p, edges, relevant, hop_limit), False)

        totals = {n: ZERO for n in self.nodes}
        for mask in range(1 << len(variables)):
            weight = ONE
            present = {(kind, name): True for kind, name, _ in variables}
            for bit, (kind, name, p) in enumerate(variables):
                on = bool(mask >> bit & 1)
                present[(kind, name)] = on
                weight = _CTX.multiply(weight, p if on else _CTX.subtract(ONE, p))
            reached = self._reached_in_world(entry_p, edges, relevant, present, hop_limit)
            for node in reached:
                totals[node] = _CTX.add(totals[node], weight)
        return Reach(totals, True)

    def _reached_in_world(
        self,
        entry_p: Mapping[str, Decimal],
        edges: tuple[Edge, ...],
        relevant: set[str],
        present: Mapping[tuple[str, str], bool],
        hop_limit: int,
    ) -> set[str]:
        node_ok = {
            n
            for n in relevant
            if n in entry_p or present.get(("node", n), self.node_p.get(n, ONE) > ZERO)
        }
        reached = {n for n in entry_p if present.get(("entry", n), True)}
        live: list[tuple[int, Edge]] = [
            (i, e) for i, e in enumerate(edges) if present.get(("edge", str(i)), True)
        ]
        for _ in range(hop_limit):
            groups: dict[tuple[str, str], list[Edge]] = {}
            new: set[str] = set()
            for _i, edge in live:
                if edge.dst in reached or edge.dst not in node_ok:
                    continue
                if edge.group is None:
                    if edge.src in reached:
                        new.add(edge.dst)
                else:
                    groups.setdefault((edge.dst, edge.group), []).append(edge)
            for (dst, _group), members in groups.items():
                if dst not in reached and all(m.src in reached for m in members):
                    new.add(dst)
            if not new:
                break
            reached |= new
        return reached

    def _best_path(
        self,
        entry_p: Mapping[str, Decimal],
        edges: tuple[Edge, ...],
        relevant: set[str],
        hop_limit: int,
    ) -> dict[str, Decimal]:
        best = {n: ZERO for n in self.nodes}
        adjacency: dict[str, list[Edge]] = {}
        for edge in edges:
            adjacency.setdefault(edge.src, []).append(edge)

        def walk(node: str, prob: Decimal, depth: int, seen: frozenset[str]) -> None:
            if prob > best[node]:
                best[node] = prob
            if depth >= hop_limit:
                return
            for edge in adjacency.get(node, ()):
                if edge.dst in seen:
                    continue
                gain = self.node_p.get(edge.dst, ONE)
                walk(
                    edge.dst,
                    _CTX.multiply(_CTX.multiply(prob, edge.p), gain),
                    depth + 1,
                    seen | {edge.dst},
                )

        for name in sorted(entry_p):
            walk(name, entry_p[name], 0, frozenset({name}))
        return best

    def best_path(self, source: str, target: str, *, hop_limit: int) -> tuple[Edge, ...]:
        """The most probable simple path ``source -> target`` (empty if none or the same node)."""
        if source == target:
            return ()
        adjacency: dict[str, list[Edge]] = {}
        for edge in self.edges:
            adjacency.setdefault(edge.src, []).append(edge)
        best: tuple[Decimal, tuple[Edge, ...]] = (ZERO, ())

        def walk(node: str, prob: Decimal, path: tuple[Edge, ...], seen: frozenset[str]) -> None:
            nonlocal best
            if node == target:
                if prob > best[0]:
                    best = (prob, path)
                return
            if len(path) >= hop_limit:
                return
            for edge in adjacency.get(node, ()):
                if edge.dst not in seen:
                    walk(
                        edge.dst,
                        _CTX.multiply(prob, edge.p),
                        (*path, edge),
                        seen | {edge.dst},
                    )

        walk(source, ONE, (), frozenset({source}))
        return best[1]
