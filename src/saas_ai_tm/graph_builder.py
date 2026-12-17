"""Trust-boundary graph and Mermaid diagram generation.

Nodes are the trust zones named in kill-chain steps; edges are boundary crossings,
labelled with the ATLAS technique and the chains that use them. The same graph feeds
the per-application trust-boundary diagram and the per-finding kill-chain diagram.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from saas_ai_tm.engine import Finding

TIER_STYLE = {
    "critical": "fill:#7f1d1d,stroke:#450a0a,color:#ffffff",
    "high": "fill:#dc2626,stroke:#7f1d1d,color:#ffffff",
    "medium": "fill:#f59e0b,stroke:#92400e,color:#111827",
    "low": "fill:#16a34a,stroke:#14532d,color:#ffffff",
}
# Zone classification by keyword, for colouring boundary nodes.
_ZONE_CLASSES = [
    ("external", ("external", "adversary", "marketplace")),
    ("ai", ("ai model",)),
    ("data", ("index", "stores", "memory", "derivative")),
    ("action", ("tools", "downstream")),
    ("vendor", ("vendor", "monitoring")),
]
_CLASS_DEFS = {
    "external": "fill:#fee2e2,stroke:#b91c1c,color:#111827",
    "ai": "fill:#e0e7ff,stroke:#4338ca,color:#111827",
    "data": "fill:#fef9c3,stroke:#a16207,color:#111827",
    "action": "fill:#ffedd5,stroke:#c2410c,color:#111827",
    "vendor": "fill:#f3e8ff,stroke:#7e22ce,color:#111827",
    "user": "fill:#dcfce7,stroke:#15803d,color:#111827",
}


def _label(text: str, limit: int = 60) -> str:
    text = re.sub(r"\s+", " ", text).strip()
    text = text.replace('"', "'").replace("[", "(").replace("]", ")")
    text = text.replace("<", "\u2039").replace(">", "\u203a").replace("|", "/").replace("#", "no.")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _node_id(zone: str) -> str:
    return "z_" + re.sub(r"[^a-z0-9]+", "_", zone.lower()).strip("_")[:40]


def zone_class(zone: str) -> str:
    z = zone.lower()
    for cls, words in _ZONE_CLASSES:
        if any(w in z for w in words):
            return cls
    return "user"


@dataclass
class Edge:
    src: str
    dst: str
    techniques: set[str] = field(default_factory=set)
    chains: set[str] = field(default_factory=set)
    worst_tier: str = "low"


@dataclass
class TrustGraph:
    nodes: dict[str, str] = field(default_factory=dict)  # id -> zone label
    edges: dict[tuple[str, str], Edge] = field(default_factory=dict)


_TIER_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def build_graph(findings: list[Finding]) -> TrustGraph:
    g = TrustGraph()
    for f in findings:
        for s in f.steps:
            a, b = _node_id(s.from_zone), _node_id(s.to_zone)
            g.nodes.setdefault(a, s.from_zone)
            g.nodes.setdefault(b, s.to_zone)
            edge = g.edges.setdefault((a, b), Edge(a, b))
            edge.techniques.add(s.technique.id)
            edge.chains.add(f.chain_id)
            if _TIER_RANK.get(f.tier, 0) > _TIER_RANK.get(edge.worst_tier, 0):
                edge.worst_tier = f.tier
    return g


def _class_lines(zones: dict[str, str]) -> list[str]:
    lines = [f"    classDef {cls} {style}" for cls, style in _CLASS_DEFS.items()]
    by_class: dict[str, list[str]] = {}
    for nid, zone in sorted(zones.items()):
        by_class.setdefault(zone_class(zone), []).append(nid)
    lines += [f"    class {','.join(ids)} {cls}" for cls, ids in sorted(by_class.items())]
    return lines


def trust_boundary_mermaid(findings: list[Finding]) -> str:
    """Application-level diagram: every boundary crossed by any live finding."""
    g = build_graph(findings)
    if not g.edges:
        return 'flowchart LR\n    none["No kill chains triggered"]'
    lines = ["flowchart LR"]
    lines += [f'    {nid}["{_label(z)}"]' for nid, z in sorted(g.nodes.items())]
    link_styles = []
    for i, (_, e) in enumerate(sorted(g.edges.items())):
        chains = ", ".join(sorted(c.replace("KC-SAAS-", "KC-") for c in e.chains))
        lines.append(f'    {e.src} -->|"{chains}"| {e.dst}')
        colour = TIER_STYLE[e.worst_tier].split(",")[0].replace("fill:", "")
        link_styles.append(f"    linkStyle {i} stroke:{colour},stroke-width:2px")
    return "\n".join(lines + link_styles + _class_lines(g.nodes))


def kill_chain_mermaid(f: Finding) -> str:
    """Finding-level diagram: the ordered attack path with ATLAS techniques."""
    g = build_graph([f])
    lines = ["flowchart LR"]
    lines += [f'    {nid}["{_label(z)}"]' for nid, z in sorted(g.nodes.items())]
    for s in f.steps:
        tech = _label(f"{s.step}. {s.technique.id} {s.technique.name}", 70)
        lines.append(f'    {_node_id(s.from_zone)} -->|"{tech}"| {_node_id(s.to_zone)}')
    colour = TIER_STYLE.get(f.tier, TIER_STYLE["low"]).split(",")[0].replace("fill:", "")
    lines += [f"    linkStyle {i} stroke:{colour},stroke-width:2px" for i in range(len(f.steps))]
    return "\n".join(lines + _class_lines(g.nodes))


def chain_definition_mermaid(steps: list[tuple[str, str, str]]) -> str:
    """Library diagram for a kill chain that has not been assessed.

    ``steps`` holds ``(from_zone, to_zone, label)`` in order.
    """
    zones: dict[str, str] = {}
    for a, b, _ in steps:
        zones.setdefault(_node_id(a), a)
        zones.setdefault(_node_id(b), b)
    lines = ["flowchart LR"]
    lines += [f'    {nid}["{_label(z)}"]' for nid, z in sorted(zones.items())]
    for a, b, label in steps:
        lines.append(f'    {_node_id(a)} -->|"{_label(label, 70)}"| {_node_id(b)}')
    return "\n".join(lines + _class_lines(zones))
