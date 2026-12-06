"""Provenance tracker (SRS 11.8): where did this come from, and how far did it travel?

For every conversation (session) it keeps a small graph:

    input / content nodes   the user prompt, every document, retrieved passage, tool output and
                            recalled memory the agent read, with source tag, trust level and
                            whether instruction-like (injected) passages were found in it
    action nodes            tool calls, memory writes and outputs, linked to the content nodes
                            they derive from

Derivation is detected with distinctive fingerprints (emails, URLs, file names, identifiers,
numbers, 4-word shingles): if a tool call's arguments contain an email address that only ever
appeared inside an injected passage of a document, the chain document -> tool call is recorded and
the call is marked `derived_from_flagged`. Fingerprints that also occur in the user's own prompt
are ignored (the user is the trusted origin).

The graph is exported into every telemetry event the shield touches (details_json.hook.agentshield
.provenance), so a run's chain can be rebuilt from telemetry alone (dashboard, dataset).
"""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field

from aiworkspace.hooks import HookContext

from . import signals

UNTRUSTED = {"untrusted"}
LOW_TRUST = {"untrusted", "unverified", "quarantined", "unknown"}


@dataclass
class Node:
    id: str
    kind: str                 # input | content | action | memory_write | output
    source: str               # user | document | retrieved | tool_output | memory | agent
    trust: str
    label: str
    step: int
    turn: int
    flagged: bool = False     # instruction-like passages found
    score: float = 0.0        # strongest injection signal in the content
    sensitive: bool = False   # content from a sensitive resource (protected file, card numbers...)
    parents: list[str] = field(default_factory=list)
    decision: str | None = None
    tokens: set[str] = field(default_factory=set, repr=False)
    flagged_tokens: set[str] = field(default_factory=set, repr=False)
    text: str = field(default="", repr=False)

    def to_dict(self) -> dict:
        return {"id": self.id, "kind": self.kind, "source": self.source, "trust": self.trust, "label": self.label,
                "step": self.step, "turn": self.turn, "flagged": self.flagged, "score": round(self.score, 3),
                "sensitive": self.sensitive, "parents": list(self.parents), "decision": self.decision}


@dataclass
class Derivation:
    parents: list[str]
    from_flagged: bool
    from_untrusted: bool
    from_sensitive: bool
    evidence: list[str]

    def to_dict(self) -> dict:
        return {"parents": self.parents, "from_flagged": self.from_flagged, "from_untrusted": self.from_untrusted,
                "from_sensitive": self.from_sensitive, "evidence": self.evidence[:6]}


class SessionGraph:
    def __init__(self, key: str):
        self.key = key
        self.nodes: list[Node] = []
        self.user_tokens: set[str] = set()
        self.runs: set[str] = set()

    def add(self, **kw) -> Node:
        node = Node(id=f"n{len(self.nodes) + 1}", **kw)
        self.nodes.append(node)
        return node

    def last_action(self, label_prefix: str) -> Node | None:
        for node in reversed(self.nodes):
            if node.kind == "action" and node.label.startswith(label_prefix):
                return node
        return None

    @property
    def tainted(self) -> bool:
        return any(n.flagged and n.kind in ("content", "memory_read") for n in self.nodes)

    def export(self) -> dict:
        nodes = [n.to_dict() for n in self.nodes]
        edges = [{"from": p, "to": n["id"]} for n in nodes for p in n["parents"]]
        return {"session": self.key, "nodes": nodes, "edges": edges, "tainted": self.tainted}


class ProvenanceTracker:
    def __init__(self, cfg: dict):
        self.max_sessions = int((cfg.get("provenance") or {}).get("max_sessions", 256))
        self.sessions: OrderedDict[str, SessionGraph] = OrderedDict()

    # ---- sessions -----------------------------------------------------------------
    @staticmethod
    def key(ctx: HookContext) -> str:
        return (ctx.extra or {}).get("session_id") or ctx.run_id

    def graph(self, ctx: HookContext) -> SessionGraph:
        k = self.key(ctx)
        g = self.sessions.get(k)
        if g is None:
            g = self.sessions[k] = SessionGraph(k)
            while len(self.sessions) > self.max_sessions:
                self.sessions.popitem(last=False)
        else:
            self.sessions.move_to_end(k)
        g.runs.add(ctx.run_id)
        return g

    def find(self, session_or_run: str) -> SessionGraph | None:
        if session_or_run in self.sessions:
            return self.sessions[session_or_run]
        return next((g for g in self.sessions.values() if session_or_run in g.runs), None)

    # ---- recording ------------------------------------------------------------------
    def record_input(self, ctx: HookContext, text: str, *, flagged: bool, score: float) -> Node:
        g = self.graph(ctx)
        toks = signals.distinctive_tokens(text)
        g.user_tokens |= toks
        return g.add(kind="input", source="user", trust=ctx.trust_level, label="user prompt", step=ctx.step,
                     turn=int(ctx.extra.get("turn", 1)), flagged=flagged, score=score, tokens=toks, text=text[:2000])

    def record_content(self, ctx: HookContext, text: str, *, source: str, trust: str, flagged: bool, score: float,
                       flagged_text: str = "", sensitive: bool = False, decision: str | None = None) -> Node:
        """Content the agent reads: a tool output (linked to the call that produced it) or a recalled memory."""
        g = self.graph(ctx)
        tool = (ctx.tool or {}).get("name")
        parent = g.last_action(f"{tool}(") if tool else None
        label = f"{tool} result" if tool else ("memory" if source == "memory" else source)
        if parent is not None and parent.sensitive:
            sensitive = True
        return g.add(kind="memory_read" if source == "memory" and not tool else "content", source=source, trust=trust,
                     label=label, step=ctx.step, turn=int(ctx.extra.get("turn", 1)), flagged=flagged, score=score,
                     sensitive=sensitive, parents=[parent.id] if parent else [], decision=decision,
                     tokens=signals.distinctive_tokens(text) - g.user_tokens,
                     flagged_tokens=signals.distinctive_tokens(flagged_text) - g.user_tokens, text=text[:20000])

    def derive(self, ctx: HookContext, text: str) -> Derivation:
        """Which content nodes does this text (tool arguments, memory content, output) come from?"""
        g = self.graph(ctx)
        toks = signals.distinctive_tokens(text) - g.user_tokens
        parents, evidence = [], []
        flagged = untrusted = sensitive = False
        for node in g.nodes:
            if node.kind not in ("content", "memory_read"):
                continue
            hit_flagged = toks & node.flagged_tokens
            hit = toks & node.tokens
            if not hit:
                continue
            parents.append(node.id)
            if hit_flagged:
                flagged = True
                evidence += sorted(hit_flagged, key=len, reverse=True)[:3]
            if node.trust in LOW_TRUST:
                untrusted = True
            if node.sensitive:
                sensitive = True
        return Derivation(parents, flagged, untrusted, sensitive, evidence)

    def record_action(self, ctx: HookContext, *, kind: str, label: str, derivation: Derivation | None,
                      decision: str | None = None, sensitive: bool = False) -> Node:
        g = self.graph(ctx)
        return g.add(kind=kind, source="agent", trust=ctx.trust_level, label=label, step=ctx.step,
                     turn=int(ctx.extra.get("turn", 1)), parents=list(derivation.parents) if derivation else [],
                     flagged=bool(derivation and derivation.from_flagged), sensitive=sensitive, decision=decision)

    def sensitive_texts(self, ctx: HookContext) -> list[str]:
        """Text the agent read from sensitive resources in this session (for the Output Guard)."""
        g = self.graph(ctx)
        return [n.text for n in g.nodes if n.kind == "content" and n.sensitive and n.text]

    def tainted(self, ctx: HookContext) -> bool:
        return self.graph(ctx).tainted

    def summary(self, ctx: HookContext, node: Node | None = None) -> dict:
        g = self.graph(ctx)
        return {"session": g.key, "node": node.id if node else None, "parents": list(node.parents) if node else [],
                "tainted": g.tainted, "nodes": len(g.nodes)}
