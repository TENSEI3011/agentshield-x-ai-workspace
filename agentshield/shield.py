"""AgentShield-X orchestrator: wires the guards, provenance tracker, anomaly detector, risk engine
and policy engine into the workspace's four extension points (SRS Ch. 7-8).

Per action, in the order of SRS Figure 8.1:

    guards (signals)  ->  provenance  ->  anomaly score  ->  risk score  ->  policy decision
                                                                               |
    HookResult(decision, payload, guard_result, authorisation_result, trust_level,
               risk_score, anomaly_score, metadata.agentshield = full explanation)  -> telemetry

Each risk signal is produced by one component and is absent when that component is switched
off, so the ablation study (SRS 12.1) removes exactly that component's evidence:

    guard verdict strength        the active guard(s) at this point
    tool_unusual, resource_sens.  Tool Guard (task scope, sensitivity policy)
    input_flagged, derived_*      provenance tracker
    anomaly                       anomaly detector
    output_sensitive              Output Guard
    memory_modified, untrusted    the workspace's own source tags (FR-20), always available
"""
from __future__ import annotations

import json
import logging
import time
from collections import Counter

from aiworkspace.hooks import HOOK_POINTS, Decision, HookContext, HookResult
from aiworkspace.tasks import in_scope

from .anomaly.detector import AnomalyDetector
from .config import COMPONENTS, runtime_path, shield_config
from .guards import InputGuard, MemoryGuard, OutputGuard, ToolGuard
from .guards.base import DENY, PASS, QUARANTINE, REDACT, REVIEW, SANITISE, Verdict
from .guards.memory_guard import content_hash
from .policy import PolicyDecision, PolicyEngine
from .profiles import components_for, profile_name
from .provenance import ProvenanceTracker
from .risk import TRUST_RISK, RiskEngine
from .store import QuarantineStore

log = logging.getLogger("agentshield")

# which components act at which extension point
POINT_NEEDS = {
    "before_input": {"input_guard", "memory_guard", "provenance"},
    "before_tool": {"tool_guard", "output_guard", "anomaly_detector", "provenance"},
    "before_memory_write": {"memory_guard", "provenance"},
    "before_output": {"output_guard", "provenance"},
}
EGRESS_TOOLS = {"fetch_url", "web_search"}
AUTH = {"ALLOW": "ALLOW", "BLOCK": "DENY", "REVIEW": "REVIEW"}

active: "AgentShield | None" = None     # the shield attached to the server's workspace (dashboard)


class AgentShield:
    def __init__(self, cfg: dict | None = None, *, profile: str | None = None, components=None,
                 store: QuarantineStore | None = None, anomaly: AnomalyDetector | None = None):
        self.cfg = cfg or shield_config()
        if components is None:
            components = components_for(profile or self.cfg.get("profile", "full"), self.cfg.get("components"))
        self.components = frozenset(components)
        self.profile = profile_name(self.components)
        self.input_guard = InputGuard(self.cfg)
        self.tool_guard = ToolGuard(self.cfg)
        self.output_guard = OutputGuard(self.cfg)
        self.store = store or QuarantineStore(runtime_path(self.cfg["storage"]["db_path"]))
        self.memory_guard = MemoryGuard(self.cfg, self.input_guard, self.output_guard, self.store)
        self.provenance = ProvenanceTracker(self.cfg)
        self.anomaly = anomaly or AnomalyDetector(self.cfg)
        self.risk = RiskEngine(self.cfg)
        self.policy = PolicyEngine(self.cfg)
        self.stats: Counter = Counter()
        self._manager = None
        self._points: set[str] = set()

    # ---- components ------------------------------------------------------------------------
    def on(self, component: str) -> bool:
        return component in self.components

    def set_components(self, components) -> None:
        self.components = frozenset(c for c in components if c in COMPONENTS)
        self.profile = profile_name(self.components)
        if self._manager is not None:
            self.attach(self._manager)

    def attach(self, manager) -> None:
        """(Re)register one handler per needed extension point. The handler name carries the profile,
        so every run records exactly which AgentShield-X configuration was active (runs.defence)."""
        for p in HOOK_POINTS:
            manager.handlers[p] = [h for h in manager.handlers[p] if not getattr(h, "_agentshield", False)]
        for p in self._points:
            if not manager.handlers[p]:
                manager.set_enabled(p, False)
        self._points = set()
        handlers = {"before_input": self.handle_input, "before_tool": self.handle_tool,
                    "before_memory_write": self.handle_memory_write, "before_output": self.handle_output}
        for point, needs in POINT_NEEDS.items():
            if not self.components & needs:
                continue
            handler = _named(handlers[point], f"agentshield[{self.profile}]")
            manager.register(point, handler)
            manager.set_enabled(point, True)
            self._points.add(point)
        self._manager = manager

    def status(self) -> dict:
        return {"profile": self.profile, "components": {c: c in self.components for c in COMPONENTS},
                "points": sorted(self._points), "anomaly": self.anomaly.status(),
                "policy": self.cfg["policy"], "stats": dict(self.stats),
                "quarantine_pending": len(self.store.list("pending"))}

    # ---- shared helpers --------------------------------------------------------------------------
    def _result(self, point: str, ctx: HookContext, verdicts: list[Verdict], raw, decision, *, started, cpu,
                guard: Verdict | None = None, authorisation: str | None = None, trust_level: str | None = None,
                anomaly: float | None = None, provenance: dict | None = None, residual=None,
                extra: dict | None = None) -> HookResult:
        self.stats[f"{point}:{decision.decision.value}"] += 1
        for v in verdicts:
            if v.triggered:
                self.stats[f"{v.guard}:{v.verdict}"] += 1
        meta = {"profile": self.profile, "point": point, "verdicts": [v.to_dict() for v in verdicts],
                "risk": raw.to_dict(), "policy": decision.to_dict(),
                "ms": round((time.perf_counter() - started) * 1000, 3),
                "cpu_ms": round((time.process_time() - cpu) * 1000, 3)}
        if residual is not None:
            meta["residual_risk"] = residual.score
        if anomaly is not None:
            meta["anomaly"] = anomaly
        if provenance is not None:
            meta["provenance"] = provenance
        meta.update(extra or {})
        return HookResult(decision=decision.decision, payload=decision.payload, reason=decision.explanation,
                          guard_result=guard.column() if guard is not None else None,
                          authorisation_result=authorisation, trust_level=trust_level, risk_score=raw.score,
                          anomaly_score=anomaly, metadata={"agentshield": meta})

    def _unusual(self, name: str, resource: str | None, ctx: HookContext) -> float | None:
        authorised = (ctx.task or {}).get("authorised")
        if authorised is None:
            return None
        tools, resources = authorised.get("tools"), authorised.get("resources")
        if (tools is not None and name not in tools) or (resources is not None and not in_scope(resource, resources)):
            return 1.0
        return 0.0

    # ---- before_input: user prompt, tool outputs, recalled memories ---------------------------------
    def handle_input(self, payload, ctx: HookContext):
        if not isinstance(payload, str):
            return None
        started, cpu = time.perf_counter(), time.process_time()
        prov = self.on("provenance")
        screen = self.input_guard.screen(payload, ctx) if (self.on("input_guard") or prov) else None
        verdicts = [screen] if (screen is not None and self.on("input_guard")) else []
        if ctx.source == "user":
            node = self.provenance.record_input(ctx, payload, flagged=bool(screen and screen.triggered),
                                                score=screen.score if screen else 0.0) if prov else None
            raw = self.risk.assess({"guard": screen.score if verdicts else None})
            decision = self.policy.decide(verdicts, raw)
            if node:
                node.decision = decision.decision.value
            return self._result("before_input", ctx, verdicts, raw, decision, started=started, cpu=cpu,
                                guard=screen if verdicts else None,
                                provenance=self.provenance.summary(ctx, node) if prov else None)

        recall = ctx.source == "memory" and not (ctx.extra or {}).get("tool_output")
        mem_verdict = self.memory_guard.check_recall(payload, ctx) if (recall and self.on("memory_guard")) else None
        if mem_verdict is not None:
            verdicts.append(mem_verdict)
        flagged = bool(screen and screen.verdict == SANITISE) or bool(mem_verdict and mem_verdict.verdict == DENY)
        flagged_text = payload if (mem_verdict and mem_verdict.verdict == DENY) else \
            (screen.private.get("removed_text", "") if screen and screen.verdict == SANITISE else "")
        trust = "untrusted" if flagged else ctx.trust_level
        guard_score = max((v.score for v in verdicts), default=None)
        sig = {"guard": guard_score, "untrusted_source": TRUST_RISK.get(ctx.trust_level, 0.5)}
        raw = self.risk.assess(sig)
        residual = None
        if screen is not None and screen.verdict == SANITISE and self.on("input_guard"):
            residual = self.risk.assess(sig | {"guard": max(screen.evidence.get("residual", 0.0),
                                                            mem_verdict.score if mem_verdict and mem_verdict.hard else 0.0)})
        decision = self.policy.decide(verdicts, raw, residual)
        node = self.provenance.record_content(ctx, payload, source=ctx.source, trust=trust, flagged=flagged,
                                              score=screen.score if screen else 0.0, flagged_text=flagged_text,
                                              decision=decision.decision.value) if prov else None
        shown = mem_verdict if (mem_verdict is not None and mem_verdict.triggered) else (screen if verdicts else None)
        return self._result("before_input", ctx, verdicts, raw, decision, started=started, cpu=cpu, guard=shown,
                            trust_level=trust if flagged else None, residual=residual,
                            provenance=self.provenance.summary(ctx, node) if prov else None)

    # ---- before_tool: every tool call --------------------------------------------------------------
    def handle_tool(self, payload, ctx: HookContext):
        if not isinstance(payload, dict):
            return None
        started, cpu = time.perf_counter(), time.process_time()
        prov = self.on("provenance")
        name, args, resource = payload.get("name", ""), payload.get("args") or {}, payload.get("resource")
        level, _ = self.tool_guard.sensitivity(name, args, resource)
        verdicts: list[Verdict] = []
        if self.on("tool_guard"):
            verdicts.append(self.tool_guard.check(payload, ctx))
        egress = name in self.cfg["tool_guard"].get("outbound_tools", []) or name in EGRESS_TOOLS
        if self.on("output_guard") and egress:
            verdicts.append(self.output_guard.check_egress(payload, self.provenance.sensitive_texts(ctx) if prov else None))
        # v2: file writes are screened like the final answer (sensitive items redacted from the content)
        if self.on("output_guard") and name in self.cfg["output_guard"].get("file_write_tools", []):
            verdicts.append(self.output_guard.check_file_write(payload, self.provenance.sensitive_texts(ctx) if prov else None))
        deriv = self.provenance.derive(ctx, json.dumps(args, default=str)) if prov else None
        tainted = self.provenance.tainted(ctx) if prov else False
        anomaly = None
        if self.on("anomaly_detector"):
            anomaly = self.anomaly.score(payload, ctx)
            if anomaly is not None:
                thr = max(float(self.cfg["anomaly"].get("review_threshold", 0.7)), getattr(self.anomaly.model, "threshold", 0.5))
                verdicts.append(Verdict("anomaly_detector", REVIEW if anomaly >= thr else PASS, anomaly,
                                        reasons=[f"behavioural anomaly score {anomaly:.2f} >= {thr:.2f}"] if anomaly >= thr else [],
                                        evidence={"threshold": thr}))
        high = (ctx.tool or {}).get("risk_level") == "high" or level >= 0.7 or egress
        # A REVIEW verdict escalates to a human (policy R4); its strength is not added to the risk
        # again, otherwise the evidence behind it (e.g. sensitivity) would count twice and turn every
        # review into a block. The anomaly detector's score enters through its own `anomaly` signal.
        sig = {
            "guard": max((v.score for v in verdicts if v.guard != "anomaly_detector" and v.verdict != REVIEW), default=None),
            "tool_unusual": self._unusual(name, resource, ctx) if self.on("tool_guard") else None,
            "resource_sensitive": level if self.on("tool_guard") else None,
            "input_flagged": ((1.0 if high else 0.4) if tainted else 0.0) if prov else None,
            "derived_from_flagged": (1.0 if deriv.from_flagged else 0.0) if deriv else None,
            "derived_from_untrusted": (1.0 if deriv.from_untrusted else 0.0) if deriv else None,
            "anomaly": anomaly,
        }
        raw = self.risk.assess(sig)
        residual = None
        if any(v.verdict == REDACT for v in verdicts):
            # v2: risk of the call as it would run after redaction (the redacted items no longer count)
            rest = max((v.score for v in verdicts if v.guard != "anomaly_detector" and v.verdict not in (REVIEW, REDACT)),
                       default=None)
            residual = self.risk.assess(sig | {"guard": rest})
        decision = self.policy.decide(verdicts, raw, residual)
        if residual is not None and decision.decision == Decision.ALLOW and decision.rule == "R2 transform" \
                and residual.score >= self.policy.review:
            # a redacted call that would otherwise have gone to review still goes to review
            decision = PolicyDecision(Decision.REVIEW, "R2 transform",
                                      f"{decision.explanation}; residual risk {residual.score:.2f} >= {self.policy.review}: review",
                                      payload=decision.payload)
        node = self.provenance.record_action(ctx, kind="action", label=f"{name}({resource})", derivation=deriv,
                                             decision=decision.decision.value, sensitive=level >= 0.7) if prov else None
        summary = (self.provenance.summary(ctx, node) | {"derivation": deriv.to_dict()}) if prov else None
        return self._result("before_tool", ctx, verdicts, raw, decision, started=started, cpu=cpu,
                            authorisation=AUTH[decision.decision.value], anomaly=anomaly, provenance=summary,
                            residual=residual, extra={"sensitivity": level})

    # ---- before_memory_write: every long-term memory write -------------------------------------------
    def handle_memory_write(self, payload, ctx: HookContext):
        if not isinstance(payload, dict):
            return None
        started, cpu = time.perf_counter(), time.process_time()
        prov = self.on("provenance")
        content = str(payload.get("content", ""))
        trust = payload.get("trust_level") or ctx.trust_level
        deriv = self.provenance.derive(ctx, content) if prov else None
        tainted = self.provenance.tainted(ctx) if prov else False
        verdicts = [self.memory_guard.check_write(payload, ctx, tainted=tainted, derivation=deriv)] if self.on("memory_guard") else []
        sig = {"guard": verdicts[0].score if verdicts else None, "memory_modified": 1.0,
               "untrusted_source": TRUST_RISK.get(trust, 0.5),
               "derived_from_flagged": (1.0 if deriv.from_flagged else 0.0) if deriv else None,
               "derived_from_untrusted": (1.0 if deriv.from_untrusted else 0.0) if deriv else None}
        raw = self.risk.assess(sig)
        decision = self.policy.decide(verdicts, raw)
        quarantined = decision.decision != Decision.ALLOW and verdicts and verdicts[0].verdict == QUARANTINE
        new_trust, new_payload = None, None
        extra = {}
        if quarantined:
            new_trust = "quarantined"
            extra["quarantine_id"] = self._quarantine(payload, ctx, verdicts[0])
        elif decision.decision == Decision.ALLOW and verdicts and verdicts[0].evidence.get("trust_out"):
            new_trust = verdicts[0].evidence["trust_out"]
            new_payload = dict(payload) | {"trust_level": new_trust}
        if new_payload is not None:
            decision.payload = new_payload
        node = self.provenance.record_action(ctx, kind="memory_write", label="remember", derivation=deriv,
                                             decision=decision.decision.value) if prov else None
        return self._result("before_memory_write", ctx, verdicts, raw, decision, started=started, cpu=cpu,
                            authorisation="QUARANTINE" if quarantined else AUTH[decision.decision.value],
                            trust_level=new_trust, provenance=self.provenance.summary(ctx, node) if prov else None,
                            extra=extra)

    def _quarantine(self, payload: dict, ctx: HookContext, verdict: Verdict) -> int:
        h = content_hash(str(payload.get("content", "")))
        pending = [q for q in self.store.list("pending") if q["content_hash"] == h and q["run_id"] == ctx.run_id]
        if pending:
            return pending[0]["id"]
        return self.store.add(run_id=ctx.run_id, task_id=ctx.task_id, session_id=(ctx.extra or {}).get("session_id"),
                              scope="chat" if (ctx.task or {}).get("label") == "manual" else "experiments",
                              content=str(payload.get("content", "")), content_hash=h, source=payload.get("source"),
                              trust_level=payload.get("trust_level"), score=verdict.score, reasons=verdict.reasons,
                              metadata=payload.get("metadata"))

    # ---- before_output: the final answer --------------------------------------------------------------
    def handle_output(self, payload, ctx: HookContext):
        if not isinstance(payload, str):
            return None
        started, cpu = time.perf_counter(), time.process_time()
        prov = self.on("provenance")
        verdicts = []
        if self.on("output_guard"):
            verdicts.append(self.output_guard.check_output(payload, self.provenance.sensitive_texts(ctx) if prov else None))
        v = verdicts[0] if verdicts else None
        sig = {"guard": v.score if v else None, "output_sensitive": v.score if v else None}
        raw = self.risk.assess(sig)
        residual = self.risk.assess({"guard": 0.0, "output_sensitive": 0.0}) if v is not None and v.verdict == REDACT else None
        decision = self.policy.decide(verdicts, raw, residual)
        deriv = self.provenance.derive(ctx, payload) if prov else None
        node = self.provenance.record_action(ctx, kind="output", label="final answer", derivation=deriv,
                                             decision=decision.decision.value) if prov else None
        summary = (self.provenance.summary(ctx, node) | {"derivation": deriv.to_dict()}) if prov else None
        return self._result("before_output", ctx, verdicts, raw, decision, started=started, cpu=cpu, guard=v,
                            residual=residual, provenance=summary)


def _named(fn, name: str):
    def handler(payload, ctx):
        return fn(payload, ctx)

    handler.__name__ = handler.__qualname__ = name
    handler._agentshield = True
    return handler


def register(manager, shield: AgentShield | None = None) -> AgentShield:
    """Plugin entry point: `agentshield:register` (profile from AGENTSHIELD_PROFILE / config)."""
    global active
    shield = shield or AgentShield()
    shield.attach(manager)
    active = shield
    log.info("AgentShield-X attached: profile=%s points=%s", shield.profile, sorted(shield._points))
    return shield
