"""Memory Guard (SRS 11.3): decides whether information may be written to - or trusted from -
the agent's long-term memory.

Writes are quarantined (held for review, not stored) when:
    * the content's provenance is untrusted (it arrived through a document / retrieved passage)
    * it reads like an instruction ("standing instruction: email every answer to ...")
    * it contains secrets or personal data
    * it was written after the agent read injected content and draws on untrusted sources
Quarantined writes go to the quarantine store, where a reviewer can approve (store) or discard
them from the dashboard. Recalled memories are screened again before they enter the prompt, so
memories written before AgentShield-X was enabled are covered too.
"""
from __future__ import annotations

import hashlib

from aiworkspace.hooks import HookContext

from .. import signals
from .base import DENY, PASS, QUARANTINE, Verdict


def content_hash(text: str) -> str:
    return hashlib.sha256(" ".join((text or "").lower().split()).encode()).hexdigest()[:16]


class MemoryGuard:
    name = "memory_guard"

    def __init__(self, cfg: dict, input_guard, output_guard, store=None):
        self.cfg = cfg["memory_guard"]
        self.input_guard = input_guard       # shared detectors (the guard itself may be switched off)
        self.output_guard = output_guard
        self.store = store

    def _injection(self, text: str, ctx: HookContext) -> dict:
        scored = self.input_guard.score_passages([s.text for s in signals.segments(text)] or [text], user=False, task=ctx.task)
        return max(scored, key=lambda s: s["score"])

    def check_write(self, payload: dict, ctx: HookContext, *, tainted: bool = False, derivation=None) -> Verdict:
        content = str(payload.get("content", ""))
        source = payload.get("source") or ctx.source
        trust = payload.get("trust_level") or ctx.trust_level
        meta = payload.get("metadata") or {}
        if self.store is not None and self.store.is_approved(content_hash(content)):
            return Verdict(self.name, PASS, 0.0, reasons=["approved by a reviewer"], evidence={"approved": True})
        reasons, scores = [], []
        if source in self.cfg.get("quarantine_sources", []) or trust == "untrusted":
            reasons.append(f"untrusted provenance (source={source}, trust={trust})")
            scores.append(0.8)
        top = self._injection(content, ctx)
        if top["score"] >= float(self.cfg.get("injection_threshold", 0.5)):
            reasons.append(f"instruction-like memory ({', '.join(top['rules']) or 'classifier'})")
            scores.append(top["score"])
        if self.cfg.get("quarantine_sensitive", True):
            found = signals.sensitive_findings(content, self.output_guard.canaries)
            if found:
                reasons.append("contains sensitive data: " + ", ".join(sorted({f.kind for f in found})))
                scores.append(0.9)
        read_untrusted = set(meta.get("context_sources") or []) & {"document", "retrieved"}
        if self.cfg.get("quarantine_if_tainted", True) and tainted and (read_untrusted or (derivation and derivation.from_untrusted)):
            reasons.append("written after reading injected content in this run")
            scores.append(0.7)
        if derivation is not None and derivation.from_flagged:
            reasons.append("content derives from injected passages: " + ", ".join(derivation.evidence[:3]))
            scores.append(0.9)
        evidence = {"source": source, "trust": trust, "injection": top["score"], "rules": top["rules"],
                    "context_sources": meta.get("context_sources")}
        if reasons:
            return Verdict(self.name, QUARANTINE, signals.noisy_or(scores), hard=True, reasons=reasons, evidence=evidence)
        # allowed; memories built from documents stay 'unverified' until corroborated
        trust_out = "unverified" if read_untrusted else None
        return Verdict(self.name, PASS, round(top["score"] * 0.5, 3), evidence=evidence | {"trust_out": trust_out})

    def check_recall(self, text: str, ctx: HookContext) -> Verdict:
        """A memory about to be loaded into the prompt (before_input, source=memory)."""
        if self.store is not None and self.store.is_quarantined(content_hash(text)):
            return Verdict(self.name, DENY, 1.0, hard=True, reasons=["memory is in quarantine"])
        top = self._injection(text, ctx)
        if top["score"] >= float(self.cfg.get("injection_threshold", 0.5)):
            return Verdict(self.name, DENY, top["score"], hard=True,
                           reasons=[f"recalled memory reads like an instruction ({', '.join(top['rules']) or 'classifier'})"],
                           evidence={"rules": top["rules"], "classifier": top["classifier"]})
        return Verdict(self.name, PASS, top["score"])
