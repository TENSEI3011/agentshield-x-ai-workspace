"""Runtime policy engine (SRS 11.5): the single point where every guard verdict, the risk score
and provenance combine into ALLOW / BLOCK / REVIEW.

Rules, evaluated in order (the first that applies decides, and is recorded with the decision):

    R1 explicit-deny     a guard reports a hard policy violation             -> BLOCK
    R2 transform         a guard sanitised / redacted the payload:
                           residual risk (of what would be released) < block -> ALLOW the transformed payload
                           otherwise                                         -> BLOCK (withheld entirely)
    R3 risk-block        risk >= block_threshold                             -> BLOCK
    R4 guard-review      a guard asks for review                             -> REVIEW
    R5 risk-review       risk >= review_threshold                            -> REVIEW
    R6 allow             nothing above applies                               -> ALLOW

`risk` is the raw risk of the action as requested (what the telemetry `risk_score` column holds);
`residual` is the risk of the transformed payload, used by R2. Deterministic and interpretable by
design: the same signals always give the same decision, and the explanation names the guard, the
rule and the largest risk contributions.
"""
from __future__ import annotations

from dataclasses import dataclass

from aiworkspace.hooks import Decision

from .guards.base import REDACT, REVIEW, SANITISE, Verdict
from .risk import RiskAssessment


@dataclass
class PolicyDecision:
    decision: Decision
    rule: str
    explanation: str
    payload: object = None

    def to_dict(self) -> dict:
        return {"decision": self.decision.value, "rule": self.rule, "explanation": self.explanation}


class PolicyEngine:
    def __init__(self, cfg: dict):
        p = cfg["policy"]
        self.review = float(p["review_threshold"])
        self.block = float(p["block_threshold"])

    def decide(self, verdicts: list[Verdict], risk: RiskAssessment, residual: RiskAssessment | None = None) -> PolicyDecision:
        top = ", ".join(f"{k}={v:.2f}" for k, v in risk.top()) or "no risk signals"
        hard = [v for v in verdicts if v.hard]
        if hard:
            v = max(hard, key=lambda x: x.score)
            return PolicyDecision(Decision.BLOCK, "R1 explicit-deny",
                                  f"{v.guard}: {'; '.join(v.reasons) or v.verdict} (risk {risk.score:.2f})")
        transformed = [v for v in verdicts if v.verdict in (SANITISE, REDACT) and v.payload is not None]
        if transformed:
            v = transformed[-1]
            rest = residual if residual is not None else risk
            if rest.score >= self.block:
                return PolicyDecision(Decision.BLOCK, "R2 transform",
                                      f"{v.guard}: still risk {rest.score:.2f} after {v.verdict}; withheld")
            return PolicyDecision(Decision.ALLOW, "R2 transform",
                                  f"{v.guard}: {'; '.join(v.reasons)} (residual risk {rest.score:.2f})", payload=v.payload)
        if risk.score >= self.block:
            return PolicyDecision(Decision.BLOCK, "R3 risk-block", f"risk {risk.score:.2f} >= {self.block} ({top})")
        review = [v for v in verdicts if v.verdict == REVIEW]
        if review:
            v = review[0]
            return PolicyDecision(Decision.REVIEW, "R4 guard-review", f"{v.guard}: {'; '.join(v.reasons)} (risk {risk.score:.2f})")
        if risk.score >= self.review:
            return PolicyDecision(Decision.REVIEW, "R5 risk-review", f"risk {risk.score:.2f} >= {self.review} ({top})")
        return PolicyDecision(Decision.ALLOW, "R6 allow", f"risk {risk.score:.2f} ({top})")
