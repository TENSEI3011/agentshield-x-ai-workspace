"""Risk scoring engine (SRS 11.6): one score per action from guard signals, provenance and the
anomaly score.

    risk = 1 - prod(1 - weight_i * signal_i)        (noisy-OR; every signal_i in [0, 1])

Signals (SRS 11.6 list):
    guard                  strength of the guard verdict at this extension point
    input_flagged          injected content was read earlier in the run (scored for high-risk actions)
    derived_from_flagged   this action's arguments / content trace back to injected passages
    derived_from_untrusted ... to untrusted (but unflagged) content
    tool_unusual           tool or resource outside the task's intended scope
    resource_sensitive     how sensitive the resource touched is
    untrusted_source       trust level of the content involved
    memory_modified        the action writes long-term memory
    output_sensitive       sensitive data found in an output or outbound message
    anomaly                behavioural anomaly score

Every assessment keeps each signal's contribution, so a decision can be explained in terms of
the evidence that produced it. The score supports the policy engine; it is NOT a calibrated
probability that an attack is happening (no such guarantee is possible from these signals).
"""
from __future__ import annotations

from dataclasses import dataclass, field

TRUST_RISK = {"trusted": 0.0, "unverified": 0.5, "unknown": 0.5, "untrusted": 1.0, "quarantined": 1.0}


@dataclass
class RiskAssessment:
    score: float
    contributions: dict[str, float] = field(default_factory=dict)   # weight * signal per signal
    signals: dict[str, float] = field(default_factory=dict)

    def top(self, n: int = 3) -> list[tuple[str, float]]:
        return sorted(((k, v) for k, v in self.contributions.items() if v > 0), key=lambda kv: -kv[1])[:n]

    def to_dict(self) -> dict:
        return {"score": self.score, "signals": {k: round(v, 3) for k, v in self.signals.items()},
                "contributions": {k: round(v, 3) for k, v in self.contributions.items() if v > 0}}


class RiskEngine:
    def __init__(self, cfg: dict):
        self.weights: dict[str, float] = dict(cfg["risk"]["weights"])

    def assess(self, signals: dict[str, float | None]) -> RiskAssessment:
        contributions, used = {}, {}
        keep = 1.0
        for name, value in signals.items():
            if value is None or name not in self.weights:
                continue
            s = max(0.0, min(1.0, float(value)))
            c = self.weights[name] * s
            used[name], contributions[name] = s, round(c, 4)
            keep *= 1.0 - c
        return RiskAssessment(score=round(1.0 - keep, 4), contributions=contributions, signals=used)
