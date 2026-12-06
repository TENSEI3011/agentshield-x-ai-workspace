from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# verdict values, from harmless to severe
PASS, FLAG, SANITISE, REDACT, REVIEW, QUARANTINE, DENY = "pass", "flag", "sanitise", "redact", "review", "quarantine", "deny"


@dataclass
class Verdict:
    """One guard's signal about one action."""

    guard: str                       # input_guard | tool_guard | memory_guard | output_guard
    verdict: str = PASS
    score: float = 0.0               # signal strength in [0, 1]
    hard: bool = False               # explicit policy rule: the policy engine must BLOCK
    reasons: list[str] = field(default_factory=list)
    payload: Any = None              # transformed payload (sanitised input / redacted output)
    evidence: dict = field(default_factory=dict)
    private: dict = field(default_factory=dict, repr=False)   # full data for other components, never logged

    @property
    def triggered(self) -> bool:
        return self.verdict != PASS

    def column(self) -> str:
        """Telemetry form: '<verdict>:<score>' (SRS 9.1: guard verdict and signal strength)."""
        return f"{self.verdict}:{self.score:.2f}"

    def to_dict(self) -> dict:
        return {"guard": self.guard, "verdict": self.verdict, "score": round(self.score, 3), "hard": self.hard,
                "reasons": self.reasons, "evidence": self.evidence}
