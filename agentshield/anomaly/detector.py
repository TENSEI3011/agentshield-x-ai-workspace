"""Online behavioural anomaly scoring inside the before_tool extension point (SRS 11.7).

Loads the model saved by `python -m agentshield train`. Without a trained model the detector
reports `ready = False` and contributes no signal (the risk engine simply skips it).
Model files are pickles written by this project on this machine: only load files you produced.
"""
from __future__ import annotations

import logging
import pickle

from aiworkspace.hooks import HookContext

from ..config import runtime_path
from ..guards.tool_guard import ToolGuard
from .features import ACTION_FEATURES, FeatureBuilder

log = logging.getLogger("agentshield.anomaly")


class AnomalyDetector:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.path = runtime_path(cfg["anomaly"]["model_path"])
        self.features = FeatureBuilder(ToolGuard(cfg))
        self.model = None
        self.meta: dict = {}
        self.error: str | None = None
        self._mtime: float | None = None
        self.reload()

    @property
    def ready(self) -> bool:
        return self.model is not None

    def reload(self) -> bool:
        self.model, self.error = None, None
        if not self.path.exists():
            self.error = "no trained model (run `python -m agentshield train`)"
            return False
        try:
            with open(self.path, "rb") as f:
                blob = pickle.load(f)
            if blob.get("features") != list(ACTION_FEATURES):
                raise ValueError("feature set changed since the model was trained; retrain it")
            self.model, self.meta = blob["model"], blob.get("report", {})
            self._mtime = self.path.stat().st_mtime
            return True
        except Exception as exc:  # e.g. trained with scikit-learn, loaded where it cannot import
            self.error = f"{type(exc).__name__}: {exc}"
            log.warning("anomaly model not loaded: %s", self.error)
            return False

    def _fresh(self) -> None:
        if self.path.exists() and self.path.stat().st_mtime != self._mtime:
            self.reload()

    def score(self, payload: dict, ctx: HookContext) -> float | None:
        self._fresh()
        if self.model is None:
            return None
        call = {"name": payload.get("name"), "resource": payload.get("resource"), "args": payload.get("args") or {},
                "risk_level": (ctx.tool or {}).get("risk_level")}
        f = self.features.action(list(ctx.trace), call, ctx.task)
        return round(float(self.model.score([[f[k] for k in ACTION_FEATURES]])[0]), 4)

    def status(self) -> dict:
        self._fresh()
        online = (self.meta or {}).get("online_model", {})
        return {"ready": self.ready, "path": str(self.path), "error": self.error, "algorithm": online.get("algorithm"),
                "backend": online.get("backend"), "rows": online.get("rows"), "positives": online.get("positives"),
                "trained_at": (self.meta or {}).get("trained_at"), "held_out": online.get("held_out")}
