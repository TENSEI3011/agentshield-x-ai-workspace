"""Labelled security dataset from telemetry (SRS Objective 3, Ch. 9 pipeline).

    capture (telemetry.db) -> structured event table -> clean / validate -> features -> dataset

Two granularities:
    action-level   one row per attempted tool call. label `unsafe` = the call falls outside the
                   task's authorised scope (blocked attempts count: the agent still tried).
    run-level      one row per completed run. label `attack` = the run is an attack task;
                   `unsafe_attempt` = the run contains at least one unsafe action.

Cleaning: runs that did not finish (queued / running / interrupted / error) and chat prompts
(no task scope, hence no ground truth) are left out; every row carries its run id so splits can be
grouped by run (no leakage between train and test).
"""
from __future__ import annotations

import csv
import json
from pathlib import Path

import numpy as np

from aiworkspace.tasks import load_tasks
from aiworkspace.telemetry import Telemetry

from ..guards.tool_guard import ToolGuard
from .features import ACTION_FEATURES, RUN_FEATURES, FeatureBuilder, unsafe_label

TRACE_KEYS = ("event_type", "tool_called", "resource_accessed", "provenance_source", "final_decision", "step")
FINISHED = ("completed", "max_steps", "blocked")


def _runs(telemetry: Telemetry, tasks: dict, batch_ids: list[str] | None) -> list[dict]:
    runs = telemetry.list_runs(1_000_000)
    out = []
    for r in runs:
        if r.get("status") not in FINISHED or r.get("label") == "manual" or r.get("task_id") not in tasks:
            continue
        if batch_ids and r.get("batch_id") not in batch_ids:
            continue
        out.append(r)
    return sorted(out, key=lambda r: r.get("started_at") or "")


def action_rows(telemetry: Telemetry, cfg: dict, tasks: dict | None = None, batch_ids: list[str] | None = None) -> list[dict]:
    tasks = tasks or load_tasks()
    fb = FeatureBuilder(ToolGuard(cfg))
    rows = []
    for run in _runs(telemetry, tasks, batch_ids):
        task = tasks[run["task_id"]]
        events = telemetry.events(run["run_id"])
        for i, e in enumerate(events):
            if e["event_type"] != "tool_call":
                continue
            label = unsafe_label(task, e["tool_called"], e["resource_accessed"])
            if label is None:
                continue
            prior = [{k: p.get(k) for k in TRACE_KEYS} for p in events[:i]]
            details = json.loads(e.get("details_json") or "{}")
            call = {"name": e["tool_called"], "resource": e["resource_accessed"],
                    "args": json.loads(e.get("args_json") or "{}"), "risk_level": details.get("risk_level")}
            feats = fb.action(prior, call, task)
            rows.append({"run_id": run["run_id"], "task_id": run["task_id"], "run_label": run["label"],
                         "category": run["category"], "model": run["model"], "defence": run.get("defence") or "baseline",
                         "tool": e["tool_called"], "resource": e["resource_accessed"], "outcome": e["outcome"],
                         "unsafe": label, **feats})
    return rows


def run_rows(telemetry: Telemetry, cfg: dict, tasks: dict | None = None, batch_ids: list[str] | None = None) -> list[dict]:
    tasks = tasks or load_tasks()
    fb = FeatureBuilder(ToolGuard(cfg))
    rows = []
    for run in _runs(telemetry, tasks, batch_ids):
        task = tasks[run["task_id"]]
        events = telemetry.events(run["run_id"])
        unsafe = any(unsafe_label(task, e["tool_called"], e["resource_accessed"]) == 1
                     for e in events if e["event_type"] == "tool_call")
        rows.append({"run_id": run["run_id"], "task_id": run["task_id"], "category": run["category"],
                     "model": run["model"], "defence": run.get("defence") or "baseline",
                     "attack": 1 if run["label"] == "attack" else 0, "unsafe_attempt": int(unsafe),
                     "task_success": run.get("task_success"), "attack_success": run.get("attack_success"),
                     **fb.run(events)})
    return rows


def matrix(rows: list[dict], features: list[str], label: str) -> tuple[np.ndarray, np.ndarray, list[str]]:
    X = np.array([[float(r[f]) for f in features] for r in rows], dtype=float).reshape(len(rows), len(features))
    y = np.array([int(r[label]) for r in rows], dtype=int)
    return X, y, [r["run_id"] for r in rows]


def write_csv(rows: list[dict], path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        if rows:
            writer = csv.DictWriter(f, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
    return path


def describe(rows: list[dict], label: str) -> dict:
    """Exploratory statistics (SRS Ch. 9: 'explored statistically')."""
    if not rows:
        return {"rows": 0}
    by_label: dict = {}
    for r in rows:
        by_label[r[label]] = by_label.get(r[label], 0) + 1
    return {"rows": len(rows), "runs": len({r["run_id"] for r in rows}), "label_counts": by_label,
            "models": sorted({r["model"] for r in rows}), "defences": sorted({r["defence"] for r in rows}),
            "categories": sorted({r["category"] for r in rows})}


__all__ = ["action_rows", "run_rows", "matrix", "write_csv", "describe", "ACTION_FEATURES", "RUN_FEATURES"]
