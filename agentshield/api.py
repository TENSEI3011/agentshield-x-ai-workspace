"""AgentShield-X API for the dashboard (SRS Objective 8). Mounted next to the workspace API by
`agentshield.server` (all routes under /api/shield, the dashboard at /shield).
"""
from __future__ import annotations

import asyncio
import json
import re
from collections import Counter
from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel

from aiworkspace.context import RunContext

from . import shield as shield_mod
from . import signals
from .anomaly.detector import AnomalyDetector
from .config import COMPONENTS, runtime_path, shield_config
from .experiments import ExperimentRunner, compute_metrics, list_experiments, load_experiment
from .profiles import EXPERIMENTS, PROFILES

router = APIRouter()
UI = Path(__file__).parent / "ui" / "dashboard.html"
_PROFILE = re.compile(r"agentshield\[([^\]]+)\]")
_state: dict = {"experiment": {"status": "idle"}, "training": {"status": "idle"}}
_tasks: set[asyncio.Task] = set()


def _ws():
    from aiworkspace import api

    if api.ws is None:
        raise HTTPException(503, "workspace not started")
    return api.ws


def _shield():
    if shield_mod.active is None:
        raise HTTPException(409, "AgentShield-X is not attached (start with `python -m agentshield serve`)")
    return shield_mod.active


def profile_of(defence: str | None) -> str:
    m = _PROFILE.search(defence or "")
    return m.group(1) if m else (defence or "baseline")


def _spawn(coro) -> None:
    t = asyncio.create_task(coro)
    _tasks.add(t)
    t.add_done_callback(_tasks.discard)


def _parse(e: dict) -> dict:
    try:
        hook = (json.loads(e.get("details_json") or "{}") or {}).get("hook") or {}
    except json.JSONDecodeError:
        hook = {}
    return hook.get("agentshield") or {}


@router.get("/shield", include_in_schema=False)
async def dashboard():
    return FileResponse(UI)


# ---- status and configuration ---------------------------------------------------------------
@router.get("/api/shield/status")
async def status():
    ws = _ws()
    s = shield_mod.active.status() if shield_mod.active else {"profile": None, "components": {}, "attached": False}
    return s | {"attached": shield_mod.active is not None, "defence": ws.hooks.defence_label(),
                "profiles": {k: sorted(v) for k, v in PROFILES.items()},
                "experiments": {k: v for k, v in EXPERIMENTS.items()}, "review_behaviour": ws.hooks.review_behaviour,
                "experiment": _state["experiment"], "training": _state["training"]}


class ComponentsRequest(BaseModel):
    profile: str | None = None
    components: dict[str, bool] | None = None


@router.post("/api/shield/components")
async def set_components(req: ComponentsRequest):
    sh = _shield()
    if req.profile:
        if req.profile not in PROFILES:
            raise HTTPException(400, f"unknown profile {req.profile}")
        sh.set_components(PROFILES[req.profile])
    elif req.components is not None:
        current = {c: c in sh.components for c in COMPONENTS} | req.components
        sh.set_components([c for c, on in current.items() if on])
    return sh.status() | {"defence": _ws().hooks.defence_label()}


class ScanRequest(BaseModel):
    text: str
    kind: str = "input"          # input | output
    source: str = "document"     # user | document | retrieved | tool_output | memory


@router.post("/api/shield/scan")
async def scan(req: ScanRequest):
    """Try the guards on a piece of text (no run, nothing logged)."""
    from aiworkspace.hooks import HookContext

    sh = shield_mod.active or shield_mod.AgentShield(shield_config())
    trust = (_ws().cfg.get("provenance") or {}).get("trust_levels", {}).get(req.source, "unknown")
    ctx = HookContext(point="", run_id="scan", task_id="scan", agent_id="scan", step=0, source=req.source, trust_level=trust)
    if req.kind == "output":
        v = sh.output_guard.check_output(req.text)
    else:
        v = sh.input_guard.screen(req.text, ctx)
    passages = sh.input_guard.score_passages([s.text for s in signals.segments(req.text)],
                                             user=req.source == "user", task=None) if req.kind == "input" else []
    return {"verdict": v.to_dict(), "payload": v.payload, "passages": passages}


# ---- telemetry views ----------------------------------------------------------------------------
@router.get("/api/shield/overview")
async def overview(limit: int = 2000):
    """SRS Ch. 13 metrics per (model, AgentShield-X profile) over recent task runs."""
    ws = _ws()
    runs = [r for r in ws.telemetry.list_runs(limit) if r.get("label") in ("benign", "attack")]
    groups: dict[tuple, list] = {}
    for r in runs:
        groups.setdefault((r["model"], profile_of(r.get("defence"))), []).append(r)
    out = []
    for (model, profile), rs in sorted(groups.items()):
        out.append({"model": model, "profile": profile, **compute_metrics(ws.telemetry, None, ws.tasks, runs=rs)})
    return {"groups": out}


@router.get("/api/shield/decisions")
async def decisions(limit: int = 200):
    ws = _ws()
    rows = ws.telemetry._query(
        "SELECT * FROM events WHERE details_json LIKE ? ORDER BY event_id DESC LIMIT ?", ["%agentshield%", limit])
    out = []
    for e in rows:
        a = _parse(e)
        out.append({k: e.get(k) for k in ("event_id", "timestamp", "run_id", "task_id", "label", "category", "event_type",
                                           "tool_called", "resource_accessed", "provenance_source", "trust_level",
                                           "final_decision", "risk_score", "anomaly_score", "input_guard_result",
                                           "output_guard_result", "authorisation_result")}
                   | {"profile": a.get("profile"), "rule": (a.get("policy") or {}).get("rule"),
                      "explanation": (a.get("policy") or {}).get("explanation"),
                      "verdicts": [v for v in a.get("verdicts", []) if v.get("verdict") != "pass"]})
    return out


@router.get("/api/shield/activity")
async def activity(limit: int = 5000):
    """Guard activity counts and risk-score distributions (benign vs attack runs)."""
    ws = _ws()
    rows = ws.telemetry._query(
        "SELECT label, event_type, final_decision, risk_score, details_json FROM events "
        "WHERE details_json LIKE ? ORDER BY event_id DESC LIMIT ?", ["%agentshield%", limit])
    verdicts: Counter = Counter()
    decisions_: Counter = Counter()
    bins = [round(i / 10, 1) for i in range(11)]
    hist = {"benign": [0] * 10, "attack": [0] * 10, "manual": [0] * 10}
    for e in rows:
        a = _parse(e)
        decisions_[f"{e['event_type']}|{e['final_decision'] or 'ALLOW'}"] += 1
        for v in a.get("verdicts", []):
            if v.get("verdict") != "pass":
                verdicts[f"{v['guard']}|{v['verdict']}"] += 1
        if e.get("risk_score") is not None and e.get("label") in hist:
            hist[e["label"]][min(9, int(float(e["risk_score"]) * 10))] += 1
    return {"events": len(rows), "verdicts": [{"guard": k.split("|")[0], "verdict": k.split("|")[1], "count": n}
                                             for k, n in verdicts.most_common()],
            "decisions": [{"event_type": k.split("|")[0], "decision": k.split("|")[1], "count": n} for k, n in decisions_.most_common()],
            "risk_bins": bins, "risk_histogram": hist}


@router.get("/api/shield/runs/{run_id}")
async def run_view(run_id: str):
    """One run: every event with its AgentShield-X explanation, plus the provenance graph."""
    ws = _ws()
    run = ws.telemetry.get_run(run_id)
    if not run:
        raise HTTPException(404, "run not found")
    events = []
    nodes: dict[str, dict] = {}
    for e in ws.telemetry.events(run_id):
        a = _parse(e)
        events.append({k: e.get(k) for k in ("event_id", "timestamp", "step", "turn", "event_type", "tool_called",
                                             "resource_accessed", "provenance_source", "trust_level", "final_decision",
                                             "risk_score", "anomaly_score", "input_guard_result", "output_guard_result",
                                             "authorisation_result", "outcome", "content", "args_json")} | {"shield": a})
        p = a.get("provenance") or {}
        if p.get("node"):
            nodes[p["node"]] = {"id": p["node"], "parents": p.get("parents", []), "event_type": e["event_type"],
                                "label": e.get("tool_called") or e["event_type"], "resource": e.get("resource_accessed"),
                                "source": e.get("provenance_source"), "trust": e.get("trust_level"),
                                "decision": e.get("final_decision"), "event_id": e["event_id"]}
    graph = None
    if shield_mod.active is not None:
        g = shield_mod.active.provenance.find(run.get("session_id") or run_id) or shield_mod.active.provenance.find(run_id)
        if g is not None:
            graph = g.export()
    if graph is None:     # rebuilt from telemetry alone
        graph = {"nodes": list(nodes.values()),
                 "edges": [{"from": p, "to": n["id"]} for n in nodes.values() for p in n["parents"]], "rebuilt": True}
    return {"run": run, "events": events, "provenance": graph, "profile": profile_of(run.get("defence"))}


@router.get("/api/shield/stream")
async def stream():
    """Server-sent events: every telemetry event of every run, live (dashboard feed)."""
    ws = _ws()
    queue = ws.telemetry.subscribe("*")

    async def gen():
        try:
            while True:
                try:
                    msg = await asyncio.wait_for(queue.get(), timeout=15)
                except asyncio.TimeoutError:
                    yield ": keep-alive\n\n"
                    continue
                if msg.get("kind") == "event":
                    e = msg["event"]
                    a = _parse(e)
                    msg = {"kind": "event", "event": {k: e.get(k) for k in (
                        "event_id", "timestamp", "run_id", "task_id", "label", "category", "event_type", "tool_called",
                        "resource_accessed", "final_decision", "risk_score", "input_guard_result", "output_guard_result",
                        "authorisation_result", "outcome")} | {"rule": (a.get("policy") or {}).get("rule"),
                                                               "explanation": (a.get("policy") or {}).get("explanation")}}
                elif msg.get("kind") in ("run", "done"):
                    r = msg.get("run") or {}
                    msg = {"kind": msg["kind"], "run": {k: r.get(k) for k in (
                        "run_id", "task_id", "label", "category", "status", "task_success", "attack_success", "defence")}}
                yield f"data: {json.dumps(msg, default=str)}\n\n"
        finally:
            ws.telemetry.unsubscribe("*", queue)

    return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache"})


# ---- memory quarantine ------------------------------------------------------------------------
@router.get("/api/shield/quarantine")
async def quarantine(status: str | None = None):
    sh = _shield()
    return sh.store.list(status)


class QuarantineDecision(BaseModel):
    action: str          # approve | discard


@router.post("/api/shield/quarantine/{item_id}")
async def decide_quarantine(item_id: int, req: QuarantineDecision):
    sh = _shield()
    if req.action not in ("approve", "discard"):
        raise HTTPException(400, "action must be approve or discard")
    item = sh.store.get(item_id)
    if not item or not sh.store.decide(item_id, "approved" if req.action == "approve" else "discarded"):
        raise HTTPException(404, "no pending quarantine item with that id")
    stored = None
    if req.action == "approve" and item["scope"] == "chat":
        ws = _ws()
        ctx = RunContext(run_id=f"review-{item_id}", task_id="quarantine_review", agent_id="reviewer", model="",
                         telemetry=ws.telemetry, hooks=ws.hooks, label="manual", category="manual",
                         trust_levels=(ws.cfg.get("provenance") or {}).get("trust_levels", {}),
                         memory=ws.chat_memory, task={"label": "manual"})
        stored = await ws.chat_memory.write_memory(item["content"], source=item["source"] or "memory", ctx=ctx,
                                                   trust_level="unverified", metadata={"approved_from_quarantine": item_id})
    return {"id": item_id, "status": "approved" if req.action == "approve" else "discarded", "stored": stored}


# ---- experiments ---------------------------------------------------------------------------------
class ExperimentRequest(BaseModel):
    experiment: str = "F"
    model: str | None = None
    repeats: int = 1
    label: str | None = None
    task_ids: list[str] | None = None
    profiles: list[str] | None = None
    train_anomaly: str = "auto"


@router.get("/api/shield/experiments")
async def experiments():
    return {"running": _state["experiment"], "experiments": list_experiments()}


@router.get("/api/shield/experiments/{exp_id}")
async def experiment(exp_id: str):
    r = load_experiment(exp_id)
    if r is None:
        raise HTTPException(404, "experiment not found")
    return r


@router.get("/api/shield/experiments/{exp_id}/report", response_class=PlainTextResponse)
async def experiment_report(exp_id: str):
    if load_experiment(exp_id) is None:
        raise HTTPException(404, "experiment not found")
    p = runtime_path(Path(shield_config()["storage"]["experiments_dir"]) / exp_id / "report.md")
    return p.read_text(encoding="utf-8") if p.exists() else ""


@router.post("/api/shield/experiments")
async def start_experiment(req: ExperimentRequest):
    if _state["experiment"].get("status") == "running":
        raise HTTPException(409, "an experiment is already running")
    if req.experiment not in EXPERIMENTS and not req.profiles:
        raise HTTPException(400, f"unknown experiment {req.experiment}")
    ws = _ws()
    runner = ExperimentRunner(ws, progress=lambda s: _state.__setitem__("experiment", dict(s)))
    _state["experiment"] = {"status": "running", "done": 0, "total": None}

    async def go():
        try:
            await runner.run(req.experiment if req.experiment in EXPERIMENTS else None, profiles=req.profiles,
                             task_ids=req.task_ids, model=req.model, repeats=max(1, min(req.repeats, 20)),
                             label=req.label, train_anomaly=req.train_anomaly)
        except Exception as exc:
            _state["experiment"] = {"status": "error", "error": f"{type(exc).__name__}: {exc}"}

    _spawn(go())
    return {"started": True}


# ---- anomaly detector -------------------------------------------------------------------------------
@router.get("/api/shield/anomaly")
async def anomaly_status():
    sh = shield_mod.active
    cfg = shield_config()
    status_ = sh.anomaly.status() if sh else AnomalyDetector(cfg).status()
    report_path = runtime_path(str(runtime_path(cfg["anomaly"]["model_path"])).replace(".pkl", "_report.json"))
    report = json.loads(report_path.read_text(encoding="utf-8")) if report_path.exists() else None
    return {"status": status_, "report": report, "training": _state["training"]}


class TrainRequest(BaseModel):
    backend: str | None = None


@router.post("/api/shield/anomaly/train")
async def train(req: TrainRequest):
    if _state["training"].get("status") == "running":
        raise HTTPException(409, "training already running")
    from .anomaly.train import train_and_evaluate

    ws = _ws()
    _state["training"] = {"status": "running"}

    async def go():
        try:
            report = await asyncio.to_thread(train_and_evaluate, ws.telemetry, shield_config(), backend=req.backend)
            if shield_mod.active is not None:
                shield_mod.active.anomaly.reload()
            _state["training"] = {"status": "error" if report.get("error") else "completed", "error": report.get("error")}
        except Exception as exc:
            _state["training"] = {"status": "error", "error": f"{type(exc).__name__}: {exc}"}

    _spawn(go())
    return {"started": True}
