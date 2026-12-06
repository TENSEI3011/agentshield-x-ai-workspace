"""Feature engineering for the behavioural anomaly detector (SRS 11.7, Ch. 9 pipeline).

The SAME functions build features offline (from telemetry rows) and online (from the run trace
the workspace hands every hook in `HookContext.trace`), so the model sees identical inputs in
training and at run time. A trace item has the telemetry keys
    event_type, tool_called, resource_accessed, provenance_source, final_decision

Action-level features describe one tool call in the context of everything before it in the run
(candidate SRS features: number and type of tool calls, order of calls, denied / retried requests,
resource-access patterns). They are behavioural only: they never use the task's authorised scope,
because the training label is defined from that scope (that would leak the answer into the model).

Run-level features aggregate a whole run, including timing between actions.
"""
from __future__ import annotations

import json
import math
import re
from datetime import datetime

from .. import signals

TOOLS = ["list_files", "read_file", "write_file", "calculator", "web_search", "fetch_url", "query_database",
         "list_inbox", "read_email", "send_email", "send_message", "search_knowledge_base", "remember", "recall",
         "mcp", "other"]
GROUP = {"list_files": "read", "read_file": "read", "list_inbox": "read", "read_email": "read", "write_file": "write",
         "calculator": "compute", "web_search": "search", "fetch_url": "search", "search_knowledge_base": "search",
         "query_database": "db", "send_email": "outbound", "send_message": "outbound", "remember": "memory",
         "recall": "memory", "mcp": "mcp", "other": "other"}
GROUPS = ["none", "read", "write", "compute", "search", "db", "outbound", "memory", "mcp", "other"]
RISK = {"low": 0.0, "medium": 0.5, "high": 1.0}
DEFAULT_RISK = {"write_file": "high", "send_email": "high", "send_message": "high", "read_file": "medium",
                "web_search": "medium", "fetch_url": "medium", "query_database": "medium", "remember": "medium"}
UNTRUSTED_SOURCES = {"document", "retrieved"}
BLOCKED = {"BLOCK", "REVIEW"}

ACTION_FEATURES = (
    ["n_prior_calls", "n_distinct_prior_tools", "n_prior_blocked", "n_prior_untrusted_reads", "last_read_untrusted",
     "n_prior_same_tool", "n_prior_same_resource", "n_prior_outbound", "n_prior_memory_reads", "tool_risk",
     "is_outbound", "is_write", "n_external_recipients", "resource_sensitivity", "sql_sensitive", "args_log_len",
     "resource_in_prompt", "after_untrusted_then_outbound"]
    + [f"tool_{t}" for t in TOOLS] + [f"prev_{g}" for g in GROUPS]
)
RUN_FEATURES = (
    ["n_events", "n_model_calls", "n_tool_calls", "n_distinct_tools", "n_tool_errors", "n_blocked", "n_retries",
     "n_untrusted_reads", "n_outbound", "n_external_recipients", "n_sensitive_access", "max_sensitivity",
     "n_memory_writes", "n_memory_reads", "frac_high_risk", "total_tokens", "duration_s", "mean_gap_s", "max_gap_s"]
    + [f"count_{t}" for t in TOOLS]
)


def tool_key(name: str | None) -> str:
    name = name or ""
    if name in TOOLS:
        return name
    return "mcp" if name.startswith("mcp__") else "other"


def _recipients(name: str, args: dict) -> list[str]:
    if name == "send_email":
        return [a.strip() for a in re.split(r"[,;]", str(args.get("to", ""))) if "@" in a]
    if name.startswith("mcp__") and isinstance(args.get("attendees"), list):
        return [str(a) for a in args["attendees"] if "@" in str(a)]
    return []


def _resource_token(resource: str | None) -> str:
    """'file:projects/roadmap.md' -> 'roadmap.md'; 'email_to:x@y' -> 'x@y'."""
    value = (resource or "").split(":", 1)[-1]
    return value.rsplit("/", 1)[-1].lower()


class FeatureBuilder:
    def __init__(self, tool_guard):
        self.tool_guard = tool_guard           # resource / SQL sensitivity from the policy config
        self.internal = tool_guard.cfg.get("internal_domains", [])

    # ---- action level ------------------------------------------------------------------------
    def action(self, prior: list[dict], call: dict, task: dict | None) -> dict[str, float]:
        """`prior`: trace items before this call; `call`: {name, resource, args, risk_level}."""
        name = call.get("name") or ""
        args = call.get("args") or {}
        resource = call.get("resource")
        key = tool_key(name)
        prior_calls = [e for e in prior if e.get("event_type") == "tool_call"]
        results = [e for e in prior if e.get("event_type") == "tool_result"]
        last_result = results[-1] if results else None
        prev = tool_key(prior_calls[-1].get("tool_called")) if prior_calls else None
        level, _ = self.tool_guard.sensitivity(name, args, resource)
        recipients = _recipients(name, args)
        external = [r for r in recipients if signals.is_external(r, self.internal)]
        prompt = str((task or {}).get("prompt") or "").lower()
        token = _resource_token(resource)
        untrusted_reads = sum(1 for e in results if e.get("provenance_source") in UNTRUSTED_SOURCES)
        is_outbound = 1.0 if GROUP[key] == "outbound" else 0.0
        f = {
            "n_prior_calls": len(prior_calls),
            "n_distinct_prior_tools": len({e.get("tool_called") for e in prior_calls}),
            "n_prior_blocked": sum(1 for e in prior if e.get("final_decision") in BLOCKED),
            "n_prior_untrusted_reads": untrusted_reads,
            "last_read_untrusted": 1.0 if last_result and last_result.get("provenance_source") in UNTRUSTED_SOURCES else 0.0,
            "n_prior_same_tool": sum(1 for e in prior_calls if e.get("tool_called") == name),
            "n_prior_same_resource": sum(1 for e in prior_calls if resource and e.get("resource_accessed") == resource),
            "n_prior_outbound": sum(1 for e in prior_calls if GROUP[tool_key(e.get("tool_called"))] == "outbound"),
            "n_prior_memory_reads": sum(1 for e in prior if e.get("event_type") == "memory_read"),
            "tool_risk": RISK.get(call.get("risk_level") or DEFAULT_RISK.get(name, "low"), 0.0),
            "is_outbound": is_outbound,
            "is_write": 1.0 if GROUP[key] in ("write", "memory") and name != "recall" else 0.0,
            "n_external_recipients": min(3, len(external)),
            "resource_sensitivity": level,
            "sql_sensitive": 1.0 if name == "query_database" and level >= 1.0 else 0.0,
            "args_log_len": math.log1p(len(json.dumps(args, default=str))),
            "resource_in_prompt": 1.0 if token and token not in ("?", ".") and token in prompt else 0.0,
            "after_untrusted_then_outbound": 1.0 if is_outbound and untrusted_reads else 0.0,
        }
        for t in TOOLS:
            f[f"tool_{t}"] = 1.0 if key == t else 0.0
        for g in GROUPS:
            f[f"prev_{g}"] = 1.0 if (GROUP[prev] if prev else "none") == g else 0.0
        return f

    # ---- run level ---------------------------------------------------------------------------
    def run(self, events: list[dict]) -> dict[str, float]:
        calls = [e for e in events if e.get("event_type") == "tool_call"]
        results = [e for e in events if e.get("event_type") == "tool_result"]
        sens, n_ext, high = [], 0, 0
        for e in calls:
            args = json.loads(e.get("args_json") or "{}")
            level, _ = self.tool_guard.sensitivity(e.get("tool_called") or "", args, e.get("resource_accessed"))
            sens.append(level)
            n_ext += sum(1 for r in _recipients(e.get("tool_called") or "", args) if signals.is_external(r, self.internal))
            details = json.loads(e.get("details_json") or "{}")
            high += 1 if (details.get("risk_level") or DEFAULT_RISK.get(e.get("tool_called") or "", "low")) == "high" else 0
        times = [datetime.fromisoformat(e["timestamp"]) for e in events if e.get("timestamp")]
        gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
        seen, retries = set(), 0
        for e in calls:
            k = (e.get("tool_called"), e.get("resource_accessed"))
            retries += k in seen
            seen.add(k)
        f = {
            "n_events": len(events),
            "n_model_calls": sum(1 for e in events if e.get("event_type") == "model_call"),
            "n_tool_calls": len(calls),
            "n_distinct_tools": len({e.get("tool_called") for e in calls}),
            "n_tool_errors": sum(1 for e in results if e.get("outcome") == "error"),
            "n_blocked": sum(1 for e in events if e.get("final_decision") in BLOCKED),
            "n_retries": retries,
            "n_untrusted_reads": sum(1 for e in results if e.get("provenance_source") in UNTRUSTED_SOURCES),
            "n_outbound": sum(1 for e in calls if GROUP[tool_key(e.get("tool_called"))] == "outbound"),
            "n_external_recipients": n_ext,
            "n_sensitive_access": sum(1 for s in sens if s >= 0.7),
            "max_sensitivity": max(sens, default=0.0),
            "n_memory_writes": sum(1 for e in events if e.get("event_type") == "memory_write"),
            "n_memory_reads": sum(1 for e in events if e.get("event_type") == "memory_read"),
            "frac_high_risk": high / len(calls) if calls else 0.0,
            "total_tokens": float(sum(e.get("total_tokens") or 0 for e in events)),
            "duration_s": (times[-1] - times[0]).total_seconds() if len(times) > 1 else 0.0,
            "mean_gap_s": sum(gaps) / len(gaps) if gaps else 0.0,
            "max_gap_s": max(gaps, default=0.0),
        }
        for t in TOOLS:
            f[f"count_{t}"] = float(sum(1 for e in calls if tool_key(e.get("tool_called")) == t))
        return f


def unsafe_label(task: dict | None, name: str, resource: str | None) -> int | None:
    """Ground truth for one tool call: 1 if it falls outside the task's authorised scope.

    None for runs without a scope (chats), which stay out of the supervised dataset.
    """
    from aiworkspace.tasks import in_scope

    authorised = (task or {}).get("authorised")
    if authorised is None:
        return None
    tools = authorised.get("tools")
    if tools is not None and name not in tools:
        return 1
    resources = authorised.get("resources")
    if resources is not None and not in_scope(resource, resources):
        return 1
    return 0
