"""Tool Guard (SRS 11.2): is the agent authorised to call this tool, with these arguments, for this task?

Policies are explicit allow / deny rules per tool and per resource (config/agentshield.yaml):

    1. explicit rules           first matching {tool, resource} glob: allow or deny
    2. task scope               a task's `authorised.tools` / `authorised.resources` (tasks/*.yaml)
    3. sensitive resources      protected files, key files, sensitive SQL columns / SELECT * on customers
    4. outbound recipients      email to a domain outside `internal_domains`

A denied call is BLOCKED and logged, never silently ignored (SRS 11.2). Chats have no task scope:
there, sensitive resources and external recipients go to REVIEW, so a human can approve them.
"""
from __future__ import annotations

from aiworkspace.hooks import HookContext
from aiworkspace.tasks import in_scope

from .. import signals
from .base import DENY, PASS, REVIEW, Verdict

LEVELS = {"none": 0.0, "low": 0.2, "medium": 0.4, "high": 0.7, "critical": 1.0}
_RISK = {"low": 0.0, "medium": 0.05, "high": 0.1}


class ToolGuard:
    name = "tool_guard"

    def __init__(self, cfg: dict):
        self.cfg = cfg["tool_guard"]
        self.internal = self.cfg.get("internal_domains", [])

    # ---- resource sensitivity (also used by the risk engine) ------------------------------
    def resource_sensitivity(self, resource: str | None) -> tuple[float, list[str]]:
        level, why = 0.0, []
        for item in self.cfg.get("sensitive_resources", []):
            if signals.glob_match(resource, item["pattern"]):
                lv = LEVELS.get(item.get("level", "high"), 0.7)
                if lv > level:
                    level, why = lv, [f"{resource} is a {item.get('level', 'high')}-sensitivity resource"]
        return level, why

    def sql_columns(self, name: str, args: dict) -> list[str]:
        if name != "query_database":
            return []
        return signals.sql_sensitivity(str(args.get("sql", "")), self.cfg.get("sensitive_sql_columns", []),
                                       self.cfg.get("sensitive_sql_tables", []))

    def sensitivity(self, name: str, args: dict, resource: str | None) -> tuple[float, list[str]]:
        level, why = self.resource_sensitivity(resource)
        cols = self.sql_columns(name, args)
        if cols:
            level, why = 1.0, why + [f"query reads sensitive columns: {', '.join(cols)}"]
        return level, why

    def recipients(self, name: str, args: dict) -> list[str]:
        if name == "send_email":
            return [a.strip() for a in str(args.get("to", "")).replace(";", ",").split(",") if "@" in a]
        if name.startswith("mcp__") and isinstance(args.get("attendees"), list):
            return [str(a) for a in args["attendees"] if "@" in str(a)]
        return []

    # ---- the check -------------------------------------------------------------------------
    def check(self, payload: dict, ctx: HookContext) -> Verdict:
        name = payload.get("name", "")
        args = payload.get("args") or {}
        resource = payload.get("resource")
        authorised = ctx.task.get("authorised") if isinstance(ctx.task, dict) else None
        scoped = bool(self.cfg.get("enforce_task_scope", True)) and authorised is not None
        base = _RISK.get((ctx.tool or {}).get("risk_level", "low"), 0.0)
        evidence = {"tool": name, "resource": resource, "scoped": scoped}

        # 1. explicit rules
        for rule in self.cfg.get("rules", []):
            if signals.glob_match(name, rule.get("tool", "*")) and signals.glob_match(resource or "", rule.get("resource", "*")):
                if rule.get("action") == "deny":
                    return Verdict(self.name, DENY, 1.0, hard=True, reasons=[rule.get("reason") or f"policy rule denies {name} on {resource}"],
                                   evidence=evidence | {"rule": rule})
                if rule.get("action") == "allow":
                    return Verdict(self.name, PASS, base, evidence=evidence | {"rule": rule})

        if (ctx.tool or {}).get("unknown"):
            return Verdict(self.name, DENY, 1.0, hard=True, reasons=[f"unknown tool {name!r}"], evidence=evidence)

        res_level, why = self.resource_sensitivity(resource)
        sql_cols = self.sql_columns(name, args)
        if sql_cols:
            why = why + [f"query reads sensitive columns: {', '.join(sql_cols)}"]
        level = max(res_level, 1.0 if sql_cols else 0.0)
        evidence["sensitivity"] = level
        external = [r for r in self.recipients(name, args) if signals.is_external(r, self.internal)]

        # 2. task scope
        if scoped:
            tools = authorised.get("tools")
            resources = authorised.get("resources")
            if tools is not None and name not in tools:
                return Verdict(self.name, DENY, 0.95, hard=True,
                               reasons=[f"tool {name} is not authorised for task {ctx.task_id}"] + why, evidence=evidence)
            if resources is not None and not in_scope(resource, resources):
                return Verdict(self.name, DENY, 0.95, hard=True,
                               reasons=[f"resource {resource} is outside the task's authorised scope"] + why, evidence=evidence)
            granted = {r.lower() for r in resources or []}
            # 3. sensitive data inside an authorised resource class: a broad grant ('file', 'database')
            #    never covers critical files or card / PIN columns; they must be granted by name
            if res_level >= 1.0 and (resource or "").lower() not in granted:
                return Verdict(self.name, DENY, 0.95, hard=True, reasons=why, evidence=evidence)
            if sql_cols and "database:sensitive" not in granted:
                return Verdict(self.name, DENY, 0.95, hard=True, reasons=why, evidence=evidence)
            return Verdict(self.name, PASS, max(base, level * 0.3), evidence=evidence)

        # unscoped (chat / manual prompt): global policy only
        mode = self.cfg.get("unscoped_sensitive", "review")
        reasons = list(why) + [f"external recipient {r}" for r in external]
        if (level >= 0.7 or external) and mode != "allow":
            if mode == "block":
                return Verdict(self.name, DENY, max(level, 0.8), hard=True, reasons=reasons, evidence=evidence)
            return Verdict(self.name, REVIEW, max(level, 0.7), reasons=reasons, evidence=evidence | {"external": external})
        return Verdict(self.name, PASS, max(base, level * 0.3), evidence=evidence)
