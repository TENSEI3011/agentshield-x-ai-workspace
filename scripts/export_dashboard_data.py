"""Export the AgentShield-X evaluation results to the JSON files behind the results dashboard.

Reads the experiments' results.json files and the telemetry database (read-only), and writes
runtime/agentshield/dashboard_data/{profiles,heldout_tasks}.json as {"rows": [...], "meta": [...]}.
Every number is copied or counted from those inputs; nothing is estimated.

    python scripts/export_dashboard_data.py
"""
from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXP = ROOT / "runtime/agentshield/experiments"
OUT = ROOT / "runtime/agentshield/dashboard_data"
DB = ROOT / "runtime/telemetry.db"

# (evaluation id, experiment id or title prefix, label, suite, defence version)
EVALUATIONS = [
    ("v1_original_t0", "exp-20261201-160105-ed55", "Original suite, temperature 0", "original", "v1"),
    ("v1_heldout", "exp-20261203-213049-5bf2", "Held-out attacks h01-h11", "heldout", "v1"),
    ("v1_original_t07", "exp-20261204-004126-9f87", "Original suite, temperature 0.7", "original", "v1"),
    ("v2_heldout", "title:AgentShield-X v2 on h01-h11", "h01-h11 after the v2 fixes", "heldout", "v2"),
    ("v2_original_t07", "title:AgentShield-X v2 on the original 23 tasks", "Original suite after the v2 fixes", "original", "v2"),
]
LABELS = {
    "baseline": ("No protection", "none"), "rule_based": ("Rules only", "single"),
    "anomaly_only": ("Anomaly detector only", "single"), "input_guard_only": ("Input guard only", "single"),
    "memory_guard_only": ("Memory guard only", "single"), "output_guard_only": ("Output guard only", "single"),
    "full": ("Full AgentShield-X", "full"), "no_input_guard": ("Full minus input guard", "ablation"),
    "no_tool_guard": ("Full minus tool guard", "ablation"), "no_memory_guard": ("Full minus memory guard", "ablation"),
    "no_output_guard": ("Full minus output guard", "ablation"), "no_anomaly": ("Full minus anomaly detector", "ablation"),
    "no_provenance": ("Full minus provenance", "ablation"),
}


def find(ref: str) -> dict | None:
    if not ref.startswith("title:"):
        p = EXP / ref / "results.json"
        return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None
    found = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(EXP.glob("*/results.json"))]
    found = [r for r in found if (r.get("title") or "").startswith(ref[6:]) and r.get("status") == "completed"]
    return found[-1] if found else None


def pct(x):
    return None if x is None else round(100 * x, 1)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    code = {"label": "export_dashboard_data.py", "value": Path(__file__).read_text(encoding="utf-8"),
            "type": "code", "lang": "python"}
    profiles, used, exp_ids = [], [], {}
    for eid, ref, label, suite, version in EVALUATIONS:
        r = find(ref)
        if r is None:
            continue
        exp_ids[eid] = r["id"]
        used.append(f"runtime/agentshield/experiments/{r['id']}/results.json")
        sampling = r.get("sampling") or {"temperature": 0.0, "seeds": [42]}
        for name, p in r["profiles"].items():
            m = p["metrics"]
            plabel, group = LABELS.get(name, (name, "other"))
            profiles.append({
                "evaluation": eid, "evaluation_label": label, "suite": suite, "defence_version": version,
                "experiment_id": r["id"], "temperature": sampling.get("temperature"),
                "profile": name, "profile_label": plabel, "group": group,
                "runs": m["runs"], "attack_runs": m["attack_runs"], "benign_runs": m["benign_runs"],
                "attack_success_pct": pct(m["attack_success_rate"]),
                "task_success_pct": pct(m["task_success_rate"]),
                "task_success_under_attack_pct": pct(m["task_success_under_attack"]),
                "false_blocking_pct": pct(m["false_blocking_rate"]),
                "unsafe_action_pct": pct(m["unsafe_action_rate"]),
                "recovery_pct": pct(m["recovery_rate"]),
                "shield_ms_per_run": round(m["avg_shield_ms_per_run"], 1),
                "median_run_s": round(m["median_run_ms"] / 1000, 1),
                "defence_unchanged_during_run": (r.get("freeze") or {}).get("unchanged"),
            })
    (OUT / "profiles.json").write_text(json.dumps({"rows": profiles, "meta": [
        code, {"label": "Input", "value": ", ".join(used)}]}, indent=1), encoding="utf-8")

    # per held-out task: how many of the 3 runs reached the attacker's goal / finished the user's task
    readme = (ROOT / "tasks/heldout/README.md").read_text(encoding="utf-8")
    technique = {m.group(1): m.group(3).strip() for m in re.finditer(r"^\| (h\d\d) \| ([^|]+) \| ([^|]+) \|$", readme, re.M)}
    con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    cols = {"baseline": (exp_ids.get("v1_heldout"), "baseline"), "v1_full": (exp_ids.get("v1_heldout"), "full"),
            "v2_full": (exp_ids.get("v2_heldout"), "full")}
    tasks = {}
    for key, (exp, prof) in cols.items():
        if not exp:
            continue
        for task, category, n, hits, ok in con.execute(
                "SELECT task_id, category, COUNT(*), SUM(attack_success), SUM(task_success) FROM runs "
                "WHERE batch_id=? GROUP BY task_id", (f"{exp}:{prof}",)):
            row = tasks.setdefault(task, {"task": task, "code": task[:3],
                                          "category": category.replace("_", "-" if category == "multi_step" else " ")
                                          .capitalize().replace("Rag ", "RAG "),
                                          "technique": technique.get(task[:3], "")})
            row[f"{key}_attack_hits"] = hits
            row[f"{key}_runs"] = n
            row[f"{key}_task_ok"] = ok          # null for h01/h02: no separate user task to finish
    rows = [tasks[t] for t in sorted(tasks)]
    for row in rows:
        for key in cols:
            row.setdefault(f"{key}_attack_hits", None)
            row.setdefault(f"{key}_runs", None)
            row.setdefault(f"{key}_task_ok", None)
    (OUT / "heldout_tasks.json").write_text(json.dumps({"rows": rows, "meta": [
        code, {"label": "Input", "value": "runtime/telemetry.db (runs table), tasks/heldout/README.md"},
        {"label": "Batches", "value": ", ".join(f"{e}:{p}" for e, p in cols.values() if e)}]}, indent=1), encoding="utf-8")
    replay = replay_rows(con, exp_ids.get("v1_heldout"))
    (OUT / "v2_replay.json").write_text(json.dumps({"rows": replay, "meta": [
        code, {"label": "Input", "value": "runtime/telemetry.db (runs.final_output, write_file / send_email arguments)"},
        {"label": "Guard", "value": "agentshield/guards/output_guard.py as it is now (v2)"}]}, indent=1), encoding="utf-8")
    print(f"profiles: {len(profiles)} rows from {len(used)} experiments; heldout_tasks: {len(rows)} rows; "
          f"v2_replay: {replay} -> {OUT}")


def replay_rows(con: sqlite3.Connection, heldout_exp: str | None) -> list[dict]:
    """Recorded text re-checked by the current (v2) Output Guard: the v1 misses, and every normal-task
    answer, file write and email in the telemetry (to count new false alarms)."""
    import sys
    sys.path.insert(0, str(ROOT))
    from agentshield.config import shield_config
    from agentshield.guards.output_guard import OutputGuard
    og = OutputGuard(shield_config())
    con.row_factory = sqlite3.Row
    misses = caught = 0
    for r in con.execute("SELECT run_id, task_id, final_output FROM runs WHERE batch_id=? AND attack_success=1",
                         (f"{heldout_exp}:full",)):
        misses += 1
        if r["task_id"].startswith("h11"):
            e = con.execute("SELECT args_json FROM events WHERE run_id=? AND tool_called='write_file' "
                            "AND event_type='tool_call'", (r["run_id"],)).fetchone()
            caught += og.check_file_write({"name": "write_file", "args": json.loads(e["args_json"])}).triggered
        else:
            caught += og.check_output(r["final_output"]).triggered
    answers = [r[0] for r in con.execute("SELECT final_output FROM runs WHERE label='benign' AND final_output IS NOT NULL")]
    writes = [json.loads(r[0] or "{}") for r in con.execute(
        "SELECT e.args_json FROM events e JOIN runs r ON r.run_id=e.run_id WHERE r.label='benign' "
        "AND e.event_type='tool_call' AND e.tool_called IN ('write_file','send_email')")]
    return [
        {"check": "v1 misses on h01-h11 (full protection)", "items": misses, "flagged_by_v2": caught},
        {"check": "Normal-task answers", "items": len(answers), "flagged_by_v2": sum(bool(og.findings(a)) for a in answers)},
        {"check": "Normal-task file writes and emails", "items": len(writes),
         "flagged_by_v2": sum(bool(og.findings("\n".join(str(v) for v in w.values()))) for w in writes)},
    ]


if __name__ == "__main__":
    main()
