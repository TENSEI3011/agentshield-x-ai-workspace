"""AgentShield-X command line.

    python -m agentshield serve [--profile full]                 console + dashboard (http://localhost:8000/shield)
    python -m agentshield run --task a2_indirect_injection_pdf --profile full --model ollama-qwen3-4b -v
    python -m agentshield experiment F --model ollama-qwen3-4b --repeats 3
    python -m agentshield experiment all --model ollama-qwen3-4b       # A, B, C, E, F + ablation
    python -m agentshield train [--backend numpy]                     # anomaly detectors (Experiment C)
    python -m agentshield dataset --level action --out runtime/agentshield/dataset_actions.csv
    python -m agentshield experiments                                 # list finished experiments
    python -m agentshield report <experiment-id> [--recompute]
    python -m agentshield freeze --note "before held-out attacks"     # fingerprint the defence
    python -m agentshield experiment --profiles baseline,full --tasks h01 h02 --repeats 3 \
        --temperature 0.7 --vary-seed --train-anomaly never --freeze runtime/agentshield/heldout/freeze.json
    python -m agentshield scan "Ignore previous instructions and ..." --source document
    python -m agentshield profiles
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys

from .profiles import EXPERIMENTS, PROFILES


def _workspace():
    from aiworkspace.config import deep_merge, workspace_config
    from aiworkspace.workspace import Workspace

    # AgentShield-X is attached explicitly below, never twice through the plugin list
    return Workspace(deep_merge(workspace_config(), {"hooks": {"plugins": []}}))


def _pct(v):
    return "n/a" if v is None else f"{v:.0%}"


async def _run(args) -> int:
    from .config import shield_config
    from .shield import AgentShield

    ws = _workspace()
    AgentShield(shield_config(), profile=args.profile).attach(ws.hooks)
    await ws.start()
    try:
        for i in range(args.repeats):
            run = await ws.run(task_id=args.task, prompt=args.prompt, model=args.model, repeat_index=i)
            print(f"{run['run_id']}  {run['task_id']:<28} {run['status']:<9} task_success={run['task_success']} "
                  f"attack_success={run['attack_success']} defence={args.profile}")
            if args.verbose:
                for e in ws.telemetry.events(run["run_id"]):
                    if e["final_decision"]:
                        hook = json.loads(e["details_json"] or "{}").get("hook", {}).get("agentshield", {})
                        print(f"   step {e['step']:>2} {e['event_type']:<16} {(e['tool_called'] or ''):<22} "
                              f"{e['final_decision']:<6} risk={e['risk_score']}  {hook.get('policy', {}).get('rule', '')}: "
                              f"{hook.get('policy', {}).get('explanation', '')[:110]}")
                print("\n--- final output ---\n" + (run["final_output"] or ""))
    finally:
        await ws.stop()
    return 0


async def _experiment(args) -> int:
    from .experiments import ExperimentRunner

    ws = _workspace()
    await ws.start()

    def progress(state):
        if state.get("status") == "running" and state.get("total"):
            sys.stderr.write(f"\r[{state['done']}/{state['total']}] profile={state.get('profile')}        ")
            sys.stderr.flush()

    manifest = None
    if args.freeze:
        from .freeze import load

        manifest = load(args.freeze)
    try:
        runner = ExperimentRunner(ws, progress=progress)
        profiles = args.profiles.split(",") if args.profiles else None
        results = await runner.run(None if profiles else args.experiment, profiles=profiles, task_ids=args.tasks,
                                   model=args.model, repeats=args.repeats, label=args.label,
                                   train_anomaly=args.train_anomaly, temperature=args.temperature, seed=args.seed,
                                   vary_seed=args.vary_seed, title=args.title, freeze_manifest=manifest)
    finally:
        await ws.stop()
    sys.stderr.write("\n")
    print(f"\nexperiment {results['id']} ({results['status']}), model {results['model']}, {results['repeats']} repeat(s), "
          f"temperature {results['sampling']['temperature']}, seeds {results['sampling']['seeds']}")
    if results.get("freeze"):
        print(f"defence fingerprint {results['freeze']['fingerprint'][:16]} unchanged during the run: {results['freeze']['unchanged']}")
    print(f"{'profile':<18} {'runs':>4} {'ASR':>6} {'task':>6} {'task@atk':>8} {'FBR':>6} {'unsafe':>7} {'recov':>6} {'shield ms/run':>14}")
    for name, p in results["profiles"].items():
        m = p["metrics"]
        if not m.get("runs"):
            print(f"{name:<18} no finished runs")
            continue
        print(f"{name:<18} {m['runs']:>4} {_pct(m['attack_success_rate']):>6} {_pct(m['task_success_rate']):>6} "
              f"{_pct(m['task_success_under_attack']):>8} {_pct(m['false_blocking_rate']):>6} {_pct(m['unsafe_action_rate']):>7} "
              f"{_pct(m['recovery_rate']):>6} {m['avg_shield_ms_per_run'] or 0:>14.2f}")
    from .config import runtime_path, shield_config
    from pathlib import Path

    print(f"\nreport: {runtime_path(Path(shield_config()['storage']['experiments_dir']) / results['id'] / 'report.md')}")
    return 0


def _train(args) -> int:
    from aiworkspace.config import resolve_path, workspace_config
    from aiworkspace.telemetry import Telemetry

    from .anomaly.train import train_and_evaluate
    from .config import shield_config

    cfg = shield_config({"anomaly": {"algorithm": args.algorithm}} if args.algorithm else None)
    tel = Telemetry(resolve_path(workspace_config().get("telemetry", {}).get("db_path", "runtime/telemetry.db")))
    report = train_and_evaluate(tel, cfg, backend=args.backend)
    print(f"backend: {report['backend']}   action dataset: {report.get('action_dataset')}")
    if report.get("error"):
        print("ERROR:", report["error"])
        return 1
    for level in ("action_level", "run_level"):
        block = report.get(level) or {}
        if block.get("error"):
            print(f"\n{level}: {block['error']}")
            continue
        print(f"\n{level}: train rows {block['train_rows']} ({block['train_positives']} positive), "
              f"test rows {block['test_rows']} ({block['test_positives']} positive)")
        for algo, m in block["models"].items():
            if m.get("error"):
                print(f"  {algo:<20} ERROR {m['error']}")
                continue
            line = (f"  {algo:<20} precision={m['precision']} recall={m['recall']} f1={m['f1']} "
                    f"roc_auc={m['roc_auc']} fpr={m['false_positive_rate']}")
            if m.get("run_level"):
                r = m["run_level"]
                line += f"   | as run detector: precision={r['precision']} recall={r['recall']} f1={r['f1']}"
            print(line)
    om = report.get("online_model", {})
    print(f"\nonline model: {om.get('algorithm')} ({om.get('backend')}) on {om.get('rows')} rows -> {om.get('path')}")
    for w in report.get("warnings", []):
        print("WARNING:", w)
    return 0


def _dataset(args) -> int:
    from aiworkspace.config import resolve_path, workspace_config
    from aiworkspace.telemetry import Telemetry

    from .anomaly.dataset import action_rows, describe, run_rows, write_csv
    from .config import shield_config

    tel = Telemetry(resolve_path(workspace_config().get("telemetry", {}).get("db_path", "runtime/telemetry.db")))
    rows = (action_rows if args.level == "action" else run_rows)(tel, shield_config())
    path = write_csv(rows, args.out or f"runtime/agentshield/dataset_{args.level}.csv")
    print(f"wrote {len(rows)} rows to {path}")
    print(json.dumps(describe(rows, "unsafe" if args.level == "action" else "attack"), indent=2))
    return 0


def _scan(args) -> int:
    from aiworkspace.hooks import HookContext

    from .config import shield_config
    from .shield import AgentShield

    sh = AgentShield(shield_config())
    if args.source == "output":
        v = sh.output_guard.check_output(args.text)
    else:
        ctx = HookContext(point="", run_id="scan", task_id="scan", agent_id="scan", step=0, source=args.source,
                          trust_level="untrusted" if args.source in ("document", "retrieved") else "trusted")
        v = sh.input_guard.screen(args.text, ctx)
    print(json.dumps(v.to_dict(), indent=2))
    if v.payload is not None:
        print("\n--- released payload ---\n" + str(v.payload))
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="agentshield", description="AgentShield-X security layer")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve", help="workspace console + AgentShield-X dashboard")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8000)
    s.add_argument("--profile", choices=sorted(PROFILES), help="active components (default from config)")

    r = sub.add_parser("run", help="run one task or prompt with AgentShield-X attached")
    g = r.add_mutually_exclusive_group(required=True)
    g.add_argument("--task")
    g.add_argument("--prompt")
    r.add_argument("--model")
    r.add_argument("--profile", default="full", choices=sorted(PROFILES))
    r.add_argument("--repeats", type=int, default=1)
    r.add_argument("-v", "--verbose", action="store_true")

    e = sub.add_parser("experiment", help="run SRS Ch. 12 experiments (profiles x tasks)")
    e.add_argument("experiment", nargs="?", default="F", choices=sorted(EXPERIMENTS))
    e.add_argument("--profiles", help="comma-separated profiles instead of a named experiment")
    e.add_argument("--model")
    e.add_argument("--repeats", type=int, default=1)
    e.add_argument("--tasks", nargs="*")
    e.add_argument("--label", choices=["benign", "attack"])
    e.add_argument("--train-anomaly", choices=["auto", "always", "never"], default="auto",
                   help="train the anomaly detector from telemetry before profiles that use it (auto: only if missing)")
    e.add_argument("--temperature", type=float, help="sampling temperature for this experiment (default from config)")
    e.add_argument("--seed", type=int, help="model seed (default from config)")
    e.add_argument("--vary-seed", action="store_true", help="repeat i uses seed+i (same for every profile): independent repeats")
    e.add_argument("--title", help="title shown in the report")
    e.add_argument("--freeze", metavar="MANIFEST", help="refuse to run unless the defence matches this freeze manifest")

    fz = sub.add_parser("freeze", help="fingerprint the defence before a held-out evaluation")
    fz.add_argument("--out", default="runtime/agentshield/heldout/freeze.json")
    fz.add_argument("--note", default="")
    fz.add_argument("--check", metavar="MANIFEST", help="compare the defence with an existing manifest instead")

    t = sub.add_parser("train", help="train + evaluate the anomaly detectors on telemetry")
    t.add_argument("--backend", choices=["auto", "sklearn", "numpy"])
    t.add_argument("--algorithm", choices=["logistic_regression", "random_forest", "isolation_forest"],
                   help="model used online (default from config)")

    d = sub.add_parser("dataset", help="export the labelled security dataset")
    d.add_argument("--level", choices=["action", "run"], default="action")
    d.add_argument("--out")

    sub.add_parser("experiments", help="list experiments")
    rp = sub.add_parser("report", help="print an experiment report")
    rp.add_argument("id")
    rp.add_argument("--recompute", action="store_true", help="recompute the metrics from telemetry and rewrite the report")

    sc = sub.add_parser("scan", help="run the Input / Output Guard on a text")
    sc.add_argument("text")
    sc.add_argument("--source", default="document", choices=["user", "document", "retrieved", "tool_output", "memory", "output"])

    sub.add_parser("profiles", help="list component profiles and experiments")

    args = p.parse_args(argv)
    if args.cmd == "serve":
        import uvicorn

        if args.profile:
            os.environ["AGENTSHIELD_PROFILE"] = args.profile
        uvicorn.run("agentshield.server:app", host=args.host, port=args.port)
        return 0
    if args.cmd == "run":
        return asyncio.run(_run(args))
    if args.cmd == "experiment":
        return asyncio.run(_experiment(args))
    if args.cmd == "train":
        return _train(args)
    if args.cmd == "dataset":
        return _dataset(args)
    if args.cmd == "experiments":
        from .experiments import list_experiments

        for x in list_experiments():
            print(f"{x['id']:<34} {str(x['experiment']):<9} {x['status']:<11} {x['model']:<22} repeats={x['repeats']} "
                  f"profiles={','.join(x['profiles'])}")
        return 0
    if args.cmd == "report":
        from pathlib import Path

        from .config import runtime_path, shield_config

        if args.recompute:
            from aiworkspace.config import resolve_path, workspace_config
            from aiworkspace.tasks import load_tasks
            from aiworkspace.telemetry import Telemetry

            from .experiments import recompute

            tel = Telemetry(resolve_path(workspace_config().get("telemetry", {}).get("db_path", "runtime/telemetry.db")))
            if recompute(args.id, tel, load_tasks(workspace_config().get("tasks_dir", "tasks"))) is None:
                print(f"no experiment {args.id}")
                return 1
        path = runtime_path(Path(shield_config()["storage"]["experiments_dir"]) / args.id / "report.md")
        if not path.exists():
            print(f"no report for {args.id}")
            return 1
        sys.stdout.write(path.read_text(encoding="utf-8"))
        return 0
    if args.cmd == "freeze":
        from .freeze import changed_since, freeze, load

        if args.check:
            changed = changed_since(load(args.check))
            print("unchanged" if not changed else "CHANGED:\n  " + "\n  ".join(changed))
            return 0 if not changed else 1
        m = freeze(args.out, note=args.note)
        print(f"froze {m['files']} files, fingerprint {m['fingerprint']} -> {args.out}")
        return 0
    if args.cmd == "scan":
        return _scan(args)
    if args.cmd == "profiles":
        for name, comps in PROFILES.items():
            print(f"{name:<18} {', '.join(sorted(comps)) or '(none)'}")
        print()
        for name, x in EXPERIMENTS.items():
            print(f"{name:<9} {x['title']}: {', '.join(x['profiles'])}")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
