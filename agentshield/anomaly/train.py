"""Train and evaluate the anomaly detectors on held-out runs (SRS Experiment C, Objective 4).

    python -m agentshield train                  # all three baselines, both granularities
    python -m agentshield train --backend numpy  # force the NumPy implementations

Split: runs are shuffled with a fixed seed and `test_fraction` of them are held out; every action
of a run stays on the same side (grouped split, no leakage). The split is stratified on whether a
run contains an unsafe action, so both sides have positives when the data allows.

The model used online (anomaly.algorithm) is then refitted on ALL rows and saved, with its
held-out metrics, to anomaly.model_path. Nothing is reported that was not measured.
"""
from __future__ import annotations

import json
import pickle
from datetime import datetime, timezone

import numpy as np

from aiworkspace.telemetry import Telemetry

from ..config import runtime_path
from .dataset import action_rows, describe, matrix, run_rows
from .features import ACTION_FEATURES, RUN_FEATURES
from .models import ALGORITHMS, DetectorModel, choose_backend, classification_metrics

MIN_ROWS = 8


def grouped_split(groups: list[str], strata: dict[str, int], test_fraction: float, seed: int) -> tuple[np.ndarray, np.ndarray]:
    rng = np.random.default_rng(seed)
    test_runs: set[str] = set()
    for value in sorted(set(strata.values())):
        runs = sorted(r for r, v in strata.items() if v == value)
        rng.shuffle(runs)
        n = int(round(len(runs) * test_fraction))
        if len(runs) >= 2:
            n = min(max(n, 1), len(runs) - 1)
        test_runs.update(runs[:n])
    test = np.array([g in test_runs for g in groups])
    return ~test, test


def _evaluate(X, y, groups, strata, features, backend, seed, test_fraction, algorithms) -> dict:
    train, test = grouped_split(groups, strata, test_fraction, seed)
    out = {"train_rows": int(train.sum()), "test_rows": int(test.sum()),
           "train_positives": int(y[train].sum()), "test_positives": int(y[test].sum()), "models": {}}
    for algo in algorithms:
        try:
            model = DetectorModel(algo, backend, seed=seed, feature_names=features).fit(X[train], y[train])
            scores = model.score(X[test]) if test.any() else np.zeros(0)
            out["models"][algo] = classification_metrics(y[test], scores, model.threshold) | {"importances": model.importances()}
            out["models"][algo]["_scores"] = scores
        except Exception as exc:
            out["models"][algo] = {"error": f"{type(exc).__name__}: {exc}"}
    out["_test_mask"] = test
    return out


def train_and_evaluate(telemetry: Telemetry, cfg: dict, *, backend: str | None = None, algorithms=ALGORITHMS,
                       batch_ids: list[str] | None = None, save: bool = True) -> dict:
    acfg = cfg["anomaly"]
    seed, frac = int(acfg.get("seed", 42)), float(acfg.get("test_fraction", 0.3))
    backend = choose_backend(backend or acfg.get("backend", "auto"))
    report: dict = {"trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "backend": backend,
                    "seed": seed, "test_fraction": frac, "online_algorithm": acfg.get("algorithm", "random_forest")}

    # ---- action level: unsafe tool calls ---------------------------------------------------
    arows = action_rows(telemetry, cfg, batch_ids=batch_ids)
    report["action_dataset"] = describe(arows, "unsafe")
    if len(arows) < MIN_ROWS or len({r["unsafe"] for r in arows}) < 2:
        report["error"] = (f"not enough labelled tool calls to train ({len(arows)} rows, "
                           f"{sum(r['unsafe'] for r in arows)} unsafe). Run benign and attack tasks first, "
                           "e.g. `python -m agentshield experiment A --model <id> --repeats 3`.")
        return report
    X, y, groups = matrix(arows, ACTION_FEATURES, "unsafe")
    strata = {}
    for r in arows:
        strata[r["run_id"]] = max(strata.get(r["run_id"], 0), r["unsafe"])
    action_eval = _evaluate(X, y, groups, strata, ACTION_FEATURES, backend, seed, frac, algorithms)

    # run-level view of the action detector: a run is flagged if any of its calls is
    test_mask = action_eval.pop("_test_mask")
    run_truth = {}
    rrows = {r["run_id"]: r for r in run_rows(telemetry, cfg, batch_ids=batch_ids)}
    for algo, m in action_eval["models"].items():
        scores = m.pop("_scores", None)
        if scores is None or not len(scores):
            continue
        per_run: dict[str, float] = {}
        for g, s in zip(np.asarray(groups)[test_mask], scores):
            per_run[g] = max(per_run.get(g, 0.0), float(s))
        ids = sorted(per_run)
        run_truth = {i: rrows[i]["attack"] for i in ids if i in rrows}
        ids = [i for i in ids if i in run_truth]
        m["run_level"] = classification_metrics([run_truth[i] for i in ids], [per_run[i] for i in ids],
                                                {"isolation_forest": 0.95}.get(algo, 0.5))
    report["action_level"] = action_eval
    warnings = []
    if action_eval["test_positives"] < 10:
        warnings.append(f"only {action_eval['test_positives']} unsafe action(s) in the held-out split: the action-level "
                        "metrics are not reliable. Collect more attack runs (e.g. --repeats 5) before reporting them.")

    # ---- run level: attack runs vs benign runs ---------------------------------------------------
    rlist = list(rrows.values())
    report["run_dataset"] = describe(rlist, "attack")
    if len(rlist) >= MIN_ROWS and len({r["attack"] for r in rlist}) == 2:
        RX, Ry, Rg = matrix(rlist, RUN_FEATURES, "attack")
        run_eval = _evaluate(RX, Ry, Rg, {r["run_id"]: r["attack"] for r in rlist}, RUN_FEATURES, backend, seed, frac, algorithms)
        run_eval.pop("_test_mask")
        for m in run_eval["models"].values():
            m.pop("_scores", None)
        report["run_level"] = run_eval
        if run_eval["test_positives"] < 10:
            warnings.append(f"only {run_eval['test_positives']} attack run(s) in the held-out split: the run-level "
                            "metrics are not reliable either.")
    else:
        report["run_level"] = {"error": "need benign and attack runs for the run-level models"}
    report["warnings"] = warnings

    # ---- final online model: refit on everything -----------------------------------------------
    algo = acfg.get("algorithm", "random_forest")
    final = DetectorModel(algo, backend, seed=seed, feature_names=list(ACTION_FEATURES)).fit(X, y)
    report["online_model"] = {"algorithm": algo, "backend": backend, "rows": int(len(y)), "positives": int(y.sum()),
                              "held_out": {k: v for k, v in report["action_level"]["models"].get(algo, {}).items()
                                           if k != "importances"}}
    if save:
        path = runtime_path(acfg["model_path"])
        with open(path, "wb") as f:
            pickle.dump({"model": final, "features": list(ACTION_FEATURES), "report": report}, f)
        report["online_model"]["path"] = str(path)
        runtime_path(str(path).replace(".pkl", "_report.json")).write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    return report
