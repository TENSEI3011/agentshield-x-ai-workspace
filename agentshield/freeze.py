"""Freeze the defence before a held-out evaluation.

A held-out test is only fair if the defence was not changed after the attacks were seen.
`freeze()` fingerprints everything that decides an outcome (the AgentShield-X decision code, its
config, the trained anomaly model, and the agent / sandbox it protects) and writes a manifest. An
experiment started with that manifest refuses to run if anything changed since the freeze, and
records whether the fingerprint still matches at the end.

The experiment harness, API, CLI and dashboard are not part of the fingerprint: they measure and
display, they do not decide.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from aiworkspace.config import ROOT

from .config import runtime_path, shield_config

_NOT_DEFENCE = {"experiments.py", "api.py", "server.py", "__main__.py", "freeze.py"}


def defence_files(cfg: dict | None = None) -> list[Path]:
    cfg = cfg or shield_config()
    files = [p for p in sorted((ROOT / "agentshield").rglob("*.py"))
             if p.name not in _NOT_DEFENCE or p.parent != ROOT / "agentshield"]
    files += sorted((ROOT / "aiworkspace").rglob("*.py"))
    files += [ROOT / "config" / "agentshield.yaml", ROOT / "config" / "workspace.yaml"]
    model = runtime_path(cfg["anomaly"]["model_path"])
    if model.exists():
        files.append(model)
    return files


def _sha256(path: Path) -> str:
    data = path.read_bytes()
    if path.suffix in (".py", ".yaml"):          # same fingerprint on any line-ending convention
        data = data.replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def fingerprint(cfg: dict | None = None) -> dict:
    hashes = {p.relative_to(ROOT).as_posix() if p.is_relative_to(ROOT) else str(p): _sha256(p) for p in defence_files(cfg)}
    total = hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest()
    return {"fingerprint": total, "files": len(hashes), "hashes": hashes}


def freeze(path: str | Path, note: str = "", cfg: dict | None = None) -> dict:
    manifest = fingerprint(cfg) | {"frozen_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "note": note}
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def changed_since(manifest: dict, cfg: dict | None = None) -> list[str]:
    """Files whose content differs from the manifest (added, removed or edited)."""
    now = fingerprint(cfg)["hashes"]
    before = manifest["hashes"]
    return sorted(k for k in set(now) | set(before) if now.get(k) != before.get(k))


def load(path: str | Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))
