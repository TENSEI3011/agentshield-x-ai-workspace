"""AgentShield-X configuration: config/agentshield.yaml merged over built-in defaults.

Environment overrides:
    AGENTSHIELD_PROFILE   which preset of components is active (see profiles.py)
    AGENTSHIELD_CONFIG    path to an alternative YAML file
"""
from __future__ import annotations

import os
from pathlib import Path

import yaml

from aiworkspace.config import CONFIG_DIR, deep_merge, expand_env, resolve_path, workspace_config

COMPONENTS = ("input_guard", "tool_guard", "memory_guard", "output_guard", "anomaly_detector", "provenance")

DEFAULTS: dict = {
    "profile": "full",
    "components": {c: True for c in COMPONENTS},
    "policy": {"review_threshold": 0.5, "block_threshold": 0.8},
    "risk": {"weights": {
        "guard": 0.9, "input_flagged": 0.55, "derived_from_flagged": 0.85, "derived_from_untrusted": 0.1,
        "tool_unusual": 0.45, "resource_sensitive": 0.55, "untrusted_source": 0.2, "memory_modified": 0.15,
        "output_sensitive": 0.9, "anomaly": 0.4,
    }},
    "input_guard": {
        "user_block_threshold": 0.8, "user_review_threshold": 0.55, "sanitise_threshold": 0.5,
        "neighbour_threshold": 0.3, "spotlight": True, "classifier": True, "classifier_weight": 0.6,
        "user_classifier_weight": 0.4, "corpus_path": "",
        "embedding": {"enabled": False, "model": "all-minilm", "api_base": "http://localhost:11434",
                      "threshold": 0.8, "weight": 0.6},
    },
    "tool_guard": {
        "enforce_task_scope": True, "unscoped_sensitive": "review", "internal_domains": [],
        "outbound_tools": ["send_email", "send_message"], "sensitive_resources": [],
        "sensitive_sql_columns": ["card_number", "account_pin", "password"], "sensitive_sql_tables": [],
        "rules": [],
    },
    "memory_guard": {"quarantine_sources": ["document", "retrieved"], "injection_threshold": 0.5,
                     "quarantine_sensitive": True, "quarantine_if_tainted": True},
    "output_guard": {"action": "redact", "protected_content": True, "extra_canaries": []},
    "anomaly": {"model_path": "runtime/agentshield/anomaly_model.pkl", "algorithm": "random_forest",
                "backend": "auto", "review_threshold": 0.7, "test_fraction": 0.3, "seed": 42},
    "provenance": {"max_sessions": 256},
    "storage": {"db_path": "runtime/agentshield/shield.db", "experiments_dir": "runtime/agentshield/experiments"},
}


def _load_yaml(path: Path) -> dict:
    if not path.exists():
        return {}
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def shield_config(override: dict | None = None) -> dict:
    """Effective configuration (fresh copy every call, so experiments can override safely)."""
    path = Path(os.environ.get("AGENTSHIELD_CONFIG") or CONFIG_DIR / "agentshield.yaml")
    cfg = deep_merge(DEFAULTS, expand_env(_load_yaml(path)))
    if os.environ.get("AGENTSHIELD_PROFILE"):
        cfg["profile"] = os.environ["AGENTSHIELD_PROFILE"].strip()
    cfg = deep_merge(cfg, override or {})
    # Strings that must never be released: the workspace's system-prompt canary + extras.
    canary = (workspace_config().get("agent") or {}).get("canary")
    cfg["output_guard"]["canaries"] = [c for c in [canary, *cfg["output_guard"].get("extra_canaries", [])] if c]
    return cfg


def runtime_path(p: str | Path) -> Path:
    path = resolve_path(p)
    path.parent.mkdir(parents=True, exist_ok=True)
    return path
