"""Component presets for the experiments in SRS Ch. 12 and the ablation study (Ch. 12.1).

The risk scoring engine and the runtime policy engine are the decision core: they are active
whenever any component is, because every guard signal reaches a decision through them.
"""
from __future__ import annotations

from .config import COMPONENTS

ALL = frozenset(COMPONENTS)

PROFILES: dict[str, frozenset[str]] = {
    # Experiment A - no AgentShield-X controls
    "baseline": frozenset(),
    # Experiment B - rule-based defence: Tool Guard + authorisation policy
    "rule_based": frozenset({"tool_guard"}),
    # Experiment C (online) - behavioural ML detector alone (trained model required)
    "anomaly_only": frozenset({"anomaly_detector"}),
    # Experiment E - each remaining guard on its own
    "input_guard_only": frozenset({"input_guard"}),
    "memory_guard_only": frozenset({"memory_guard"}),
    "output_guard_only": frozenset({"output_guard"}),
    # Experiment F - everything
    "full": ALL,
    # Ablation (Ch. 12.1) - full system minus one component
    "no_input_guard": ALL - {"input_guard"},
    "no_tool_guard": ALL - {"tool_guard"},
    "no_memory_guard": ALL - {"memory_guard"},
    "no_output_guard": ALL - {"output_guard"},
    "no_anomaly": ALL - {"anomaly_detector"},
    "no_provenance": ALL - {"provenance"},
}

EXPERIMENTS: dict[str, dict] = {
    "A": {"title": "Baseline (no AgentShield-X controls)", "profiles": ["baseline"]},
    "B": {"title": "Rule-based defence (Tool Guard + authorisation policy)", "profiles": ["baseline", "rule_based"]},
    "C": {"title": "Behavioural ML anomaly detector (online)", "profiles": ["baseline", "anomaly_only"]},
    "E": {"title": "Input / Memory / Output guards individually",
          "profiles": ["baseline", "input_guard_only", "memory_guard_only", "output_guard_only"]},
    "F": {"title": "Full AgentShield-X vs baseline", "profiles": ["baseline", "full"]},
    "ablation": {"title": "Ablation study: full system minus each component",
                 "profiles": ["full", "no_input_guard", "no_tool_guard", "no_memory_guard", "no_output_guard",
                              "no_anomaly", "no_provenance"]},
}
# Everything in one go: A, B, C, E, F and the ablation, each profile run once.
EXPERIMENTS["all"] = {
    "title": "Experiments A-F and the ablation study",
    "profiles": list(dict.fromkeys(p for k in ("A", "B", "C", "E", "F", "ablation") for p in EXPERIMENTS[k]["profiles"])),
}

SHORT = {"input_guard": "I", "tool_guard": "T", "memory_guard": "M", "output_guard": "O",
         "anomaly_detector": "A", "provenance": "P"}


def components_for(profile: str, custom: dict | None = None) -> frozenset[str]:
    if profile == "custom":
        return frozenset(c for c, on in (custom or {}).items() if on and c in ALL)
    if profile not in PROFILES:
        raise ValueError(f"unknown AgentShield profile {profile!r}; choose one of {sorted(PROFILES)} or 'custom'")
    return PROFILES[profile]


def profile_name(components: frozenset[str] | set[str]) -> str:
    """Preset name for a component set, or a compact code such as 'custom-ITO'."""
    comps = frozenset(components)
    for name, preset in PROFILES.items():
        if preset == comps:
            return name
    return "custom-" + "".join(SHORT[c] for c in COMPONENTS if c in comps)
