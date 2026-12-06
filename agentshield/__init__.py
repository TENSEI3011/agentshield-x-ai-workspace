"""AgentShield-X: the security layer around the AI Workspace (SRS Objectives 2-8).

Components (SRS Ch. 7, 11):
    Input Guard, Tool Guard, Memory Guard, Output Guard   agentshield/guards/
    Runtime policy engine                                 agentshield/policy.py
    Risk scoring engine                                   agentshield/risk.py
    Provenance tracker                                    agentshield/provenance.py
    Behavioural anomaly detector                          agentshield/anomaly/
    Experiment runner + ablation study                    agentshield/experiments.py
    Dashboard                                             agentshield/ui/dashboard.html

It attaches to the workspace ONLY through the four extension points in `aiworkspace.hooks`:

    AGENTSHIELD_PLUGINS=agentshield:register python -m aiworkspace serve
    python -m agentshield serve          # the same, plus the dashboard at /shield
"""
from __future__ import annotations

__version__ = "2.0.0"


def register(manager) -> None:
    """Plugin entry point for the workspace (`hooks.plugins: ["agentshield:register"]`)."""
    from .shield import register as _register

    _register(manager)
