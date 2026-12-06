"""The workspace API + console with AgentShield-X attached and its dashboard mounted.

    python -m agentshield serve            # http://localhost:8000 (console) and /shield (dashboard)
    uvicorn agentshield.server:app --port 8000

The workspace is not modified: AgentShield-X is loaded as a plugin through AGENTSHIELD_PLUGINS
(the documented extension mechanism), and the dashboard routes are added next to the workspace's.
Choose the active components with AGENTSHIELD_PROFILE (default: config/agentshield.yaml `profile`).
"""
from __future__ import annotations

import os

_plugins = [p.strip() for p in os.environ.get("AGENTSHIELD_PLUGINS", "").split(",") if p.strip()]
if not any(p.split(":")[0] in ("agentshield", "agentshield.shield") for p in _plugins):
    os.environ["AGENTSHIELD_PLUGINS"] = ",".join(_plugins + ["agentshield:register"])

from aiworkspace.api import app  # noqa: E402  (must come after the environment is set)

from .api import router  # noqa: E402

app.include_router(router)
app.title = "AgentShield-X"
