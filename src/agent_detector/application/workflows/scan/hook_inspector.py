"""Application-side adapter for the discovery hook-inspection port.

The discovery domain may not import the interception domain, so the workflow
injects this object into the tool runtime. The Settings page keeps calling
``inspect_all()`` directly; this adapter is the scan-side seam only.
"""
from __future__ import annotations

from pathlib import Path


class HookInspectorAdapter:
    def inspect(self, agent_type: str, home: str | None = None) -> dict:
        from agent_detector.domains.interception.hooks.installer import inspect
        from agent_detector.domains.interception.hooks.registry import get_adapter

        adapter = get_adapter(agent_type)
        if adapter is None:
            return {"agent_type": agent_type, "display_name": "",
                    "config_path": "", "state": "unsupported",
                    "support": "planned", "schema_verified": False,
                    "entries": 0, "notes": ["未适配 Hook 的 Agent"],
                    "spec_notes": []}
        return inspect(adapter, Path(home) if home else None).to_dict()


__all__ = ["HookInspectorAdapter"]