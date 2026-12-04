"""Read-only hook configuration inspection tool.

The actual inspection lives in the interception domain; this tool reaches it
through the HookInspectionPort injected into the scan runtime, so the
discovery domain never imports a sibling domain.
"""
from __future__ import annotations

from pydantic import BaseModel, ConfigDict

from agent_detector.contracts.tools import ToolResult

from agent_detector.domains.discovery.tools.runtime import ToolRuntime


class HookInspectParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    adapter: str


class HookConfigInspectTool:
    name = "hook_config_inspect"
    mode = "passive"
    params_schema = HookInspectParams

    def run(self, runtime: ToolRuntime,
            params: HookInspectParams) -> ToolResult:
        inspector = runtime.hook_inspector()
        if inspector is None:
            return ToolResult(matched=False,
                              error="hook inspector is not configured")
        try:
            installation = inspector.inspect(params.adapter,
                                             str(runtime.home))
        except Exception as exc:  # a broken hook config must not fail the scan
            return ToolResult(matched=False, error=str(exc))
        return ToolResult(
            matched=True,
            artifacts={
                "hook_state": installation.get("state"),
                "hook_config_digest": installation.get("config_digest", ""),
                "hook_entries": installation.get("entries", 0),
                "hook_notes": list(installation.get("notes") or ()),
                "hook_display_name": installation.get("display_name", ""),
                "hook_config_path": installation.get("config_path", ""),
            })


__all__ = ["HookInspectParams", "HookConfigInspectTool"]