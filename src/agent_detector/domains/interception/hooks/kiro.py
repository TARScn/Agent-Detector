"""Kiro CLI v1 hook adapter.

Kiro reads drop-in JSON files from ``~/.kiro/hooks/*.json``. Unlike Copilot's
``{event: [handlers]}`` shape, Kiro uses a list of entries::

    {"version": "v1",
     "hooks": [{"trigger": "PreToolUse", "matcher": "*",
                "action": {"type": "command", "command": "..."}}]}

The process contract is also different: stdout is ignored, ``exit 0`` allows,
and **only ``exit 2`` on PreToolUse blocks**, returning stderr to the agent.
Any other non-zero exit code is a warning and does not block. The bridge
therefore answers allow silently and renders deny/ask/fail-closed as
``exit 2`` with the reason on stderr.

This adapter is implemented from the documented v1 contract; it has not been
verified against a logged-in Kiro install yet, so ``schema_verified`` stays
False until a real-machine fixture confirms the field names.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from agent_detector.contracts.enums import Decision, HookEvent, SupportLevel
from agent_detector.contracts.models import PolicyVerdict, ToolCall
from agent_detector.domains.interception.hooks.base import HookSpec

KIRO_VERSION = "v1"


class KiroCliAdapter:
    spec = HookSpec(
        agent_type="kiro_cli",
        display_name="Kiro CLI",
        vendor="AWS",
        config_path="~/.kiro/hooks/agent-detector.json",
        config_format="kiro_hooks",
        config_mode="dropin_list",
        support=SupportLevel.P0,
        schema_verified=False,
        docs_url="https://kiro.dev/docs/cli/",
        notes="按 Kiro v1 文档实现，尚未实机核对：~/.kiro/hooks/*.json 为 "
              "version=v1 的 hooks 列表；PreToolUse 以 exit 2 + stderr 阻断，"
              "exit 0 放行，其他非零码仅告警；ask 无原生弹窗，按 exit 2 "
              "fail-safe。",
        events=(HookEvent.PRE_TOOL_USE, HookEvent.POST_TOOL_USE))

    def config_path(self, home: Path | None = None) -> Path:
        base = Path(home) if home else Path.home()
        return base / ".kiro" / "hooks" / "agent-detector.json"

    def parse(self, payload: dict) -> ToolCall | None:
        event = str(payload.get("hook_event_name")
                    or payload.get("hookEventName")
                    or payload.get("trigger")
                    or payload.get("event") or "").strip().lower()
        if "post" in event:
            event_type = HookEvent.POST_TOOL_USE
        elif "pre" in event:
            event_type = HookEvent.PRE_TOOL_USE
        elif isinstance(payload.get("tool_response"), dict):
            event_type = HookEvent.POST_TOOL_USE
        else:
            event_type = HookEvent.PRE_TOOL_USE
        raw = _first_dict(payload, "tool_input", "toolInput", "arguments",
                          "input")
        tool = str(payload.get("tool_name") or payload.get("toolName")
                   or payload.get("tool") or "")
        if not tool:
            tool = "shell" if raw.get("command") else (str(payload.get("trigger") or "tool"))
        if event_type is HookEvent.POST_TOOL_USE:
            response = payload.get("tool_response")
            if isinstance(response, dict) and response.get("is_error"):
                raw.setdefault("tool_response", response)
        return ToolCall(
            agent_type=self.spec.agent_type, event_type=event_type,
            tool_name=tool, tool_input=dict(raw),
            session_id=_first(payload, "session_id", "sessionId",
                              "conversation_id", "conversationId"),
            cwd=_first(payload, "cwd", "working_directory", "workspace"),
            agent_label=self.spec.display_name,
            raw_event=str(payload.get("hook_event_name")
                          or payload.get("hookEventName")
                          or payload.get("trigger")
                          or event_type.value))

    def response(self, verdict: PolicyVerdict,
                 call: ToolCall | None = None) -> dict:
        # Kiro's decision is carried by the process exit code, not stdout.
        return {}

    def failure_response(self, reason: str, *, fail_closed: bool) -> dict:
        return {}

    def process_result(self, verdict: PolicyVerdict,
                       call: ToolCall | None = None) -> tuple[int, str]:
        """(exit_code, stderr) for Kiro's PreToolUse contract."""
        if call is not None and call.event_type is HookEvent.POST_TOOL_USE:
            return 0, ""
        if verdict.decision in (Decision.ALLOW, Decision.AUDIT):
            return 0, ""
        reason = verdict.reason
        if verdict.decision is Decision.ASK:
            reason = f"需要人工确认：{reason}"
        return 2, f"[Agent Detector] {reason}"

    def install_fragment(self, command: str, *, timeout: float,
                         fail_closed: bool) -> dict:
        return {"trigger": "", "matcher": "*",
                "action": {"type": "command", "command": command}}

    def owns_entry(self, entry: dict) -> bool:
        if not isinstance(entry, dict):
            return False
        action = entry.get("action")
        if not isinstance(action, dict):
            return False
        text = " ".join(str(action.get(key, ""))
                        for key in ("command", "script", "path"))
        return "hook_bridge" in text or "agent-detector" in text


def _first(payload: dict, *keys: str) -> str | None:
    for key in keys:
        value = payload.get(key)
        if value:
            return str(value)
    return None


def _first_dict(payload: dict, *keys: str) -> dict:
    for key in keys:
        value = payload.get(key)
        if isinstance(value, dict):
            return dict(value)
    return {}
