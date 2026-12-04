"""GitHub Copilot CLI hook adapter.

Config: ``${COPILOT_HOME:-~/.copilot}/hooks/agent-detector.json`` as a
dedicated drop-in file. Copilot loads every ``hooks/*.json``; owning one file
means install/uninstall never rewrites the user's own hook files.

Copilot 1.0.119 sends native camelCase events (``sessionId``, ``toolName``,
``toolArgs``); the Claude-style ``PreToolUse`` aliases switch to snake_case.
The stdin payload carries no event name, so the installed command passes
``--event preToolUse|postToolUse`` and the bridge injects it for the adapter.

Wire behavior verified on 1.0.119: allow/audit must produce empty stdout;
deny is ``{"permissionDecision": "deny", "permissionDecisionReason": ...}`` and
ask is ``ask`` (headless runs deny it). A hook that fails denies, one that
times out is allowed to run, so the bridge's 8s HTTP timeout stays below the
15s hook timeout and emits deny on transport failure.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from agent_detector.contracts.enums import Decision, HookEvent, SupportLevel
from agent_detector.contracts.models import PolicyVerdict, ToolCall
from agent_detector.domains.interception.hooks.base import HookSpec

_DECISION_MAP = {Decision.ALLOW: "allow", Decision.AUDIT: "allow",
                 Decision.ASK: "ask", Decision.DENY: "deny",
                 Decision.ERROR: "deny"}


class CopilotCliAdapter:
    spec = HookSpec(
        agent_type="copilot_cli",
        display_name="GitHub Copilot CLI",
        vendor="GitHub",
        config_path="~/.copilot/hooks/agent-detector.json",
        config_format="copilot_hooks",
        config_mode="dropin",
        support=SupportLevel.P0,
        schema_verified=True,
        docs_url="https://docs.github.com/en/copilot",
        notes="1.0.119 已实测：allow/audit 必须空 stdout；deny/ask 用顶层 "
              "permissionDecision；Hook 失败会 deny、超时会放行，所以 bridge "
              "内层超时必须小于 timeoutSec。",
        events=(HookEvent.PRE_TOOL_USE, HookEvent.POST_TOOL_USE))

    def config_path(self, home: Path | None = None) -> Path:
        if home is not None:
            base = Path(home) / ".copilot"
        else:
            base = Path(os.getenv("COPILOT_HOME")
                        or (Path.home() / ".copilot"))
        return base / "hooks" / "agent-detector.json"

    def parse(self, payload: dict) -> ToolCall | None:
        event = str(payload.get("hook_event_name")
                    or payload.get("hookEventName")
                    or payload.get("event") or "").strip().lower()
        if event in ("posttooluse", "post_tool_use"):
            event_type = HookEvent.POST_TOOL_USE
        elif event in ("pretooluse", "pre_tool_use"):
            event_type = HookEvent.PRE_TOOL_USE
        elif not event:
            # Real 1.0.119 payloads have no event name; post is the only one
            # carrying toolResult, so use it as the discriminator.
            event_type = (HookEvent.POST_TOOL_USE
                          if isinstance(payload.get("toolResult"), dict)
                          else HookEvent.PRE_TOOL_USE)
        else:
            return None
        tool = str(payload.get("toolName") or payload.get("tool_name")
                   or payload.get("tool") or "")
        if not tool:
            return None
        raw_args = payload.get("toolArgs", payload.get(
            "tool_input", payload.get("arguments")))
        if isinstance(raw_args, str):
            try:
                raw_args = json.loads(raw_args)
            except json.JSONDecodeError:
                raw_args = {"input": raw_args}
        if not isinstance(raw_args, dict):
            raw_args = {"input": raw_args}
        tool_input = dict(raw_args)
        result = payload.get("toolResult")
        if isinstance(result, dict):
            # The decision workflow maps tool_response.is_error onto the
            # execution status of the post event.
            tool_input.setdefault("tool_response", {
                **result,
                "is_error": str(result.get("resultType", "")).lower()
                not in ("", "success"),
            })
        return ToolCall(
            agent_type=self.spec.agent_type, event_type=event_type,
            tool_name=tool, tool_input=tool_input,
            session_id=_first(payload, "sessionId", "session_id"),
            cwd=_first(payload, "cwd", "working_directory"),
            agent_label=self.spec.display_name,
            raw_event=str(payload.get("hook_event_name")
                          or payload.get("hookEventName")
                          or payload.get("event") or event_type.value))

    def response(self, verdict: PolicyVerdict,
                 call: ToolCall | None = None) -> dict:
        if call is not None and call.event_type is HookEvent.POST_TOOL_USE:
            return {}
        decision = _DECISION_MAP.get(verdict.decision, "deny")
        if decision == "allow":
            # Explicit "allow" would suppress Copilot's own confirmation
            # prompt, so a non-blocking verdict stays silent.
            return {}
        return {"permissionDecision": decision,
                "permissionDecisionReason": f"[Agent Detector] {verdict.reason}"}

    def failure_response(self, reason: str, *, fail_closed: bool) -> dict:
        if not fail_closed:
            return {}
        return {"permissionDecision": "deny",
                "permissionDecisionReason": f"[Agent Detector] {reason}"}

    def install_fragment(self, command: str, *, timeout: float,
                         fail_closed: bool) -> dict:
        return {"type": "command", "command": command,
                "timeoutSec": int(max(1, round(timeout))),
                "matcher": ".*"}

    def owns_entry(self, entry: dict) -> bool:
        if not isinstance(entry, dict):
            return False
        text = " ".join(str(entry.get(key, ""))
                        for key in ("command", "bash", "powershell"))
        return "hook_bridge" in text


def _first(payload: dict, *keys: str) -> str | None:
    for key in keys:
        value = payload.get(key)
        if value:
            return str(value)
    return None