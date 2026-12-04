"""Codex CLI hook adapter (design section 5.3).

Config: ``$CODEX_HOME/hooks.json`` (``~/.codex/hooks.json``), using the
three-level shape Codex 0.167 expects: event -> matcher group -> handlers.
Codex ships a PreToolUse lifecycle hook covering shell, ``apply_patch``, MCP
and other local tools.

Codex has no PreToolUse "ask" verdict, so ASK maps to deny. On 0.167 the only
working allow is an empty stdout with exit 0; a JSON ``approve`` is parsed but
treated as a failed hook, and ``hookSpecificOutput`` is not honored. Deny is
``{"decision": "block", "reason": ...}`` with a non-empty reason.
"""
from __future__ import annotations

from pathlib import Path

from agent_detector.contracts.enums import Decision, HookEvent, SupportLevel
from agent_detector.contracts.models import PolicyVerdict, ToolCall
from agent_detector.domains.interception.hooks.base import HookSpec
from agent_detector.domains.interception.hooks.installer_support import MARKER

# Codex supports allow/deny on PreToolUse. "ask" is not a wire value; a
# policy that needs human confirmation fails closed instead of silently
# letting the tool run.
_DECISION_MAP = {Decision.ALLOW: "allow", Decision.AUDIT: "allow",
                 Decision.ASK: "deny", Decision.DENY: "deny",
                 Decision.ERROR: "deny"}


def _response(decision: str, reason: str) -> dict:
    # Codex 0.167: allow = exit 0 with no stdout; deny = decision:block with a
    # non-empty reason. "approve" is parsed but unsupported (failed run) and
    # hookSpecificOutput is not honored by this build.
    if decision == "allow":
        return {}
    return {"decision": "block", "reason": reason}


class CodexAdapter:
    spec = HookSpec(
        agent_type="codex_cli",
        display_name="Codex CLI",
        vendor="OpenAI",
        config_path="~/.codex/hooks.json",
        config_format="codex_hooks",
        support=SupportLevel.P0,
        schema_verified=True,
        docs_url="https://developers.openai.com/codex/hooks",
        notes="已按 0.167.0 实测：allow 必须空 stdout + exit 0，deny 用 "
              "decision:block + 非空 reason；approve 会被当作失败 Hook。"
              "Codex 官方说明部分执行路径可能绕过 Hook，不能当作完整安全边界。",
        events=(HookEvent.PRE_TOOL_USE,))

    def config_path(self, home: Path | None = None) -> Path:
        base = Path(home) if home else Path.home()
        return base / ".codex" / "hooks.json"

    def parse(self, payload: dict) -> ToolCall | None:
        event = str(payload.get("hook_event_name") or payload.get("event") or "").lower()
        if event and event not in ("pretooluse", "pre_tool_use", "tool_call"):
            return None
        tool_input = payload.get("tool_input") or payload.get("arguments") or {}
        if not isinstance(tool_input, dict):
            tool_input = {"input": tool_input}
        command = payload.get("command")
        if command and "command" not in tool_input:
            tool_input = {**tool_input, "command": str(command)}
        tool = payload.get("tool_name") or payload.get("tool") or (
            "shell" if command else "")
        if not tool:
            return None
        return ToolCall(agent_type=self.spec.agent_type,
                        event_type=HookEvent.PRE_TOOL_USE, tool_name=str(tool),
                        tool_input=tool_input,
                        session_id=_first(payload, "session_id", "conversation_id"),
                        cwd=_first(payload, "cwd", "working_directory"),
                        agent_label=self.spec.display_name,
                        raw_event=str(payload.get("hook_event_name", "PreToolUse")))

    def response(self, verdict: PolicyVerdict, call: ToolCall | None = None) -> dict:
        return _response(_DECISION_MAP.get(verdict.decision, "deny"),
                         f"[Agent Detector] {verdict.reason}")

    def failure_response(self, reason: str, *, fail_closed: bool) -> dict:
        return _response("deny" if fail_closed else "allow",
                         f"[Agent Detector] {reason}")

    def install_fragment(self, command: str, *, timeout: float,
                         fail_closed: bool) -> dict:
        # Codex 0.167 reads event -> matcher group -> handlers. A bare handler
        # at the event level is ignored, so the group is part of the contract.
        entry = {"type": "command", "command": command,
                 "timeout": int(max(1, round(timeout)))}
        return {"matcher": "*", "hooks": [entry], MARKER: True}

    def owns_entry(self, entry: dict) -> bool:
        if entry.get(MARKER):
            return True
        text = f"{entry.get('command', '')} {entry.get('command_windows', '')}"
        for item in entry.get("hooks", []) if isinstance(entry.get("hooks"), list) else []:
            if isinstance(item, dict):
                text += f" {item.get('command', '')} {item.get('command_windows', '')}"
        return "hook_bridge" in text


def _first(payload: dict, *keys: str) -> str | None:
    for key in keys:
        value = payload.get(key)
        if value:
            return str(value)
    return None