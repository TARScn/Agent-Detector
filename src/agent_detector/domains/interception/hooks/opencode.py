"""OpenCode v2 plugin adapter.

OpenCode is not a stdin/stdout hook client: plugins run inside its Bun process
and block a tool by throwing. The generated plugin (``templates/
opencode_plugin.js``) calls the decision API directly, validates the 0600
runtime/token files and the loopback URL, and throws on deny/ask.

Verified on OpenCode 2.4.4: ``Plugin.define({id, setup(ctx)})`` with
``ctx.tool.hook("execute.before"|"execute.after")``; the shell tool is named
``shell``, read uses ``input.path``, and the before payload carries
``tool/sessionID/agent/messageID/id/input``. After adds ``status/result``.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from agent_detector.contracts.enums import Decision, HookEvent, SupportLevel
from agent_detector.contracts.models import PolicyVerdict, ToolCall
from agent_detector.domains.interception.hooks.base import HookSpec

MARKER = "agent-detector-managed:v1"
TEMPLATE_PATH = Path(__file__).resolve().parent / "templates" / "opencode_plugin.js"

_DECISION_MAP = {Decision.ALLOW: "allow", Decision.AUDIT: "allow",
                 Decision.ASK: "deny", Decision.DENY: "deny",
                 Decision.ERROR: "deny"}


class OpenCodeAdapter:
    spec = HookSpec(
        agent_type="opencode",
        display_name="OpenCode",
        vendor="OpenCode",
        config_path="~/.config/opencode/plugins/agent-detector.js",
        config_format="opencode_plugin",
        config_mode="plugin",
        config_marker=MARKER,
        support=SupportLevel.P0,
        schema_verified=True,
        docs_url="https://opencode.ai/docs/plugins",
        notes="2.4.4 已实测：Plugin.define + ctx.tool.hook；shell 工具名 shell；"
              "allow 静默、deny/ask 抛错；after 只上报不阻断。",
        events=(HookEvent.PRE_TOOL_USE, HookEvent.POST_TOOL_USE))

    def config_path(self, home: Path | None = None) -> Path:
        if home is not None:
            base = Path(home) / ".config" / "opencode"
        else:
            configured = os.getenv("OPENCODE_CONFIG_DIR")
            if configured:
                base = Path(configured)
            else:
                xdg = os.getenv("XDG_CONFIG_HOME")
                base = (Path(xdg) / "opencode" if xdg
                        else Path.home() / ".config" / "opencode")
        return base / "plugins" / "agent-detector.js"

    def parse(self, payload: dict) -> ToolCall | None:
        event = str(payload.get("hook_event_name")
                    or payload.get("event") or "").lower()
        after = ("after" in event or (
            not event and ("status" in payload or "result" in payload)))
        tool = str(payload.get("tool") or payload.get("toolName") or "")
        if not tool:
            return None
        raw = payload.get("input", payload.get(
            "tool_input", payload.get("arguments", {})))
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except json.JSONDecodeError:
                raw = {"input": raw}
        if not isinstance(raw, dict):
            raw = {"input": raw}
        tool_input = dict(raw)
        if after:
            status = str(payload.get("status") or "")
            if status and status != "completed":
                tool_input.setdefault("error",
                                      payload.get("error") or status)
        return ToolCall(
            agent_type=self.spec.agent_type,
            event_type=(HookEvent.POST_TOOL_USE if after
                        else HookEvent.PRE_TOOL_USE),
            tool_name=tool, tool_input=tool_input,
            session_id=_first(payload, "sessionID", "session_id"),
            cwd=_first(payload, "cwd", "working_directory"),
            agent_label=self.spec.display_name,
            raw_event=(event or ("opencode.tool.after" if after
                                 else "opencode.tool.before")))

    def response(self, verdict: PolicyVerdict,
                 call: ToolCall | None = None) -> dict:
        if call is not None and call.event_type is HookEvent.POST_TOOL_USE:
            return {"decision": "allow", "reason": "", "should_block": False}
        decision = _DECISION_MAP.get(verdict.decision, "deny")
        if decision == "allow":
            return {"decision": "allow", "reason": verdict.reason,
                    "should_block": False}
        reason = verdict.reason
        if verdict.decision is Decision.ASK:
            reason = f"需要人工确认：{reason}"
        return {"decision": "deny", "reason": reason, "should_block": True}

    def failure_response(self, reason: str, *, fail_closed: bool) -> dict:
        return {"decision": "deny" if fail_closed else "allow",
                "reason": f"[Agent Detector] {reason}",
                "should_block": bool(fail_closed)}

    def render_plugin(self, *, runtime_file: Path | str, fail_closed: bool,
                      timeout: float | None = None) -> str:
        text = TEMPLATE_PATH.read_text(encoding="utf-8")
        text = text.replace("__RUNTIME_FILE__",
                            json.dumps(str(runtime_file), ensure_ascii=False))
        text = text.replace("__FAIL_CLOSED__",
                            "true" if fail_closed else "false")
        return text

    def install_fragment(self, command: str, *, timeout: float,
                         fail_closed: bool) -> dict:
        raise NotImplementedError("OpenCode uses a generated plugin file")

    def owns_entry(self, entry: dict) -> bool:
        return False


def _first(payload: dict, *keys: str) -> str | None:
    for key in keys:
        value = payload.get(key)
        if value:
            return str(value)
    return None