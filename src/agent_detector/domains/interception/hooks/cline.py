"""Cline CLI hook adapter.

Cline does not use a JSON hook file: it treats every executable file in a
hooks directory as one event handler. The file name is the event name, so the
installer writes two managed scripts (``PreToolUse`` / ``PostToolUse``) into
``~/.cline/hooks`` and refuses to touch any file without our marker.

Verified on Cline CLI 3.0.76: the payload carries ``hookName`` =
``tool_call``/``tool_result``, the real tool name in ``tool_call.name`` and the
arguments in ``tool_call.input``. ``preToolUse.parameters`` is a stringified
copy of the same input (arrays/objects become JSON strings), so the adapter
prefers the structured ``tool_call.input`` and only falls back to parameters.

Blocking is ``{"cancel": true, "errorMessage": ...}`` on stdout; Cline aborts
the whole agent run, not just the tool call. ``{"cancel": false}`` allows.
There is no native ask flow, so ASK is answered as a fail-safe cancel. Cline
ignores the exit code and treats a crash, empty stdout or invalid JSON as
"allow"; the generated script therefore always goes through the bridge, whose
fail-closed path prints the cancel JSON with exit 0.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from agent_detector.contracts.enums import Decision, HookEvent, SupportLevel
from agent_detector.contracts.models import PolicyVerdict, ToolCall
from agent_detector.domains.interception.hooks.base import HookSpec

MARKER = "agent-detector-managed:v1"


class ClineAdapter:
    spec = HookSpec(
        agent_type="cline",
        display_name="Cline CLI",
        vendor="Cline",
        config_path="~/.cline/hooks",
        config_format="cline_hooks",
        config_mode="script",
        config_marker=MARKER,
        support=SupportLevel.P0,
        schema_verified=True,
        docs_url="https://docs.cline.bot/cli",
        notes="3.0.76 已实测：~/.cline/hooks 下按事件名放可执行脚本；"
              "payload 用 hookName=tool_call/tool_result 与 tool_call.name/"
              "input；cancel=true 阻断并中止整轮；ask 无原生弹窗，按 cancel "
              "fail-safe；崩溃/空输出会被 Cline 当作放行，脚本必须走 bridge。",
        events=(HookEvent.PRE_TOOL_USE, HookEvent.POST_TOOL_USE))

    def config_path(self, home: Path | None = None) -> Path:
        if home is not None:
            return Path(home) / ".cline" / "hooks"
        configured = os.getenv("CLINE_DIR") or os.getenv("CLINE_CONFIG_DIR")
        base = Path(configured) if configured else Path.home() / ".cline"
        return base / "hooks"

    def parse(self, payload: dict) -> ToolCall | None:
        event_type = _event_type(payload)
        if event_type is None:
            return None
        record = payload.get("tool_result" if event_type is HookEvent.POST_TOOL_USE
                             else "tool_call")
        details = payload.get("postToolUse" if event_type is HookEvent.POST_TOOL_USE
                             else "preToolUse")
        if not isinstance(record, dict):
            record = {}
        if not isinstance(details, dict):
            details = {}
        tool = str(record.get("name") or details.get("toolName") or
                   payload.get("toolName") or "")
        if not tool:
            return None
        raw = record.get("input")
        if not isinstance(raw, dict):
            raw = details.get("parameters")
        tool_input = _normalize_input(tool, raw)
        if event_type is HookEvent.POST_TOOL_USE and details.get("success") is False:
            # The decision workflow reads tool_response.is_error for the
            # execution status of the post event.
            tool_input.setdefault("tool_response", {"is_error": True})
        return ToolCall(
            agent_type=self.spec.agent_type, event_type=event_type,
            tool_name=tool, tool_input=tool_input,
            session_id=_session_id(payload),
            cwd=_cwd(payload),
            agent_label=self.spec.display_name,
            raw_event=str(payload.get("hookName")
                          or payload.get("hook_event_name")
                          or event_type.value))

    def response(self, verdict: PolicyVerdict,
                 call: ToolCall | None = None) -> dict:
        if call is not None and call.event_type is HookEvent.POST_TOOL_USE:
            # Post receipts are recorded by the decision service; Cline only
            # accepts a cancel/context control object here.
            return {}
        if verdict.decision in (Decision.ALLOW, Decision.AUDIT):
            return {"cancel": False}
        reason = verdict.reason
        if verdict.decision is Decision.ASK:
            reason = f"需要人工确认：{reason}"
        return {"cancel": True,
                "errorMessage": f"[Agent Detector] {reason}"}

    def failure_response(self, reason: str, *, fail_closed: bool) -> dict:
        if not fail_closed:
            return {"cancel": False}
        return {"cancel": True,
                "errorMessage": f"[Agent Detector] fail-closed: {reason}"}

    def owns_entry(self, entry: dict) -> bool:
        if not isinstance(entry, dict):
            return False
        text = " ".join(str(entry.get(key, ""))
                        for key in ("command", "script", "path"))
        return MARKER in text or "hook_bridge" in text


def _event_type(payload: dict) -> HookEvent | None:
    hook = str(payload.get("hookName") or payload.get("hook_name") or "").lower()
    if hook == "tool_result":
        return HookEvent.POST_TOOL_USE
    if hook == "tool_call":
        return HookEvent.PRE_TOOL_USE
    event = str(payload.get("hook_event_name") or payload.get("event") or "").lower()
    if event in ("posttooluse", "post_tool_use"):
        return HookEvent.POST_TOOL_USE
    if event in ("pretooluse", "pre_tool_use"):
        return HookEvent.PRE_TOOL_USE
    if isinstance(payload.get("tool_result"), dict):
        return HookEvent.POST_TOOL_USE
    if isinstance(payload.get("tool_call"), dict):
        return HookEvent.PRE_TOOL_USE
    return None


def _normalize_input(tool: str, raw: object) -> dict:
    data = dict(raw) if isinstance(raw, dict) else {}
    lowered = tool.strip().lower()
    # The parameters copy stringifies arrays/objects; Cline's own input is
    # structured, but doctor payloads and older versions may only send the
    # stringified form.
    for key in ("commands", "files", "paths", "arguments"):
        if isinstance(data.get(key), str):
            try:
                data[key] = json.loads(data[key])
            except json.JSONDecodeError:
                pass
    if lowered in ("run_commands", "run_command", "execute_command"):
        commands = data.get("commands", data.get("command"))
        if isinstance(commands, str):
            commands = [commands]
        if isinstance(commands, list):
            values = [str(item) for item in commands if isinstance(item, str)]
            if values:
                data["commands"] = values
                data.setdefault("command", "\n".join(values))
    if lowered in ("read_files", "read_file"):
        paths = _file_paths(data.get("files") or data.get("paths"))
        if paths:
            data["paths"] = paths
            data.setdefault("file_path", paths[0])
    return data


def _file_paths(files: object) -> list[str]:
    if isinstance(files, str):
        try:
            files = json.loads(files)
        except json.JSONDecodeError:
            return [files] if files.strip() else []
    if isinstance(files, dict):
        files = [files]
    paths: list[str] = []
    if isinstance(files, list):
        for item in files:
            if isinstance(item, str) and item.strip():
                paths.append(item)
            elif isinstance(item, dict):
                for key in ("path", "file_path", "filepath", "filePath"):
                    value = item.get(key)
                    if isinstance(value, str) and value.strip():
                        paths.append(value)
                        break
    return paths


def _session_id(payload: dict) -> str | None:
    context = payload.get("sessionContext")
    if isinstance(context, dict):
        value = context.get("rootSessionId") or context.get("sessionId")
        if value:
            return str(value)
    value = payload.get("taskId") or payload.get("task_id")
    return str(value) if value else None


def _cwd(payload: dict) -> str | None:
    roots = payload.get("workspaceRoots")
    if isinstance(roots, list) and roots and isinstance(roots[0], str):
        return roots[0]
    info = payload.get("workspaceInfo")
    if isinstance(info, dict) and info.get("rootPath"):
        return str(info["rootPath"])
    return None
