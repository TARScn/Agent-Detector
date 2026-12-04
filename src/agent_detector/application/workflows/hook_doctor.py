"""Post-install self-check: prove the installed bridge can reach the service.

A hook that is merely *installed* can still be broken (wrong URL, missing
token, stale runtime file). The doctor runs the exact argv written into the
Agent config, feeds it a harmless read-only tool call, and checks that the
response is a real allow/audit verdict from the decision service — not the
bridge's fail-closed fallback.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import time
from pathlib import Path

from agent_detector.domains.interception.hooks.installer import (bridge_argv,
                                                                 inspect)
from agent_detector.domains.interception.hooks.registry import get_adapter

_ABSENT_MARKERS = ("无法连接", "未找到内部 API Token", "runtime 文件",
                   "决策服务返回 HTTP", "timed out", "timeout")


def _payload(agent_type: str, cwd: str) -> dict:
    if agent_type == "cursor":
        return {"hook_event_name": "beforeShellExecution",
                "conversation_id": "agent-detector-doctor", "cwd": cwd,
                "command": "ls -la"}
    if agent_type == "codex_cli":
        return {"hook_event_name": "PreToolUse",
                "session_id": "agent-detector-doctor", "cwd": cwd,
                "tool_name": "Bash", "tool_input": {"command": "ls -la"}}
    if agent_type == "copilot_cli":
        return {"sessionId": "agent-detector-doctor", "cwd": cwd,
                "toolCallId": "agent-detector-doctor", "toolName": "bash",
                "toolArgs": {"command": "ls -la"}}
    if agent_type == "cline":
        return {"clineVersion": "agent-detector-doctor",
                "timestamp": "1970-01-01T00:00:00.000Z",
                "taskId": "agent-detector-doctor",
                "sessionContext": {"rootSessionId": "agent-detector-doctor"},
                "workspaceRoots": [cwd],
                "workspaceInfo": {"rootPath": cwd, "hint": "doctor"},
                "userId": "agent-detector-doctor",
                "agent_id": "agent-detector-doctor",
                "parent_agent_id": None,
                "hookName": "tool_call", "iteration": 1,
                "tool_call": {"id": "agent-detector-doctor",
                              "name": "run_commands",
                              "input": {"commands": ["ls -la"]}},
                "preToolUse": {
                    "toolName": "run_commands",
                    "parameters": {"commands": "[\"ls -la\"]"}}}
    if agent_type == "kiro_cli":
        return {"hook_event_name": "PreToolUse",
                "session_id": "agent-detector-doctor", "cwd": cwd,
                "tool_name": "shell", "tool_input": {"command": "ls -la"}}
    if agent_type == "opencode":
        return {"hook_event_name": "opencode.tool.before", "tool": "shell",
                "sessionID": "agent-detector-doctor", "agent": "build",
                "messageID": "doctor", "id": "doctor", "cwd": cwd,
                "input": {"command": "ls -la"}}
    return {"hook_event_name": "PreToolUse",
            "session_id": "agent-detector-doctor", "cwd": cwd,
            "tool_name": "Bash", "tool_input": {"command": "ls -la"}}


def _decision(agent_type: str, response: dict,
              returncode: int = 0) -> str | None:
    if agent_type == "claude_code":
        output = response.get("hookSpecificOutput")
        return str(output.get("permissionDecision")) if isinstance(output, dict) else None
    if agent_type == "kiro_cli":
        # Exit 2 is the only blocking signal; stdout is ignored by Kiro.
        if returncode == 2:
            return "deny"
        return "allow" if not response else response.get("decision", "allow")
    if agent_type == "codex_cli":
        # Codex 0.167's allow convention is exit 0 with empty stdout.
        if not response:
            return "allow"
        return response.get("decision")
    if agent_type == "copilot_cli":
        if not response:
            return "allow"
        return response.get("permissionDecision")
    if agent_type == "cline":
        if not response:
            return "allow"
        return "deny" if response.get("cancel") is True else "allow"
    if agent_type == "opencode":
        return response.get("decision")
    if agent_type == "cursor":
        return response.get("permission")
    return response.get("permission") or response.get("decision")


def run_doctor(agent_type: str, *, home: Path | None = None,
               timeout: float | None = None) -> dict:
    """Run one bridge round-trip with the installed argv; never raises."""
    adapter = get_adapter(agent_type)
    if adapter is None:
        return {"ok": False, "agent_type": agent_type,
                "error": f"没有 {agent_type} 的 Hook 适配器"}
    inspection = inspect(adapter, home)
    if inspection.state.value == "NOT_INSTALLED":
        return {"ok": False, "agent_type": adapter.spec.agent_type,
                "error": "Hook 未安装"}
    payload = _payload(adapter.spec.agent_type,
                       str(Path(home) if home else Path.home()))
    if adapter.spec.config_mode == "plugin":
        return _run_plugin_doctor(adapter, payload, timeout)
    argv = bridge_argv(agent_type=adapter.spec.agent_type, timeout=timeout)
    if adapter.spec.config_mode == "dropin":
        argv += ["--event", "preToolUse"]
    argv += ["--timing"]
    started = time.perf_counter()
    try:
        completed = subprocess.run(
            argv, input=json.dumps(payload), text=True, capture_output=True,
            timeout=(float(timeout) + 5.0) if timeout else 20.0)
    except subprocess.TimeoutExpired:
        return {"ok": False, "agent_type": adapter.spec.agent_type,
                "error": "hook doctor 超时", "command": argv,
                "latency_ms": int((time.perf_counter() - started) * 1000)}
    except OSError as exc:
        return {"ok": False, "agent_type": adapter.spec.agent_type,
                "error": f"无法启动 hook bridge：{exc}", "command": argv}
    latency_ms = int((time.perf_counter() - started) * 1000)
    try:
        response = json.loads(completed.stdout) if completed.stdout.strip() else {}
    except json.JSONDecodeError:
        response = {}
    decision = _decision(adapter.spec.agent_type, response,
                         completed.returncode)
    stderr = (completed.stderr or "").strip()
    failed = any(marker in stderr for marker in _ABSENT_MARKERS)
    ok = (completed.returncode == 0 and decision in ("allow", "audit")
          and not failed)
    result = {"ok": ok, "agent_type": adapter.spec.agent_type,
              "decision": decision, "latency_ms": latency_ms,
              "command": argv, "stderr": stderr[-500:]}
    if not ok:
        result["error"] = ("hook bridge 未获得有效放行判定"
                           if completed.returncode == 0 else
                           f"hook bridge 退出码 {completed.returncode}")
    return result


def _run_plugin_doctor(adapter, payload: dict, timeout: float | None) -> dict:
    """Load the generated OpenCode plugin with node and call its ``decide``."""
    plugin_path = adapter.config_path()
    runtime = shutil.which("node") or shutil.which("bun")
    if runtime is None:
        return {"ok": False, "agent_type": adapter.spec.agent_type,
                "error": "未找到 node/bun，无法加载插件"}
    script = (
        f"import({json.dumps(plugin_path.resolve().as_uri())})"
        ".then(async (m) => {"
        "if (typeof m.decide !== 'function') "
        "throw new Error('插件没有 decide 导出');"
        f"const r = await m.decide({json.dumps(payload, ensure_ascii=False)});"
        "process.stdout.write(JSON.stringify(r));"
        "}).catch((e) => { console.error(e?.stack || e); process.exit(1); });")
    argv = [runtime, "--input-type=module", "-e", script]
    started = time.perf_counter()
    try:
        completed = subprocess.run(
            argv, text=True, capture_output=True,
            timeout=(float(timeout) + 10.0) if timeout else 25.0)
    except subprocess.TimeoutExpired:
        return {"ok": False, "agent_type": adapter.spec.agent_type,
                "error": "插件 doctor 超时",
                "command": [runtime, "-e", "<opencode plugin decide>"],
                "latency_ms": int((time.perf_counter() - started) * 1000)}
    except OSError as exc:
        return {"ok": False, "agent_type": adapter.spec.agent_type,
                "error": f"无法启动插件运行时：{exc}"}
    latency_ms = int((time.perf_counter() - started) * 1000)
    try:
        response = (json.loads(completed.stdout)
                    if completed.stdout.strip() else {})
    except json.JSONDecodeError:
        response = {}
    decision = _decision(adapter.spec.agent_type, response)
    stderr = (completed.stderr or "").strip()
    ok = completed.returncode == 0 and decision in ("allow", "audit")
    result = {"ok": ok, "agent_type": adapter.spec.agent_type,
              "decision": decision, "latency_ms": latency_ms,
              "command": [runtime, "-e", "<opencode plugin decide>"],
              "stderr": stderr[-500:]}
    if not ok:
        result["error"] = ("插件 doctor 未获得有效放行判定"
                           if completed.returncode == 0 else
                           f"插件 doctor 退出码 {completed.returncode}")
    return result


def run_doctor_all(*, home: Path | None = None) -> list[dict]:
    from agent_detector.domains.interception.hooks.registry import ADAPTERS

    return [run_doctor(agent_type, home=home) for agent_type in ADAPTERS]


__all__ = ["run_doctor", "run_doctor_all"]