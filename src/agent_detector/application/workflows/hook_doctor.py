"""Post-install self-check: prove the installed bridge can reach the service.

A hook that is merely *installed* can still be broken (wrong URL, missing
token, stale runtime file). The doctor runs the exact argv written into the
Agent config, feeds it a harmless read-only tool call, and checks that the
response is a real allow/audit verdict from the decision service — not the
bridge's fail-closed fallback.
"""
from __future__ import annotations

import json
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
                "tool_name": "shell", "command": "ls -la"}
    return {"hook_event_name": "PreToolUse",
            "session_id": "agent-detector-doctor", "cwd": cwd,
            "tool_name": "Bash", "tool_input": {"command": "ls -la"}}


def _decision(agent_type: str, response: dict) -> str | None:
    if agent_type == "claude_code":
        output = response.get("hookSpecificOutput")
        return str(output.get("permissionDecision")) if isinstance(output, dict) else None
    if agent_type == "codex_cli":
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
    argv = bridge_argv(agent_type=adapter.spec.agent_type, timeout=timeout) + ["--timing"]
    payload = _payload(adapter.spec.agent_type,
                       str(Path(home) if home else Path.home()))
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
    decision = _decision(adapter.spec.agent_type, response)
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


def run_doctor_all(*, home: Path | None = None) -> list[dict]:
    from agent_detector.domains.interception.hooks.registry import ADAPTERS

    return [run_doctor(agent_type, home=home) for agent_type in ADAPTERS]


__all__ = ["run_doctor", "run_doctor_all"]