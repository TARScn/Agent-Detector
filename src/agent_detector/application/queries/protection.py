"""Protection projection shared by the console read models.

The UI only ever shows four protection states. ``summary`` is the legacy API
enum and is kept for older consumers; ``display`` is the frozen UI vocabulary.
"""
from __future__ import annotations

from agent_detector.domains.interception.hooks.registry import get_adapter

_ATTACHED = ("CONFIGURED", "HOOK_OBSERVED")
_FAULT = ("PARTIAL", "CONFLICT")


def hook_supported(agent_type: str | None) -> bool:
    """True when this build has a native-hook adapter for the agent type."""
    return get_adapter(agent_type or "") is not None


def protection_view(row: dict, *, telemetry_running: bool,
                    telemetry_scope: str = "none") -> dict:
    """Derive the four-state protection badge from the snapshot state."""
    hook_state = str(row.get("snapshot_hook_state") or "UNKNOWN")
    supported = hook_supported(str(row.get("agent_type") or ""))

    if not supported:
        summary = "MONITOR_ONLY"
    elif hook_state == "ENFORCEMENT_VERIFIED":
        summary = "PROTECTED"
    elif hook_state in _ATTACHED:
        summary = "MONITOR_ONLY"
    else:
        # NOT_CONFIGURED / PARTIAL / CONFLICT / UNKNOWN: no blocking evidence.
        summary = "UNPROTECTED"

    display = _protection_display(hook_state, supported)
    reason = _protection_reason(display, hook_state, supported)
    return {
        "summary": summary,
        "hook_state": hook_state,
        "display": display,
        "substate": "UNSUPPORTED" if not supported else hook_state,
        "hook_supported": supported,
        "basis": {
            "enforcement_verified": hook_state == "ENFORCEMENT_VERIFIED",
            "hook_observed_at": None,
            "telemetry_running": telemetry_running,
            "telemetry_scope": telemetry_scope,
            "reason": reason,
        },
    }


def _protection_display(hook_state: str, supported: bool) -> str:
    if not supported:
        return "MONITOR_ONLY"
    if hook_state == "ENFORCEMENT_VERIFIED":
        return "PROTECTED"
    if hook_state in _ATTACHED:
        return "CONFIGURED"
    return "UNPROTECTED"


def _protection_reason(display: str, hook_state: str, supported: bool) -> str:
    if not supported:
        return "不支持原生 Hook，仅做发现与审计"
    if display == "PROTECTED":
        return "Hook 阻断已实证生效"
    if hook_state == "HOOK_OBSERVED":
        return "Hook 已接入，仅见放行"
    if hook_state == "CONFIGURED":
        return "Hook 已接入，尚未触发"
    if hook_state in _FAULT:
        return "Hook 配置异常，未形成有效防护"
    if hook_state == "NOT_CONFIGURED":
        return "支持 Hook，但未接入"
    return "尚无 Hook 状态证据"


def attach_protection(rows: list[dict], *, telemetry_running: bool,
                      telemetry_scope: str = "none") -> list[dict]:
    for row in rows:
        row["protection"] = protection_view(
            row, telemetry_running=telemetry_running,
            telemetry_scope=telemetry_scope)
    return rows
