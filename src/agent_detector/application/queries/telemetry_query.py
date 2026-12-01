"""Telemetry channel read model (no FastAPI imports)."""
from __future__ import annotations

import platform
from datetime import datetime, timezone

from agent_detector.infra.config import SYSMON_CHANNEL, TETRA_LOG
from agent_detector.domains.monitoring.collectors.ebpf.tetragon import tetragon_available
from agent_detector.domains.monitoring.collectors.host.sysmon import sysmon_available


def channel_availability() -> dict:
    """Static availability of every optional channel (no running services)."""
    sysmon = sysmon_available(SYSMON_CHANNEL)
    tetragon = tetragon_available(TETRA_LOG)
    return {
        "platform": platform.system(),
        "sysmon": sysmon,
        "tetragon": tetragon,
        "auditd": platform.system() == "Linux",
        "poll": True,
        "netmon": True,
    }


def _behavior_status(services) -> dict:
    """The source-aware merge lives in ``AppContainer.behavior_status``."""
    return services.behavior_status()


def telemetry_status(services) -> dict:
    """Which observation channels exist on this host, and are they running."""
    assert services.ingest is not None and services.monitor is not None
    behavior = _behavior_status(services)
    monitor = services.monitor.status()
    sysmon = sysmon_available(SYSMON_CHANNEL)
    tetragon = tetragon_available(TETRA_LOG)
    mode = behavior.get("mode")
    service_running = bool(behavior.get("running"))
    def _healthy(channel_id: str) -> bool:
        if behavior.get("last_error"):
            return False
        if channel_id in ("auditd", "tetragon") and behavior.get(
                "log_readable") is False:
            return False
        return True

    last_event_at = _epoch_iso(behavior.get("last_event_at"))
    # native_hook is deliberately absent: hook install state lives in
    # GET /api/v1/hooks (采集页 Hook 安装区), not in the channel list.
    channels = [
        _channel("sysmon", "Sysmon", sysmon.available,
                 service_running and mode == "sysmon", "Windows",
                 "Windows 行为事件" if sysmon.available else "未安装 Sysmon",
                 last_event_at, behavior.get("status_age_seconds"),
                 active_mode=mode, control="behavior",
                 service_running=service_running, healthy=_healthy("sysmon")),
        _channel("tetragon", "Tetragon (eBPF)", tetragon.available,
                 service_running and mode == "tetragon", "Linux",
                 "进程/网络/文件事件" if tetragon.available else "仅 Linux",
                 last_event_at,
                 tetragon.last_write_age_seconds
                 if tetragon.last_write_age_seconds is not None
                 else behavior.get("status_age_seconds"),
                 active_mode=mode, control="behavior",
                 service_running=service_running, healthy=_healthy("tetragon")),
        _channel("auditd", "auditd", _audit_available(),
                 service_running and mode == "auditd", "Linux",
                 "进程/文件/网络事件 · 需 root" if _audit_available()
                 else "仅 Linux · 需 root",
                 last_event_at, behavior.get("status_age_seconds"),
                 active_mode=mode, control="behavior",
                 service_running=service_running, healthy=_healthy("auditd")),
        _channel("poll", "进程采样", True,
                 service_running and mode == "poll", "all",
                 "进程执行级 · 免管理员", last_event_at,
                 behavior.get("status_age_seconds"), active_mode=mode,
                 control="behavior", service_running=service_running, healthy=_healthy("poll")),
        _channel("netmon", "出站连接观察", True,
                 bool(monitor.get("running")), "all",
                 "零合作 · 连接级证据", None, None, control="monitor"),
    ]
    return {
        "host_platform": platform.system(),
        "monitor": monitor,
        "behavior": behavior,
        "channels": channels,
        "health": _health(behavior, monitor, channels, last_event_at),
    }


def _channel(channel_id: str, name: str, available: bool, running: bool,
             platform_name: str, detail: str,
             last_event_at: str | None,
             status_age_seconds: float | None,
             active_mode: str | None = None,
             control: str | None = None,
             service_running: bool = False,
             healthy: bool = True) -> dict:
    if not available:
        state = "UNAVAILABLE"
    elif running and not healthy:
        state = "DOWN"
    elif running:
        state = "RUNNING"
    elif control == "behavior" and channel_id in ("sysmon", "tetragon",
                                                  "auditd", "poll"):
        # Behavior channels are mutually exclusive: an available channel that
        # is not the active one is standby. The active channel is DOWN when the
        # service runs but its log/reader reported an error.
        if service_running and channel_id == active_mode and not healthy:
            state = "DOWN"
        else:
            state = "STANDBY" if service_running else "STOPPED"
    else:
        state = "DOWN" if service_running and channel_id == active_mode \
            else "STOPPED"
    return {"id": channel_id, "name": name, "available": available,
            "running": running, "state": state, "detail": detail,
            "control": control,
            "platform": platform_name,
            "last_event_at": last_event_at,
            "status_age_seconds": status_age_seconds,
            "reason": None if available else detail}


def _health(behavior: dict, monitor: dict, channels: list[dict],
            last_event_at: str | None) -> dict:
    mode = behavior.get("mode")
    core = [item for item in channels
            if item["id"] in ("sysmon", "tetragon", "auditd", "poll")]
    bad = [item["id"] for item in core if item["state"] == "DOWN"]
    age = behavior.get("status_age_seconds")
    stale = age is not None and age > 120
    if behavior.get("running") and not bad and not stale:
        state = "OK"
        basis = [f"行为采集（{mode or '未知'}）运行中"]
    elif behavior.get("running"):
        state = "DEGRADED"
        basis = ([f"行为采集（{mode or '未知'}）运行中"]
                 + [f"{channel} 通道异常" for channel in bad]
                 + (["状态数据过期"] if stale else []))
    elif monitor.get("running"):
        state = "DEGRADED"
        basis = ["出站网络观察运行中", "行为采集未运行"]
    else:
        state = "NOT_RUNNING"
        basis = ["行为采集未运行", "出站网络观察未运行"]
    return {"state": state, "basis": basis,
            "last_event_at": last_event_at,
            "last_event_age_seconds": age}


def _epoch_iso(value) -> str | None:
    if value is None:
        return None
    try:
        return datetime.fromtimestamp(float(value), timezone.utc).isoformat(
            timespec="seconds")
    except (TypeError, ValueError, OSError):
        return None


def _audit_available() -> bool:
    return platform.system() == "Linux"


__all__ = ["telemetry_status", "channel_availability"]
