"""Dashboard + system endpoints (design sections 1.3, 8)."""
from __future__ import annotations

import platform
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from agent_detector import __version__
from agent_detector.console.api.agent_view import attach_protection
from agent_detector.console.api.deps import Services, get_services
from agent_detector.monitoring.collectors.host.sysmon import sysmon_available
from agent_detector.core.config import (BEHAVIOR_PATH_POLICY,
                                          BEHAVIOR_RETENTION_DAYS, DB_PATH, HOOK_FAILURE_MODE,
                                          HOOK_URL, SYSMON_CHANNEL, WEB_HOST, WEB_PORT)
from agent_detector.discovery.sources.agents import load_agent_matrix
from agent_detector.discovery.fingerprints.loader import load_rules
from agent_detector.interception.hooks.installer import inspect_all
from agent_detector.monitoring.services.retention import (
    database_stats, effective_source_policy, get_maintenance_status,
    get_retention_days, get_retention_policy, run_maintenance,
    set_retention_days, set_retention_sources)
from agent_detector.monitoring.services.rollups import get_watermarks
from agent_detector.storage import (AlertRepository, BehaviorEventRepository,
                                                 EntityRepository, ScanRepository)
from agent_detector.storage.models import ComponentRow
from agent_detector.storage.runtime_settings import (SettingError,
                                                     describe_settings,
                                                     get_setting, load_settings,
                                                     save_settings)

router = APIRouter(prefix="/api/v1", tags=["system"])


def _services() -> Services:
    return get_services()


@router.get("/overview")
def overview(services: Services = Depends(_services)):
    """仪表盘：Agent 清单摘要 + 今日行为 + 已阻断 + 通道状态 + 最近事件/告警。"""
    since = _today_iso()
    with Session(services.engine) as session:
        all_entities = EntityRepository(session).list_agents(include_hidden=True)
        entities = [agent for agent in all_entities
                    if agent.get("lifecycle") != "ARCHIVED"]
        archived_total = len(all_entities) - len(entities)
        events = BehaviorEventRepository(session)
        summary = events.summary(since)
        recent_events = events.list_events(limit=12)
        recent_alerts = AlertRepository(session).list_alerts(limit=6)
        alert_stats = AlertRepository(session).stats()
        component_rows = list(session.query(ComponentRow).all())
        components_by_type: dict[str, int] = {}
        for component in component_rows:
            key = component.kind or "UNKNOWN"
            components_by_type[key] = components_by_type.get(key, 0) + 1
        latest_scan = ScanRepository(session).latest_id()
    telemetry_running, telemetry_scope = services.telemetry_context()
    attach_protection(entities, telemetry_running=telemetry_running,
                      telemetry_scope=telemetry_scope)
    protection = {}
    for agent in entities:
        key = agent["protection"]["summary"]
        protection[key] = protection.get(key, 0) + 1
    running_legacy = sum(1 for agent in entities if agent["instance_count"] > 0)

    protection_summary = _zeroed(
        ("PROTECTED", "MONITOR_ONLY", "UNPROTECTED", "UNKNOWN"),
        [agent["protection"]["summary"] for agent in entities])
    hook_states = _counts(agent["protection"]["hook_state"] for agent in entities)
    statuses = [agent.get("agent_status") for agent in entities]
    # RUNNING counts only what this scan actually observed; stale snapshots
    # keep their last durable status and are counted as needing verification.
    running_confirmed = sum(
        1 for agent in entities
        if agent.get("agent_status") == "RUNNING"
        and agent.get("verification") in ("VERIFIED", "PARTIAL"))
    running_unconfirmed = sum(
        1 for agent in entities
        if agent.get("agent_status") is None and agent["instance_count"] > 0)
    current_detected = sum(1 for agent in entities
                           if agent.get("presence") == "PRESENT")
    confirmed_present = sum(
        1 for agent in entities if agent.get("presence") == "PRESENT"
        and agent.get("verification") in ("VERIFIED", "PARTIAL"))
    needs_verification = sum(
        1 for agent in entities
        if agent.get("verification") in ("FAILED", "NOT_CHECKED", "STALE"))
    unknown_status = sum(
        1 for status in statuses if status in (None, "UNKNOWN"))
    if not statuses or all(status is None for status in statuses):
        running_basis = "unavailable"
    elif all(status is not None for status in statuses):
        running_basis = "agent_status"
    else:
        running_basis = "mixed"
    new_24h = sum(1 for agent in entities if _within_hours(agent.get("first_seen_at"), 24))
    return {
        "agents": {"total": len(entities), "running": running_legacy,
                   "protection": protection,
                   "inventory_total": len(all_entities),
                   "current_detected": current_detected,
                   "confirmed_present": confirmed_present,
                   "running_count": running_confirmed,
                   "running_confirmed": running_confirmed,
                   "running_unconfirmed": running_unconfirmed,
                   "needs_verification": needs_verification,
                   "archived_total": archived_total,
                   "running_basis": running_basis,
                   "new_24h": new_24h,
                   "unknown_status": unknown_status,
                   "by_entity_kind": _counts(
                       agent.get("entity_kind") or "UNKNOWN" for agent in entities),
                   "by_type": _counts(
                       agent.get("agent_type") or "UNKNOWN" for agent in entities),
                   "protection_summary": protection_summary,
                   "hook_states": hook_states},
        "behavior": {"events_today": summary["events_since"],
                     "blocked_today": summary["blocked_since"],
                     "by_source": summary["by_source"],
                     "last_event_at": summary["last_event_at"]},
        "components": {"total": len(component_rows),
                       "by_type": components_by_type},
        "alerts": alert_stats,
        "recent_events": recent_events,
        "recent_alerts": recent_alerts,
        "channels": _channels(services),
        "latest_scan_id": latest_scan,
        "disclaimer": [
            "监测到的行为不等于已拦截：只有接入原生 Hook 的 Agent 才能在调用前阻断。",
            "未接入 Hook 的 Agent 会显示为“仅审计”，产品不会声称已保护。",
        ],
    }


def _count_by(items: list[dict], key: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in items:
        value = str(item.get(key) or "UNKNOWN")
        counts[value] = counts.get(value, 0) + 1
    return counts


def _counts(values) -> dict[str, int]:
    counts: dict[str, int] = {}
    for value in values:
        key = str(value or "UNKNOWN")
        counts[key] = counts.get(key, 0) + 1
    return counts


def _zeroed(keys: tuple[str, ...], values: list[str]) -> dict[str, int]:
    counts = _counts(values)
    return {key: counts.get(key, 0) for key in keys}


def _within_hours(iso: str | None, hours: int) -> bool:
    if not iso:
        return False
    try:
        stamp = datetime.fromisoformat(iso)
    except ValueError:
        return False
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return stamp >= datetime.now(timezone.utc) - timedelta(hours=hours)


def _channels(services: Services) -> list[dict]:
    assert services.ingest is not None and services.monitor is not None
    behavior = services.behavior_status()
    monitor = services.monitor.status()
    sysmon = sysmon_available(SYSMON_CHANNEL)
    hooks = inspect_all()
    installed = [item for item in hooks
                 if item["state"] in ("INSTALLED", "PARTIAL")]
    return [
        {"id": "native_hook", "name": "Agent 原生 Hook", "running": bool(installed),
         "detail": (f"{len(installed)} 个 Agent 已接入" if installed
                    else "未安装：当前没有任何 Agent 可在执行前被阻断")},
        {"id": "sysmon", "name": "Windows Sysmon", "running": behavior["running"] and
         behavior["mode"] == "sysmon",
         "detail": sysmon.reason or f"通道 {sysmon.channel}"},
        {"id": "auditd", "name": "系统行为采集", "running": behavior["running"],
         "detail": f"mode={behavior['mode']} events={behavior['events']}"},
        {"id": "netmon", "name": "出站连接观察", "running": monitor["running"],
         "detail": f"hits={monitor['hits']} iterations={monitor['iterations']}"},
    ]


def _today_iso() -> str:
    """Start of the current UTC day (the console renders local time itself)."""
    midnight = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0,
                                                  microsecond=0)
    return midnight.isoformat(timespec="seconds")


@router.get("/system")
def system_info(services: Services = Depends(_services)):
    """控制台设置页需要的全部环境信息（只读）。"""
    loaded = load_rules()
    matrix = load_agent_matrix()
    sysmon = sysmon_available(SYSMON_CHANNEL)
    assert services.hooks is not None
    db_stats = database_stats(services.engine)
    maintenance = get_maintenance_status(services.engine)
    watermarks = get_watermarks(services.engine)
    last_behavior = maintenance["last_run"].get("behavior_events")
    return {
        "version": __version__,
        "platform": {"system": platform.system(), "release": platform.release(),
                     "python": platform.python_version(), "node": platform.node()},
        "server": {"host": WEB_HOST, "port": WEB_PORT, "listen": f"{WEB_HOST}:{WEB_PORT}"},
        "database": {
            "path": str(DB_PATH), "url": "sqlite",
            "size_bytes": db_stats["size_bytes"],
            "wal_size_bytes": db_stats["wal_size_bytes"],
            "freelist_bytes": db_stats["freelist_bytes"],
            "last_maintenance_at": maintenance["last_run"].get("finished_at"),
            "last_purge_count": (last_behavior.get("removed", 0)
                                 if isinstance(last_behavior, dict) else 0),
            "rollup_hour_watermark": watermarks["hour"],
        },
        "maintenance": maintenance,
        "policy": services.hooks.policy_status(),
        "hooks": {"failure_mode": services.hooks.failure_mode, "url": HOOK_URL,
                  "installations": inspect_all()},
        "channels": {"sysmon": sysmon.to_dict(), "auditd_platform": platform.system()},
        "behavior": {"retention_days": get_retention_days(services.engine),
                     "path_policy": BEHAVIOR_PATH_POLICY,
                     "alert_risk_level": get_setting(services.engine,
                                                     "alerts.risk_level"),
                     "hook_failure_mode": HOOK_FAILURE_MODE},
        "detection_rules": {
            "client_rules": [{"id": rule.id, "name": rule.name,
                              "asset_type": rule.asset_type.value,
                              "revision": rule.revision} for rule in loaded.client_rules],
            "framework_rules": len(loaded.framework_rules),
            "errors": loaded.errors,
        },
        "agent_matrix": {
            "source": matrix.source, "errors": matrix.errors,
            "agents": [{"id": entry.id, "name": entry.name, "vendor": entry.vendor,
                        "capabilities": entry.capabilities(), "hook": entry.hook,
                        "docs": entry.docs, "notes": entry.notes}
                       for entry in matrix.matrix.agents],
        },
        "scope_notes": [
            "仅监听 127.0.0.1；决策接口需 Token，勿暴露到网络。",
            "不读取对话内容、文件内容与凭据原文。",
            "Sysmon 事件 3 默认关闭，需显式启用。",
        ],
    }

class RetentionUpdate(BaseModel):
    retention_days: int | None = Field(default=None, ge=0, le=3650)
    sources: dict[str, int] | None = None


@router.get("/settings/retention")
def get_retention(services: Services = Depends(_services)):
    """全局窗口、分来源生效值与出厂默认。"""
    policy = get_retention_policy(services.engine)
    return {"retention_days": policy.default_days,
            "default_days": BEHAVIOR_RETENTION_DAYS,
            "sources": effective_source_policy(services.engine, policy),
            "source_defaults": dict(policy.factory_defaults)}


@router.put("/settings/retention")
def put_retention(update: RetentionUpdate, services: Services = Depends(_services)):
    """保存保留窗口，并立即执行一次无 VACUUM 的维护（0 = 停用删除）。"""
    if update.retention_days is None and update.sources is None:
        raise HTTPException(status_code=422, detail="retention_days 或 sources 至少提供一项")
    if update.sources is not None:
        for name, days in update.sources.items():
            if not str(name).strip() or days < 0 or days > 3650:
                raise HTTPException(
                    status_code=422,
                    detail=f"来源 {name!r} 的保留天数必须在 0..3650")
    if update.retention_days is not None:
        set_retention_days(services.engine, update.retention_days)
    if update.sources is not None:
        set_retention_sources(services.engine, update.sources)
    result = run_maintenance(services.engine, allow_vacuum=False,
                             trigger="settings")
    policy = get_retention_policy(services.engine)
    behavior = result.get("behavior_events")
    rollup = result.get("rollup", {})
    return {"retention_days": policy.default_days,
            "sources": effective_source_policy(services.engine, policy),
            "purged": (behavior.get("removed", 0)
                       if isinstance(behavior, dict) else 0),
            "rolled_up": int(rollup.get("hours", 0)) + int(rollup.get("days", 0)),
            "maintenance": result}


@router.post("/settings/maintenance")
def run_maintenance_now(services: Services = Depends(_services)):
    """立即执行聚合回填、按策略清理和空间回收（不做全量 VACUUM）。"""
    return run_maintenance(services.engine, allow_vacuum=False, trigger="api")


@router.get("/settings")
def list_settings(services: Services = Depends(_services)):
    """运行时设置：每个键的生效值、出厂默认与取值范围。"""
    return {"items": describe_settings(load_settings(services.engine))}


class SettingsUpdate(BaseModel):
    values: dict[str, Any] = Field(min_length=1)


@router.put("/settings")
def put_settings(update: SettingsUpdate, services: Services = Depends(_services)):
    """保存运行时设置，无需重启即生效。

    netmon 的两项直接推给运行中的 monitor；本进程的决策与采集服务立即
    重读，独立采集子进程在缓存 TTL 内跟上。观测窗口有变动时顺带执行一次
    维护（与行为事件保留同一语义）。
    """
    try:
        settings = save_settings(services.engine, update.values)
    except SettingError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if services.monitor is not None and any(
            key.startswith("netmon.") for key in update.values):
        services.monitor.configure(interval=settings["netmon.interval"],
                                   suppress_seconds=settings["netmon.suppress_seconds"])
    services.refresh_settings()
    result: dict[str, Any] = {"items": describe_settings(settings)}
    if any(key.startswith("observations.") for key in update.values):
        result["maintenance"] = run_maintenance(services.engine,
                                                allow_vacuum=False,
                                                trigger="settings")
    return result
