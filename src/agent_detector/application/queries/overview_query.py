"""Overview dashboard read model."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from agent_detector.application.queries.protection import attach_protection
from agent_detector.application.queries.agent_display import (ARCHIVED, ATTENTION,
                                                              CURRENT,
                                                              enrich_agent_row)
from agent_detector.infra.db.repositories.alert_repository import AlertRepository
from agent_detector.infra.db.repositories.behavior_event_repository import (
    BehaviorEventRepository)
from agent_detector.infra.db.repositories.entity_repository import EntityRepository
from agent_detector.infra.db.repositories.scan_repository import ScanRepository
from agent_detector.infra.db.tables import ComponentRow
from agent_detector.domains.monitoring.collectors.host.sysmon import sysmon_available
from agent_detector.infra.config import SYSMON_CHANNEL


def overview(services) -> dict:
    """仪表盘：Agent 清单摘要 + 今日行为 + 已阻断 + 通道状态 + 最近事件/告警。"""
    since = _today_iso()
    with services.session() as session:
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
    attach_protection(all_entities, telemetry_running=telemetry_running,
                      telemetry_scope=telemetry_scope)
    bucket_counts = {CURRENT: 0, ATTENTION: 0, ARCHIVED: 0}
    for agent in all_entities:
        enrich_agent_row(agent)
        bucket_counts[agent["bucket"]] += 1
    protection = {}
    for agent in entities:
        key = agent["protection"]["summary"]
        protection[key] = protection.get(key, 0) + 1
    protection_displays = _zeroed(
        ("PROTECTED", "CONFIGURED", "UNPROTECTED", "MONITOR_ONLY"),
        [agent["protection"]["display"] for agent in entities])
    running_legacy = sum(1 for agent in entities if agent["instance_count"] > 0)

    protection_summary = _zeroed(
        ("PROTECTED", "MONITOR_ONLY", "UNPROTECTED", "UNKNOWN"),
        [agent["protection"]["summary"] for agent in entities])
    hook_states = _counts(agent["protection"]["hook_state"] for agent in entities)
    statuses = [agent.get("agent_status") for agent in entities]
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
    new_24h = sum(1 for agent in entities
                  if _within_hours(agent.get("first_seen_at"), 24))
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
                   "bucket_counts": bucket_counts,
                   "running_basis": running_basis,
                   "new_24h": new_24h,
                   "unknown_status": unknown_status,
                   "by_entity_kind": _counts(
                       agent.get("entity_kind") or "UNKNOWN" for agent in entities),
                   "by_type": _counts(
                       agent.get("agent_type") or "UNKNOWN" for agent in entities),
                   "protection_summary": protection_summary,
                   "protection_display_counts": protection_displays,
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


def _channels(services) -> list[dict]:
    assert services.ingest is not None and services.monitor is not None
    behavior = services.behavior_status()
    monitor = services.monitor.status()
    sysmon = sysmon_available(SYSMON_CHANNEL)
    from agent_detector.domains.interception.hooks.installer import inspect_all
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


__all__ = ["overview"]
