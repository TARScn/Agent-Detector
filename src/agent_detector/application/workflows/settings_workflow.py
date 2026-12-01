"""Settings and retention workflows (read + write)."""
from __future__ import annotations

from typing import Any

from agent_detector.application.queries.errors import InvalidQueryError
from agent_detector.infra.config import BEHAVIOR_RETENTION_DAYS
from agent_detector.infra.db.runtime_settings import (SettingError,
                                                     describe_settings,
                                                     load_settings,
                                                     save_settings)
from agent_detector.monitoring.services.retention import (
    effective_source_policy, get_retention_policy, run_maintenance,
    set_retention_days, set_retention_sources)


def get_retention(services) -> dict:
    policy = get_retention_policy(services.engine)
    return {"retention_days": policy.default_days,
            "default_days": BEHAVIOR_RETENTION_DAYS,
            "sources": effective_source_policy(services.engine, policy),
            "source_defaults": dict(policy.factory_defaults)}


def save_retention(services, *, retention_days: int | None,
                   sources: dict[str, int] | None) -> dict:
    if retention_days is None and sources is None:
        raise InvalidQueryError("retention_days 或 sources 至少提供一项")
    if sources is not None:
        for name, days in sources.items():
            if not str(name).strip() or days < 0 or days > 3650:
                raise InvalidQueryError(
                    f"来源 {name!r} 的保留天数必须在 0..3650")
    if retention_days is not None:
        set_retention_days(services.engine, retention_days)
    if sources is not None:
        set_retention_sources(services.engine, sources)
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


def run_maintenance_now(services) -> dict:
    return run_maintenance(services.engine, allow_vacuum=False, trigger="api")


def list_settings(services) -> dict:
    return {"items": describe_settings(load_settings(services.engine))}


def save_runtime_settings(services, values: dict[str, Any]) -> dict:
    try:
        settings = save_settings(services.engine, values)
    except SettingError as exc:
        raise InvalidQueryError(str(exc)) from exc
    if services.monitor is not None and any(
            key.startswith("netmon.") for key in values):
        services.monitor.configure(
            interval=settings["netmon.interval"],
            suppress_seconds=settings["netmon.suppress_seconds"])
    services.refresh_settings()
    result: dict[str, Any] = {"items": describe_settings(settings)}
    if any(key.startswith("observations.") for key in values):
        result["maintenance"] = run_maintenance(services.engine,
                                                allow_vacuum=False,
                                                trigger="settings")
    return result


__all__ = ["get_retention", "save_retention", "run_maintenance_now",
           "list_settings", "save_runtime_settings"]
