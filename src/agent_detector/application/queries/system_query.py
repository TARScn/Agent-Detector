"""System information read model for the settings page."""
from __future__ import annotations

import platform

from agent_detector import __version__
from agent_detector.domains.discovery.fingerprints.loader import load_rules
from agent_detector.domains.discovery.manifest.loader import load_manifests
from agent_detector.domains.discovery.sources.agents import load_agent_matrix
from agent_detector.infra.config import (BEHAVIOR_PATH_POLICY, DB_PATH,
                                         HOOK_FAILURE_MODE, HOOK_URL,
                                         SYSMON_CHANNEL, WEB_HOST, WEB_PORT)
from agent_detector.infra.db.runtime_settings import get_setting
from agent_detector.domains.interception.hooks.installer import inspect_all
from agent_detector.domains.monitoring.collectors.host.sysmon import sysmon_available
from agent_detector.application.runtime.retention import (
    database_stats, get_maintenance_status, get_retention_days)
from agent_detector.application.runtime.rollups import get_watermarks


def system_info(services) -> dict:
    """控制台设置页需要的全部环境信息（只读）。"""
    loaded = load_rules()
    manifests = load_manifests()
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
            "manifests": [{"id": manifest.id,
                           "asset_key": manifest.detection_key,
                           "name": manifest.name,
                           "asset_type": manifest.asset_type.value,
                           "revision": manifest.revision,
                           "aliases": list(manifest.aliases),
                           "steps": len(manifest.identity_steps)
                           + len(manifest.version_steps)
                           + len(manifest.enrichers)}
                          for manifest in manifests.manifests],
            "client_rules": [],  # removed with the legacy engine
            "framework_rules": len(loaded.framework_rules),
            "errors": [*loaded.errors, *manifests.errors],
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


__all__ = ["system_info"]
