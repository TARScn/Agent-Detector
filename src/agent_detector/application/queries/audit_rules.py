"""auditd rule template read model (no FastAPI imports)."""
from __future__ import annotations

from agent_detector.domains.monitoring.collectors.audit.rules_template import (
    build_rules, install_commands, uninstall_commands)


def audit_rules(*, watch_dir: str | None = None, uid_min: int = 1000,
                include_net: bool = True, include_kill: bool = False) -> dict:
    rule_set = build_rules([watch_dir] if watch_dir else [], uid_min=uid_min,
                           include_net=include_net, include_kill=include_kill)
    return {
        "rules": list(rule_set.rules),
        "install": install_commands(rule_set),
        "install_persistent": install_commands(rule_set, persistent=True),
        "uninstall": uninstall_commands(rule_set),
        "notes": [
            "规则需要 root 执行（sudo auditctl / augenrules）；本工具不会自动提权。",
            "audit.log 默认仅 root 可读：以 root 运行采集器，或在 "
            "/etc/audit/auditd.conf 设置 log_group 让采集用户可读。",
            "--watch-dir（-F dir=）为递归目录过滤，只审计这些目录内的文件行为。",
        ],
    }


__all__ = ["audit_rules"]
