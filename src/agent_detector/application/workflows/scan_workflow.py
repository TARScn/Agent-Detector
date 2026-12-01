"""Scan orchestration entry point for delivery layers.

Phase 1 wraps the existing ``run_scan``; Phase 2 replaces the body with the
provider registry while keeping this call surface.
"""
from __future__ import annotations

from agent_detector.infra.db.tables import utc_now_iso


def run_scan_now(services, *, active: bool = False, docker: bool = True) -> dict:
    """Run one scan under the process-wide lock; return the API summary."""
    from agent_detector.discovery.scanner.scan import run_scan
    from agent_detector.infra.db.repositories.entity_repository import EntityRepository
    from sqlalchemy import func, select
    from agent_detector.infra.db.tables import ComponentRelationRow

    if not services.scan_lock.acquire(blocking=False):
        from agent_detector.application.queries.errors import ConflictError
        raise ConflictError("已有扫描在进行中")
    mode = "agent+traffic" if active else "agent"
    services.scan_run.started_at = utc_now_iso()
    services.scan_run.mode = mode
    try:
        result = run_scan(services.engine, active=active,
                          matrix=services.matrix, docker_enabled=docker)
        with services.session() as session:
            entities = EntityRepository(session).list_agents()
            components = session.scalar(
                select(func.count()).select_from(ComponentRelationRow).where(
                    ComponentRelationRow.valid_to.is_(None))) or 0
        return {"scan_id": result["scan_id"], "mode": result["mode"],
                "status": result["status"], "entities": len(entities),
                "components": int(components),
                "errors": result.get("errors", [])}
    finally:
        services.scan_run.started_at = None
        services.scan_lock.release()


__all__ = ["run_scan_now"]
