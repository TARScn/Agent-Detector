"""Discovery read models (scan history, asset/application summaries)."""
from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from agent_detector.infra.db.repositories.entity_repository import EntityRepository
from agent_detector.infra.db.repositories.scan_repository import ScanRepository
from agent_detector.infra.db.tables import (ComponentRelationRow,
                                           EntityAttributeRow,
                                           EntityLocationRow)


def scan_status(services) -> dict:
    running = services.scan_lock.locked()
    return {"running": running,
            "started_at": services.scan_run.started_at if running else None,
            "mode": services.scan_run.mode if running else None}


def list_scans(session: Session, limit: int = 30) -> dict:
    return {"items": ScanRepository(session).list(limit=limit)}


def list_assets(session: Session) -> dict:
    items = EntityRepository(session).list_agents(include_hidden=True)
    return {"items": items, "total": len(items)}


def list_applications(session: Session) -> dict:
    components = {entity_id: count for entity_id, count in session.execute(
        select(ComponentRelationRow.entity_id, func.count()).where(
            ComponentRelationRow.valid_to.is_(None)).group_by(
                ComponentRelationRow.entity_id))}
    items = []
    for location in session.scalars(select(EntityLocationRow)):
        attr = session.get(EntityAttributeRow, location.entity_id)
        items.append({
            "entity_id": location.entity_id,
            "name": attr.name if attr else "",
            "agent_type": attr.agent_type if attr else "",
            "root_path": location.root_path,
            "environment_path": location.environment_path,
            "runtime": location.runtime,
            "entrypoint": location.entrypoint,
            "entry_kind": location.entry_kind,
            "status": location.status,
            "components": int(components.get(location.entity_id, 0)),
            "first_seen_at": location.first_seen_at,
            "last_seen_at": location.last_seen_at,
        })
    return {"items": items, "total": len(items)}


def discovery_summary(session: Session) -> dict:
    entities = EntityRepository(session).list_agents(include_hidden=True)
    components = session.scalar(
        select(func.count()).select_from(ComponentRelationRow).where(
            ComponentRelationRow.valid_to.is_(None))) or 0
    applications = session.scalar(
        select(func.count()).select_from(EntityLocationRow)) or 0
    latest_scan = ScanRepository(session).latest_id()
    return {"entities": len(entities), "components": int(components),
            "applications": int(applications), "latest_scan_id": latest_scan}


__all__ = ["scan_status", "list_scans", "list_assets", "list_applications",
           "discovery_summary"]
