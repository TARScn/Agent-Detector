"""Security alert read/write helpers (no FastAPI imports)."""
from __future__ import annotations

from agent_detector.application.queries.errors import NotFoundError
from agent_detector.infra.db.repositories.alert_repository import AlertRepository


def list_alerts(services, *, limit: int = 100, offset: int = 0,
                status: str | None = None, risk_level: str | None = None,
                entity_id: str | None = None,
                event_id: int | None = None) -> dict:
    with services.session() as session:
        repository = AlertRepository(session)
        items = repository.list_alerts(
            limit=limit, status=status, risk_level=risk_level,
            entity_id=entity_id, event_id=event_id, offset=offset)
        total = repository.count_alerts(
            status=status, risk_level=risk_level, entity_id=entity_id,
            event_id=event_id)
        stats = repository.stats()
    return {"items": items, "total": total, "stats": stats,
            "limit": limit, "offset": offset}


def alert_detail(services, alert_id: int) -> dict:
    with services.session() as session:
        item = AlertRepository(session).get_alert(alert_id)
    if item is None:
        raise NotFoundError("未找到该告警")
    return item


def update_alert(services, alert_id: int, status: str) -> dict:
    with services.session() as session:
        repository = AlertRepository(session)
        updated = repository.update_status(alert_id, status)
        session.commit()
    if updated is None:
        raise NotFoundError("未找到该告警")
    return updated


__all__ = ["list_alerts", "alert_detail", "update_alert"]
