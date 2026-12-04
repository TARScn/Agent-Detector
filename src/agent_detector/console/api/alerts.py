"""Security alert endpoints (design section 8: /api/v1/alerts)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Query

from agent_detector.application.queries import alert_query
from agent_detector.console.api.deps import (Services, get_container)
from agent_detector.console.api.responses import AlertListResponse, Loose
from agent_detector.console.api.schemas import AlertUpdateRequest

router = APIRouter(prefix="/api/v1", tags=["alerts"])


def _services(request: Request) -> Services:
    return get_container(request)


@router.get("/alerts", response_model=AlertListResponse)
def list_alerts(limit: int = Query(default=100, ge=1, le=500),
                offset: int = Query(default=0, ge=0),
                status: str | None = None, risk_level: str | None = None,
                entity_id: str | None = None, event_id: int | None = None,
                services: Services = Depends(_services)):
    return alert_query.list_alerts(
        services, limit=limit, offset=offset, status=status,
        risk_level=risk_level, entity_id=entity_id, event_id=event_id)


@router.get("/alerts/{alert_id}", response_model=Loose)
def alert_detail(alert_id: int, services: Services = Depends(_services)):
    return alert_query.alert_detail(services, alert_id)


@router.patch("/alerts/{alert_id}", response_model=Loose)
def update_alert(alert_id: int, body: AlertUpdateRequest,
                 services: Services = Depends(_services)):
    return alert_query.update_alert(services, alert_id, body.status)
