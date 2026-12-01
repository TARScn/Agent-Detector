"""Ranked "needs attention" feed (contract §5.11.1)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from agent_detector.application.queries.attention_query import attention_feed
from agent_detector.console.api.deps import Services, get_services

router = APIRouter(prefix="/api/v1", tags=["attention"])


def _services() -> Services:
    return get_services()


@router.get("/attention")
def attention(limit: int = Query(default=5, ge=1, le=20),
              services: Services = Depends(_services)):
    return attention_feed(services, limit=limit)
