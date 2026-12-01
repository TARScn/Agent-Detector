"""Ranked "needs attention" feed (contract §5.11.1)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Query

from agent_detector.application.queries.attention_query import attention_feed
from agent_detector.console.api.deps import (Services, get_container)
from agent_detector.console.api.responses import AttentionResponse

router = APIRouter(prefix="/api/v1", tags=["attention"])


def _services(request: Request) -> Services:
    return get_container(request)


@router.get("/attention", response_model=AttentionResponse)
def attention(limit: int = Query(default=5, ge=1, le=20),
              services: Services = Depends(_services)):
    return attention_feed(services, limit=limit)
