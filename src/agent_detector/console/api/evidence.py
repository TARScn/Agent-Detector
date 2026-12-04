"""Claims, coverage and relation endpoints keyed by canonical entity_id."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Query
from agent_detector.application.queries import evidence_query
from agent_detector.console.api.deps import (Services, get_container)
from agent_detector.console.api.responses import (ClaimsResponse,
                                                  CoverageResponse,
                                                  RelationsResponse)

router = APIRouter(prefix="/api/v1", tags=["evidence"])


def _services(request: Request) -> Services:
    return get_container(request)


@router.get("/agents/{entity_id}/claims", response_model=ClaimsResponse)
def agent_claims(
        entity_id: str,
        current: bool = True,
        predicate: str | None = None,
        polarity: str | None = Query(default=None, pattern="^(support|refute)$"),
        include_observations: bool = False,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        services: Services = Depends(_services)):
    with services.session() as session:
        return evidence_query.claims_for_entity(
            session, entity_id, current=current, predicate=predicate,
            polarity=polarity, include_observations=include_observations,
            limit=limit, offset=offset)


@router.get("/agents/{entity_id}/coverage", response_model=CoverageResponse)
def agent_coverage(entity_id: str, services: Services = Depends(_services)):
    with services.session() as session:
        return evidence_query.coverage_for_entity(session, entity_id)


@router.get("/agents/{entity_id}/relations", response_model=RelationsResponse)
def agent_relations(
        entity_id: str,
        status: str | None = Query(default=None,
                                  pattern="^(confirmed|candidate|expired)$"),
        type: str | None = None,
        include_expired: bool = False,
        services: Services = Depends(_services)):
    with services.session() as session:
        return evidence_query.relations_for_entity(
            session, entity_id, status=status, type=type,
            include_expired=include_expired)
