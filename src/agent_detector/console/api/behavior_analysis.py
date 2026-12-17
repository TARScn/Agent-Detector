"""Behavior profile, chain and overview endpoints."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request

from agent_detector.application.queries import behavior_analysis_query
from agent_detector.console.api.deps import Services, get_container
from agent_detector.console.api.responses import (
    BehaviorChainDetailResponse,
    BehaviorChainListResponse,
    BehaviorOverviewResponse,
    BehaviorProfileResponse,
)

router = APIRouter(prefix="/api/v1", tags=["behavior-analysis"])


def _services(request: Request) -> Services:
    return get_container(request)


@router.get("/agents/{entity_id}/behavior-profile",
            response_model=BehaviorProfileResponse)
def behavior_profile(
        entity_id: str,
        window: str = Query(default="7d", pattern="^(24h|7d)$"),
        services: Services = Depends(_services)):
    return behavior_analysis_query.behavior_profile(
        services, entity_id, window=window)


@router.get("/agents/{entity_id}/behavior-chains",
            response_model=BehaviorChainListResponse)
def behavior_chains(
        entity_id: str,
        window: str = Query(default="7d", pattern="^(24h|7d)$"),
        mechanism: str | None = None, domain: str | None = None,
        kind: str | None = None,
        limit: int = Query(default=30, ge=1, le=100),
        cursor: str | None = None,
        services: Services = Depends(_services)):
    return behavior_analysis_query.behavior_chains(
        services, entity_id, window=window, mechanism=mechanism,
        domain=domain, kind=kind, limit=limit, cursor=cursor)


@router.get("/behavior-chains/{chain_id}",
            response_model=BehaviorChainDetailResponse)
def behavior_chain_detail(chain_id: str,
                          services: Services = Depends(_services)):
    return behavior_analysis_query.behavior_chain_detail(services, chain_id)


@router.get("/behavior/overview", response_model=BehaviorOverviewResponse)
def behavior_overview(
        window: str = Query(default="7d", pattern="^(24h|7d)$"),
        services: Services = Depends(_services)):
    return behavior_analysis_query.behavior_overview(services, window=window)
