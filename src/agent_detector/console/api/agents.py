"""Agent inventory endpoints, canonical entity_id cutover."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Query

from agent_detector.application.queries import agent_query
from agent_detector.console.api.deps import (Services, get_container)
from agent_detector.console.api.responses import (AgentDetailResponse,
                                                  AgentListResponse,
                                                  AgentMutationResponse,
                                                  ItemsResponse, McpResponse)

router = APIRouter(prefix="/api/v1", tags=["agents"])


def _services(request: Request) -> Services:
    return get_container(request)


@router.get("/agents", response_model=AgentListResponse)
def list_agents(
        q: str | None = None, agent_type: str | None = None,
        agent_status: str | None = Query(default=None, pattern="^(RUNNING|CONFIGURED|INSTALLED|UNKNOWN)$"),
        protection: str | None = Query(default=None, pattern="^(PROTECTED|MONITOR_ONLY|UNPROTECTED|UNKNOWN)$"),
        alias_status: str | None = Query(default=None, pattern="^(OK|AMBIGUOUS|CONFLICT|MISSING)$"),
        origin: str | None = Query(default=None, pattern="^(host|docker)$"),
        lifecycle: str | None = Query(default=None, pattern="^(ACTIVE|WATCH|ARCHIVED)$"),
        verification: str | None = Query(default=None, pattern="^(VERIFIED|PARTIAL|FAILED|NOT_CHECKED|STALE)$"),
        needs_verification: bool = False,
        bucket: str | None = Query(default=None, pattern="^(current|attention|archived)$"),
        run_state: str | None = Query(default=None, pattern="^(RUNNING|READY|INSTALLED_ONLY|GONE|UNIDENTIFIED|NOT_PROJECTED)$"),
        protection_display: str | None = Query(default=None, pattern="^(ENFORCED|ATTACHED|ATTACHED_OBSERVED|ATTACHED_UNTRIGGERED|ATTACH_FAULT|MONITOR_ONLY|UNPROTECTED|UNKNOWN)$"),
        freshness_not_verified: bool = False,
        include_stopped: bool = False, include_removed: bool = False,
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        services: Services = Depends(_services)):
    """Canonical Agent entity list, one row per entity_id."""
    with services.session() as session:
        return agent_query.list_agents(
            session, services, q=q, agent_type=agent_type,
            agent_status=agent_status, protection=protection,
            alias_status=alias_status, origin=origin, lifecycle=lifecycle,
            verification=verification, needs_verification=needs_verification,
            bucket=bucket, run_state=run_state,
            protection_display=protection_display,
            freshness_not_verified=freshness_not_verified,
            include_stopped=include_stopped, include_removed=include_removed,
            limit=limit, offset=offset)


@router.get("/agents/{entity_id}", response_model=AgentDetailResponse)
def agent_detail(entity_id: str, services: Services = Depends(_services)):
    with services.session() as session:
        return agent_query.agent_detail(session, services, entity_id)


@router.post("/agents/{entity_id}/archive",
             response_model=AgentMutationResponse)
def archive_agent(entity_id: str, services: Services = Depends(_services)):
    with services.session() as session:
        result = agent_query.archive_agent(session, entity_id)
        session.commit()
    return result


@router.delete("/agents/{entity_id}",
               response_model=AgentMutationResponse)
def delete_agent(entity_id: str, services: Services = Depends(_services)):
    with services.session() as session:
        result = agent_query.delete_agent(session, services, entity_id)
        session.commit()
    return result


@router.get("/agents/{entity_id}/instances", response_model=ItemsResponse)
def agent_instances(entity_id: str, include_stopped: bool = True,
                    services: Services = Depends(_services)):
    with services.session() as session:
        return agent_query.instances_for_entity(
            session, entity_id, include_stopped=include_stopped)


@router.get("/agents/{entity_id}/sessions", response_model=ItemsResponse)
def agent_sessions(entity_id: str, limit: int = Query(default=100, ge=1, le=500),
                   services: Services = Depends(_services)):
    with services.session() as session:
        return agent_query.sessions_for_entity(session, entity_id, limit=limit)


@router.get("/agents/{entity_id}/events", response_model=ItemsResponse)
def agent_events(entity_id: str,
                 limit: int = Query(default=100, ge=1, le=500),
                 services: Services = Depends(_services)):
    with services.session() as session:
        return agent_query.events_for_entity(session, entity_id, limit=limit)


@router.get("/agents/{entity_id}/evidence", response_model=ItemsResponse)
def agent_evidence(entity_id: str, services: Services = Depends(_services)):
    with services.session() as session:
        return agent_query.evidence_for_entity(session, entity_id)


@router.get("/agents/{entity_id}/mcp", response_model=McpResponse)
def agent_mcp(entity_id: str, services: Services = Depends(_services)):
    with services.session() as session:
        return agent_query.mcp_for_entity(session, entity_id)
