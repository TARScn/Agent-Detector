"""Policy endpoints: list, override, reload (design sections 6, 8)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from agent_detector.application.queries import policy_query
from agent_detector.console.api.deps import (Services, get_container)
from agent_detector.console.api.responses import Loose, PolicyListResponse
from agent_detector.console.api.schemas import PolicyUpdateRequest

router = APIRouter(prefix="/api/v1", tags=["policies"])


def _services(request: Request) -> Services:
    return get_container(request)


@router.get("/policies", response_model=PolicyListResponse)
def list_policies(services: Services = Depends(_services)):
    return policy_query.list_policies(services)


@router.put("/policies/{policy_id}", response_model=Loose)
def update_policy(policy_id: str, body: PolicyUpdateRequest,
                  services: Services = Depends(_services)):
    return policy_query.update_policy(
        services, policy_id, enabled=body.enabled, decision=body.decision,
        conditions=body.conditions)


@router.post("/policies/reload", response_model=Loose)
def reload_policies(services: Services = Depends(_services)):
    return policy_query.reload_policies(services)


@router.post("/policies/{policy_id}/reset", response_model=Loose)
def reset_policy(policy_id: str, services: Services = Depends(_services)):
    return policy_query.reset_policy(services, policy_id)
