"""Hook management endpoints: inspect, plan, install, uninstall (§5, §9)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from agent_detector.application.workflows import hook_admin_workflow
from agent_detector.console.api.deps import (Services, get_container)
from agent_detector.console.api.responses import HookListResponse, Loose
from agent_detector.console.api.schemas import HookInstallRequest

router = APIRouter(prefix="/api/v1/hooks", tags=["hooks"])


def _services(request: Request) -> Services:
    return get_container(request)


@router.get("", response_model=HookListResponse)
def list_hooks(services: Services = Depends(_services)):
    return hook_admin_workflow.list_hooks(services)


@router.post("/{agent_type}/plan", response_model=Loose)
def hook_plan(agent_type: str, body: HookInstallRequest | None = None,
              services: Services = Depends(_services)):
    request = body or HookInstallRequest()
    return hook_admin_workflow.hook_plan(
        agent_type, timeout=request.timeout, fail_closed=request.fail_closed,
        python=request.python)


@router.post("/{agent_type}/install", response_model=Loose)
def hook_install(agent_type: str, body: HookInstallRequest | None = None,
                 services: Services = Depends(_services)):
    request = body or HookInstallRequest()
    return hook_admin_workflow.hook_install(
        agent_type, apply=request.apply, timeout=request.timeout,
        fail_closed=request.fail_closed, python=request.python)


@router.post("/{agent_type}/uninstall", response_model=Loose)
def hook_uninstall(agent_type: str, body: HookInstallRequest | None = None,
                   services: Services = Depends(_services)):
    request = body or HookInstallRequest()
    return hook_admin_workflow.hook_uninstall(agent_type, apply=request.apply)


@router.get("/{agent_type}/snippet", response_model=Loose)
def hook_snippet(agent_type: str, timeout: float | None = None,
                 fail_closed: bool = True, services: Services = Depends(_services)):
    return hook_admin_workflow.hook_snippet(
        agent_type, timeout=timeout, fail_closed=fail_closed)


@router.post("/{agent_type}/doctor", response_model=Loose)
def hook_doctor(agent_type: str, services: Services = Depends(_services)):
    return hook_admin_workflow.hook_doctor(agent_type)
