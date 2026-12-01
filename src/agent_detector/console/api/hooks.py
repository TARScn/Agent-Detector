"""Hook management endpoints: inspect, plan, install, uninstall (§5, §9)."""
from __future__ import annotations

from fastapi import APIRouter, Depends

from agent_detector.application.workflows import hook_admin_workflow
from agent_detector.console.api.deps import Services, get_services
from agent_detector.console.api.schemas import HookInstallRequest

router = APIRouter(prefix="/api/v1/hooks", tags=["hooks"])


def _services() -> Services:
    return get_services()


@router.get("")
def list_hooks(services: Services = Depends(_services)):
    return hook_admin_workflow.list_hooks(services)


@router.post("/{agent_type}/plan")
def hook_plan(agent_type: str, body: HookInstallRequest | None = None,
              services: Services = Depends(_services)):
    request = body or HookInstallRequest()
    return hook_admin_workflow.hook_plan(
        agent_type, timeout=request.timeout, fail_closed=request.fail_closed,
        python=request.python)


@router.post("/{agent_type}/install")
def hook_install(agent_type: str, body: HookInstallRequest | None = None,
                 services: Services = Depends(_services)):
    request = body or HookInstallRequest()
    return hook_admin_workflow.hook_install(
        agent_type, apply=request.apply, timeout=request.timeout,
        fail_closed=request.fail_closed, python=request.python)


@router.post("/{agent_type}/uninstall")
def hook_uninstall(agent_type: str, body: HookInstallRequest | None = None,
                   services: Services = Depends(_services)):
    request = body or HookInstallRequest()
    return hook_admin_workflow.hook_uninstall(agent_type, apply=request.apply)


@router.get("/{agent_type}/snippet")
def hook_snippet(agent_type: str, timeout: float | None = None,
                 fail_closed: bool = True, services: Services = Depends(_services)):
    return hook_admin_workflow.hook_snippet(
        agent_type, timeout=timeout, fail_closed=fail_closed)
