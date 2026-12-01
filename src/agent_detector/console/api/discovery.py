"""Discovery endpoints on the canonical V1.2 read model."""
from __future__ import annotations

from fastapi import APIRouter, Depends

from agent_detector.application.queries import discovery_query
from agent_detector.application.workflows.scan_workflow import run_scan_now
from agent_detector.console.api.deps import Services, get_services
from agent_detector.console.api.schemas import ScanRequest

router = APIRouter(prefix="/api/v1", tags=["discovery"])


def _services() -> Services:
    return get_services()


@router.post("/discovery/scan")
def create_scan(body: ScanRequest, services: Services = Depends(_services)):
    return run_scan_now(services, active=body.active, docker=body.docker)


@router.get("/discovery/scan/status")
def scan_status(services: Services = Depends(_services)):
    return discovery_query.scan_status(services)


@router.get("/discovery/scans")
def list_scans(limit: int = 30, services: Services = Depends(_services)):
    with services.session() as session:
        return discovery_query.list_scans(session, limit=limit)


@router.get("/discovery/assets")
def list_assets(services: Services = Depends(_services)):
    with services.session() as session:
        return discovery_query.list_assets(session)


@router.get("/discovery/applications")
def list_applications(services: Services = Depends(_services)):
    with services.session() as session:
        return discovery_query.list_applications(session)


@router.get("/discovery/summary")
def discovery_summary(services: Services = Depends(_services)):
    with services.session() as session:
        return discovery_query.discovery_summary(session)
