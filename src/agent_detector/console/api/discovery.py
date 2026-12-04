"""Discovery endpoints on the canonical V1.2 read model."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from agent_detector.application.queries import discovery_query
from agent_detector.application.workflows.scan_workflow import run_scan_now
from agent_detector.console.api.deps import (Services, get_container)
from agent_detector.console.api.responses import (DiscoverySummaryResponse,
                                                  ItemsResponse,
                                                  ScanResultResponse,
                                                  ScanStatusResponse)
from agent_detector.console.api.schemas import ScanRequest

router = APIRouter(prefix="/api/v1", tags=["discovery"])


def _services(request: Request) -> Services:
    return get_container(request)


@router.post("/discovery/scan", response_model=ScanResultResponse)
def create_scan(body: ScanRequest, services: Services = Depends(_services)):
    return run_scan_now(services, active=body.active, docker=body.docker)


@router.get("/discovery/scan/status", response_model=ScanStatusResponse)
def scan_status(services: Services = Depends(_services)):
    return discovery_query.scan_status(services)


@router.get("/discovery/scans", response_model=ItemsResponse)
def list_scans(limit: int = 30, services: Services = Depends(_services)):
    with services.session() as session:
        return discovery_query.list_scans(session, limit=limit)


@router.get("/discovery/assets", response_model=ItemsResponse)
def list_assets(services: Services = Depends(_services)):
    with services.session() as session:
        return discovery_query.list_assets(session)


@router.get("/discovery/applications", response_model=ItemsResponse)
def list_applications(services: Services = Depends(_services)):
    with services.session() as session:
        return discovery_query.list_applications(session)


@router.get("/discovery/summary", response_model=DiscoverySummaryResponse)
def discovery_summary(services: Services = Depends(_services)):
    with services.session() as session:
        return discovery_query.discovery_summary(session)
