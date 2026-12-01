"""Dashboard + system endpoints (design sections 1.3, 8)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from agent_detector.application.queries.overview_query import overview as overview_query
from agent_detector.application.queries.system_query import system_info as system_info_query
from agent_detector.application.workflows import settings_workflow
from agent_detector.console.api.deps import Services, get_services

router = APIRouter(prefix="/api/v1", tags=["system"])


def _services() -> Services:
    return get_services()


@router.get("/overview")
def overview(services: Services = Depends(_services)):
    return overview_query(services)


@router.get("/system")
def system_info(services: Services = Depends(_services)):
    return system_info_query(services)


class RetentionUpdate(BaseModel):
    retention_days: int | None = Field(default=None, ge=0, le=3650)
    sources: dict[str, int] | None = None


@router.get("/settings/retention")
def get_retention(services: Services = Depends(_services)):
    return settings_workflow.get_retention(services)


@router.put("/settings/retention")
def put_retention(update: RetentionUpdate, services: Services = Depends(_services)):
    return settings_workflow.save_retention(
        services, retention_days=update.retention_days, sources=update.sources)


@router.post("/settings/maintenance")
def run_maintenance_now(services: Services = Depends(_services)):
    return settings_workflow.run_maintenance_now(services)


@router.get("/settings")
def list_settings(services: Services = Depends(_services)):
    return settings_workflow.list_settings(services)


class SettingsUpdate(BaseModel):
    values: dict[str, Any] = Field(min_length=1)


@router.put("/settings")
def put_settings(update: SettingsUpdate, services: Services = Depends(_services)):
    return settings_workflow.save_runtime_settings(services, update.values)
