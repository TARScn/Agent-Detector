"""AI-BOM console endpoints.

Thin HTTP adapter over the isolated ``agent_detector.aibom`` module. File
browsing, scans, setup and settings writes are restricted to loopback clients,
matching the console's local-only trust model.
"""
from __future__ import annotations

import ipaddress
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from agent_detector.aibom.errors import AibomBusyError, AibomError, AibomInputError
from agent_detector.console.api.deps import Services, get_container

router = APIRouter(prefix="/api/v1/aibom", tags=["aibom"])


class AibomToolchainComponent(BaseModel):
    key: str
    label: str
    ready: bool
    detail: str | None = None


class AibomToolchainView(BaseModel):
    ready: bool
    components: list[AibomToolchainComponent] = Field(default_factory=list)
    missing: list[str] = Field(default_factory=list)


class AibomOfflineDbView(BaseModel):
    ready: bool
    synced_at: str | None = None
    ecosystems: list[str] = Field(default_factory=list)
    kev_count: int = 0
    running: bool = False
    error: str | None = None
    retry_after: str | None = None


class AibomOperationView(BaseModel):
    kind: str | None = None
    running: bool = False
    step: str = ""
    error: str | None = None
    started_at: str | None = None
    finished_at: str | None = None
    target_dir: str | None = None
    summary: dict[str, Any] = Field(default_factory=dict)
    logs: list[str] = Field(default_factory=list)
    reason: str | None = None


class AibomLatestView(BaseModel):
    run_id: str | None = None
    target_dir: str | None = None
    finished_at: str | None = None
    summary: dict[str, Any] = Field(default_factory=dict)


class AibomSettingsView(BaseModel):
    auto_update_offline_db: bool = False


class AibomStateView(BaseModel):
    toolchain: AibomToolchainView
    offline_db: AibomOfflineDbView
    operation: AibomOperationView
    latest: AibomLatestView | None = None
    settings: AibomSettingsView
    default_dir: str


class AibomDirectoryItem(BaseModel):
    name: str
    path: str


class AibomFsListing(BaseModel):
    path: str
    parent: str | None = None
    directories: list[AibomDirectoryItem] = Field(default_factory=list)
    roots: list[str] = Field(default_factory=list)


class AibomScanRequest(BaseModel):
    directory: str


class AibomSettingsUpdate(BaseModel):
    auto_update_offline_db: bool


def _services(request: Request) -> Services:
    return get_container(request)


def _aibom(services: Services = Depends(_services)) -> Any:
    service = getattr(services, "aibom", None)
    if service is None:
        raise HTTPException(status_code=503, detail="AI-BOM 模块未启用")
    return service


def require_local(request: Request) -> None:
    host = request.client.host if request.client else ""
    allowed = host == "localhost"
    if not allowed:
        try:
            allowed = ipaddress.ip_address(host).is_loopback
        except ValueError:
            allowed = False
    if not allowed:
        raise HTTPException(status_code=403, detail="仅支持本机访问")


@router.get("/state", response_model=AibomStateView)
def aibom_state(service: Any = Depends(_aibom)):
    return service.state()


@router.get("/topology", response_model=dict[str, Any])
def aibom_topology(service: Any = Depends(_aibom)):
    try:
        topology = service.get_topology()
    except AibomError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    if topology is None:
        raise HTTPException(status_code=404, detail="尚未生成风险拓扑，请先执行一次扫描")
    return topology


@router.get("/dossier", response_model=dict[str, Any])
def aibom_dossier(service: Any = Depends(_aibom)):
    try:
        dossier = service.get_dossier()
    except AibomError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    if dossier is None:
        raise HTTPException(status_code=404, detail="尚未生成评估报告，请重新执行一次扫描")
    return dossier


@router.get("/fs", response_model=AibomFsListing,
            dependencies=[Depends(require_local)])
def aibom_fs(path: str = "", service: Any = Depends(_aibom)):
    try:
        return service.list_directory(path)
    except AibomInputError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/setup", response_model=AibomStateView, status_code=202,
             dependencies=[Depends(require_local)])
def aibom_setup(service: Any = Depends(_aibom)):
    try:
        return service.start_setup()
    except AibomBusyError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/scans", response_model=AibomStateView, status_code=202,
             dependencies=[Depends(require_local)])
def aibom_start_scan(body: AibomScanRequest, service: Any = Depends(_aibom)):
    try:
        return service.start_scan(body.directory)
    except AibomInputError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except AibomBusyError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.get("/settings", response_model=AibomSettingsView)
def aibom_get_settings(service: Any = Depends(_aibom)):
    return service.get_settings()


@router.put("/settings", response_model=AibomSettingsView,
            dependencies=[Depends(require_local)])
def aibom_put_settings(update: AibomSettingsUpdate, service: Any = Depends(_aibom)):
    try:
        return service.set_auto_update(update.auto_update_offline_db)
    except AibomInputError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
