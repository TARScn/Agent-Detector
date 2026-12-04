"""Telemetry endpoints: channel status and start/stop control (§4.3, §8)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request, HTTPException
from fastapi.responses import JSONResponse

from agent_detector.application.queries.telemetry_query import telemetry_status
from agent_detector.console.api.deps import (Services, get_container)
from agent_detector.console.api.responses import Loose, TelemetryResponse
from agent_detector.console.api.schemas import (BehaviorStartRequest,
                                               MonitorStartRequest)
from agent_detector.application.queries import audit_rules as audit_rules_query
from agent_detector.application.runtime.ingest import BehaviorIngestError
from agent_detector.application.runtime.monitor import MonitorError

router = APIRouter(prefix="/api/v1/telemetry", tags=["telemetry"])


def _services(request: Request) -> Services:
    return get_container(request)


@router.get("/status", response_model=TelemetryResponse)
def status(services: Services = Depends(_services)):
    return telemetry_status(services)


@router.post("/monitor/start")
def monitor_start(body: MonitorStartRequest | None = None,
                  services: Services = Depends(_services)):
    assert services.monitor is not None
    try:
        return services.monitor.start(
            interval=body.interval if body else None,
            suppress_seconds=body.suppress_seconds if body else None)
    except MonitorError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/monitor/stop")
def monitor_stop(services: Services = Depends(_services)):
    assert services.monitor is not None
    return services.monitor.stop()


@router.post("/behavior/start")
def behavior_start(body: BehaviorStartRequest | None = None,
                   services: Services = Depends(_services)):
    assert services.ingest is not None
    try:
        # Returns at once; the channel's readiness surfaces via
        # /telemetry/status (the seed sweep and the child spawn must not
        # hold the request thread — they used to freeze the console).
        return services.start_behavior(mode=body.mode if body else None,
                                       log_path=body.log_path if body else None,
                                       from_start=body.from_start if body else None)
    except BehaviorIngestError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/behavior/stop")
def behavior_stop(services: Services = Depends(_services)):
    return services.stop_behavior()


@router.get("/audit-rules")
def audit_rules(watch_dir: str | None = None, uid_min: int = 1000,
                include_net: bool = True, include_kill: bool = False):
    """auditd 规则与安装命令（只打印，工具本身从不提权）。"""
    try:
        return audit_rules_query.audit_rules(
            watch_dir=watch_dir, uid_min=uid_min,
            include_net=include_net, include_kill=include_kill)
    except ValueError as exc:
        return JSONResponse(status_code=400, content={"detail": str(exc)})
