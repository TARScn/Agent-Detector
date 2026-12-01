"""Behavior/telemetry event feed + SSE stream (design sections 7, 8)."""
from __future__ import annotations

import json
import time

from fastapi import APIRouter, Depends, Request, Header, Query
from fastapi.responses import StreamingResponse

from agent_detector.application.queries import event_query
from agent_detector.console.api.deps import (Services, get_container)
from agent_detector.console.api.responses import (EventListResponse, Loose,
                                                  TimeseriesResponse)

router = APIRouter(prefix="/api/v1", tags=["events"])

_STREAM_POLL_SECONDS = 2.0


def _services(request: Request) -> Services:
    return get_container(request)


@router.get("/events", response_model=EventListResponse)
def list_events(limit: int = Query(default=100, ge=1, le=500),
                source: str | None = None, agent_label: str | None = None,
                asset_id: str | None = None, event_type: str | None = None,
                session_id: str | None = None, risk_level: str | None = None,
                decision: str | None = None, execution_status: str | None = None,
                since: str | None = None, until: str | None = None,
                entity_id: str | None = None,
                before_id: int | None = Query(default=None, ge=1),
                after_id: int | None = Query(default=None, ge=1),
                offset: int = Query(default=0, ge=0),
                services: Services = Depends(_services)):
    return event_query.list_events(
        services, limit=limit, source=source, agent_label=agent_label,
        asset_id=asset_id, event_type=event_type, session_id=session_id,
        risk_level=risk_level, decision=decision,
        execution_status=execution_status, since=since, until=until,
        entity_id=entity_id, before_id=before_id, after_id=after_id,
        offset=offset)


@router.get("/events/stats", response_model=Loose)
def event_stats(source: str | None = None, since: str | None = None,
                services: Services = Depends(_services)):
    return event_query.event_stats(services, source=source, since=since)


@router.get("/events/timeseries", response_model=TimeseriesResponse)
def event_timeseries(window: str = Query(default="24h", pattern="^(1h|6h|24h|7d)$"),
                     bucket: str = Query(default="hour", pattern="^(hour|day)$"),
                     source: str | None = None, risk_level: str | None = None,
                     entity_id: str | None = None,
                     since: str | None = None, until: str | None = None,
                     services: Services = Depends(_services)):
    return event_query.event_timeseries(
        services, window=window, bucket=bucket, source=source,
        risk_level=risk_level, entity_id=entity_id, since=since, until=until)


@router.get("/events/stream")
def event_stream(source: str | None = None, initial: int = Query(default=0, ge=0, le=200),
                 max_events: int = Query(default=0, ge=0),
                 timeout: float = Query(default=0, ge=0, le=600),
                 last_event_id: str | None = Header(default=None,
                                                   alias="Last-Event-ID"),
                 services: Services = Depends(_services)):
    """Server-sent events for the live feed."""
    resume_from = _parse_cursor(last_event_id)
    last_id = (resume_from if resume_from is not None
               else event_query.latest_event_id(services, source))
    started = time.monotonic()

    def frames():
        nonlocal last_id
        sent = 0
        idle = 0
        yield "retry: 2000\n\n"
        if resume_from is not None:
            backlog = event_query.count_after(services, last_id, source)
            if backlog > 1000:
                latest = event_query.latest_event_id(services, source)
                payload = json.dumps({"from_id": last_id + 1, "to_id": latest,
                                      "count": backlog}, ensure_ascii=False)
                yield f"event: gap\ndata: {payload}\n\n"
                last_id = latest
        elif initial:
            for item in event_query.initial_events(services, initial, source):
                sent += 1
                yield (f"id: {item['id']}\nevent: event\n"
                       f"data: {json.dumps(item, ensure_ascii=False)}\n\n")
        while True:
            items, last_id = event_query.events_since(services, last_id, source)
            for item in items:
                sent += 1
                yield (f"id: {item['id']}\nevent: event\n"
                       f"data: {json.dumps(item, ensure_ascii=False)}\n\n")
            if not items:
                idle += 1
                yield ": keep-alive\n\n"
            if max_events and sent >= max_events:
                break
            if timeout and time.monotonic() - started >= timeout:
                break
            if idle > 3600:  # ~2h without a single event
                break
            time.sleep(_STREAM_POLL_SECONDS)

    return StreamingResponse(frames(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache",
                                      "X-Accel-Buffering": "no"})


@router.get("/events/{event_id}", response_model=Loose)
def event_detail(event_id: int, services: Services = Depends(_services)):
    return event_query.event_detail(services, event_id)


def _parse_cursor(value: str | None) -> int | None:
    if not value:
        return None
    try:
        return max(0, int(value))
    except ValueError:
        return None
