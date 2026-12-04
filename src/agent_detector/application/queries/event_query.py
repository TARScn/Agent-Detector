"""Behavior event feed, statistics and SSE helpers (no FastAPI imports)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from agent_detector.application.queries.errors import (InvalidQueryError,
                                                       NotFoundError)
from agent_detector.infra.db.repositories.behavior_event_repository import (
    BehaviorEventRepository)


def list_events(services, *, limit: int = 100, source: str | None = None,
                agent_label: str | None = None, asset_id: str | None = None,
                event_type: str | None = None, session_id: str | None = None,
                risk_level: str | None = None, decision: str | None = None,
                execution_status: str | None = None, since: str | None = None,
                until: str | None = None, entity_id: str | None = None,
                before_id: int | None = None, after_id: int | None = None,
                offset: int = 0) -> dict:
    if offset and (before_id is not None or after_id is not None):
        raise InvalidQueryError("offset 不能与 before_id/after_id 同时使用")
    if before_id is not None and after_id is not None:
        raise InvalidQueryError("before_id 与 after_id 不能同时使用")
    with services.session() as context:
        repo = BehaviorEventRepository(context)
        # One extra row is enough to know whether another page exists; the
        # public limit stays a page size, not a probe budget.
        probe_limit = min(int(limit) + 1, 500)
        items = repo.list_events(
            limit=probe_limit, source=source, agent_label=agent_label,
            asset_id=asset_id, event_type=event_type, session_id=session_id,
            risk_level=risk_level, decision=decision,
            execution_status=execution_status, since=since, until=until,
            before_id=before_id, after_id=after_id, entity_id=entity_id,
            offset=offset)
        has_more = len(items) > limit
        items = items[:limit]
        total_matches = (repo.count_events(
            source=source, agent_label=agent_label, asset_id=asset_id,
            event_type=event_type, session_id=session_id,
            risk_level=risk_level, decision=decision,
            execution_status=execution_status, since=since, until=until,
            entity_id=entity_id)
            if not (before_id or after_id) else None)
    next_before = (items[-1]["id"]
                   if (after_id is None and has_more and items) else None)
    next_after = (items[-1]["id"]
                  if (after_id is not None and has_more and items) else None)
    return {"items": items, "total": len(items),
            "total_matches": total_matches, "offset": offset,
            "next_before_id": next_before, "next_after_id": next_after}


def event_stats(services, *, source: str | None = None,
                since: str | None = None) -> dict:
    with services.session() as session:
        return BehaviorEventRepository(session).stats(source=source, since=since)


def event_timeseries(services, *, window: str = "24h", bucket: str = "hour",
                     source: str | None = None,
                     risk_level: str | None = None,
                     entity_id: str | None = None,
                     since: str | None = None,
                     until: str | None = None) -> dict:
    delta = {"1h": timedelta(hours=1), "6h": timedelta(hours=6),
             "24h": timedelta(hours=24), "7d": timedelta(days=7)}[window]
    end = _parse_iso(until) if until else datetime.now(timezone.utc)
    step = timedelta(hours=1) if bucket == "hour" else timedelta(days=1)
    end_bucket = _floor(end, bucket) + step
    start = (_floor(_parse_iso(since), bucket) if since else end_bucket - delta)
    if start >= end_bucket:
        raise InvalidQueryError("since 必须早于 until")
    with services.session() as session:
        counts = BehaviorEventRepository(session).timeseries_counts(
            since=start.isoformat(timespec="seconds"),
            until=end_bucket.isoformat(timespec="seconds"), bucket=bucket,
            source=source, risk_level=risk_level, entity_id=entity_id)
    points = []
    cursor = start
    while cursor < end_bucket:
        nxt = cursor + step
        key = (cursor.strftime("%Y-%m-%dT%H")
               if bucket == "hour" else cursor.strftime("%Y-%m-%d"))
        item = counts.get(key, {"events": 0, "blocked": 0})
        points.append({"start": cursor.isoformat(timespec="seconds"),
                       "end": nxt.isoformat(timespec="seconds"),
                       "events": item["events"], "blocked": item["blocked"]})
        cursor = nxt
        if len(points) > 168:
            raise InvalidQueryError("时间范围超过 168 个桶")
    return {"bucket": bucket, "timezone": "UTC", "points": points}


def event_detail(services, event_id: int) -> dict:
    with services.session() as session:
        item = BehaviorEventRepository(session).get_event(event_id)
    if item is None:
        raise NotFoundError("未找到该事件")
    return item


def initial_events(services, count: int, source: str | None) -> list[dict]:
    with services.session() as session:
        newest = BehaviorEventRepository(session).list_events(
            limit=count, source=source)
    return sorted(newest, key=lambda item: item["id"])


def latest_event_id(services, source: str | None = None) -> int:
    with services.session() as session:
        events = BehaviorEventRepository(session).list_events(
            limit=1, source=source)
    return events[0]["id"] if events else 0


def count_after(services, last_id: int, source: str | None) -> int:
    with services.session() as session:
        return BehaviorEventRepository(session).count_after(
            last_id, source=source)


def events_since(services, last_id: int,
                 source: str | None) -> tuple[list[dict], int]:
    with services.session() as session:
        events = BehaviorEventRepository(session).list_events(
            limit=500, source=source, after_id=last_id)
    if not events:
        return [], last_id
    return events, max(item["id"] for item in events)


def _parse_iso(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise InvalidQueryError(f"时间格式无效：{value}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _floor(value: datetime, bucket: str) -> datetime:
    if bucket == "hour":
        return value.replace(minute=0, second=0, microsecond=0)
    return value.replace(hour=0, minute=0, second=0, microsecond=0)


__all__ = ["list_events", "event_stats", "event_timeseries", "event_detail",
           "initial_events", "latest_event_id", "count_after", "events_since"]
