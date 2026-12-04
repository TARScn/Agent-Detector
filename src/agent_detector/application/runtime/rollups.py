"""Hour/day rollups for behavior_events.

Raw events are short-lived; the trend chart must survive their deletion. A
rollup row stores absolute counts for one complete bucket and one dimension
tuple. Recomputing a bucket overwrites it (SQLite UPSERT), which makes the
backfill and the pre-delete correction idempotent: a crash between aggregation
and deletion simply recomputes the same numbers next run.

A watermark in ``app_settings`` records the first bucket that has *not* been
rolled. Readers use rollups for complete buckets below the watermark and raw
rows at/after it, so the console always sees a complete series even while the
daily maintenance is catching up.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import and_, case, func, select
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, aliased

from agent_detector.infra.db.batching import delete_in_batches
from agent_detector.infra.db.tables import (AppSettingRow, BehaviorEventRow,
                                           BehaviorRollupRow, EntityAliasRow,
                                           utc_now_iso)

from agent_detector.contracts.monitoring import (DAY_WATERMARK_KEY,
                                                 HOUR_WATERMARK_KEY)
HOUR_ROLLUP_RETENTION_DAYS = 30
DAY_ROLLUP_RETENTION_DAYS = 730

_UPSERT_BATCH = 500
_DIMENSION_NAMES = ("source", "agent_label", "operation", "event_type",
                    "protocol", "risk_level", "decision", "execution_status",
                    "entity_id")
_UNIQUE_DIMENSIONS = ("bucket_unit", "bucket_start", *_DIMENSION_NAMES)


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="seconds")


def _floor_hour(value: datetime) -> datetime:
    return value.astimezone(timezone.utc).replace(
        minute=0, second=0, microsecond=0)


def _floor_day(value: datetime) -> datetime:
    return _floor_hour(value).replace(hour=0)


def _get_watermark(session: Session, key: str) -> str | None:
    row = session.get(AppSettingRow, key)
    if row is None:
        return None
    return row.value or None


def _set_watermark(session: Session, key: str, value: str) -> None:
    row = session.get(AppSettingRow, key)
    if row is None:
        session.add(AppSettingRow(key=key, value=value))
        return
    row.value = value
    row.updated_at = utc_now_iso()


def _upsert_rows(session: Session, rows: list[dict]) -> int:
    if not rows:
        return 0
    statement = sqlite_insert(BehaviorRollupRow)
    statement = statement.on_conflict_do_update(
        index_elements=list(_UNIQUE_DIMENSIONS),
        set_={
            "event_count": statement.excluded.event_count,
            "blocked_count": statement.excluded.blocked_count,
            "first_seen_at": statement.excluded.first_seen_at,
            "last_seen_at": statement.excluded.last_seen_at,
        })
    for start in range(0, len(rows), _UPSERT_BATCH):
        session.execute(statement, rows[start:start + _UPSERT_BATCH])
    return len(rows)


def _hour_payload(row) -> dict:
    return {
        "bucket_unit": "hour",
        "bucket_start": f"{row.hour_key}:00:00+00:00",
        "source": row.source,
        "agent_label": row.agent_label,
        "operation": row.operation,
        "event_type": row.event_type,
        "protocol": row.protocol,
        "risk_level": row.risk_level,
        "decision": row.decision,
        "execution_status": row.execution_status,
        "entity_id": row.entity_id,
        "event_count": int(row.event_count or 0),
        "blocked_count": int(row.blocked_count or 0),
        "first_seen_at": row.first_seen_at or "",
        "last_seen_at": row.last_seen_at or "",
    }


def rollup_hours_range(session: Session, start: datetime, end: datetime) -> int:
    """Recompute every hour bucket in ``[start, end)`` from raw rows."""
    alias = aliased(EntityAliasRow)
    dimensions = [
        func.coalesce(BehaviorEventRow.source, "").label("source"),
        func.coalesce(BehaviorEventRow.agent_label, "").label("agent_label"),
        func.coalesce(BehaviorEventRow.operation, "").label("operation"),
        func.coalesce(BehaviorEventRow.event_type, "").label("event_type"),
        func.coalesce(BehaviorEventRow.protocol, "").label("protocol"),
        func.coalesce(BehaviorEventRow.risk_level, "").label("risk_level"),
        func.coalesce(BehaviorEventRow.decision, "").label("decision"),
        func.coalesce(BehaviorEventRow.execution_status, "").label(
            "execution_status"),
        func.coalesce(BehaviorEventRow.actor_entity_id, alias.entity_id,
                      "").label("entity_id"),
    ]
    hour_key = func.substr(BehaviorEventRow.observed_at, 1, 13).label(
        "hour_key")
    statement = (
        select(
            hour_key,
            *dimensions,
            func.count().label("event_count"),
            func.sum(case((BehaviorEventRow.decision == "deny", 1),
                          else_=0)).label("blocked_count"),
            func.min(BehaviorEventRow.observed_at).label("first_seen_at"),
            func.max(BehaviorEventRow.observed_at).label("last_seen_at"),
        )
        .select_from(BehaviorEventRow)
        .outerjoin(alias, and_(BehaviorEventRow.asset_id == alias.old_id,
                               alias.status == "OK"))
        .where(BehaviorEventRow.observed_at >= _iso(start),
               BehaviorEventRow.observed_at < _iso(end))
        .group_by(hour_key, *dimensions)
    )
    return _upsert_rows(session, [_hour_payload(row)
                                  for row in session.execute(statement)])


def rollup_day_in_session(session: Session, day_start: datetime, *,
                          require_recent: bool = False) -> int:
    """Recompute one day bucket from the already-rolled hourly buckets.

    ``require_recent`` is set by the purge path: hourly buckets are pruned
    after 30 days while daily buckets live for 730, so a late purge must not
    rewrite an existing daily row from a partially pruned day. The first
    backfill runs before pruning and can safely rebuild any day.
    """
    hour_watermark = _parse_iso(_get_watermark(session, HOUR_WATERMARK_KEY))
    day_end = day_start + timedelta(days=1)
    if hour_watermark is None or hour_watermark < day_end:
        return 0  # the day is not fully rolled yet
    if require_recent:
        cutoff = datetime.now(timezone.utc) - timedelta(
            days=HOUR_ROLLUP_RETENTION_DAYS)
        if day_start < cutoff:
            return 0  # hourly source may already be pruned
    day_key = func.substr(BehaviorRollupRow.bucket_start, 1, 10).label(
        "day_key")
    dimensions = [
        getattr(BehaviorRollupRow, name) for name in _DIMENSION_NAMES]
    statement = (
        select(
            day_key,
            *dimensions,
            func.sum(BehaviorRollupRow.event_count).label("event_count"),
            func.sum(BehaviorRollupRow.blocked_count).label("blocked_count"),
            func.min(BehaviorRollupRow.first_seen_at).label("first_seen_at"),
            func.max(BehaviorRollupRow.last_seen_at).label("last_seen_at"),
        )
        .where(BehaviorRollupRow.bucket_unit == "hour",
               BehaviorRollupRow.bucket_start >= _iso(day_start),
               BehaviorRollupRow.bucket_start < _iso(day_end))
        .group_by(day_key, *dimensions)
    )
    payload = []
    for row in session.execute(statement):
        item = {
            "bucket_unit": "day",
            "bucket_start": f"{row.day_key}T00:00:00+00:00",
            "event_count": int(row.event_count or 0),
            "blocked_count": int(row.blocked_count or 0),
            "first_seen_at": row.first_seen_at or "",
            "last_seen_at": row.last_seen_at or "",
        }
        for name in _DIMENSION_NAMES:
            item[name] = getattr(row, name)
        payload.append(item)
    return _upsert_rows(session, payload)


def rollup_hour(engine: Engine, hour_start: datetime) -> int:
    """Public single-hour wrapper (used by tests and one-off repair)."""
    start = _floor_hour(hour_start)
    with Session(engine) as session:
        rolled = rollup_hours_range(session, start, start + timedelta(hours=1))
        session.commit()
    return rolled


def rollup_day(engine: Engine, day_start: datetime) -> int:
    """Public single-day wrapper; no-op until the hourly buckets are complete."""
    start = _floor_day(day_start)
    with Session(engine) as session:
        rolled = rollup_day_in_session(session, start)
        session.commit()
    return rolled


def backfill_rollups(engine: Engine, *, chunk_hours: int = 24,
                     max_chunks: int = 48) -> dict:
    """Advance the hour/day watermarks; returns whether the catch-up finished.

    The first run starts at the oldest raw event. Work is chunked so a large
    first backfill never holds one transaction for the whole history. Daily
    buckets are derived from hourly buckets, never from raw rows, so they
    remain buildable after raw retention deletes the source rows.
    """
    now_hour = _floor_hour(datetime.now(timezone.utc))
    with Session(engine) as session:
        watermark_raw = _get_watermark(session, HOUR_WATERMARK_KEY)
        watermark = _parse_iso(watermark_raw)
        earliest_raw = session.scalar(
            select(func.min(BehaviorEventRow.observed_at)))
        earliest = _parse_iso(earliest_raw) if earliest_raw else None
        if watermark is not None:
            cursor = min(_floor_hour(watermark), now_hour)
            # No raw rows before the watermark means the old range is already
            # rolled or was intentionally discarded; don't scan empty history.
            if earliest is not None and cursor < _floor_hour(earliest):
                cursor = _floor_hour(earliest)
            if watermark_raw != _iso(cursor):
                _set_watermark(session, HOUR_WATERMARK_KEY, _iso(cursor))
                session.commit()
        else:
            cursor = _floor_hour(earliest) if earliest else now_hour
            cursor = min(cursor, now_hour)
            _set_watermark(session, HOUR_WATERMARK_KEY, _iso(cursor))
            session.commit()

    hours = 0
    chunks = 0
    while cursor < now_hour and chunks < max_chunks:
        end = min(cursor + timedelta(hours=chunk_hours), now_hour)
        with Session(engine) as session:
            hours += rollup_hours_range(session, cursor, end)
            _set_watermark(session, HOUR_WATERMARK_KEY, _iso(end))
            session.commit()
        cursor = end
        chunks += 1
    complete = cursor >= now_hour

    days = 0
    with Session(engine) as session:
        hour_watermark = _parse_iso(
            _get_watermark(session, HOUR_WATERMARK_KEY)) or now_hour
        day_limit = _floor_day(hour_watermark)
        day_watermark = _parse_iso(_get_watermark(session, DAY_WATERMARK_KEY))
        if day_watermark is not None:
            day_cursor = _floor_day(day_watermark)
        else:
            earliest = session.scalar(
                select(func.min(BehaviorRollupRow.bucket_start)).where(
                    BehaviorRollupRow.bucket_unit == "hour"))
            day_cursor = _floor_day(_parse_iso(earliest)) if earliest else day_limit
        while day_cursor < day_limit:
            days += rollup_day_in_session(session, day_cursor)
            day_cursor += timedelta(days=1)
            if days % 7 == 0:
                session.commit()
        # A clock skew can move day_limit behind the stored watermark; never
        # walk it backwards, or the next run would redo finished days.
        final_day = max(day_cursor, day_limit)
        _set_watermark(session, DAY_WATERMARK_KEY, _iso(final_day))
        session.commit()

    return {"complete": complete, "hours": hours, "days": days,
            "watermark": _iso(cursor), "day_watermark": _iso(final_day)}


def get_watermarks(engine: Engine) -> dict[str, str | None]:
    """Current reader split points (ISO bucket starts), ``None`` before the
    first rollup run."""
    with Session(engine) as session:
        return {"hour": _get_watermark(session, HOUR_WATERMARK_KEY),
                "day": _get_watermark(session, DAY_WATERMARK_KEY)}


def prune_rollups(engine: Engine, *, max_rows: int = 200_000,
                  now: datetime | None = None) -> dict:
    """Drop hourly buckets after 30 days and daily buckets after 730 days.

    Hourly rows are never removed before the day bucket that contains them has
    been generated (the daily watermark guards that ordering).
    """
    now = now or datetime.now(timezone.utc)
    hour_cutoff = _iso(now - timedelta(days=HOUR_ROLLUP_RETENTION_DAYS))
    day_cutoff = _iso(now - timedelta(days=DAY_ROLLUP_RETENTION_DAYS))
    removed_hourly = 0
    removed_daily = 0
    with Session(engine) as session:
        day_watermark = _get_watermark(session, DAY_WATERMARK_KEY)
        if day_watermark is None:
            removed_hourly = 0  # daily buckets not built yet: keep the source
        else:
            effect_cutoff = min(hour_cutoff, day_watermark)
            removed_hourly = delete_in_batches(
                session, BehaviorRollupRow, BehaviorRollupRow.id,
                select(BehaviorRollupRow.id).where(
                    BehaviorRollupRow.bucket_unit == "hour",
                    BehaviorRollupRow.bucket_start < effect_cutoff),
                max_rows=max_rows)
        removed_daily = delete_in_batches(
            session, BehaviorRollupRow, BehaviorRollupRow.id,
            select(BehaviorRollupRow.id).where(
                BehaviorRollupRow.bucket_unit == "day",
                BehaviorRollupRow.bucket_start < day_cutoff),
            max_rows=max_rows)
    return {"hourly": removed_hourly, "daily": removed_daily}