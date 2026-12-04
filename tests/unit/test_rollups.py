from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from agent_detector.application.runtime.rollups import (backfill_rollups,
                                                        get_watermarks,
                                                        rollup_day_in_session,
                                                        rollup_hour)
from agent_detector.infra.db.engine import make_engine
from agent_detector.infra.db.tables import BehaviorEventRow, BehaviorRollupRow
from agent_detector.infra.db.repositories.behavior_event_repository import (
    BehaviorEventRepository)


def _floor_hour(value: datetime) -> datetime:
    return value.astimezone(timezone.utc).replace(
        minute=0, second=0, microsecond=0)


def _event(observed_at: datetime, *, source="sysmon", decision="audit",
           entity_id="ent-1", agent="claude", operation="file.read") -> BehaviorEventRow:
    return BehaviorEventRow(
        observed_at=observed_at.astimezone(timezone.utc).isoformat(
            timespec="seconds"),
        source=source, agent_label=agent, flow_id=f"{source}-{observed_at}",
        upstream_host="", protocol="SYS", event_type="file",
        operation=operation, confidence="high", endpoint="",
        risk_level="low", decision=decision, execution_status="observed",
        actor_entity_id=entity_id, evidence_json="[]")


def _rollup_sum(engine, unit="hour") -> tuple[int, int]:
    with Session(engine) as session:
        return (
            int(session.scalar(select(func.sum(BehaviorRollupRow.event_count))
                               .where(BehaviorRollupRow.bucket_unit == unit)) or 0),
            int(session.scalar(select(func.sum(BehaviorRollupRow.blocked_count))
                               .where(BehaviorRollupRow.bucket_unit == unit)) or 0),
        )


def test_backfill_matches_raw_and_merges_with_unrolled_bucket(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    now = datetime.now(timezone.utc)
    older = _floor_hour(now - timedelta(hours=3))
    current = _floor_hour(now)
    with Session(engine) as session:
        session.add_all([
            _event(older + timedelta(minutes=5), decision="deny"),
            _event(older + timedelta(minutes=10)),
            _event(current + timedelta(minutes=1)),
        ])
        session.commit()

    result = backfill_rollups(engine)
    assert result["complete"] is True
    # The two older events are rolled; the current hour is still raw.
    assert _rollup_sum(engine, "hour") == (2, 1)
    watermarks = get_watermarks(engine)
    assert watermarks["hour"] is not None

    since = older.isoformat(timespec="seconds")
    until = (current + timedelta(hours=1)).isoformat(timespec="seconds")
    with Session(engine) as session:
        counts = BehaviorEventRepository(session).timeseries_counts(
            since=since, until=until, bucket="hour")
    older_key = older.strftime("%Y-%m-%dT%H")
    current_key = current.strftime("%Y-%m-%dT%H")
    assert counts[older_key] == {"events": 2, "blocked": 1}
    assert counts[current_key] == {"events": 1, "blocked": 0}

    # Removing the rolled raw rows must not change the older bucket.
    with Session(engine) as session:
        session.query(BehaviorEventRow).filter(
            BehaviorEventRow.observed_at < watermarks["hour"]).delete()
        session.commit()
    with Session(engine) as session:
        counts = BehaviorEventRepository(session).timeseries_counts(
            since=since, until=until, bucket="hour")
    assert counts[older_key] == {"events": 2, "blocked": 1}


def test_rollup_hour_is_idempotent_and_corrects_late_events(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    hour = _floor_hour(datetime.now(timezone.utc) - timedelta(hours=2))
    with Session(engine) as session:
        session.add(_event(hour + timedelta(minutes=1)))
        session.commit()

    rollup_hour(engine, hour)
    assert _rollup_sum(engine) == (1, 0)
    # A late row arrives in an already-rolled hour; the next recompute must
    # replace the bucket, not append to it.
    with Session(engine) as session:
        session.add(_event(hour + timedelta(minutes=30), decision="deny"))
        session.commit()
    rollup_hour(engine, hour)
    assert _rollup_sum(engine) == (2, 1)
    rollup_hour(engine, hour)
    assert _rollup_sum(engine) == (2, 1)


def test_late_purge_keeps_daily_when_hourly_partially_pruned(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    day = _floor_hour(datetime.now(timezone.utc) - timedelta(days=40))
    with Session(engine) as session:
        session.add_all([
            _event(day + timedelta(hours=1)),
            _event(day + timedelta(hours=5)),
        ])
        session.commit()

    backfill_rollups(engine)
    daily_before, _ = _rollup_sum(engine, "day")
    assert daily_before == 2

    first_hour = (day + timedelta(hours=1)).isoformat(timespec="seconds")
    with Session(engine) as session:
        session.execute(delete(BehaviorRollupRow).where(
            BehaviorRollupRow.bucket_unit == "hour",
            BehaviorRollupRow.bucket_start == first_hour))
        session.commit()

    with Session(engine) as session:
        # A purge of this day must not rebuild the daily bucket from the
        # remaining half of the hourly rows.
        assert rollup_day_in_session(session, day, require_recent=True) == 0
        session.commit()
    assert _rollup_sum(engine, "day") == (2, 0)


def test_daily_bucket_only_appears_for_complete_days(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    now = datetime.now(timezone.utc)
    yesterday = _floor_hour(now - timedelta(hours=26))
    with Session(engine) as session:
        session.add(_event(yesterday))
        session.commit()

    backfill_rollups(engine)
    hourly, _ = _rollup_sum(engine, "hour")
    daily, _ = _rollup_sum(engine, "day")
    assert hourly == 1
    # The day containing the 26h-old event is complete (day bucket exists);
    # today is not.
    assert daily == 1
    with Session(engine) as session:
        today_rows = session.scalar(
            select(func.count()).select_from(BehaviorRollupRow).where(
                BehaviorRollupRow.bucket_unit == "day",
                BehaviorRollupRow.bucket_start
                >= _floor_hour(now).replace(hour=0).isoformat(timespec="seconds")))
    assert today_rows == 0