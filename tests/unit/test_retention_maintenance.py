import sqlite3
from pathlib import Path

from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from agent_detector.monitoring.services.retention import (
    get_retention_policy, purge_behavior_events,
    purge_behavior_events_by_policy, purge_ledger, prune_snapshots,
    run_maintenance, set_retention_days, set_retention_sources)
from agent_detector.storage.database import make_engine
from agent_detector.storage.models import (AppSettingRow, BehaviorEventRow,
                                           BehaviorRollupRow, ClaimEvidenceRow,
                                           ClaimRow, ComponentRelationRow,
                                           EntitySnapshotRow, ObservationRow,
                                           utc_now_iso)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="seconds")


def _event(observed_at: datetime, *, source="sysmon") -> BehaviorEventRow:
    return BehaviorEventRow(
        observed_at=_iso(observed_at), source=source, agent_label="claude",
        flow_id=f"{source}-{observed_at}", upstream_host="", protocol="SYS",
        event_type="file", operation="file.read", confidence="high",
        endpoint="", risk_level="low", decision="audit",
        execution_status="observed", actor_entity_id="ent-1",
        evidence_json="[]")


def test_per_source_policy_defaults_and_overrides(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    policy = get_retention_policy(engine)
    assert policy.effective("sysmon") == 7
    assert policy.effective("auditd") == 7
    assert policy.effective("native_hook") == 90
    assert policy.effective("mystery") == 30

    assert set_retention_sources(
        engine, {"sysmon": 3, "netmon": 99_999, "": 4}) == {
            "sysmon": 3, "netmon": 3650}
    policy = get_retention_policy(engine)
    assert policy.effective("sysmon") == 3
    assert policy.effective("auditd") == 7  # factory default still applies

    set_retention_days(engine, 0)
    assert get_retention_policy(engine).effective("sysmon") == 0


def test_purge_by_policy_rolls_up_before_delete(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    now = datetime.now(timezone.utc)
    old = now - timedelta(days=10)
    recent = now - timedelta(days=2)
    with Session(engine) as session:
        session.add_all([
            _event(old),
            _event(old + timedelta(minutes=5)),
            _event(recent),
            _event(old, source="native_hook"),
        ])
        session.commit()

    result = purge_behavior_events_by_policy(engine, get_retention_policy(engine))
    assert result["removed"] == 2
    with Session(engine) as session:
        remaining = dict(session.execute(
            select(BehaviorEventRow.source, func.count())
            .group_by(BehaviorEventRow.source)).all())
    assert remaining == {"sysmon": 1, "native_hook": 1}
    with Session(engine) as session:
        rolled = session.scalar(
            select(func.sum(BehaviorRollupRow.event_count)).where(
                BehaviorRollupRow.bucket_unit == "hour",
                BehaviorRollupRow.source == "sysmon"))
    assert rolled == 2


def test_purge_finishes_the_hour_before_hitting_the_cap(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    hour = (datetime.now(timezone.utc) - timedelta(days=10)).replace(
        minute=0, second=0, microsecond=0)
    with Session(engine) as session:
        session.add_all([
            _event(hour + timedelta(seconds=offset)) for offset in range(12)
        ])
        session.commit()

    # The cap only applies between hours; a partially deleted hour would make
    # the next rollup overwrite the bucket with just the remaining rows.
    assert purge_behavior_events(engine, older_than_days=1,
                                 source="sysmon", max_rows=5) == 12
    with Session(engine) as session:
        rolled = session.scalar(
            select(func.sum(BehaviorRollupRow.event_count)).where(
                BehaviorRollupRow.bucket_unit == "hour",
                BehaviorRollupRow.source == "sysmon"))
        remaining = session.scalar(
            select(func.count()).select_from(BehaviorEventRow))
    assert rolled == 12
    assert remaining == 0


def test_run_maintenance_is_idempotent(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    now = datetime.now(timezone.utc)
    with Session(engine) as session:
        session.add_all([
            _event(now - timedelta(days=10)),
            _event(now - timedelta(hours=2)),
        ])
        session.commit()

    first = run_maintenance(engine, max_rows=1_000)
    assert first["behavior_events"]["removed"] == 1
    second = run_maintenance(engine, max_rows=1_000)
    assert second["behavior_events"]["removed"] == 0
    with Session(engine) as session:
        rolled = session.scalar(
            select(func.sum(BehaviorRollupRow.event_count)).where(
                BehaviorRollupRow.bucket_unit == "hour"))
    assert rolled == 2


def test_ledger_purge_order_and_claim_guard(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    now = datetime.now(timezone.utc)
    old_40 = now - timedelta(days=40)
    old_400 = now - timedelta(days=400)
    future = now + timedelta(days=30)
    with Session(engine) as session:
        session.add_all([
            ObservationRow(
                observation_id="obs-raw", source="runtime_trace",
                source_event_uid="u1", scope_key="", fact_type="trace",
                observed_at=_iso(old_40), collection_run_id=1,
                retention_class="raw_short"),
            ObservationRow(
                observation_id="obs-audit", source="native_hook",
                source_event_uid="u2", scope_key="", fact_type="decision",
                observed_at=_iso(old_40), collection_run_id=0,
                retention_class="evidence_audit"),
            ClaimRow(
                claim_id="claim-gone", subject_ref="e", predicate="p",
                object_ref="o", collection_run_id=1,
                observed_at=_iso(old_400), valid_from=_iso(old_400),
                valid_to=_iso(old_400 + timedelta(days=1)),
                status="superseded"),
            ClaimRow(
                claim_id="claim-expire", subject_ref="e", predicate="p2",
                object_ref="o", collection_run_id=1,
                observed_at=_iso(old_400), valid_from=_iso(old_400),
                valid_to=_iso(old_400 + timedelta(days=1)),
                status="supported"),
            ClaimRow(
                claim_id="claim-current", subject_ref="e", predicate="p3",
                object_ref="o", collection_run_id=0,
                observed_at=_iso(old_40), valid_from=_iso(old_40),
                valid_to=_iso(future), status="supported"),
            ClaimRow(
                claim_id="claim-referenced", subject_ref="e", predicate="p4",
                object_ref="o", collection_run_id=1,
                observed_at=_iso(old_400), valid_from=_iso(old_400),
                valid_to=_iso(old_400 + timedelta(days=1)),
                status="superseded"),
            ClaimEvidenceRow(claim_id="claim-gone", observation_id="obs-raw"),
            ClaimEvidenceRow(claim_id="claim-expire",
                             observation_id="obs-raw"),
            ClaimEvidenceRow(claim_id="claim-current",
                             observation_id="obs-audit"),
            ComponentRelationRow(
                entity_id="e", component_key="c", relation_type="uses",
                version="1.0", version_source="test", status="confirmed",
                evidence_claim_id="claim-referenced",
                valid_from=_iso(old_400)),
        ])
        session.commit()

    result = purge_ledger(engine, now=now)
    assert result["observations"] == 1
    assert result["claim_evidence"] == 2
    assert result["claims"] == 2

    with Session(engine) as session:
        observations = set(session.scalars(
            select(ObservationRow.observation_id)))
        claims = set(session.scalars(select(ClaimRow.claim_id)))
        orphan_evidence = session.scalar(
            select(func.count()).select_from(ClaimEvidenceRow).where(
                ~ClaimEvidenceRow.observation_id.in_(
                    select(ObservationRow.observation_id))))
    assert observations == {"obs-audit"}
    assert claims == {"claim-current", "claim-referenced"}
    assert orphan_evidence == 0


def test_observation_cleanup_never_leaves_orphan_evidence(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    now = datetime.now(timezone.utc)
    old = now - timedelta(days=40)
    future = now + timedelta(days=30)
    with Session(engine) as session:
        for index in range(3):
            observation_id = f"obs-{index}"
            session.add(ObservationRow(
                observation_id=observation_id, source="runtime_trace",
                source_event_uid=f"u{index}", scope_key="", fact_type="trace",
                observed_at=_iso(old), collection_run_id=1,
                retention_class="raw_short"))
            for role in ("a", "b"):
                claim_id = f"claim-{index}-{role}"
                session.add(ClaimRow(
                    claim_id=claim_id, subject_ref="e",
                    predicate=f"p-{index}-{role}", object_ref="o",
                    collection_run_id=1,
                    observed_at=_iso(old), valid_from=_iso(old),
                    valid_to=_iso(future), status="supported"))
                session.add(ClaimEvidenceRow(
                    claim_id=claim_id, observation_id=observation_id))
        session.commit()

    for _ in range(3):
        purge_ledger(engine, max_rows=1, now=now)
    with Session(engine) as session:
        observations = session.scalar(
            select(func.count()).select_from(ObservationRow))
        orphans = session.scalar(
            select(func.count()).select_from(ClaimEvidenceRow).where(
                ~ClaimEvidenceRow.observation_id.in_(
                    select(ObservationRow.observation_id))))
    assert observations == 0
    assert orphans == 0


def test_snapshot_pruning_keeps_30_newest(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    now = utc_now_iso()
    with Session(engine) as session:
        for generation in range(1, 36):
            session.add(EntitySnapshotRow(
                entity_id="e1", generation_id=generation, projected_at=now))
        for generation in range(1, 6):
            session.add(EntitySnapshotRow(
                entity_id="e2", generation_id=generation, projected_at=now))
        session.commit()

    assert prune_snapshots(engine) == 5
    with Session(engine) as session:
        counts = dict(session.execute(
            select(EntitySnapshotRow.entity_id, func.count())
            .group_by(EntitySnapshotRow.entity_id)).all())
        latest = session.scalar(
            select(func.max(EntitySnapshotRow.generation_id)).where(
                EntitySnapshotRow.entity_id == "e1"))
    assert counts == {"e1": 30, "e2": 5}
    assert latest == 35


def test_first_vacuum_backs_up_before_switching_mode(tmp_path):
    path = tmp_path / "db.sqlite3"
    connection = sqlite3.connect(path)
    connection.execute("CREATE TABLE placeholder (id INTEGER)")
    connection.commit()
    connection.close()

    engine = make_engine(path)
    with engine.connect() as conn:
        assert int(conn.exec_driver_sql("PRAGMA auto_vacuum").scalar()) == 0
    result = run_maintenance(engine, allow_vacuum=True, max_rows=100)
    assert result["space"]["vacuum"] == "full (auto_vacuum enabled)"
    backup = Path(result["backup"])
    assert backup.exists() and backup.parent.name == "backups"
    with engine.connect() as conn:
        assert int(conn.exec_driver_sql("PRAGMA auto_vacuum").scalar()) == 2


def test_maintenance_lease_skips_concurrent_run(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    with Session(engine) as session:
        session.add(AppSettingRow(key="maintenance.lease",
                                  value=utc_now_iso()))
        session.commit()
    skipped = run_maintenance(engine, max_rows=100)
    assert "skipped" in skipped

    with Session(engine) as session:
        row = session.get(AppSettingRow, "maintenance.lease")
        row.value = ""
        session.commit()
    assert "skipped" not in run_maintenance(engine, max_rows=100)