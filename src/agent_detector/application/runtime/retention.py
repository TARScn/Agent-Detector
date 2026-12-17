"""Retention and maintenance upkeep for the local database.

Row writers live outside the read-only repositories by design; this module is
the one deliberate delete path. It applies the operator's retention policy to
every growing table, always in bounded primary-key batches so a large backlog
never holds the SQLite writer lock for long.

Order matters: the purge path recomputes the hourly rollup immediately before
deleting the raw rows it describes, so an interrupted or capped run cannot
lose trend history. Ledger rows are removed in dependency order
(claim_evidence -> observations -> claims) because SQLite foreign keys are
declared but not enforced here.

Space is reclaimed alongside the deletes: WAL checkpoint, incremental vacuum
and a periodic full VACUUM. Without this, DELETE only marks pages free and the
file never shrinks.
"""
from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from agent_detector.infra.config import OBSERVATION_RETENTION_DAYS
from agent_detector.application.runtime.rollups import (backfill_rollups,
                                                        prune_rollups,
                                                        rollup_day_in_session,
                                                        rollup_hours_range)
from agent_detector.infra.db.batching import delete_in_batches
from agent_detector.infra.db.tables import (AppSettingRow, BehaviorChainEventRow,
                                           BehaviorChainRow, BehaviorEventRow,
                                           ClaimEvidenceRow, ClaimRow,
                                           ComponentRelationRow,
                                           CoveragePredicateStatusRow,
                                           CoverageScopeEdgeRow,
                                           CoverageScopeRow,
                                           DockerProbeCacheRow,
                                           EntitySnapshotRow, ObservationRow,
                                           ProcessBirthRow, RelationRow,
                                           RemovalCandidateRow, ScanTaskRow,
                                           utc_now_iso)
from agent_detector.infra.db.runtime_settings import observation_key, settings_in

logger = logging.getLogger(__name__)

_RETENTION_KEY = "behavior.retention_days"
_RETENTION_BY_SOURCE_KEY = "behavior.retention_by_source"
_RETENTION_MIN, _RETENTION_MAX = 0, 3650
_LEASE_KEY = "maintenance.lease"
_LAST_RUN_KEY = "maintenance.last_run"
_LAST_VACUUM_KEY = "maintenance.last_vacuum_at"
_AUTO_VACUUM_BACKUP_KEY = "maintenance.autovacuum_backup"
_OBS_CLASS_MIGRATION_KEY = "migrations.observation_retention_class"

LEASE_TTL_SECONDS = 1_800
FULL_VACUUM_INTERVAL_DAYS = 30
SNAPSHOT_GENERATIONS_PER_ENTITY = 30
CLAIM_RETENTION_DAYS = 365
SCAN_RETENTION_DAYS = 365
PROCESS_BIRTH_RETENTION_DAYS = 180
DOCKER_CACHE_RETENTION_DAYS = 30


def clamp_retention_days(days: int) -> int:
    """Same bounds as the env-config default: 0 disables retention."""
    return min(max(int(days), _RETENTION_MIN), _RETENTION_MAX)


def get_retention_days(engine: Engine) -> int:
    """Effective global retention window: runtime override, else env default.

    Never raises: a missing table or unreadable row degrades to the default
    so collectors and the console keep purging on a sane window.
    """
    from agent_detector.infra.config import BEHAVIOR_RETENTION_DAYS

    try:
        with Session(engine) as session:
            row = session.get(AppSettingRow, _RETENTION_KEY)
    except Exception:
        return BEHAVIOR_RETENTION_DAYS
    if row is None or not row.value:
        return BEHAVIOR_RETENTION_DAYS
    try:
        return clamp_retention_days(int(row.value))
    except ValueError:
        return BEHAVIOR_RETENTION_DAYS


def set_retention_days(engine: Engine, days: int) -> int:
    """Persist the runtime retention window (clamped); returns the stored value."""
    stored = clamp_retention_days(days)
    with Session(engine) as session:
        row = session.get(AppSettingRow, _RETENTION_KEY)
        if row is None:
            row = AppSettingRow(key=_RETENTION_KEY, value=str(stored))
            session.add(row)
        else:
            row.value = str(stored)
            row.updated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        session.commit()
    return stored


@dataclass(frozen=True)
class RetentionPolicy:
    """Effective windows: explicit override, factory default, global fallback."""

    default_days: int
    sources: dict[str, int]
    factory_defaults: dict[str, int]

    def effective(self, source: str | None) -> int:
        if self.default_days <= 0:
            return 0  # global 0 is the master switch
        if source and source in self.sources:
            return self.sources[source]
        if source and source in self.factory_defaults:
            return self.factory_defaults[source]
        return self.default_days


def get_retention_policy(engine: Engine) -> RetentionPolicy:
    from agent_detector.infra.config import BEHAVIOR_RETENTION_BY_SOURCE

    days = get_retention_days(engine)
    overrides: dict[str, int] = {}
    try:
        with Session(engine) as session:
            row = session.get(AppSettingRow, _RETENTION_BY_SOURCE_KEY)
        if row is not None and row.value:
            raw = json.loads(row.value)
            if isinstance(raw, dict):
                for key, value in raw.items():
                    if isinstance(value, bool):
                        continue
                    try:
                        overrides[str(key)] = clamp_retention_days(int(value))
                    except (TypeError, ValueError):
                        continue
    except Exception:
        logger.exception("behavior retention overrides unreadable; using defaults")
    return RetentionPolicy(default_days=days, sources=overrides,
                           factory_defaults=dict(BEHAVIOR_RETENTION_BY_SOURCE))


def set_retention_sources(engine: Engine, sources: dict[str, int]) -> dict[str, int]:
    """Persist per-source overrides; returns the normalized mapping."""
    clean: dict[str, int] = {}
    for key, value in (sources or {}).items():
        name = str(key).strip()
        if not name or isinstance(value, bool):
            continue
        try:
            clean[name] = clamp_retention_days(int(value))
        except (TypeError, ValueError):
            continue
    with Session(engine) as session:
        row = session.get(AppSettingRow, _RETENTION_BY_SOURCE_KEY)
        payload = json.dumps(clean, ensure_ascii=False, sort_keys=True)
        if row is None:
            session.add(AppSettingRow(key=_RETENTION_BY_SOURCE_KEY, value=payload))
        else:
            row.value = payload
            row.updated_at = utc_now_iso()
        session.commit()
    return clean


def effective_source_policy(engine: Engine, policy: RetentionPolicy) -> dict[str, int]:
    """Sources the console should show: known factories plus rows on disk."""
    sources = set(policy.factory_defaults) | set(policy.sources)
    sources.update(source for source in _distinct_sources(engine) if source)
    return {source: policy.effective(source) for source in sorted(sources)}


# ------------------------------------------------------------------ helpers
def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="seconds")


def _floor_hour_iso(value: str) -> str:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return _iso(parsed.replace(minute=0, second=0, microsecond=0))


def _distinct_sources(engine: Engine) -> list[str]:
    with Session(engine) as session:
        return [source for source in session.scalars(
            select(BehaviorEventRow.source).distinct()) if source]


def _get_setting(session: Session, key: str) -> str | None:
    row = session.get(AppSettingRow, key)
    return (row.value or None) if row is not None else None


def _set_setting(session: Session, key: str, value: str) -> None:
    row = session.get(AppSettingRow, key)
    if row is None:
        session.add(AppSettingRow(key=key, value=value))
    else:
        row.value = value
        row.updated_at = utc_now_iso()


# ----------------------------------------------------- behavior event purge
def purge_behavior_events(engine: Engine, older_than_days: int,
                          source: str | None = None, *,
                          max_rows: int = 200_000) -> int:
    """Delete events older than the window, rolling up each hour first.

    Kept as the compatible single-window entry point; maintenance uses the
    per-source policy below.
    """
    if older_than_days <= 0:
        return 0
    cutoff = _floor_hour_iso(_iso(
        datetime.now(timezone.utc) - timedelta(days=older_than_days)))
    sources = [source] if source else _distinct_sources(engine)
    return _purge_sources(engine, {name: cutoff for name in sources},
                          max_rows=max_rows)


def purge_behavior_events_by_policy(engine: Engine, policy: RetentionPolicy, *,
                                    max_rows: int = 200_000) -> dict:
    now = datetime.now(timezone.utc)
    cutoffs: dict[str, str] = {}
    for source in _distinct_sources(engine):
        days = policy.effective(source)
        if days <= 0:
            continue  # this source keeps its rows
        cutoffs[source] = _floor_hour_iso(_iso(now - timedelta(days=days)))
    removed = _purge_sources(engine, cutoffs, max_rows=max_rows)
    return {"removed": removed, "cutoffs": cutoffs}


def _purge_sources(engine: Engine, cutoffs: dict[str, str], *,
                   max_rows: int) -> int:
    """Roll up then delete only complete hour buckets below each cutoff."""
    removed_total = 0
    for source, cutoff in cutoffs.items():
        if removed_total >= max_rows:
            break
        with Session(engine) as session:
            hours = list(session.scalars(
                select(func.substr(BehaviorEventRow.observed_at, 1, 13))
                .where(BehaviorEventRow.source == source,
                       BehaviorEventRow.observed_at < cutoff)
                .distinct()
                .order_by(func.substr(BehaviorEventRow.observed_at, 1, 13))))
            for hour_key in hours:
                if removed_total >= max_rows:
                    break
                hour_start = datetime.fromisoformat(
                    f"{hour_key}:00:00+00:00")
                hour_end = hour_start + timedelta(hours=1)
                # Correct late-arriving rows before the source rows vanish.
                rollup_hours_range(session, hour_start, hour_end)
                select_ids = (
                    select(BehaviorEventRow.id)
                    .where(BehaviorEventRow.source == source,
                           BehaviorEventRow.observed_at >= _iso(hour_start),
                           BehaviorEventRow.observed_at < _iso(hour_end))
                    .order_by(BehaviorEventRow.id))
                # Always finish the hour: a partial hour delete followed by a
                # later recompute would overwrite the rollup with only the
                # remaining rows. One hour is bounded by the ingest rate cap.
                removed_total += delete_in_batches(
                    session, BehaviorEventRow, BehaviorEventRow.id, select_ids,
                    max_rows=1_000_000_000)
                # A complete expired day can now be rebuilt from its hourly
                # rows, including the late-event correction above.
                if hour_end.hour == 0:
                    day_start = hour_start.replace(hour=0)
                    rollup_day_in_session(session, day_start,
                                          require_recent=True)
                    session.commit()
    return removed_total


def clear_behavior_events(engine: Engine, source: str | None = None) -> int:
    """Delete all behavior events (optionally one source), batched.

    Destructive and explicit: used to wipe demo/replay data; the CLI requires
    the ``--all`` flag to reach this path. No rollup is written: the operator
    asked to discard the raw history, not to keep an aggregate of it.
    """
    with Session(engine) as session:
        statement = select(BehaviorEventRow.id).order_by(BehaviorEventRow.id)
        if source:
            statement = statement.where(BehaviorEventRow.source == source)
        return delete_in_batches(session, BehaviorEventRow,
                                 BehaviorEventRow.id, statement,
                                 max_rows=1_000_000_000)


# --------------------------------------------------------------- ledger purge
def _backfill_observation_classes(session: Session) -> None:
    """One-time mapping for rows written before classes were assigned.

    Only rows still on the ``raw_short`` default are remapped, so new writers
    that already chose a class are never overwritten.
    """
    if _get_setting(session, _OBS_CLASS_MIGRATION_KEY) == "1":
        return
    session.execute(update(ObservationRow)
                    .where(ObservationRow.source == "discovery",
                           ObservationRow.retention_class == "raw_short")
                    .values(retention_class="summary_long"))
    session.execute(update(ObservationRow)
                    .where(ObservationRow.source == "native_hook",
                           ObservationRow.retention_class == "raw_short")
                    .values(retention_class="evidence_audit"))
    _set_setting(session, _OBS_CLASS_MIGRATION_KEY, "1")
    session.commit()


def _expire_claims(session: Session, now_iso: str, max_rows: int) -> int:
    """Move stale supported claims to the documented ``expired`` status."""
    expired = 0
    while expired < max_rows:
        batch = min(5_000, max_rows - expired)
        claim_ids = list(session.scalars(
            select(ClaimRow.claim_id)
            .where(ClaimRow.status == "supported",
                   ClaimRow.valid_to.is_not(None),
                   ClaimRow.valid_to < now_iso)
            .order_by(ClaimRow.claim_id)
            .limit(batch)))
        if not claim_ids:
            break
        result = session.execute(
            update(ClaimRow)
            .where(ClaimRow.claim_id.in_(claim_ids))
            .values(status="expired"))
        session.commit()
        count = result.rowcount or 0
        expired += count
        if count == 0:
            break
    return expired


def _purge_observations(session: Session, retention_class: str, cutoff: str,
                        max_rows: int) -> tuple[int, int]:
    """Delete evidence and observations for the same key batch.

    The two deletes must advance together: capping the evidence pass and then
    deleting a larger observation pass would leave claim_evidence rows pointing
    at observations that no longer exist (SQLite does not enforce the FK).
    """
    removed_evidence = 0
    removed_observations = 0
    while removed_observations < max_rows:
        limit = min(5_000, max_rows - removed_observations)
        observation_ids = list(session.scalars(
            select(ObservationRow.observation_id)
            .where(ObservationRow.retention_class == retention_class,
                   ObservationRow.observed_at < cutoff)
            .order_by(ObservationRow.observation_id)
            .limit(limit)))
        if not observation_ids:
            break
        evidence = session.execute(
            delete(ClaimEvidenceRow).where(
                ClaimEvidenceRow.observation_id.in_(observation_ids))).rowcount or 0
        observations = session.execute(
            delete(ObservationRow).where(
                ObservationRow.observation_id.in_(observation_ids))).rowcount or 0
        session.commit()
        removed_evidence += evidence
        removed_observations += observations
        if observations == 0:
            break
        time.sleep(0.02)
    return removed_evidence, removed_observations


def observation_retention_days(session: Session) -> dict[str, int]:
    """Observation class -> effective window: the factory default unless the
    console stored an override. 0 keeps every row of that class."""
    stored = settings_in(session)
    return {name: stored[observation_key(name)]
            for name in OBSERVATION_RETENTION_DAYS}


def purge_ledger(engine: Engine, *, max_rows: int = 200_000,
                 now: datetime | None = None) -> dict:
    """Enforce observation retention classes, then remove closed claims.

    Deletion order is explicit because SQLite does not enforce the declared
    foreign keys: evidence rows first, then observations, then claims that no
    longer have evidence and are not used by a current component/relation.
    """
    now = now or datetime.now(timezone.utc)
    now_iso = _iso(now)
    result = {"expired_claims": 0, "claim_evidence": 0,
              "observations": 0, "claims": 0}
    with Session(engine) as session:
        _backfill_observation_classes(session)
        result["expired_claims"] = _expire_claims(session, now_iso, max_rows)
        for retention_class, days in observation_retention_days(session).items():
            if days <= 0:
                continue
            cutoff = _iso(now - timedelta(days=days))
            evidence, observations = _purge_observations(
                session, retention_class, cutoff, max_rows)
            result["claim_evidence"] += evidence
            result["observations"] += observations

        claim_cutoff = _iso(now - timedelta(days=CLAIM_RETENTION_DAYS))
        no_evidence = ~(
            select(1).where(ClaimEvidenceRow.claim_id == ClaimRow.claim_id)
            .correlate(ClaimRow).exists())
        no_component = ~(
            select(1)
            .where(ComponentRelationRow.evidence_claim_id == ClaimRow.claim_id)
            .correlate(ClaimRow).exists())
        no_relation = ~(
            select(1).where(RelationRow.evidence_claim_id == ClaimRow.claim_id)
            .correlate(ClaimRow).exists())
        closed_claims = (
            select(ClaimRow.claim_id)
            .where(ClaimRow.status.in_(("superseded", "invalidated", "expired")),
                   ClaimRow.observed_at < claim_cutoff,
                   no_evidence, no_component, no_relation)
            .order_by(ClaimRow.claim_id))
        result["claims"] = delete_in_batches(
            session, ClaimRow, ClaimRow.claim_id, closed_claims,
            max_rows=max_rows)
    return result


# ---------------------------------------------------------- other growing tables
def prune_snapshots(engine: Engine, *, max_rows: int = 200_000) -> int:
    """Keep the newest N generations per entity; the latest is never pruned."""
    ranked = select(
        EntitySnapshotRow.id.label("id"),
        func.row_number().over(
            partition_by=EntitySnapshotRow.entity_id,
            order_by=(EntitySnapshotRow.generation_id.desc(),
                      EntitySnapshotRow.id.desc())).label("rn"),
    ).subquery()
    stale_ids = (select(ranked.c.id)
                 .where(ranked.c.rn > SNAPSHOT_GENERATIONS_PER_ENTITY)
                 .order_by(ranked.c.id))
    with Session(engine) as session:
        return delete_in_batches(session, EntitySnapshotRow,
                                 EntitySnapshotRow.id, stale_ids,
                                 max_rows=max_rows)


def prune_scans(engine: Engine, *, max_rows: int = 200_000,
                now: datetime | None = None) -> dict:
    """Drop scan rows older than a year and their coverage/removal children."""
    now = now or datetime.now(timezone.utc)
    cutoff = _iso(now - timedelta(days=SCAN_RETENTION_DAYS))
    result = {"edges": 0, "predicates": 0, "scopes": 0,
              "removal_candidates": 0, "scans": 0}
    with Session(engine) as session:
        run_ids = select(ScanTaskRow.id).where(ScanTaskRow.started_at < cutoff)
        scope_ids = (select(CoverageScopeRow.id)
                     .where(CoverageScopeRow.run_id.in_(run_ids)))
        result["edges"] += delete_in_batches(
            session, CoverageScopeEdgeRow, CoverageScopeEdgeRow.parent_id,
            select(CoverageScopeEdgeRow.parent_id)
            .where(CoverageScopeEdgeRow.parent_id.in_(scope_ids)),
            max_rows=max_rows)
        result["edges"] += delete_in_batches(
            session, CoverageScopeEdgeRow, CoverageScopeEdgeRow.child_id,
            select(CoverageScopeEdgeRow.child_id)
            .where(CoverageScopeEdgeRow.child_id.in_(scope_ids)),
            max_rows=max_rows)
        result["predicates"] += delete_in_batches(
            session, CoveragePredicateStatusRow,
            CoveragePredicateStatusRow.id,
            select(CoveragePredicateStatusRow.id)
            .where(CoveragePredicateStatusRow.scope_id.in_(scope_ids)),
            max_rows=max_rows)
        result["scopes"] += delete_in_batches(
            session, CoverageScopeRow, CoverageScopeRow.id,
            select(CoverageScopeRow.id).where(
                CoverageScopeRow.run_id.in_(run_ids)),
            max_rows=max_rows)
        result["removal_candidates"] += delete_in_batches(
            session, RemovalCandidateRow, RemovalCandidateRow.id,
            select(RemovalCandidateRow.id).where(
                RemovalCandidateRow.run_id.in_(run_ids)),
            max_rows=max_rows)
        result["scans"] += delete_in_batches(
            session, ScanTaskRow, ScanTaskRow.id,
            select(ScanTaskRow.id).where(ScanTaskRow.started_at < cutoff),
            max_rows=max_rows)
    return result


def prune_caches(engine: Engine, *, max_rows: int = 200_000,
                 now: datetime | None = None) -> dict:
    """Forgettable process identities and expired Docker probe cache rows."""
    now = now or datetime.now(timezone.utc)
    birth_cutoff = _iso(now - timedelta(days=PROCESS_BIRTH_RETENTION_DAYS))
    cache_cutoff = _iso(now - timedelta(days=DOCKER_CACHE_RETENTION_DAYS))
    result = {"process_births": 0, "docker_probe_cache": 0}
    with Session(engine) as session:
        result["process_births"] = delete_in_batches(
            session, ProcessBirthRow, ProcessBirthRow.instance_key,
            select(ProcessBirthRow.instance_key)
            .where(ProcessBirthRow.last_seen < birth_cutoff)
            .order_by(ProcessBirthRow.instance_key),
            max_rows=max_rows)
        result["docker_probe_cache"] = delete_in_batches(
            session, DockerProbeCacheRow, DockerProbeCacheRow.cache_key,
            select(DockerProbeCacheRow.cache_key)
            .where(DockerProbeCacheRow.probed_at < cache_cutoff)
            .order_by(DockerProbeCacheRow.cache_key),
            max_rows=max_rows)
    return result


# ------------------------------------------------------------- space recovery
def database_stats(engine: Engine) -> dict:
    """File and page-level size counters for the system endpoint."""
    database = engine.url.database
    path = (Path(database).resolve()
            if database and database != ":memory:" else None)
    size = path.stat().st_size if path is not None and path.exists() else 0
    wal_path = path.with_name(path.name + "-wal") if path is not None else None
    wal_size = (wal_path.stat().st_size
                if wal_path is not None and wal_path.exists() else 0)
    with engine.connect() as connection:
        page_count = int(connection.exec_driver_sql(
            "PRAGMA page_count").scalar() or 0)
        freelist_count = int(connection.exec_driver_sql(
            "PRAGMA freelist_count").scalar() or 0)
        page_size = int(connection.exec_driver_sql(
            "PRAGMA page_size").scalar() or 0)
        journal_mode = connection.exec_driver_sql(
            "PRAGMA journal_mode").scalar()
    return {
        "path": str(path) if path is not None else "",
        "size_bytes": int(size),
        "wal_size_bytes": int(wal_size),
        "page_count": page_count,
        "freelist_count": freelist_count,
        "freelist_bytes": freelist_count * page_size,
        "page_size": page_size,
        "journal_mode": journal_mode,
    }


def _auto_vacuum_mode(engine: Engine) -> int:
    with engine.connect() as connection:
        row = connection.exec_driver_sql("PRAGMA auto_vacuum").fetchone()
    return int(row[0]) if row else 0


def backup_database(engine: Engine) -> Path | None:
    """Consistent one-shot copy before the first destructive maintenance.

    ``VACUUM INTO`` reads through the live WAL and writes a compact standalone
    file, so the backup is valid even while the console/collector are open.
    """
    database = engine.url.database
    if not database or database == ":memory:":
        return None
    source = Path(database).resolve()
    directory = source.parent / "backups"
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / (
        f"pre-maintenance-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
        ".sqlite3")
    literal = str(target).replace("'", "''")
    with engine.connect().execution_options(
            isolation_level="AUTOCOMMIT") as connection:
        connection.exec_driver_sql(f"VACUUM INTO '{literal}'")
    return target


def _backup_once(engine: Engine) -> Path | None:
    """Create the pre-migration copy at most once, even if a later VACUUM is
    busy and the auto_vacuum mode is still 0 on the next run."""
    with Session(engine) as session:
        if _get_setting(session, _AUTO_VACUUM_BACKUP_KEY):
            return None
    path = backup_database(engine)
    with Session(engine) as session:
        _set_setting(session, _AUTO_VACUUM_BACKUP_KEY,
                     str(path) if path is not None else "skipped")
        session.commit()
    return path


def _vacuum_due(engine: Engine, now: datetime) -> bool:
    with Session(engine) as session:
        last = _get_setting(session, _LAST_VACUUM_KEY)
    if not last:
        return True
    return last < _iso(now - timedelta(days=FULL_VACUUM_INTERVAL_DAYS))


def _record_vacuum(engine: Engine, now: datetime) -> None:
    with Session(engine) as session:
        _set_setting(session, _LAST_VACUUM_KEY, _iso(now))
        session.commit()


def compact(engine: Engine, *, allow_vacuum: bool = False,
            now: datetime | None = None) -> dict:
    """Checkpoint the WAL, update planner stats and reclaim free pages.

    ``allow_vacuum`` is false on the HTTP request path: a full VACUUM can take
    seconds on a large file and must never block a settings save. It is true on
    the collector's scheduled run and on the CLI.
    """
    now = now or datetime.now(timezone.utc)
    stats: dict = {"vacuum": "none"}
    vacuum_action: str | None = None
    with engine.connect().execution_options(
            isolation_level="AUTOCOMMIT") as connection:
        try:
            row = connection.exec_driver_sql(
                "PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            if row and row[0]:
                connection.exec_driver_sql("PRAGMA wal_checkpoint(PASSIVE)")
                stats["wal_checkpoint"] = "passive"
            else:
                stats["wal_checkpoint"] = "truncate"
        except Exception as exc:  # a reader can hold the WAL briefly
            stats["wal_checkpoint"] = f"skipped: {exc}"
        try:
            connection.exec_driver_sql("PRAGMA optimize")
        except Exception:
            pass
        mode_row = connection.exec_driver_sql("PRAGMA auto_vacuum").fetchone()
        mode = int(mode_row[0]) if mode_row else 0
        try:
            if allow_vacuum and mode != 2:
                connection.exec_driver_sql("PRAGMA auto_vacuum=INCREMENTAL")
                connection.exec_driver_sql("VACUUM")
                vacuum_action = "full (auto_vacuum enabled)"
            elif allow_vacuum and _vacuum_due(engine, now):
                connection.exec_driver_sql("VACUUM")
                vacuum_action = "scheduled"
            elif mode == 2:
                connection.exec_driver_sql("PRAGMA incremental_vacuum")
                stats["vacuum"] = "incremental"
        except Exception as exc:  # busy collector/reader: retry next run
            stats["vacuum"] = f"skipped: {exc}"
        if vacuum_action:
            stats["vacuum"] = vacuum_action
        try:
            # VACUUM writes the whole file through the WAL; truncate again so
            # the sidecar does not stay at the journal_size_limit high-water
            # mark after maintenance.
            row = connection.exec_driver_sql(
                "PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            if row and row[0]:
                connection.exec_driver_sql("PRAGMA wal_checkpoint(PASSIVE)")
        except Exception:
            pass
    if vacuum_action:
        _record_vacuum(engine, now)
    stats.update(database_stats(engine))
    return stats


# --------------------------------------------------------------- maintenance
def _acquire_lease(engine: Engine, *, now: datetime | None = None) -> str | None:
    """Cross-process lease via one conditional UPDATE (SQLite serializes it)."""
    now = now or datetime.now(timezone.utc)
    token = _iso(now)
    stale = _iso(now - timedelta(seconds=LEASE_TTL_SECONDS))
    with Session(engine) as session:
        row = session.get(AppSettingRow, _LEASE_KEY)
        if row is None:
            session.add(AppSettingRow(key=_LEASE_KEY, value=token))
            try:
                session.commit()
                return token
            except IntegrityError:
                session.rollback()
                return None
        result = session.execute(
            update(AppSettingRow)
            .where(AppSettingRow.key == _LEASE_KEY,
                   or_(AppSettingRow.value == "",
                       AppSettingRow.value < stale))
            .values(value=token, updated_at=token))
        session.commit()
        return token if result.rowcount == 1 else None


def _release_lease(engine: Engine, token: str) -> None:
    with Session(engine) as session:
        session.execute(
            update(AppSettingRow)
            .where(AppSettingRow.key == _LEASE_KEY,
                   AppSettingRow.value == token)
            .values(value="", updated_at=utc_now_iso()))
        session.commit()


def _record_last_run(engine: Engine, result: dict) -> None:
    with Session(engine) as session:
        _set_setting(session, _LAST_RUN_KEY,
                     json.dumps(result, ensure_ascii=False, sort_keys=True))
        session.commit()


def get_maintenance_status(engine: Engine) -> dict:
    with Session(engine) as session:
        last = _get_setting(session, _LAST_RUN_KEY)
        lease = _get_setting(session, _LEASE_KEY)
        vacuum = _get_setting(session, _LAST_VACUUM_KEY)
    last_run: dict = {}
    if last:
        try:
            last_run = json.loads(last)
        except ValueError:
            last_run = {}
    return {"last_run": last_run, "lease": lease, "last_vacuum_at": vacuum}


_CHAIN_RETENTION_DAYS = 30


def prune_behavior_chains(engine: Engine, *, max_rows: int = 200_000,
                          days: int = _CHAIN_RETENTION_DAYS,
                          now: datetime | None = None) -> int:
    """Bound the derived chain tables independently of raw-event retention."""
    cutoff = _iso((now or datetime.now(timezone.utc)) - timedelta(days=days))
    removed = 0
    with Session(engine) as session:
        while removed < max_rows:
            chain_ids = list(session.scalars(
                select(BehaviorChainRow.chain_id)
                .where(BehaviorChainRow.started_at < cutoff)
                .limit(min(1_000, max_rows - removed))))
            if not chain_ids:
                break
            session.execute(delete(BehaviorChainEventRow)
                            .where(BehaviorChainEventRow.chain_id.in_(chain_ids)))
            session.execute(delete(BehaviorChainRow)
                            .where(BehaviorChainRow.chain_id.in_(chain_ids)))
            session.commit()
            removed += len(chain_ids)
    return removed


def run_maintenance(engine: Engine, *, allow_vacuum: bool = False,
                    max_rows: int = 200_000, trigger: str = "manual") -> dict:
    """Roll up, delete per policy, then reclaim space; safe to call often.

    A second concurrent caller gets ``skipped`` instead of racing the lease.
    Retention is a no-op while the global window is 0; rollups and the WAL
    checkpoint still run.
    """
    token = _acquire_lease(engine)
    if token is None:
        return {"trigger": trigger, "skipped": "maintenance lease held"}
    started = datetime.now(timezone.utc)
    result: dict = {"trigger": trigger, "started_at": _iso(started)}
    try:
        # The one-time switch to incremental auto-vacuum rewrites the file;
        # keep a standalone copy first so the first migration is reversible.
        if allow_vacuum and _auto_vacuum_mode(engine) != 2:
            try:
                backup = _backup_once(engine)
                if backup is not None:
                    result["backup"] = str(backup)
            except Exception as exc:
                result["error"] = f"backup failed: {exc}"
                result["finished_at"] = _iso(datetime.now(timezone.utc))
                return result
        policy = get_retention_policy(engine)
        rollup = backfill_rollups(engine)
        result["rollup"] = rollup
        if policy.default_days <= 0:
            result["retention"] = "disabled"
        else:
            # The purge path re-rolls every hour immediately before deleting
            # it, so an unfinished history backfill cannot lose trend data.
            result["behavior_events"] = purge_behavior_events_by_policy(
                engine, policy, max_rows=max_rows)
            result["ledger"] = purge_ledger(engine, max_rows=max_rows, now=started)
            result["entity_snapshots"] = prune_snapshots(
                engine, max_rows=max_rows)
            result["scans"] = prune_scans(engine, max_rows=max_rows, now=started)
            result["caches"] = prune_caches(engine, max_rows=max_rows, now=started)
            result["rollups_pruned"] = prune_rollups(
                engine, max_rows=max_rows, now=started)
            result["behavior_chains"] = prune_behavior_chains(
                engine, max_rows=max_rows, now=started)
        result["space"] = compact(engine, allow_vacuum=allow_vacuum, now=started)
        result["finished_at"] = _iso(datetime.now(timezone.utc))
        _record_last_run(engine, result)
        return result
    finally:
        _release_lease(engine, token)