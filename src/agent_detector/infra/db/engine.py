"""Engine factory: SQLite with WAL and a busy timeout (design section 2).

New tables are created by ``Base.metadata.create_all``; columns added to an
existing table after a release are applied by ``ensure_schema`` so a running
installation upgrades in place (no Alembic yet).

The console and the collector are separate systemd units that open the same
database at boot. ``create_all`` checks for a table and then creates it, which
is not atomic across processes: both can pass the check and one then fails
with "table ... already exists". Initialization therefore retries benign
already-exists errors; the loser simply re-checks and finds the winner's DDL.
"""
import logging
import sqlite3
import time
from pathlib import Path

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.exc import OperationalError

from agent_detector.infra.db.tables import Base

logger = logging.getLogger(__name__)

_BENIGN_INIT_RACE = ("already exists", "duplicate column name")
_INIT_RETRIES = 4

# Additive columns, applied to databases created by an earlier version.
_ADDITIVE_COLUMNS: dict[str, dict[str, str]] = {
    # V0.1 -> V0.1.1 system behavior columns
    "behavior_events": {
        "pid": "INTEGER",
        "ppid": "INTEGER",
        "process_name": "VARCHAR(80)",
        "target": "VARCHAR(512)",
        "result": "VARCHAR(24)",
    },
}
# V0.2 columns for the same table (correlation + pre-execution decision).
_ADDITIVE_COLUMNS["behavior_events"].update({
    "instance_id": "VARCHAR(96)",
    "session_id": "VARCHAR(96)",
    "process_guid": "VARCHAR(96)",
    "risk_level": "VARCHAR(16)",
    "decision": "VARCHAR(16)",
    "execution_status": "VARCHAR(24)",
    "policy_id": "VARCHAR(64)",
})
# Docker channel (Docker Core): container-origin instances
_ADDITIVE_COLUMNS["agent_instances"] = {"origin": "VARCHAR(16) DEFAULT 'host'",
                                        "container_id": "VARCHAR(96)"}
# eBPF channel (Tetragon): container hex-ID prefix on behavior events
_ADDITIVE_COLUMNS["behavior_events"]["container_id"] = "VARCHAR(96)"
# P0-C: actor/target roles and endpoint identity on behavior events
_ADDITIVE_COLUMNS["behavior_events"].update({
    "scope_key": "VARCHAR(96)",
    "actor_asset_id": "VARCHAR(96)",
    "actor_instance_id": "VARCHAR(96)",
    "actor_process_key": "VARCHAR(96)",
    "target_asset_id": "VARCHAR(96)",
    "target_endpoint_id": "VARCHAR(96)",
    "target_instance_id": "VARCHAR(96)",
    "attribution_method": "VARCHAR(64)",
    "attribution_state": "VARCHAR(24)",
    "source_event_uid": "VARCHAR(96)",
    "mcp_server": "VARCHAR(96)",
})
# Causal-chain prerequisite: the parent process instance, when the live
# ProcessGraph can establish it at ingest time.
_ADDITIVE_COLUMNS["behavior_events"]["parent_process_key"] = "VARCHAR(96)"
# Behavior-analysis semantics. Revision 0 marks rows that predate the
# classifier and lets the backfill scan stay resumable/idempotent.
_ADDITIVE_COLUMNS["behavior_events"].update({
    "mechanism": "VARCHAR(24)",
    "resource_domain": "VARCHAR(24)",
    "resource_kind": "VARCHAR(32)",
    "action_verb": "VARCHAR(24)",
    "classification_revision": "INTEGER DEFAULT 0",
})
_ADDITIVE_COLUMNS.setdefault("behavior_chains", {})["risk_level"] = "VARCHAR(16)"

_ADDITIVE_COLUMNS["entity_aliases"] = {"status": "VARCHAR(16) DEFAULT 'OK'"}

# MCP runtime/probe layer: persisted server identity, honest probe detail and
# non-sensitive poisoning counters. ``hash_version`` separates the legacy
# sanitized-description hash (1) from the raw-description hash (2).
_ADDITIVE_COLUMNS.setdefault("mcp_config_refs", {}).update({
    "server_info": "VARCHAR(200) DEFAULT ''",
    "probe_detail": "VARCHAR(400) DEFAULT ''",
})
_ADDITIVE_COLUMNS.setdefault("mcp_tool_snapshots", {}).update({
    "hidden_chars": "INTEGER DEFAULT 0",
    "injection_json": "TEXT DEFAULT '{}'",
    "hash_version": "INTEGER DEFAULT 1",
    "last_changed_at": "VARCHAR(48)",
})
# Scan-produced findings are idempotent: one row per stable dedupe key.
_ADDITIVE_COLUMNS.setdefault("security_alerts", {})["dedupe_key"] = "VARCHAR(160)"

# V1.2 canonical cutover: entity keys on operational rows. Legacy asset_id
# columns stay for historical rows; new writers populate the entity columns.
_ADDITIVE_COLUMNS.setdefault("agent_instances", {})["entity_id"] = "VARCHAR(96)"
_ADDITIVE_COLUMNS.setdefault("agent_sessions", {})["entity_id"] = "VARCHAR(96)"
_ADDITIVE_COLUMNS["behavior_events"].update({
    "actor_entity_id": "VARCHAR(96)",
    "target_entity_id": "VARCHAR(96)",
})
_ADDITIVE_COLUMNS.setdefault("security_alerts", {})["entity_id"] = "VARCHAR(96)"
_ADDITIVE_COLUMNS.setdefault("removal_candidates", {})["entity_id"] = "VARCHAR(96)"
_ADDITIVE_COLUMNS.setdefault("entity_attributes", {})["inventory_kind"] = (
    "VARCHAR(16) DEFAULT 'agent'")
_ADDITIVE_COLUMNS.setdefault("entity_attributes", {})["listening_ports_json"] = (
    "TEXT DEFAULT '[]'")
# Manual inventory override: ARCHIVED survives later scan projections.
_ADDITIVE_COLUMNS.setdefault("entity_attributes", {})["manual_lifecycle"] = (
    "VARCHAR(16)")

# V1.3: orthogonal state dimensions + per-scope freshness on snapshots.
_ADDITIVE_COLUMNS.setdefault("entity_snapshots", {}).update({
    "presence": "VARCHAR(16) DEFAULT 'UNKNOWN'",
    "verification": "VARCHAR(16) DEFAULT 'STALE'",
    "lifecycle": "VARCHAR(16) DEFAULT 'ACTIVE'",
    "reason_code": "VARCHAR(48) DEFAULT ''",
    "last_known_status": "VARCHAR(16) DEFAULT 'UNKNOWN'",
    "owner_scope_type": "VARCHAR(48)",
    "owner_scope_key": "VARCHAR(256)",
    "verified_scopes_json": "TEXT DEFAULT '[]'",
})

# V0.3.1: keep the last verified MCP identity beside this round's probe.
_ADDITIVE_COLUMNS.setdefault("mcp_config_refs", {}).update({
    "last_verified_protocol_version": "VARCHAR(32) DEFAULT ''",
    "last_verified_server_info": "VARCHAR(200) DEFAULT ''",
    "last_verified_at": "VARCHAR(48)",
    "probe_verification": "VARCHAR(16) DEFAULT 'UNVERIFIED'",
})

# Hook hardening: bind runtime enforcement evidence to the exact hooks-section
# digest so env/model edits do not reset a verified protection state.
_ADDITIVE_COLUMNS.setdefault("entity_snapshots", {}).update({
    "hook_config_digest": "VARCHAR(96) DEFAULT ''",
    "hook_config_since": "VARCHAR(48)",
})

# Policy baseline/override split: existing rows migrate their effective value
# into base_*, with the override columns left NULL.
_ADDITIVE_COLUMNS.setdefault("security_policies", {}).update({
    "base_decision": "VARCHAR(16)",
    "base_enabled": "INTEGER",
    "override_decision": "VARCHAR(16)",
    "override_enabled": "INTEGER",
    "base_conditions_json": "TEXT",
    "override_conditions_json": "TEXT",
})

_ADDITIVE_INDEXES = (
    "CREATE UNIQUE INDEX IF NOT EXISTS uq_behavior_source_event "
    "ON behavior_events(source, source_event_uid)",
    "CREATE INDEX IF NOT EXISTS ix_behavior_actor_asset "
    "ON behavior_events(actor_asset_id)",
    "CREATE INDEX IF NOT EXISTS ix_behavior_target_asset "
    "ON behavior_events(target_asset_id)",
    "CREATE INDEX IF NOT EXISTS ix_behavior_actor_process "
    "ON behavior_events(actor_process_key)",
    "CREATE INDEX IF NOT EXISTS ix_behavior_parent_process "
    "ON behavior_events(parent_process_key)",
    "CREATE INDEX IF NOT EXISTS ix_behavior_entity_observed "
    "ON behavior_events(actor_entity_id, observed_at)",
    "CREATE INDEX IF NOT EXISTS ix_behavior_actor_entity "
    "ON behavior_events(actor_entity_id)",
    "CREATE INDEX IF NOT EXISTS ix_behavior_target_entity "
    "ON behavior_events(target_entity_id)",
    "CREATE INDEX IF NOT EXISTS ix_agent_instance_entity "
    "ON agent_instances(entity_id)",
    "CREATE INDEX IF NOT EXISTS ix_agent_session_entity "
    "ON agent_sessions(entity_id)",
    "CREATE INDEX IF NOT EXISTS ix_alert_entity "
    "ON security_alerts(entity_id)",
    "CREATE UNIQUE INDEX IF NOT EXISTS uq_alert_dedupe "
    "ON security_alerts(dedupe_key) WHERE dedupe_key IS NOT NULL",
    "CREATE INDEX IF NOT EXISTS ix_mcp_tool_ref "
    "ON mcp_tool_snapshots(ref_id)",
    "CREATE INDEX IF NOT EXISTS ix_mcp_ref_entity "
    "ON mcp_config_refs(entity_id)",
    # Retention/maintenance indexes: per-source purge and ledger cleanup.
    "CREATE INDEX IF NOT EXISTS ix_behavior_source_observed "
    "ON behavior_events(source, observed_at)",
    "CREATE INDEX IF NOT EXISTS ix_observation_retention "
    "ON observations(retention_class, observed_at)",
    "CREATE INDEX IF NOT EXISTS ix_claim_evidence_observation "
    "ON claim_evidence(observation_id)",
    "CREATE INDEX IF NOT EXISTS ix_entity_snapshot_projected "
    "ON entity_snapshots(entity_id, projected_at)",
)


def _benign_init_race(exc: BaseException) -> bool:
    text = str(exc).lower()
    return any(marker in text for marker in _BENIGN_INIT_RACE)


def _init_schema(engine: Engine) -> None:
    """create_all with retries for cross-process races (console vs collector)."""
    for attempt in range(_INIT_RETRIES):
        try:
            Base.metadata.create_all(engine)
            return
        except OperationalError as exc:
            if not _benign_init_race(exc) or attempt == _INIT_RETRIES - 1:
                raise
            time.sleep(0.2 * (attempt + 1))


def ensure_schema(engine: Engine) -> list[str]:
    """Idempotent additive migration; returns the ``table.column`` names it added."""
    added: list[str] = []
    with engine.begin() as connection:
        for table, columns in _ADDITIVE_COLUMNS.items():
            existing = {row[1] for row in
                        connection.exec_driver_sql(f"PRAGMA table_info({table})")}
            if not existing:
                continue  # table is created from scratch by create_all
            for name, ddl in columns.items():
                if name in existing:
                    continue
                try:
                    connection.exec_driver_sql(
                        f"ALTER TABLE {table} ADD COLUMN {name} {ddl}")
                except OperationalError as exc:
                    if not _benign_init_race(exc):
                        raise
                    continue  # another process added it first
                added.append(f"{table}.{name}")
        for statement in _ADDITIVE_INDEXES:
            try:
                connection.exec_driver_sql(statement)
            except OperationalError as exc:
                message = str(exc).lower()
                # Partial legacy databases may lack the table or a base
                # column the index needs; the next create_all/migration
                # cycle fills it in.
                if "no such table" in message or "no such column" in message:
                    continue
                raise
        _migrate_policy_baseline(connection)
    return added


def _migrate_policy_baseline(connection) -> None:
    """One-time policy baseline/override split (idempotent).

    Old rows have no base/override concept; their current effective value is
    the YAML baseline. Newer rows already carry base_* and only need the
    effective columns recomputed after an override change.
    """
    columns = {row[1] for row in
               connection.exec_driver_sql("PRAGMA table_info(security_policies)")}
    if not columns or "base_decision" not in columns:
        return
    connection.exec_driver_sql(
        "UPDATE security_policies SET "
        "base_decision = COALESCE(base_decision, decision), "
        "base_enabled = COALESCE(base_enabled, enabled)")
    connection.exec_driver_sql(
        "UPDATE security_policies SET "
        "decision = COALESCE(override_decision, base_decision, decision), "
        "enabled = COALESCE(override_enabled, base_enabled, enabled)")
    if "base_conditions_json" not in columns:
        return
    connection.exec_driver_sql(
        "UPDATE security_policies SET "
        "base_conditions_json = COALESCE(base_conditions_json, "
        "conditions_json, '{}')")
    connection.exec_driver_sql(
        "UPDATE security_policies SET "
        "conditions_json = COALESCE(override_conditions_json, "
        "base_conditions_json, conditions_json, '{}')")


def _apply_connection_pragmas(cursor) -> None:
    """Connection-scoped pragmas; a busy database must not kill the opener."""
    # busy_timeout must be in place first: switching a brand-new database
    # to WAL takes a brief exclusive lock and otherwise fails immediately
    # when two processes open it at the same moment.
    cursor.execute("PRAGMA busy_timeout=10000")
    # auto_vacuum is a persistent file property: a new database picks it up
    # here, while an older NONE database only switches after the maintenance
    # VACUUM. Re-applying it takes a write lock, so a long-running writer (a
    # scan reading Docker images for minutes) can hold it past busy_timeout.
    # Never take the process down for a mode the file already stores.
    try:
        cursor.execute("PRAGMA auto_vacuum=INCREMENTAL")
    except sqlite3.OperationalError as exc:
        logger.warning("auto_vacuum pragma skipped: %s", exc)
    # Keep the WAL sidecar bounded once checkpoints start truncating.
    cursor.execute("PRAGMA journal_size_limit=16777216")
    for attempt in range(5):
        try:
            cursor.execute("PRAGMA journal_mode=WAL")
            break
        except sqlite3.OperationalError as exc:
            if "locked" not in str(exc).lower() or attempt == 4:
                raise
            time.sleep(0.1 * (attempt + 1))


def make_engine(db_path) -> Engine:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    engine = create_engine(f"sqlite:///{path}", connect_args={"timeout": 10})

    @event.listens_for(engine, "connect")
    def _pragmas(dbapi_connection, _record):
        cursor = dbapi_connection.cursor()
        try:
            _apply_connection_pragmas(cursor)
        finally:
            cursor.close()

    _init_schema(engine)
    ensure_schema(engine)
    return engine
