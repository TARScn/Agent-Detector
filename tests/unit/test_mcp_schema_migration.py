"""Additive schema migration for the MCP runtime/poisoning columns."""
from __future__ import annotations

import sqlite3

from agent_detector.storage.database import ensure_schema, make_engine


def _columns(connection, table: str) -> set[str]:
    return {row[1] for row in connection.exec_driver_sql(
        f"PRAGMA table_info({table})")}


def test_legacy_mcp_tables_gain_additive_columns(tmp_path):
    db = tmp_path / "legacy.sqlite3"
    connection = sqlite3.connect(db)
    connection.executescript("""
        CREATE TABLE mcp_config_refs (
            ref_id VARCHAR(96) PRIMARY KEY,
            entity_id VARCHAR(96),
            client VARCHAR(64),
            server_name VARCHAR(200),
            scope VARCHAR(16),
            config_path TEXT,
            transport VARCHAR(24),
            endpoint VARCHAR(400),
            enabled VARCHAR(16),
            config_digest VARCHAR(64),
            run_status VARCHAR(24),
            run_pids_json TEXT,
            probe_status VARCHAR(24),
            protocol_version VARCHAR(32),
            last_probe_at VARCHAR(48),
            first_seen VARCHAR(48),
            last_seen VARCHAR(48)
        );
        CREATE TABLE mcp_tool_snapshots (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ref_id VARCHAR(96),
            tool_name VARCHAR(200),
            desc_hash VARCHAR(64),
            schema_hash VARCHAR(64),
            protocol_version VARCHAR(32),
            first_seen VARCHAR(48),
            last_seen VARCHAR(48),
            UNIQUE(ref_id, tool_name)
        );
        CREATE TABLE security_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at VARCHAR(48),
            asset_id VARCHAR(96),
            agent_type VARCHAR(48),
            agent_label VARCHAR(80),
            session_id VARCHAR(96),
            event_id INTEGER,
            policy_id VARCHAR(64),
            risk_level VARCHAR(16),
            decision VARCHAR(16),
            status VARCHAR(24),
            title VARCHAR(200),
            reason TEXT,
            detail_json TEXT,
            resolved_at VARCHAR(48)
        );
    """)
    connection.commit()
    connection.close()

    engine = make_engine(db)
    with engine.connect() as connection:
        assert {"server_info", "probe_detail"} <= _columns(
            connection, "mcp_config_refs")
        assert {"hidden_chars", "injection_json", "hash_version",
                "last_changed_at"} <= _columns(connection, "mcp_tool_snapshots")
        assert {"entity_id", "dedupe_key"} <= _columns(
            connection, "security_alerts")
        indexes = {row[1] for row in connection.exec_driver_sql(
            "PRAGMA index_list(security_alerts)")}
        assert "uq_alert_dedupe" in indexes
    assert ensure_schema(engine) == []
