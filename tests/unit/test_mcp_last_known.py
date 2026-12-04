"""MCP probe failures keep the last verified protocol/server identity."""
from __future__ import annotations

from sqlalchemy.orm import Session

from agent_detector.contracts.enums import AssetState, AssetType
from agent_detector.contracts.models import DetectedAsset, VersionInfo
from agent_detector.infra.db.engine import make_engine
from agent_detector.infra.db.repositories.mcp_repository import McpConfigRefRepository
from agent_detector.infra.db.tables import (McpConfigRefRow,
                                           McpToolSnapshotRow)


def _ref(session):
    repo = McpConfigRefRepository(session)
    ref_id = repo.upsert_ref(ref_id="ref-1", entity_id="ent-1",
                             client="claude_code", server_name="clean",
                             config_path="/home/u/.claude.json",
                             transport="http", endpoint="http://127.0.0.1:1/mcp")
    return repo, ref_id


def test_failed_probe_preserves_last_verified_identity(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    with Session(engine) as session:
        repo, ref_id = _ref(session)
        repo.set_probe_result(ref_id, probe_status="verified",
                              protocol_version="2026-07-28",
                              server_info="clean-server 1.0",
                              detail="ok", verified=True)
        row = session.get(McpConfigRefRow, ref_id)
        assert row.probe_verification == "VERIFIED"
        assert row.last_verified_protocol_version == "2026-07-28"

        repo.set_probe_result(ref_id, probe_status="timeout",
                              detail="timeout", verified=False)
        row = session.get(McpConfigRefRow, ref_id)
        assert row.probe_status == "timeout"
        assert row.probe_verification == "UNVERIFIED"
        assert row.protocol_version == ""          # this round said nothing
        assert row.last_verified_protocol_version == "2026-07-28"
        assert row.last_verified_server_info == "clean-server 1.0"
        assert row.last_verified_at


def test_repeated_failure_does_not_erase_history(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    with Session(engine) as session:
        repo, ref_id = _ref(session)
        repo.set_probe_result(ref_id, probe_status="verified",
                              protocol_version="v1", server_info="srv",
                              verified=True)
        for status in ("timeout", "error", "unauthorized"):
            repo.set_probe_result(ref_id, probe_status=status, verified=False)
        row = session.get(McpConfigRefRow, ref_id)
        assert row.last_verified_protocol_version == "v1"
        assert row.last_verified_server_info == "srv"


def test_not_attempted_is_explicit_and_keeps_history(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    with Session(engine) as session:
        repo, ref_id = _ref(session)
        repo.set_probe_result(ref_id, probe_status="verified",
                              protocol_version="v2", server_info="srv2",
                              verified=True)
        repo.set_probe_result(ref_id, probe_status="not_attempted",
                              detail="本轮未探测", verified=False)
        row = session.get(McpConfigRefRow, ref_id)
        assert row.probe_status == "not_attempted"
        assert row.probe_verification == "UNVERIFIED"
        assert row.last_verified_protocol_version == "v2"
