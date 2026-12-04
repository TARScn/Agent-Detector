"""MCP evidence replay rebuilds refs, probe state and tool snapshots."""
from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from agent_detector.application.workflows.replay_workflow import replay_scan_evidence
from agent_detector.application.workflows.scan.evidence import write_scan_evidence
from agent_detector.domains.discovery.probes.mcp_protocol import McpProbeResult
from agent_detector.domains.discovery.sources.mcp import McpConfigReference
from agent_detector.infra.db.engine import make_engine
from agent_detector.infra.db.repositories.scan_repository import ScanRepository
from agent_detector.infra.db.tables import McpConfigRefRow, McpToolSnapshotRow

REF = McpConfigReference(
    client="claude_code", name="clean", scope="user",
    config_path="/home/u/.claude.json", transport="http",
    endpoint="http://127.0.0.1:1/mcp", enabled="true", config_digest="d1")
PROBE = McpProbeResult(
    ref=REF, status="verified", protocol_version="2026-07-28",
    server_info="clean-server 1.0", detail="ok",
    tools=({"name": "echo", "desc_hash": "dh", "schema_hash": "sh",
            "hidden_chars": 0, "injection_indicators": {},
            "poisoned": False},))


def test_replay_rebuilds_mcp_refs_and_probe_state(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    with Session(engine) as session:
        scan_repo = ScanRepository(session)
        source = scan_repo.create("agent+traffic")
        target = scan_repo.create("agent")
        write_scan_evidence(
            session, scan_id=source, assets=[], inventory=[],
            coverage_summary={}, rule_digests={}, framework_ids=set(),
            host_key="host-1", engine_key="engine-1",
            docker_scope_key="local", mcp_refs=[REF], mcp_probes=[PROBE])
        session.commit()

        stats = replay_scan_evidence(session, source, target)
        session.commit()

        assert stats["replayed_mcp_refs"] == 1
        refs = session.scalars(select(McpConfigRefRow)).all()
        assert len(refs) == 1
        assert refs[0].probe_status == "verified"
        assert refs[0].probe_verification == "VERIFIED"
        assert refs[0].last_verified_protocol_version == "2026-07-28"
        assert refs[0].last_verified_server_info == "clean-server 1.0"
        assert session.scalar(select(func.count()).select_from(
            McpToolSnapshotRow)) == 1


def test_replay_keeps_last_known_after_a_failed_probe(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    with Session(engine) as session:
        scan_repo = ScanRepository(session)
        source = scan_repo.create("agent+traffic")
        target = scan_repo.create("agent")
        write_scan_evidence(
            session, scan_id=source, assets=[], inventory=[],
            coverage_summary={}, rule_digests={}, framework_ids=set(),
            host_key="host-1", engine_key="engine-1",
            docker_scope_key="local", mcp_refs=[REF], mcp_probes=[PROBE])
        failed = McpProbeResult(ref=REF, status="timeout", detail="timeout")
        second = scan_repo.create("agent+traffic")
        write_scan_evidence(
            session, scan_id=second, assets=[], inventory=[],
            coverage_summary={}, rule_digests={}, framework_ids=set(),
            host_key="host-1", engine_key="engine-1",
            docker_scope_key="local", mcp_refs=[REF], mcp_probes=[failed])
        session.commit()

        replay_scan_evidence(session, second, target)
        session.commit()
        row = session.scalars(select(McpConfigRefRow)).one()
        assert row.probe_status == "timeout"
        assert row.probe_verification == "UNVERIFIED"
        assert row.last_verified_protocol_version == "2026-07-28"
