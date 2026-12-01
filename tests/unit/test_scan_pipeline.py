"""Scan pipeline regression tests on the canonical entity read model.

Replaces the skipped ``test_scan_service.py`` module (its ``ApplicationRepository``
and legacy result keys are gone).
"""
from __future__ import annotations

from agent_detector.contracts.enums import AssetState, AssetType
from agent_detector.contracts.models import DetectedAsset, HostFacts, VersionInfo
from agent_detector.domains.discovery import stages as scan_service
from agent_detector.application.workflows.scan.runner import run_scan
from agent_detector.domains.discovery.stages import correlate_assets, merge_assets
from agent_detector.infra.db.repositories import EntityRepository
from agent_detector.infra.db.engine import make_engine


class _GoodDetector:
    name = "good"

    def __init__(self, asset):
        self.asset = asset

    def detect(self, facts):
        return [self.asset]


class _BrokenDetector:
    name = "broken"

    def detect(self, facts):
        raise RuntimeError("boom")


def _asset(asset_id="claude--1", name="Claude Code", *,
           scope_kind="user-home", states=None, ports=(), detector="good"):
    return DetectedAsset(
        asset_id=asset_id, name=name, asset_type=AssetType.AGENT_CLIENT,
        states=set(states or {AssetState.RUNNING}), confidence=0.7,
        version=VersionInfo.unknown(), evidence=[], detector=detector,
        scope_kind=scope_kind, listening_ports=list(ports))


def test_run_scan_isolates_a_failing_detector(tmp_path, monkeypatch):
    monkeypatch.setattr(scan_service, "collect_host_facts",
                        lambda: HostFacts("h", (), ()))
    monkeypatch.setattr(scan_service, "CONTROLLED_TRACE_PATH", "")
    engine = make_engine(tmp_path / "db.sqlite3")

    result = run_scan(
        engine, detectors=[_GoodDetector(_asset()), _BrokenDetector()],
        docker_enabled=False)

    assert result["status"] == "completed"
    assert result["detections"] == 1
    assert {"detector": "broken", "error": "boom"} in result["errors"]
    summary = result["entity_summaries"][0]
    assert summary["name"] == "Claude Code"
    assert summary["entity_id"]


def test_scan_stats_use_entity_id_and_keep_the_contract_keys(tmp_path, monkeypatch):
    monkeypatch.setattr(scan_service, "collect_host_facts",
                        lambda: HostFacts("h", (), ()))
    monkeypatch.setattr(scan_service, "CONTROLLED_TRACE_PATH", "")
    engine = make_engine(tmp_path / "db.sqlite3")

    result = run_scan(engine, detectors=[_GoodDetector(_asset())],
                                   docker_enabled=False)

    for key in ("scan_id", "mode", "status", "detections", "coverage",
                "observations", "mcp", "errors", "entity_inventory",
                "entity_summaries", "agent_instances"):
        assert key in result, key
    assert "assets" not in result and "asset_summaries" not in result
    assert result["entity_inventory"][0]["entity_id"] == \
        result["entity_summaries"][0]["entity_id"]

    from sqlalchemy.orm import Session
    with Session(engine) as session:
        stored = EntityRepository(session).get_agent(
            result["entity_inventory"][0]["entity_id"])
    assert stored is not None and stored["name"] == "Claude Code"


def test_merge_assets_folds_states_and_keeps_the_best_confidence():
    first = _asset(states={AssetState.RUNNING}, ports=[8080])
    second = _asset(states={AssetState.INSTALLED, AssetState.CONFIGURED},
                    ports=[9090], detector="other")
    second.confidence = 0.95

    (merged,) = merge_assets([first, second])

    assert merged.states == {AssetState.RUNNING, AssetState.INSTALLED,
                            AssetState.CONFIGURED}
    assert merged.confidence == 0.95
    assert merged.listening_ports == [8080, 9090]


def test_correlate_assets_folds_a_probe_sighting_into_its_infra_twin():
    infra = _asset("dify--compose", "Dify", scope_kind="compose",
                   states={AssetState.INSTALLED, AssetState.RUNNING})
    probe = _asset("listen-port--8080", "Dify", scope_kind="listen-port",
                   states={AssetState.RUNNING}, ports=[8080],
                   detector="http-probe")

    result = correlate_assets([infra, probe])

    assert len(result) == 1
    assert result[0].asset_id == "dify--compose"
    assert result[0].listening_ports == [8080]
