"""A new discovery source plugs into the registry without touching the workflow."""
from __future__ import annotations

import sqlite3

from agent_detector.application.workflows.scan_workflow import ScanWorkflow
from agent_detector.contracts.discovery import DiscoveryContribution
from agent_detector.contracts.models import DetectedAsset, HostFacts, VersionInfo
from agent_detector.contracts.enums import AssetState, AssetType
from agent_detector.domains.discovery.providers import ProviderRegistry
from agent_detector.infra.db.engine import make_engine


class _FakeProvider:
    name = "fake-source"

    def collect(self, ctx):
        return DiscoveryContribution(
            provider=self.name,
            assets=[DetectedAsset(
                asset_id="fake--1", name="Fake Agent",
                asset_type=AssetType.AGENT_CLIENT,
                states={AssetState.RUNNING}, confidence=0.9,
                version=VersionInfo.unknown(), detector="fake-source")],
            stats={"fake": 1})


def test_registry_provider_runs_without_workflow_changes(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    workflow = ScanWorkflow(
        engine, detectors=[], framework_rules=[],
        docker_enabled=False, facts_provider=lambda: HostFacts("host", (), ()),
        providers=ProviderRegistry([_FakeProvider()]))

    result = workflow.run(active=False)

    assert result["detections"] == 1
    assert result["entity_summaries"][0]["name"] == "Fake Agent"


def test_registry_keeps_contributions_in_order():
    registry = ProviderRegistry([_FakeProvider(), _FakeProvider()])
    names = [provider.name for provider in registry.providers()]
    assert names == ["fake-source", "fake-source"]


def test_provider_phase_does_not_pin_the_write_lock(tmp_path):
    db_path = tmp_path / "db.sqlite3"
    engine = make_engine(db_path)
    observed = {}

    class _LockProbeProvider:
        name = "lock-probe"

        def collect(self, ctx):
            # A second process (the collector) must be able to start a write
            # while Docker collection is still running.
            other = sqlite3.connect(db_path, timeout=0.2)
            try:
                other.execute("BEGIN IMMEDIATE")
                other.execute("ROLLBACK")
                observed["free"] = True
            except sqlite3.OperationalError as exc:
                observed["error"] = str(exc)
            finally:
                other.close()
            return DiscoveryContribution(provider=self.name)

    workflow = ScanWorkflow(
        engine, detectors=[], framework_rules=[],
        docker_enabled=False, facts_provider=lambda: HostFacts("host", (), ()),
        providers=ProviderRegistry([_LockProbeProvider()]))

    workflow.run(active=False)

    assert observed == {"free": True}
