"""Self-built application processes become instances for behavior attribution.

A project with several matched frameworks has no framework asset that owns
``running_pids`` (RUNNING only rides the single-framework case). Without an
instance row, the behavior collector cannot attribute the project's process
tree and drops every fact as unattributed. The app asset carries the pids, so
it must register them even though it is not itself an inventory row.
"""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from agent_detector.application.workflows.scan.evidence import _write_canonical_inventory
from agent_detector.application.workflows.scan.inventory import InventoryBuilder
from agent_detector.contracts.enums import AssetState, AssetType
from agent_detector.contracts.identity import build_asset_id
from agent_detector.contracts.models import (DetectedAsset, HostFacts,
                                             ProcessInfo, VersionInfo)
from agent_detector.infra.db.engine import make_engine
from agent_detector.infra.db.tables import (AgentInstanceRow, EntityAttributeRow,
                                           EntityRow)

ROOT = "/home/dev/langflow"


def _asset(agent_key: str, name: str, asset_type: AssetType, *,
           detector: str, states: set, pids: tuple[int, ...]) -> DetectedAsset:
    return DetectedAsset(
        scope_kind="project", identity_scope=ROOT,
        asset_id=build_asset_id("host", agent_key, f"project:{ROOT}"),
        name=name, asset_type=asset_type, states=set(states),
        confidence=0.8, version=VersionInfo.unknown(), evidence=[],
        running_pids=list(pids), detector=detector,
        executable=f"{ROOT}/.venv/bin/python")


def test_application_processes_register_instances_without_an_extra_row(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    app = _asset("langflow", "langflow", AssetType.AI_APPLICATION,
                 detector="frameworks",
                 states={AssetState.INSTALLED, AssetState.RUNNING}, pids=(501,))
    framework = _asset("langchain", "LangChain", AssetType.AGENT_RUNTIME,
                       detector="langchain", states={AssetState.INSTALLED},
                       pids=())
    facts = HostFacts("host", processes=(ProcessInfo(
        pid=501, name="python", cmdline=("langflow", "run"),
        create_time=1700000000.25, cwd=ROOT,
        exe=f"{ROOT}/.venv/bin/python"),), sockets=())
    builder = InventoryBuilder(manifests=[], framework_ids={"langchain"},
                               framework_rules=[])

    with Session(engine) as session:
        seen = builder.apply_scan(
            session, [app, framework], facts,
            app_links={framework.asset_id: {"app_id": app.asset_id,
                                            "app_name": "langflow"}},
            mcp_refs=[])
        session.commit()
        instances = list(session.scalars(select(AgentInstanceRow)))

    # The app stays out of the agent list; only the framework is a row.
    assert [row["asset_id"] for row in seen] == [framework.asset_id]
    # But its processes anchor attribution through the shared project entity.
    assert len(instances) == 1
    assert instances[0].asset_id == app.asset_id
    assert instances[0].pid == 501
    assert instances[0].status == "running"


def test_application_instances_bind_to_the_shared_entity(tmp_path):
    """The app asset is not an inventory row, so the canonical writer used to
    skip it and leave its instance rows with entity_id=NULL — invisible to
    the attribution pid map. It must bind instances without creating an
    Agent-list attribute row."""
    engine = make_engine(tmp_path / "db.sqlite3")
    app = _asset("langflow", "langflow", AssetType.AI_APPLICATION,
                 detector="frameworks",
                 states={AssetState.INSTALLED, AssetState.RUNNING}, pids=(501,))

    with Session(engine) as session:
        session.add(EntityRow(entity_id="ent-1",
                              entity_kind="SELF_BUILT_APPLICATION",
                              scope_key="host"))
        session.add(AgentInstanceRow(instance_id="inst-1",
                                     asset_id=app.asset_id,
                                     agent_type="frameworks", pid=501,
                                     status="running"))
        session.flush()
        stats: dict = {}
        _write_canonical_inventory(session, [app], [],
                                   {app.asset_id: "ent-1"}, stats)
        session.commit()
        instance = session.get(AgentInstanceRow, "inst-1")
        assert instance.entity_id == "ent-1"
        assert session.get(EntityAttributeRow, "ent-1") is None
        assert stats["instance_refs"] == 1
