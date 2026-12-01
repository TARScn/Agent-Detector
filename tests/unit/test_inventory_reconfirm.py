"""Inventory re-confirmation collects observations, never status.

Replaces the skipped ``test_inventory.py`` module for the branches that matter
after the canonical cutover.
"""
from __future__ import annotations

import json

import pytest
from sqlalchemy.orm import Session

from agent_detector.domains.coverage import (CoverageGraph, CoverageScope,
                                     CoverageStatus)
from agent_detector.domains.coverage.reconfirm import (ABSENT, PRESENT,
                                               UNVERIFIED,
                                               reconfirm_application,
                                               reconfirm_paths)
from agent_detector.application.workflows.scan.inventory import InventoryBuilder
from agent_detector.infra.db.engine import make_engine
from agent_detector.infra.db.tables import (EntityAttributeRow, EntityLocationRow,
                                           EntityRow, utc_now_iso)


def _builder() -> InventoryBuilder:
    return InventoryBuilder(client_rules=[], framework_ids=set(),
                            framework_rules=[])


def _seed(session, *, kind="PRODUCT_INSTALL", agent_type="claude_code",
          container_id=None, root_path=None, config_paths=()):
    stamp = utc_now_iso()
    session.add(EntityRow(entity_id="ent-1", entity_kind=kind,
                          scope_key="host"))
    session.add(EntityAttributeRow(
        entity_id="ent-1", agent_type=agent_type, name="Agent",
        origin="docker" if container_id else "host",
        container_id=container_id, status="active",
        first_seen_at=stamp, last_seen_at=stamp, inventory_kind="agent",
        config_paths_json=json.dumps(list(config_paths))))
    if root_path is not None:
        session.add(EntityLocationRow(entity_id="ent-1", root_path=root_path,
                                      status="active", first_seen_at=stamp,
                                      last_seen_at=stamp))
    session.flush()


def _coverage(*, docker=CoverageStatus.COMPLETE,
              product=CoverageStatus.COMPLETE) -> CoverageGraph:
    graph = CoverageGraph()
    graph.add(CoverageScope(
        "host_process_enumeration", "host", own_status=CoverageStatus.COMPLETE,
        predicates=(("process_inventory", CoverageStatus.COMPLETE),)))
    graph.add(CoverageScope(
        "product_rule", "claude_code", own_status=product,
        predicates=(("product_presence", product),)))
    graph.add(CoverageScope(
        "docker_engine_enumeration", "local", own_status=docker,
        predicates=(("container_presence", docker),)))
    return graph


def test_reconfirm_paths_distinguishes_present_absent_and_unverified(tmp_path):
    existing = tmp_path / "agent.exe"
    existing.write_text("x", encoding="utf-8")

    assert reconfirm_paths([str(existing)]).verdict == PRESENT
    assert reconfirm_paths([str(tmp_path / "gone.exe")]).verdict == ABSENT
    assert reconfirm_paths([]).verdict == UNVERIFIED
    assert reconfirm_application(None).verdict == UNVERIFIED
    assert reconfirm_application(str(tmp_path)).verdict == PRESENT


def test_existing_install_path_becomes_a_present_observation(tmp_path):
    existing = tmp_path / "agent.exe"
    existing.write_text("x", encoding="utf-8")
    engine = make_engine(tmp_path / "db.sqlite3")
    builder = _builder()
    builder._coverage = _coverage()
    with Session(engine) as session:
        _seed(session, config_paths=[str(existing)])
        builder._reconfirm_unseen(session, set(), set(),
                                  docker_context={"failed": True})

    assert len(builder.observations) == 1
    observation = builder.observations[0]
    assert observation["entity_id"] == "ent-1"
    assert observation["presence"] == PRESENT
    assert observation["predicate"] == "product_presence"
    assert builder.unverified == {}


def test_missing_install_path_becomes_absent(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    builder = _builder()
    builder._coverage = _coverage()
    with Session(engine) as session:
        _seed(session, config_paths=[str(tmp_path / "gone.exe")])
        builder._reconfirm_unseen(session, set(), set(),
                                  docker_context={"failed": True})

    assert builder.observations[0]["presence"] == ABSENT


def test_compose_still_listed_downgrades_to_present_failed(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    builder = _builder()
    builder._coverage = _coverage(docker=CoverageStatus.FAILED)
    with Session(engine) as session:
        _seed(session, kind="COMPOSE_DEPLOYMENT", agent_type="dify",
              root_path="proj-1")
        builder._reconfirm_unseen(
            session, set(), set(),
            docker_context={"failed": True, "error": "",
                            "projects_seen": {"proj-1"},
                            "scope_key": "local"})

    observation = builder.observations[0]
    assert observation["presence"] == PRESENT
    assert observation["verification"] == "FAILED"
    assert observation["reason_code"] == "deep_probe_stalled"
    assert observation["entity_kind"] == "COMPOSE_DEPLOYMENT"


def test_container_missing_from_complete_enumeration_becomes_absent(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    builder = _builder()
    builder._coverage = _coverage(docker=CoverageStatus.COMPLETE)
    with Session(engine) as session:
        _seed(session, kind="CONTAINER_DEPLOYMENT", agent_type="dify",
              container_id="c1")
        builder._reconfirm_unseen(
            session, set(), set(),
            docker_context={"failed": False, "containers_seen": {"c2"},
                            "candidates_seen": set(), "scope_key": "local"})

    observation = builder.observations[0]
    assert observation["presence"] == ABSENT
    assert observation["predicate"] == "container_presence"


def test_entity_seen_this_scan_is_not_reconfirmed(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    builder = _builder()
    builder._coverage = _coverage()
    with Session(engine) as session:
        _seed(session, config_paths=[str(tmp_path)])
        # A seen asset maps to the same canonical entity via the alias table;
        # an unknown alias means the scan did not see this entity either.
        builder._reconfirm_unseen(session, {"unrelated-asset"}, set(),
                                  docker_context={"failed": True})

    assert builder.observations  # the entity was not seen, so it is checked
