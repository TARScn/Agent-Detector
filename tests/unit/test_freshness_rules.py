"""Pure snapshot freshness/degradation: no database."""
from __future__ import annotations

from agent_detector.contracts.freshness import (degrade_snapshot,
                                                evaluate_snapshot_freshness)
from agent_detector.contracts.state import SnapshotDTO


def _snapshot(**overrides):
    values = dict(
        entity_id="ent-1", generation_id=5, agent_status="RUNNING",
        status_basis={"basis_version": 3, "running": True,
                      "reason": "本轮观察到运行证据"},
        hook_state="CONFIGURED", removal_verdict="NONE",
        presence="PRESENT", verification="VERIFIED", lifecycle="ACTIVE",
        reason_code="running_verified", last_known_status="CONFIGURED",
        owner_scope_type="product_rule", owner_scope_key="claude_code",
        projected_at="2026-11-01T00:00:00+00:00")
    values.update(overrides)
    return SnapshotDTO(**values)


def test_owner_scope_run_makes_a_snapshot_current():
    snapshot = _snapshot()
    scope_runs = {("product_rule", "claude_code"): 5}
    assert evaluate_snapshot_freshness(snapshot, 9, scope_runs)


def test_owner_scope_that_did_not_rerun_is_stale():
    snapshot = _snapshot()
    scope_runs = {("product_rule", "claude_code"): 6}
    assert not evaluate_snapshot_freshness(snapshot, 6, scope_runs)


def test_missing_owner_scope_falls_back_to_global_generation():
    snapshot = _snapshot()
    assert evaluate_snapshot_freshness(snapshot, 5, {})
    assert not evaluate_snapshot_freshness(snapshot, 6, {})


def test_stale_snapshot_degrades_to_durable_and_marks_reason():
    view = degrade_snapshot(_snapshot(), current=False)
    assert view.agent_status == "CONFIGURED"
    assert view.verification == "STALE"
    assert view.reason_code == "stale_snapshot"
    assert view.status_basis["reason_code"] == "stale_snapshot"
    assert view.status_basis["verified"] is False


def test_stale_running_is_never_projected_as_running():
    view = degrade_snapshot(_snapshot(last_known_status="UNKNOWN",
                                      agent_status="RUNNING"), current=False)
    assert view.agent_status == "UNKNOWN"


def test_current_running_without_verification_is_demoted():
    view = degrade_snapshot(
        _snapshot(verification="FAILED", last_known_status="INSTALLED"),
        current=True)
    assert view.agent_status == "INSTALLED"


def test_legacy_false_basis_is_normalized_to_tri_state():
    view = degrade_snapshot(
        _snapshot(status_basis={"installed": False, "configured": False,
                                "running": False}),
        current=True)
    assert view.status_basis["installed"] is None
    assert view.status_basis["running"] is None


def test_missing_snapshot_has_the_documented_defaults():
    view = degrade_snapshot(None, current=False)
    assert view.agent_status is None
    assert view.presence == "UNKNOWN"
    assert view.verification == "STALE"
    assert view.lifecycle == "ACTIVE"
