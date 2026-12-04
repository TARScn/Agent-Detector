"""Display derivations used by the asset list/detail contract."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from agent_detector.application.queries import agent_display
from agent_detector.application.queries.protection import protection_view


def _row(**overrides) -> dict:
    row = {
        "agent_type": "claude_code",
        "agent_status": "UNKNOWN",
        "presence": "UNKNOWN",
        "verification": "STALE",
        "lifecycle": "ACTIVE",
        "entity_kind": "PRODUCT_INSTALL",
        "snapshot_generation_id": 3,
        "snapshot_current": True,
        "snapshot_projected_at": "2026-12-04T00:00:00+00:00",
        "reason_code": "no_new_evidence",
        "status_basis": {},
        "entity_alias_status": "OK",
        "protection": {"hook_state": "UNKNOWN", "display": "UNPROTECTED",
                       "substate": "UNKNOWN"},
    }
    row.update(overrides)
    return row


def test_run_state_mapping():
    assert agent_display.run_state(_row(agent_status="RUNNING",
                                        presence="PRESENT")) == "RUNNING"
    assert agent_display.run_state(_row(agent_status="CONFIGURED",
                                        presence="PRESENT")) == "STOPPED"
    assert agent_display.run_state(_row(agent_status="INSTALLED",
                                        presence="PRESENT")) == "STOPPED"
    assert agent_display.run_state(_row(agent_status="UNKNOWN",
                                        presence="PRESENT")) == "STOPPED"
    assert agent_display.run_state(_row(agent_status=None)) == "STOPPED"
    assert agent_display.run_state(_row(agent_status="RUNNING",
                                        presence="ABSENT")) == "REMOVED"


def test_residual_config_only_for_installed_false_and_configured_true():
    assert agent_display.residual_config(
        _row(status_basis={"installed": False, "configured": True})) is True
    assert agent_display.residual_config(
        _row(status_basis={"installed": True, "configured": True})) is False
    assert agent_display.residual_config(
        _row(status_basis={"installed": False, "configured": False})) is False
    assert agent_display.residual_config(_row()) is False


def test_protection_display_mapping():
    def view(agent_type: str, hook_state: str) -> dict:
        return protection_view(
            {"agent_type": agent_type, "snapshot_hook_state": hook_state},
            telemetry_running=False)

    assert view("claude_code", "ENFORCEMENT_VERIFIED")["display"] == "PROTECTED"
    assert view("claude_code", "CONFIGURED")["display"] == "CONFIGURED"
    assert view("claude_code", "HOOK_OBSERVED")["display"] == "CONFIGURED"
    assert view("claude_code", "PARTIAL")["display"] == "UNPROTECTED"
    assert view("claude_code", "CONFLICT")["display"] == "UNPROTECTED"
    assert view("claude_code", "NOT_CONFIGURED")["display"] == "UNPROTECTED"
    assert view("claude_code", "UNKNOWN")["display"] == "UNPROTECTED"

    for agent_type in ("n8n", "dify", "langgraph", "antigravity", ""):
        result = view(agent_type, "UNKNOWN")
        assert result["display"] == "MONITOR_ONLY"
        assert result["substate"] == "UNSUPPORTED"
        assert result["summary"] == "MONITOR_ONLY"


def test_partial_and_conflict_are_attention_items():
    for hook_state in ("PARTIAL", "CONFLICT"):
        protection = protection_view(
            {"agent_type": "claude_code", "snapshot_hook_state": hook_state},
            telemetry_running=False)
        row = agent_display.enrich_agent_row(_row(protection=protection))
        assert row["protection_display"] == "UNPROTECTED"
        assert "hook_attach_fault" in row["attention_reasons"]
        assert row["bucket"] == "attention"


def test_freshness_notice_is_silent_when_verified():
    assert agent_display.freshness_notice(_row(verification="VERIFIED")) is None


def test_freshness_notice_codes_and_age():
    now = datetime(2026, 12, 4, 1, 0, tzinfo=timezone.utc)
    projected = (now - timedelta(minutes=5)).isoformat(timespec="seconds")

    assert agent_display.freshness_notice(
        _row(snapshot_generation_id=None), now=now)["code"] == "not_projected"

    notice = agent_display.freshness_notice(
        _row(snapshot_current=False, verification="STALE",
             snapshot_projected_at=projected), now=now)
    assert notice["code"] == "stale_snapshot"
    assert notice["age_seconds"] == 300

    assert agent_display.freshness_notice(
        _row(verification="PARTIAL"), now=now)["code"] == "partial_scan"
    assert agent_display.freshness_notice(
        _row(verification="STALE"), now=now)["code"] == "stale_result"
    assert agent_display.freshness_notice(
        _row(verification="NOT_CHECKED"), now=now)["code"] == "not_scanned"
    failed = agent_display.freshness_notice(
        _row(verification="FAILED", reason_code="", status_basis={
            "unverified_code": "deep_probe_stalled",
            "reason_code": ""}), now=now)
    assert failed["code"] == "scan_failed"
    assert failed["reason_code"] == "deep_probe_stalled"


def test_attention_reasons_and_buckets_are_exclusive():
    watch = _row(lifecycle="WATCH")
    assert "watch" in agent_display.attention_reasons(watch)
    assert agent_display.bucket(watch) == "attention"

    conflict = _row(status_basis={"conflicts": ["running"]})
    assert "evidence_conflict" in agent_display.attention_reasons(conflict)

    alias = _row(entity_alias_status="CONFLICT")
    assert "identity_conflict" in agent_display.attention_reasons(alias)

    clean = _row(agent_status="RUNNING", presence="PRESENT",
                 verification="VERIFIED")
    assert agent_display.attention_reasons(clean) == []
    assert agent_display.bucket(clean) == "current"

    archived = _row(lifecycle="ARCHIVED")
    assert agent_display.bucket(archived) == "archived"


def test_enrich_agent_row_sets_all_fields():
    row = agent_display.enrich_agent_row(_row(
        agent_status="CONFIGURED", presence="PRESENT",
        verification="STALE", lifecycle="WATCH",
        status_basis={"installed": False, "configured": True},
        protection={"hook_state": "CONFIGURED", "display": "CONFIGURED",
                    "substate": "CONFIGURED"}))
    assert row["run_state"] == "STOPPED"
    assert row["residual_config"] is True
    assert row["protection_display"] == "CONFIGURED"
    assert row["protection_substate"] == "CONFIGURED"
    assert row["freshness_notice"]["code"] == "stale_result"
    assert row["attention_reasons"] == ["watch"]
    assert row["bucket"] == "attention"
