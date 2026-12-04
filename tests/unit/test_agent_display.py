"""Display derivations used by the asset list/detail contract."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from agent_detector.application.queries import agent_display
from agent_detector.application.queries.protection import protection_view


def _row(**overrides) -> dict:
    row = {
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
        "protection": {"hook_state": "UNKNOWN", "display": "UNKNOWN"},
    }
    row.update(overrides)
    return row


def test_run_state_mapping():
    assert agent_display.run_state(_row(agent_status="RUNNING",
                                        presence="PRESENT")) == "RUNNING"
    assert agent_display.run_state(_row(agent_status="CONFIGURED",
                                        presence="PRESENT")) == "READY"
    assert agent_display.run_state(_row(agent_status="INSTALLED",
                                        presence="PRESENT")) == "INSTALLED_ONLY"
    assert agent_display.run_state(_row(agent_status="CONFIGURED",
                                        presence="ABSENT")) == "GONE"
    assert agent_display.run_state(_row(agent_status="UNKNOWN",
                                        presence="PRESENT")) == "UNIDENTIFIED"
    assert agent_display.run_state(_row(agent_status=None)) == "NOT_PROJECTED"


def test_protection_display_mapping():
    def display(hook_state: str, *, telemetry: bool = False) -> str:
        view = protection_view({"snapshot_hook_state": hook_state},
                               telemetry_running=telemetry)
        return view["display"]

    assert display("ENFORCEMENT_VERIFIED") == "ENFORCED"
    assert display("HOOK_OBSERVED") == "ATTACHED_OBSERVED"
    assert display("CONFIGURED") == "ATTACHED_UNTRIGGERED"
    assert display("PARTIAL") == "ATTACH_FAULT"
    assert display("CONFLICT", telemetry=True) == "ATTACH_FAULT"
    assert display("NOT_CONFIGURED", telemetry=True) == "MONITOR_ONLY"
    assert display("NOT_CONFIGURED") == "UNPROTECTED"
    assert display("UNKNOWN") == "UNKNOWN"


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
    assert agent_display.attention_reasons(watch) == ["watch"]
    assert agent_display.bucket(watch) == "attention"

    conflict = _row(status_basis={"conflicts": ["running"]})
    assert "evidence_conflict" in agent_display.attention_reasons(conflict)

    alias = _row(entity_alias_status="CONFLICT")
    assert "identity_conflict" in agent_display.attention_reasons(alias)

    fault = _row(protection={"hook_state": "PARTIAL", "display": "ATTACH_FAULT"})
    assert "hook_attach_fault" in agent_display.attention_reasons(fault)
    assert agent_display.bucket(fault) == "attention"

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
        protection={"hook_state": "CONFIGURED",
                    "display": "ATTACHED_UNTRIGGERED"}))
    assert row["run_state"] == "READY"
    assert row["protection_display"] == "ATTACHED_UNTRIGGERED"
    assert row["freshness_notice"]["code"] == "stale_result"
    assert row["attention_reasons"] == ["watch"]
    assert row["bucket"] == "attention"
