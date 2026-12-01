"""Protection projection: only verified enforcement may claim PROTECTED.

Replaces the v12-era skipped ``test_agent_view.py`` (its ``merge_agent_rows``
target no longer exists).
"""
from __future__ import annotations

import pytest

from agent_detector.application.queries.protection import attach_protection, protection_view


def test_enforcement_verified_is_the_only_protected_path():
    row = {"snapshot_hook_state": "ENFORCEMENT_VERIFIED"}
    view = protection_view(row, telemetry_running=False)
    assert view["summary"] == "PROTECTED"
    assert view["basis"]["enforcement_verified"] is True


@pytest.mark.parametrize("hook_state", ["CONFIGURED", "HOOK_OBSERVED"])
def test_configured_or_observed_hook_is_monitor_only(hook_state):
    view = protection_view({"snapshot_hook_state": hook_state},
                           telemetry_running=True)
    assert view["summary"] == "MONITOR_ONLY"
    assert view["basis"]["enforcement_verified"] is False


def test_partial_hook_depends_on_telemetry():
    assert protection_view({"snapshot_hook_state": "PARTIAL"},
                           telemetry_running=True)["summary"] == "MONITOR_ONLY"
    assert protection_view({"snapshot_hook_state": "PARTIAL"},
                           telemetry_running=False)["summary"] == "UNKNOWN"


def test_not_configured_without_telemetry_is_unprotected():
    view = protection_view({"snapshot_hook_state": "NOT_CONFIGURED"},
                           telemetry_running=False)
    assert view["summary"] == "UNPROTECTED"


def test_unknown_state_is_unknown():
    assert protection_view({}, telemetry_running=True)["summary"] == "UNKNOWN"


def test_attach_protection_mutates_every_row():
    rows = [{"snapshot_hook_state": "CONFIGURED"},
            {"snapshot_hook_state": "NOT_CONFIGURED"}]
    result = attach_protection(rows, telemetry_running=False,
                               telemetry_scope="global")
    assert result is rows
    assert [row["protection"]["summary"] for row in rows] == [
        "MONITOR_ONLY", "UNPROTECTED"]
    assert rows[0]["protection"]["basis"]["telemetry_scope"] == "global"
