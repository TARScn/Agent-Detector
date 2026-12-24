"""Protection projection: four UI states, no ambiguous fallback.

Only verified enforcement may claim 已防护; assets without a native-hook
adapter are 仅监测; hook faults are 未防护 plus a config-anomaly substate.
"""
from __future__ import annotations

import pytest

from agent_detector.application.queries.protection import (attach_protection,
                                                            protection_view)


def _view(hook_state: str, *, agent_type: str = "claude_code",
          telemetry: bool = False) -> dict:
    return protection_view(
        {"agent_type": agent_type, "snapshot_hook_state": hook_state},
        telemetry_running=telemetry)


def test_enforcement_verified_is_the_only_protected_path():
    view = _view("ENFORCEMENT_VERIFIED")
    assert view["display"] == "PROTECTED"
    assert view["summary"] == "PROTECTED"
    assert view["basis"]["enforcement_verified"] is True


@pytest.mark.parametrize("hook_state", ["CONFIGURED", "HOOK_OBSERVED"])
def test_configured_or_observed_hook_is_configured(hook_state):
    view = _view(hook_state, telemetry=True)
    assert view["display"] == "CONFIGURED"
    assert view["summary"] == "MONITOR_ONLY"
    assert view["basis"]["enforcement_verified"] is False


@pytest.mark.parametrize("hook_state", ["PARTIAL", "CONFLICT"])
def test_hook_faults_are_unprotected(hook_state):
    view = _view(hook_state, telemetry=True)
    assert view["display"] == "UNPROTECTED"
    assert view["summary"] == "UNPROTECTED"
    assert view["substate"] == hook_state


def test_not_configured_is_unprotected():
    view = _view("NOT_CONFIGURED")
    assert view["display"] == "UNPROTECTED"
    assert view["substate"] == "NOT_CONFIGURED"


@pytest.mark.parametrize("agent_type", ["n8n", "dify", "langgraph",
                                        "antigravity", ""])
def test_unsupported_assets_are_monitor_only(agent_type):
    view = _view("UNKNOWN", agent_type=agent_type)
    assert view["display"] == "MONITOR_ONLY"
    assert view["substate"] == "UNSUPPORTED"
    assert view["hook_supported"] is False


def test_supported_unknown_hook_is_unprotected_not_unknown():
    view = _view("UNKNOWN")
    assert view["display"] == "UNPROTECTED"
    assert view["substate"] == "UNKNOWN"


def test_attach_protection_mutates_every_row():
    rows = [
        {"agent_type": "claude_code", "snapshot_hook_state": "CONFIGURED"},
        {"agent_type": "n8n", "snapshot_hook_state": "UNKNOWN"},
    ]
    result = attach_protection(rows, telemetry_running=False,
                               telemetry_scope="global")
    assert result is rows
    assert [row["protection"]["display"] for row in rows] == [
        "CONFIGURED", "MONITOR_ONLY"]
    assert rows[0]["protection"]["basis"]["telemetry_scope"] == "global"
