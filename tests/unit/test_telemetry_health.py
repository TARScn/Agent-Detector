"""A running but unhealthy active channel is DOWN, and health degrades."""
from __future__ import annotations

from types import SimpleNamespace

from agent_detector.application.queries.telemetry_query import telemetry_status


def _services(behavior):
    return SimpleNamespace(
        ingest=object(),
        monitor=SimpleNamespace(status=lambda: {"running": False, "hits": 0,
                                                "iterations": 0}),
        behavior_status=lambda: behavior)


def test_unhealthy_active_channel_is_down_and_degrades_health():
    status = telemetry_status(_services({
        "running": True, "mode": "poll", "log_readable": False,
        "last_error": "reader died", "events": 3, "status_age_seconds": 1.0,
        "last_event_at": None, "batches": 1, "records_read": 1,
    }))
    channels = {item["id"]: item for item in status["channels"]}
    assert channels["poll"]["state"] == "DOWN"
    assert status["health"]["state"] == "DEGRADED"
    assert any("poll" in item for item in status["health"]["basis"])


def test_healthy_active_channel_is_running_and_ok():
    status = telemetry_status(_services({
        "running": True, "mode": "poll", "log_readable": True,
        "last_error": None, "events": 3, "status_age_seconds": 1.0,
        "last_event_at": None, "batches": 1, "records_read": 1,
    }))
    channels = {item["id"]: item for item in status["channels"]}
    assert channels["poll"]["state"] == "RUNNING"
    assert status["health"]["state"] == "OK"
