"""Behavior ingest channel contract that survives the v12 test removal.

The detailed switch tests live in ``test_ingest_switch.py``; these pin the
mode/source surface and constructor validation.
"""
from __future__ import annotations

import pytest

from agent_detector.monitoring.services.ingest import (MODES,
                                                       BehaviorIngestError,
                                                       BehaviorIngestService,
                                                       default_mode)
from agent_detector.storage.database import make_engine


def test_default_mode_is_a_known_channel():
    assert default_mode() in MODES


def test_unknown_mode_is_rejected_before_any_thread_starts(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    with pytest.raises(BehaviorIngestError):
        BehaviorIngestService(engine, mode="bogus")


def test_tetragon_source_and_log_path_are_channel_specific(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    log = tmp_path / "events.json"
    log.write_text("", encoding="utf-8")
    service = BehaviorIngestService(engine, mode="tetragon", log_path=log,
                                    process_snapshot=lambda: [])
    try:
        assert service.source == "tetragon"
        status = service.status()
        for key in ("running", "mode", "log_path", "batches", "records_read",
                    "facts", "events", "last_error"):
            assert key in status
        assert status["running"] is False
    finally:
        service.close()


def test_poll_source_is_not_misreported_as_auditd(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    service = BehaviorIngestService(engine, mode="poll",
                                    process_snapshot=lambda: [])
    try:
        assert service.source == "poll"
    finally:
        service.close()
