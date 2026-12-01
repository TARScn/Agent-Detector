"""MonitorManager contract: suppression window, one-shot iterations, status.

Replaces the skipped ``test_monitor_service.py`` module with a DB-backed but
network-free test.
"""
from __future__ import annotations

from types import SimpleNamespace

from agent_detector.monitoring.services import monitor as monitor_module
from agent_detector.monitoring.services.monitor import MonitorManager
from agent_detector.storage.database import make_engine


class _NoPorts:
    def resolve(self, host, port):
        return None


def _manager(tmp_path, monkeypatch) -> MonitorManager:
    monkeypatch.setattr(monitor_module, "collect_outbound", lambda: [])
    monkeypatch.setattr(monitor_module, "resolve_process_names", lambda pids: {})
    monkeypatch.setattr(monitor_module, "resolve_known_hosts", lambda hosts: {})
    engine = make_engine(tmp_path / "db.sqlite3")
    manager = MonitorManager(engine, interval=1.0, suppress_seconds=30,
                             port_resolver=_NoPorts())
    manager._dns = SimpleNamespace(
        running=True, start=lambda: None, close=lambda: None,
        snapshot=lambda: {}, entry_count=0)
    return manager


def test_status_has_the_console_contract_shape(tmp_path, monkeypatch):
    manager = _manager(tmp_path, monkeypatch)
    try:
        status = manager.status()
        assert status["running"] is False
        assert status["interval"] == 1.0
        assert status["suppress_seconds"] == 30
        assert status["iterations"] == 0 and status["hits"] == 0
        assert isinstance(status["rules_errors"], list)
        assert status["known_llm_hosts"] >= 1
    finally:
        manager.close()


def test_configure_applies_both_knobs_without_a_restart(tmp_path, monkeypatch):
    manager = _manager(tmp_path, monkeypatch)
    try:
        status = manager.configure(interval=2.5, suppress_seconds=5)
        assert status["interval"] == 2.5
        assert status["suppress_seconds"] == 5
    finally:
        manager.close()


def test_run_once_without_connections_advances_counters(tmp_path, monkeypatch):
    manager = _manager(tmp_path, monkeypatch)
    try:
        assert manager.run_once() == []
        assert manager.iterations == 1
        assert manager.hits == 0
    finally:
        manager.close()
