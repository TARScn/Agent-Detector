"""Runtime settings: one stored row per knob, honoured where it is consumed."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from agent_detector.domains.correlation import DockerPortResolver
from agent_detector.infra.config import (ALERT_RISK_LEVEL, BEHAVIOR_SUPPRESS_SECONDS,
                                        MONITOR_INTERVAL, MONITOR_SUPPRESS_SECONDS,
                                        OBSERVATION_RETENTION_DAYS)
from agent_detector.domains.monitoring.detection.process_graph import ProcessGraph
from agent_detector.application.runtime.ingest import BehaviorIngestService
from agent_detector.application.runtime.monitor import MonitorManager
from agent_detector.application.runtime.retention import purge_ledger
from agent_detector.infra.db.repositories import AlertRepository
from agent_detector.infra.db.engine import make_engine
from agent_detector.infra.db.tables import AppSettingRow, ObservationRow
from agent_detector.infra.db.runtime_settings import (SPECS, SettingCache,
                                                     SettingError, get_setting,
                                                     observation_key, save_settings)

TOKEN = "test-token"


@pytest.fixture(autouse=True)
def _token(monkeypatch):
    monkeypatch.setenv("AGENT_DETECTOR_HOOK_TOKEN", TOKEN)


def _stored(engine) -> dict[str, str]:
    """Rows of the settings keys only (maintenance keeps its own rows)."""
    with Session(engine) as session:
        rows = session.execute(select(AppSettingRow.key, AppSettingRow.value)).all()
    return {key: value for key, value in rows if key in SPECS}


def _alerts(engine) -> list[dict]:
    with Session(engine) as session:
        return AlertRepository(session).list_alerts()


def _decide(client, command: str, session: str) -> dict:
    response = client.post("/internal/v1/hooks/decide",
                           json={"agent_type": "claude_code",
                                 "payload": {"hook_event_name": "PreToolUse",
                                             "session_id": session,
                                             "cwd": "D:/Project-A",
                                             "tool_name": "Bash",
                                             "tool_input": {"command": command}},
                                 "bridge_pid": None},
                           headers={"X-Agent-Detector-Token": TOKEN})
    assert response.status_code == 200
    return response.json()


def test_factory_defaults_then_stored_rows(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    assert get_setting(engine, "alerts.risk_level") == ALERT_RISK_LEVEL
    assert get_setting(engine, "netmon.interval") == MONITOR_INTERVAL
    assert get_setting(engine, "netmon.suppress_seconds") == MONITOR_SUPPRESS_SECONDS
    assert get_setting(engine, "behavior.suppress_seconds") == BEHAVIOR_SUPPRESS_SECONDS
    for name, days in OBSERVATION_RETENTION_DAYS.items():
        assert get_setting(engine, observation_key(name)) == days

    saved = save_settings(engine, {"alerts.risk_level": "medium",
                                   "netmon.interval": 5,
                                   "netmon.suppress_seconds": 60,
                                   "observations.raw_short_days": 10})
    assert saved["alerts.risk_level"] == "medium"
    assert saved["netmon.interval"] == 5.0
    assert saved["observations.raw_short_days"] == 10
    assert _stored(engine) == {"alerts.risk_level": "medium",
                               "netmon.interval": "5.0",
                               "netmon.suppress_seconds": "60",
                               "observations.raw_short_days": "10"}

    # Saving the factory default removes the row: "no row" and "default" are one state.
    save_settings(engine, {"alerts.risk_level": ALERT_RISK_LEVEL})
    assert "alerts.risk_level" not in _stored(engine)
    assert get_setting(engine, "alerts.risk_level") == ALERT_RISK_LEVEL


@pytest.mark.parametrize("values, message", [
    ({"netmon.interval": 0.1}, "0.5–60"),
    ({"netmon.interval": 61}, "0.5–60"),
    ({"netmon.interval": "abc"}, "数字"),
    ({"netmon.suppress_seconds": 2.5}, "整数"),
    ({"netmon.suppress_seconds": True}, "数字"),
    ({"netmon.suppress_seconds": -1}, "0–86400"),
    ({"alerts.risk_level": "low"}, "medium / high / critical"),
    ({"alerts.risk_level": 3}, "medium / high / critical"),
    ({"observations.raw_short_days": 3651}, "0–3650"),
])
def test_out_of_range_values_are_rejected(tmp_path, values, message):
    engine = make_engine(tmp_path / "db.sqlite3")
    with pytest.raises(SettingError) as raised:
        save_settings(engine, values)
    assert message in str(raised.value)
    assert _stored(engine) == {}


def test_save_is_all_or_nothing_and_rejects_unknown_keys(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    with pytest.raises(SettingError, match="未知设置"):
        save_settings(engine, {"alerts.risk_level": "medium", "nope": 1})
    # One bad value among good ones: nothing is written, not even the good ones.
    with pytest.raises(SettingError, match="netmon.interval"):
        save_settings(engine, {"alerts.risk_level": "medium", "netmon.interval": 0})
    with pytest.raises(SettingError):
        save_settings(engine, {})
    assert _stored(engine) == {}
    assert get_setting(engine, "alerts.risk_level") == ALERT_RISK_LEVEL


def test_unusable_row_degrades_to_default(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    with Session(engine) as session:
        session.add(AppSettingRow(key="alerts.risk_level", value="whatever"))
        session.add(AppSettingRow(key="netmon.interval", value="not a number"))
        session.add(AppSettingRow(key="netmon.suppress_seconds", value="99999"))
        session.commit()
    assert get_setting(engine, "alerts.risk_level") == ALERT_RISK_LEVEL
    assert get_setting(engine, "netmon.interval") == MONITOR_INTERVAL
    assert get_setting(engine, "netmon.suppress_seconds") == MONITOR_SUPPRESS_SECONDS


def test_setting_cache_holds_until_ttl_or_refresh(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")

    # A long TTL stands between a reader and a later save, until refresh().
    settled = SettingCache(ttl=3600)
    assert settled.get(engine, "netmon.interval") == MONITOR_INTERVAL
    save_settings(engine, {"netmon.interval": 9})
    assert settled.get(engine, "netmon.interval") == MONITOR_INTERVAL
    settled.refresh()
    assert settled.get(engine, "netmon.interval") == 9.0

    # TTL 0 re-reads on every access: nothing survives a save.
    eager = SettingCache(ttl=0)
    assert eager.get(engine, "netmon.interval") == 9.0
    save_settings(engine, {"netmon.interval": 12})
    assert eager.get(engine, "netmon.interval") == 12.0


def test_observation_purge_follows_stored_window(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    now = datetime.now(timezone.utc)
    old = (now - timedelta(days=40)).isoformat(timespec="seconds")

    def add(observation_id: str) -> None:
        with Session(engine) as session:
            session.add(ObservationRow(
                observation_id=observation_id, source="runtime_trace",
                source_event_uid=f"uid-{observation_id}", scope_key="",
                fact_type="trace", observed_at=old, collection_run_id=1,
                retention_class="raw_short"))
            session.commit()

    def count() -> int:
        with Session(engine) as session:
            return session.scalar(
                select(func.count()).select_from(ObservationRow)) or 0

    add("obs-1")
    purge_ledger(engine, now=now)  # factory default 30 days < 40 days old
    assert count() == 0

    save_settings(engine, {"observations.raw_short_days": 0})  # 0 keeps the rows
    add("obs-2")
    purge_ledger(engine, now=now)
    assert count() == 1


def test_hook_alert_bar_is_read_at_decision_time(client, services):
    # ask-package-install is risk medium: under the factory bar, over "medium".
    assert _decide(client, "npm install -g typescript", "session-1")["decision"] == "ask"
    assert _alerts(services.engine) == []

    assert client.put("/api/v1/settings",
                      json={"values": {"alerts.risk_level": "medium"}}).status_code == 200
    assert _decide(client, "npm install -g typescript", "session-2")["decision"] == "ask"
    alerts = _alerts(services.engine)
    assert len(alerts) == 1 and alerts[0]["risk_level"] == "medium"

    system = client.get("/api/v1/system").json()
    assert system["behavior"]["alert_risk_level"] == "medium"
    assert system["policy"]["alert_risk_level"] == "medium"


def test_ingest_window_and_alert_bar_follow_stored_settings(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")

    def make_service(**overrides) -> BehaviorIngestService:
        options = dict(mode="replay", process_snapshot=lambda: [],
                       graph=ProcessGraph(live_lookup=lambda pid: None))
        options.update(overrides)
        return BehaviorIngestService(engine, **options)

    # Unset: the stored window applies, and is re-read while the collector runs.
    service = make_service()
    assert service.suppress_seconds == BEHAVIOR_SUPPRESS_SECONDS
    save_settings(engine, {"behavior.suppress_seconds": 7})
    service.refresh_settings()
    service.run_once()
    assert service.suppress_seconds == 7
    assert service.status()["suppress_seconds"] == 7

    # An explicit window is this instance's, whatever the table says.
    pinned = make_service(suppress_seconds=42)
    pinned.refresh_settings()
    pinned.run_once()
    assert pinned.suppress_seconds == 42

    event = {"agent_label": "claude", "operation": "SCRIPT_EXEC", "risk_level": "high",
             "asset_id": None, "actor_entity_id": None, "source": "sysmon",
             "event_type": "proc.exec", "target": "train.py", "risk_reasons": []}
    service._maybe_alert([event])
    assert service.alerts_raised == 1
    save_settings(engine, {"alerts.risk_level": "critical"})
    service.refresh_settings()
    assert service.status()["alert_risk_level"] == "critical"
    service._maybe_alert([event])  # high is now under the bar
    assert service.alerts_raised == 1


def test_monitor_reads_stored_settings_and_configures_live(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    save_settings(engine, {"netmon.interval": 4, "netmon.suppress_seconds": 45})
    resolver = DockerPortResolver(enabled=False)

    stored = MonitorManager(engine, port_resolver=resolver)
    assert (stored.interval, stored.suppress_seconds) == (4.0, 45)
    assert stored.configure(interval=1.5, suppress_seconds=0)["interval"] == 1.5
    assert stored.status()["suppress_seconds"] == 0

    explicit = MonitorManager(engine, interval=3, suppress_seconds=9,
                              port_resolver=resolver)
    assert (explicit.interval, explicit.suppress_seconds) == (3, 9)


def test_settings_api_shape_validation_and_live_application(client, services):
    body = client.get("/api/v1/settings").json()
    assert [item["key"] for item in body["items"]] == list(SPECS)
    assert body["items"][0] == {
        "key": "alerts.risk_level", "kind": "choice", "value": ALERT_RISK_LEVEL,
        "default": ALERT_RISK_LEVEL, "overridden": False, "minimum": None,
        "maximum": None, "choices": ["medium", "high", "critical"]}
    interval = next(item for item in body["items"] if item["key"] == "netmon.interval")
    assert (interval["kind"], interval["minimum"], interval["maximum"]) == \
        ("float", 0.5, 60.0)

    saved = client.put("/api/v1/settings",
                       json={"values": {"netmon.interval": 5,
                                        "netmon.suppress_seconds": 60}})
    assert saved.status_code == 200
    # Pushed into the running monitor, not merely into the table.
    assert services.monitor.status()["interval"] == 5
    assert services.monitor.status()["suppress_seconds"] == 60
    assert {item["key"] for item in saved.json()["items"] if item["overridden"]} == {
        "netmon.interval", "netmon.suppress_seconds"}
    assert "maintenance" not in saved.json()

    # A changed observation window runs one maintenance pass, like behavior retention.
    touched = client.put("/api/v1/settings",
                         json={"values": {"observations.raw_short_days": 0}})
    assert touched.status_code == 200
    assert touched.json()["maintenance"]["trigger"] == "settings"

    for values in ({"netmon.interval": 0}, {"alerts.risk_level": "low"},
                   {"nope": 1}, {}):
        assert client.put("/api/v1/settings", json={"values": values}).status_code == 422
    assert client.put("/api/v1/settings", json={}).status_code == 422
