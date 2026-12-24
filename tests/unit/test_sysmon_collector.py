"""Sysmon parsing and fact mapping (design section 4.1).

The subscription itself needs a Windows host with Sysmon installed, so the
tests cover the pure half: XML -> SysmonEvent -> BehaviorFact, plus the
availability check telling the truth on a host without Sysmon.
"""
from __future__ import annotations

import sys
import types
from contextlib import contextmanager

import pytest

import agent_detector.domains.monitoring.collectors.host.sysmon as sysmon_module
from agent_detector.domains.monitoring.collectors.host.sysmon import (SUPPORTED_EVENTS, SysmonEvent,
                                              fact_from_event, parse_event_xml,
                                              split_command_line, sysmon_available)

PROCESS_CREATE = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
 <System>
  <Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385f-c22a-43e0-bf4c-06f5698ffbd9}"/>
  <EventID>1</EventID>
  <TimeCreated SystemTime="2026-10-20T09:40:00.1234567Z"/>
 </System>
 <EventData>
  <Data Name="ProcessGuid">{a1b2}</Data>
  <Data Name="ProcessId">3224</Data>
  <Data Name="Image">C:\\Program Files\\nodejs\\node.exe</Data>
  <Data Name="CommandLine">node "C:\\Users\\u\\cli.js" --resume</Data>
  <Data Name="ParentProcessId">1024</Data>
  <Data Name="UtcTime">2026-10-20 09:40:00.123</Data>
 </EventData>
</Event>"""

FILE_DELETE = PROCESS_CREATE.replace("<EventID>1</EventID>", "<EventID>23</EventID>").replace(
    '<Data Name="CommandLine">node "C:\\Users\\u\\cli.js" --resume</Data>',
    '<Data Name="TargetFilename">D:\\ImportantData\\report.docx</Data>')

NETWORK_CONNECT = PROCESS_CREATE.replace("<EventID>1</EventID>", "<EventID>3</EventID>").replace(
    '<Data Name="CommandLine">node "C:\\Users\\u\\cli.js" --resume</Data>',
    "<Data Name=\"CommandLine\">powershell -c Invoke-WebRequest</Data>\n"
    '  <Data Name="DestinationIp">93.184.216.34</Data>\n'
    '  <Data Name="DestinationPort">443</Data>\n'
    '  <Data Name="DestinationHostname">api.anthropic.com</Data>')


def test_process_create_becomes_an_exec_fact():
    event = parse_event_xml(PROCESS_CREATE)
    assert isinstance(event, SysmonEvent)
    assert event.event_id == 1 and event.name == "process.create"
    assert event.process_name == "node.exe"
    assert event.pid == 3224 and event.ppid == 1024
    assert event.ts > 0  # UtcTime parsed from the Sysmon format

    fact = fact_from_event(event)
    assert fact.kind == "proc.exec"
    assert fact.argv[0] == "node" and fact.argv[-1] == "--resume"
    assert "sysmon" in fact.evidence
    assert any(item.startswith("process_guid:") for item in fact.evidence)


def test_file_delete_becomes_a_delete_fact_with_its_target():
    fact = fact_from_event(parse_event_xml(FILE_DELETE))
    assert fact.kind == "file.delete"
    assert fact.path == "D:\\ImportantData\\report.docx"


def test_network_connect_keeps_endpoint_and_hostname():
    fact = fact_from_event(parse_event_xml(NETWORK_CONNECT))
    assert fact.kind == "net.connect"
    assert fact.endpoint == "93.184.216.34:443"
    assert "host:api.anthropic.com" in fact.evidence


def test_events_of_one_process_get_distinct_replay_stable_serials():
    exec_fact = fact_from_event(parse_event_xml(PROCESS_CREATE))
    file_fact = fact_from_event(parse_event_xml(FILE_DELETE))
    net_fact = fact_from_event(parse_event_xml(NETWORK_CONNECT))
    assert exec_fact.process_guid == file_fact.process_guid
    assert len({exec_fact.serial, file_fact.serial, net_fact.serial}) == 3
    again = fact_from_event(parse_event_xml(FILE_DELETE))
    assert again.serial == file_fact.serial


def test_unsupported_and_foreign_events_are_ignored():
    assert parse_event_xml(FILE_DELETE.replace("<EventID>23</EventID>",
                                               "<EventID>7</EventID>")) is None
    foreign = PROCESS_CREATE.replace("Microsoft-Windows-Sysmon", "Some-Other-Provider")
    assert parse_event_xml(foreign) is None
    assert parse_event_xml("<not-xml") is None
    assert parse_event_xml("<Event><System></System></Event>") is None


def test_events_without_a_process_id_produce_no_fact():
    xml = PROCESS_CREATE.replace('<Data Name="ProcessId">3224</Data>', "")
    event = parse_event_xml(xml)
    assert event is not None and event.pid is None
    assert fact_from_event(event) is None


@pytest.mark.parametrize("event_id", list(SUPPORTED_EVENTS))
def test_every_supported_event_id_parses(event_id):
    xml = PROCESS_CREATE.replace("<EventID>1</EventID>", f"<EventID>{event_id}</EventID>")
    assert parse_event_xml(xml) is not None


def test_command_line_splitting_honours_quotes():
    assert split_command_line('rm -rf "C:/x y/z" --flag') == (
        "rm", "-rf", "C:/x y/z", "--flag")
    assert split_command_line("") == ()


def test_availability_is_honest_about_the_host():
    status = sysmon_available()
    assert isinstance(status.available, bool)
    if sys.platform != "win32":
        assert status.available is False
        assert "非 Windows" in status.reason
    else:
        # Either Sysmon is readable, or the reason says why it is not.
        assert status.available or status.reason


# ---------------------------------------------------------------------------
# archive-directory guardrail (event 23 copy-on-delete)
# ---------------------------------------------------------------------------

class _FakeDirEntry:
    def __init__(self, name: str, directory: bool = True) -> None:
        self.name = name
        self._directory = directory

    def is_dir(self, *, follow_symlinks: bool = True) -> bool:
        return self._directory


def _fake_scandir(default: list[_FakeDirEntry], *,
                   per_path: dict[str, list[_FakeDirEntry] | None] | None = None):
    """``os.scandir`` stand-in; ``None`` for a path means access denied."""
    @contextmanager
    def scandir(root: str):
        items = (per_path or {}).get(root, default) if per_path else default
        if items is None:
            raise PermissionError(13, "Access is denied", root)
        yield iter([_FakeDirEntry(entry.name, entry._directory) for entry in items])

    return scandir


def test_archive_dirs_are_detected_at_fixed_volume_roots(monkeypatch):
    monkeypatch.setattr(sysmon_module, "sys", types.SimpleNamespace(platform="win32"))
    monkeypatch.setattr(sysmon_module, "_fixed_drive_roots", lambda: ["C:\\", "D:\\"])
    monkeypatch.setattr(sysmon_module.os, "scandir",
                        _fake_scandir([_FakeDirEntry("Windows"), _FakeDirEntry("Sysmon")]))
    sysmon_module.reset_sysmon_archive_cache()
    try:
        assert sysmon_module.sysmon_archive_dirs() == ("C:\\Sysmon", "D:\\Sysmon")
    finally:
        sysmon_module.reset_sysmon_archive_cache()


def test_empty_archive_dir_is_not_reported(monkeypatch):
    """Cleanup leaves an empty directory behind while Sysmon holds a handle."""
    monkeypatch.setattr(sysmon_module, "sys", types.SimpleNamespace(platform="win32"))
    monkeypatch.setattr(sysmon_module, "_fixed_drive_roots", lambda: ["C:\\"])
    monkeypatch.setattr(sysmon_module.os, "scandir", _fake_scandir(
        [], per_path={"C:\\": [_FakeDirEntry("Sysmon")], "C:\\Sysmon": []}))
    sysmon_module.reset_sysmon_archive_cache()
    try:
        assert sysmon_module.sysmon_archive_dirs() == ()
    finally:
        sysmon_module.reset_sysmon_archive_cache()


def test_unreadable_archive_dir_is_reported(monkeypatch):
    """The System-only ACL is what hides a directory full of copies."""
    monkeypatch.setattr(sysmon_module, "sys", types.SimpleNamespace(platform="win32"))
    monkeypatch.setattr(sysmon_module, "_fixed_drive_roots", lambda: ["C:\\"])
    monkeypatch.setattr(sysmon_module.os, "scandir", _fake_scandir(
        [], per_path={"C:\\": [_FakeDirEntry("Sysmon")], "C:\\Sysmon": None}))
    sysmon_module.reset_sysmon_archive_cache()
    try:
        assert sysmon_module.sysmon_archive_dirs() == ("C:\\Sysmon",)
    finally:
        sysmon_module.reset_sysmon_archive_cache()


def test_archive_dir_scan_is_cached_until_reset(monkeypatch):
    monkeypatch.setattr(sysmon_module, "sys", types.SimpleNamespace(platform="win32"))
    monkeypatch.setattr(sysmon_module, "_fixed_drive_roots", lambda: ["C:\\"])
    monkeypatch.setattr(sysmon_module.os, "scandir", _fake_scandir([]))
    sysmon_module.reset_sysmon_archive_cache()
    try:
        assert sysmon_module.sysmon_archive_dirs() == ()
        # Cached: a directory that appears mid-TTL is picked up after reset.
        monkeypatch.setattr(sysmon_module.os, "scandir",
                            _fake_scandir([_FakeDirEntry("Sysmon")]))
        assert sysmon_module.sysmon_archive_dirs() == ()
        sysmon_module.reset_sysmon_archive_cache()
        assert sysmon_module.sysmon_archive_dirs() == ("C:\\Sysmon",)
    finally:
        sysmon_module.reset_sysmon_archive_cache()


def test_availability_payload_includes_archive_dirs():
    status = sysmon_module.SysmonAvailability(True, "ok", "chan", "Sysmon64",
                                              ("C:\\Sysmon",), True)
    payload = status.to_dict()
    assert payload["archive_dirs"] == ["C:\\Sysmon"]
    assert payload["archiving"] is True


def test_recent_archiving_probe_is_off_outside_windows():
    if sys.platform == "win32":
        pytest.skip("Windows host: the live channel decides")
    assert sysmon_module.sysmon_archiving_recent() is False


def test_archiving_decision_compares_delete_with_the_config_change():
    cutoff = "2026-11-30T00:00:00Z"
    decide = sysmon_module._archiving_from_times
    assert decide(None, None, cutoff) is False
    # 23 older than the newest config change: that config was replaced.
    assert decide("2026-11-30T07:00:00.0000000Z",
                  "2026-11-30T07:30:00.0000000Z", cutoff) is False
    # Delete already in flight when the config switched (10 ms later).
    assert decide("2026-11-30T07:59:17.6255344Z",
                  "2026-11-30T07:59:17.6154046Z", cutoff) is False
    # 23 after the config change: the current config archives.
    assert decide("2026-11-30T08:00:00.0000000Z",
                  "2026-11-30T07:00:00.0000000Z", cutoff) is True
    # No event 16 (trimmed/never reconfigured): fall back to the window.
    assert decide("2026-11-30T07:59:00.0000000Z", None, cutoff) is True
    assert decide("2026-11-29T07:59:00.0000000Z", None, cutoff) is False


def test_archive_event_23_is_still_parseable_but_flagged():
    assert 23 in sysmon_module.ARCHIVING_EVENTS
    fact = fact_from_event(parse_event_xml(FILE_DELETE))
    assert fact.kind == "file.delete"


def test_file_delete_detected_maps_like_event_23():
    xml = FILE_DELETE.replace("<EventID>23</EventID>", "<EventID>26</EventID>")
    fact = fact_from_event(parse_event_xml(xml))
    assert fact.kind == "file.delete"
    assert fact.path == "D:\\ImportantData\\report.docx"