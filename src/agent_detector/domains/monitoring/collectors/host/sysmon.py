"""Windows Sysmon collection (design section 4.1).

Two halves, deliberately separated:

* **parsing** — ``parse_event_xml`` turns one Sysmon event XML into a
  :class:`SysmonEvent`, and ``fact_from_event`` maps it onto the shared
  :class:`BehaviorFact`. Pure functions, testable on any platform.
* **subscription** — :class:`SysmonReader` uses the Windows Event Log API
  (``wevtapi.dll`` ``EvtSubscribe``) instead of polling ``Get-WinEvent`` or
  shelling out to PowerShell (design section 4.3). It delivers events to a
  callback and degrades to "unavailable" with a reason on non-Windows hosts,
  when Sysmon is not installed, or when the channel is not readable.

Scope note (design section 4.1): Sysmon file events do not cover every read,
write and rename. File **creation** and the configured **delete** events are
what this channel can honestly claim; anything else needs audit policy, ETW or
a filter driver.
"""
from __future__ import annotations

import ctypes
import hashlib
import logging
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ElementTree
from collections import deque
from pathlib import Path, PureWindowsPath
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from agent_detector.contracts.facts import BehaviorFact

logger = logging.getLogger(__name__)

SUPPORTED_EVENTS = {
    1: "process.create",
    3: "network.connect",
    5: "process.terminate",
    11: "file.create",
    22: "dns.query",
    23: "file.delete",
    26: "file.delete.detected",
}

# Only the events that become behavior facts in this release.
FACT_EVENTS = {1, 3, 11, 23, 26}

# Event 23 (FileDelete) copies every matching deleted file to Sysmon's
# ArchiveDirectory — ``<volume root>\Sysmon`` by default, no ``-a`` required.
# Event 26 (FileDeleteDetected) carries the same fields without the copy and
# is what configs/sysmon.xml enables; 23 stays parseable for hosts running an
# older config, and seeing one is what triggers the runtime warning.
ARCHIVING_EVENTS = frozenset({23})

DEFAULT_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
DEFAULT_QUERY = ("*[System[(EventID=1 or EventID=3 or EventID=11 or EventID=23 "
                 "or EventID=26)]]")

_EVENT_ID = re.compile(r"\d+$")
_TOKEN = re.compile(r'[^\s"]+|"([^"]*)"')


@dataclass(frozen=True)
class SysmonEvent:
    """The subset of a Sysmon event this product uses."""

    event_id: int
    name: str
    ts: float
    record_id: str = ""
    process_guid: str = ""
    parent_process_guid: str = ""
    pid: int | None = None
    ppid: int | None = None
    image: str = ""
    parent_image: str = ""
    command_line: str = ""
    user: str = ""
    target_filename: str = ""
    destination_ip: str = ""
    destination_hostname: str = ""
    destination_port: int | None = None
    query_name: str = ""
    raw: dict[str, str] = field(default_factory=dict)

    @property
    def process_name(self) -> str:
        return _basename(self.image)

    def to_dict(self) -> dict:
        return {"event_id": self.event_id, "name": self.name, "ts": self.ts,
                "process_guid": self.process_guid, "pid": self.pid,
                "ppid": self.ppid, "image": self.image,
                "command_line": self.command_line,
                "target": self.target_filename or self.destination_ip or self.query_name}


# ---------------------------------------------------------------------------
# parsing
# ---------------------------------------------------------------------------


def parse_event_xml(xml: str) -> SysmonEvent | None:
    """Parse one ``<Event>`` document; None when it is not a Sysmon event."""
    try:
        root = ElementTree.fromstring(xml)
    except ElementTree.ParseError:
        return None
    if _local(root.tag) != "Event":
        return None
    system = _child(root, "System")
    if system is None:
        return None
    provider = _child(system, "Provider")
    if provider is not None and "Sysmon" not in (provider.get("Name") or ""):
        return None
    event_id = _event_id(system)
    if event_id is None or event_id not in SUPPORTED_EVENTS:
        return None
    fields = _event_data(root)
    record = _child(system, "EventRecordID")
    return SysmonEvent(
        event_id=event_id, name=SUPPORTED_EVENTS[event_id],
        ts=_utc_time(fields.get("UtcTime") or _system_time(system)),
        record_id=(record.text or "").strip() if record is not None else "",
        process_guid=fields.get("ProcessGuid", ""),
        parent_process_guid=fields.get("ParentProcessGuid", ""),
        pid=_int(fields.get("ProcessId")), ppid=_int(fields.get("ParentProcessId")),
        image=fields.get("Image", ""), parent_image=fields.get("ParentImage", ""),
        command_line=fields.get("CommandLine", ""), user=fields.get("User", ""),
        target_filename=fields.get("TargetFilename", ""),
        destination_ip=fields.get("DestinationIp", ""),
        destination_hostname=fields.get("DestinationHostname", ""),
        destination_port=_int(fields.get("DestinationPort")),
        query_name=fields.get("QueryName", ""), raw=fields)


def _local(tag: str) -> str:
    """Tag name without its ``{namespace}`` prefix (Sysmon XML is namespaced)."""
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _child(element: ElementTree.Element, name: str) -> ElementTree.Element | None:
    for child in element:
        if _local(child.tag) == name:
            return child
    return None


def _event_id(system: ElementTree.Element) -> int | None:
    node = _child(system, "EventID")
    if node is None or not node.text:
        return None
    match = _EVENT_ID.search(node.text.strip())
    return int(match.group(0)) if match else None


def _system_time(system: ElementTree.Element) -> str:
    node = _child(system, "TimeCreated")
    return (node.get("SystemTime") or "") if node is not None else ""


def _event_data(root: ElementTree.Element) -> dict[str, str]:
    data: dict[str, str] = {}
    container = _child(root, "EventData")
    if container is None:
        return data
    for item in container:
        name = item.get("Name")
        if name:
            data[name] = (item.text or "").strip()
    return data


def _utc_time(value: str) -> float:
    """Sysmon prints ``2026-10-20 09:40:00.123`` (UTC) or ISO-8601."""
    if not value:
        return 0.0
    text = value.strip().replace("Z", "+00:00")
    for parse in (lambda s: datetime.fromisoformat(s),
                  lambda s: datetime.strptime(s, "%Y-%m-%d %H:%M:%S.%f"),
                  lambda s: datetime.strptime(s, "%Y-%m-%d %H:%M:%S")):
        try:
            parsed = parse(text)
        except ValueError:
            continue
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    return 0.0


def _int(value: str | None) -> int | None:
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return None


def _basename(path: str) -> str:
    return path.replace("\\", "/").rsplit("/", 1)[-1] if path else ""


def split_command_line(command_line: str) -> tuple[str, ...]:
    """Split a Windows command line into argv-ish tokens (quotes honoured)."""
    if not command_line:
        return ()
    tokens: list[str] = []
    for match in _TOKEN.finditer(command_line):
        quoted = match.group(1)
        if quoted is not None:
            tokens.append(quoted)
        else:
            tokens.append(match.group(0))
    return tuple(tokens)


def fact_from_event(event: SysmonEvent) -> BehaviorFact | None:
    """Map a Sysmon event onto the shared fact layer (design section 4.2)."""
    if event.event_id not in FACT_EVENTS or event.pid is None:
        return None
    evidence = ("sysmon", f"sysmon_event:{event.event_id}")
    if event.process_guid:
        evidence += (f"process_guid:{event.process_guid}",)
    # ProcessGuid identifies the process, not one event: a process's create,
    # file-write and connect records share it. Hash the event's own identity so
    # the (source, source_event_uid) uniqueness constraint only drops a true
    # replay of the same record.
    identity = "|".join((
        event.process_guid or str(event.pid), str(event.event_id),
        event.record_id, f"{event.ts:.6f}", event.target_filename,
        event.destination_ip, str(event.destination_port or "")))
    serial = "sm-" + hashlib.sha256(identity.encode("utf-8")).hexdigest()[:24]
    common = {"ts": event.ts, "serial": serial, "pid": event.pid,
              "ppid": event.ppid, "process_name": event.process_name,
              "exe": event.image or None, "process_guid": event.process_guid or None,
              "parent_process_guid": (event.parent_process_guid or None)}
    if event.event_id == 1:
        return BehaviorFact(kind="proc.exec", evidence=evidence,
                            argv=split_command_line(event.command_line), **common)
    if event.event_id == 11:
        return BehaviorFact(kind="file.write", evidence=evidence,
                            path=event.target_filename or None, **common)
    if event.event_id in (23, 26):
        return BehaviorFact(kind="file.delete", evidence=evidence,
                            path=event.target_filename or None, **common)
    if event.event_id == 3:
        endpoint = (f"{event.destination_ip}:{event.destination_port}"
                    if event.destination_ip and event.destination_port else
                    event.destination_ip or event.destination_hostname)
        net_evidence = evidence
        if event.destination_hostname:
            net_evidence = evidence + (f"host:{event.destination_hostname}",)
        return BehaviorFact(kind="net.connect", endpoint=endpoint or None,
                            argv=split_command_line(event.command_line),
                            evidence=net_evidence, **common)
    return None


# ---------------------------------------------------------------------------
# availability
# ---------------------------------------------------------------------------


@dataclass
class SysmonAvailability:
    available: bool
    reason: str = ""
    channel: str = DEFAULT_CHANNEL
    service: str = ""
    archive_dirs: tuple[str, ...] = ()
    archiving: bool = False

    def to_dict(self) -> dict:
        return {"available": self.available, "reason": self.reason,
                "channel": self.channel, "service": self.service,
                "archive_dirs": list(self.archive_dirs),
                "archiving": self.archiving}


def sysmon_available(channel: str = DEFAULT_CHANNEL) -> SysmonAvailability:
    """Can this host deliver Sysmon events right now?

    Checks the channel configuration (``EvtOpenChannelConfig``) rather than a
    query handle: ``EvtQuery`` happily returns a handle for a channel that does
    not exist when query errors are tolerated, which would report a collector
    as healthy on a host with no Sysmon at all.
    """
    if sys.platform != "win32":
        return SysmonAvailability(False, "非 Windows 主机：Sysmon 通道不可用（请使用 "
                                         "auditd 或采样模式）", channel)
    archive_dirs = sysmon_archive_dirs()
    service = sysmon_service_name()
    api = _wevtapi()
    if api is None:
        return SysmonAvailability(False, "无法加载 wevtapi.dll", channel, service,
                                  archive_dirs)
    exists, enabled, reason = _channel_state(api, channel)
    if not exists:
        return SysmonAvailability(False, f"{reason}（通道 {channel}）", channel, service,
                                  archive_dirs)
    if not enabled:
        return SysmonAvailability(False, f"{reason}（通道 {channel}）", channel, service,
                                  archive_dirs)
    return SysmonAvailability(True, "Sysmon 事件通道可读", channel, service, archive_dirs,
                              sysmon_archiving_recent(channel))


def _channel_state(api, channel: str) -> tuple[bool, bool, str]:
    """(exists, enabled, reason) for one event channel."""
    import ctypes.wintypes as wintypes

    handle = api.EvtOpenChannelConfig(None, channel, 0)
    if not handle:
        return False, False, "未安装 Sysmon：事件通道不存在"
    try:
        used = wintypes.DWORD(0)
        api.EvtGetChannelConfigProperty(handle, _EVT_CHANNEL_CONFIG_ENABLED, 0, 0,
                                        None, ctypes.byref(used))
        size = max(used.value, 4)
        buffer = ctypes.create_string_buffer(size)
        if not api.EvtGetChannelConfigProperty(handle, _EVT_CHANNEL_CONFIG_ENABLED, 0,
                                               size, buffer, ctypes.byref(used)):
            return True, True, ""  # exists, flag unreadable: assume enabled
        enabled = bool(ctypes.c_uint32.from_buffer(buffer).value)
        return True, enabled, "" if enabled else "事件通道存在但未启用"
    finally:
        api.EvtClose(handle)


_service_name_cache: tuple[float, str] | None = None
_SERVICE_NAME_TTL = 300.0


def reset_sysmon_service_name_cache() -> None:
    """Test hook: forget the cached service lookup."""
    global _service_name_cache
    _service_name_cache = None


def sysmon_service_name() -> str:
    """'Sysmon64' / 'Sysmon' when the service exists, else ''.

    Cached for a few minutes: this runs on every /overview and /telemetry
    status call, and the fallback path spawns ``sc query`` — a subprocess per
    dashboard refresh is exactly the kind of overhead a busy console doesn't
    need. A service installed mid-session is picked up on the next TTL
    expiry (or console restart).
    """
    global _service_name_cache
    if sys.platform != "win32":
        return ""
    now = time.monotonic()
    if _service_name_cache is not None and now - _service_name_cache[0] < _SERVICE_NAME_TTL:
        return _service_name_cache[1]
    name = ""
    for candidate_name in ("Sysmon64", "Sysmon"):
        for candidate in (shutil.which(f"{candidate_name}.exe"),
                          rf"C:\Windows\{candidate_name}.exe"):
            if candidate and candidate.lower().endswith(".exe"):
                if Path(candidate).exists():
                    name = candidate_name
                    break
        if name:
            break
    if not name:
        try:
            proc = subprocess.run(["sc", "query", "Sysmon64"], capture_output=True,
                                  timeout=5, errors="replace")
            if proc.returncode == 0:
                name = "Sysmon64"
        except (OSError, subprocess.SubprocessError):
            pass
    _service_name_cache = (now, name)
    return name


# ---------------------------------------------------------------------------
# archive-directory guardrail
# ---------------------------------------------------------------------------

ARCHIVE_DIR_NAME = "Sysmon"
_DRIVE_FIXED = 3

_archive_dirs_cache: tuple[float, tuple[str, ...]] | None = None
_ARCHIVE_DIRS_TTL = 300.0


def reset_sysmon_archive_cache() -> None:
    """Test hook: forget the cached archive-directory scan."""
    global _archive_dirs_cache
    _archive_dirs_cache = None


def _fixed_drive_roots() -> list[str]:
    """``["C:\\", "D:\\", ...]`` for fixed volumes (Python 3.10 compatible)."""
    if sys.platform != "win32":
        return []
    import ctypes.wintypes as wintypes

    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    except OSError:
        return []
    kernel32.GetLogicalDrives.argtypes = []
    kernel32.GetLogicalDrives.restype = wintypes.DWORD
    kernel32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
    kernel32.GetDriveTypeW.restype = wintypes.DWORD
    mask = kernel32.GetLogicalDrives()
    roots: list[str] = []
    for index in range(26):
        if not mask & (1 << index):
            continue
        root = f"{chr(ord('A') + index)}:\\"
        if kernel32.GetDriveTypeW(root) == _DRIVE_FIXED:
            roots.append(root)
    return roots


def _archive_dir_reports_data(path: str) -> bool:
    """True when ``path`` may still hold archived copies.

    An empty leftover directory is harmless (cleanup can leave it behind while
    Sysmon holds a handle). An unreadable one is not: the System-only ACL is
    exactly what hides a directory full of archived files, so treat a refused
    enumeration as "may hold data".
    """
    try:
        with os.scandir(path) as entries:
            return next(entries, None) is not None
    except OSError:
        return True


def sysmon_archive_dirs() -> tuple[str, ...]:
    """Sysmon copy-on-delete directories at fixed-volume roots that have data.

    Event 23 stores deleted files in ``<volume root>\\Sysmon`` by default. That
    directory carries a System-only ACL, so opening it can fail even for
    administrators — but listing the volume root still reports its name, which
    is all this probe needs to find it. Cached: the console polls availability
    often.
    """
    global _archive_dirs_cache
    if sys.platform != "win32":
        return ()
    now = time.monotonic()
    if _archive_dirs_cache is not None and now - _archive_dirs_cache[0] < _ARCHIVE_DIRS_TTL:
        return _archive_dirs_cache[1]
    found: list[str] = []
    for root in _fixed_drive_roots():
        try:
            with os.scandir(root) as entries:
                for entry in entries:
                    if entry.name.lower() != ARCHIVE_DIR_NAME.lower():
                        continue
                    try:
                        is_dir = entry.is_dir(follow_symlinks=False)
                    except OSError:
                        is_dir = True  # attributes unreadable: assume the archive dir
                    path = str(PureWindowsPath(root) / entry.name)
                    if is_dir and _archive_dir_reports_data(path):
                        found.append(path)
                    break
        except OSError:
            continue
    result = tuple(found)
    _archive_dirs_cache = (now, result)
    return result


_EVT_QUERY_CHANNEL_PATH = 0x1
_EVT_QUERY_REVERSE = 0x200
_ARCHIVING_WINDOW_HOURS = 24

_archiving_cache: dict[tuple[str, int], tuple[float, bool]] = {}


def reset_sysmon_archiving_cache() -> None:
    """Test hook: forget the cached recent-event-23 probe."""
    _archiving_cache.clear()


_ARCHIVING_GRACE_SECONDS = 5.0


def _system_time_epoch(value: str | None) -> float | None:
    """Parse an event-log ``SystemTime`` (7 fractional digits on Windows)."""
    if not value:
        return None
    try:
        head, _, fraction = value.rstrip("Z").partition(".")
        base = datetime.strptime(head, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
        return base.timestamp() + (float(f"0.{fraction}") if fraction else 0.0)
    except ValueError:
        return None


def _archiving_from_times(latest_23: str | None, latest_16: str | None,
                          cutoff: str) -> bool:
    """Decide whether the running config still enables event 23.

    Sysmon writes event 16 (ServiceConfigurationChange) whenever the config is
    applied. A 23 newer than the newest 16 means the *current* config archives;
    an older one was produced by a config that has since been replaced. A small
    grace period covers deletes that were already in flight when the config
    switched (applying the config can emit a 23 milliseconds later). Without a
    16 (channel trimmed, or never reconfigured) fall back to the time window.
    """
    at_23 = _system_time_epoch(latest_23)
    if at_23 is None:
        return False
    at_16 = _system_time_epoch(latest_16)
    if at_16 is not None:
        return at_23 > at_16 + _ARCHIVING_GRACE_SECONDS
    at_cutoff = _system_time_epoch(cutoff)
    return at_23 >= (at_cutoff or 0.0)


def _latest_event_time(api, channel: str, event_id: int) -> str | None:
    """SystemTime of the newest event of ``event_id``, or None."""
    import ctypes.wintypes as wintypes

    query = f"*[System[(EventID={event_id})]]"
    handle = api.EvtQuery(None, channel, query,
                          _EVT_QUERY_CHANNEL_PATH | _EVT_QUERY_REVERSE)
    if not handle:
        return None
    try:
        events = (wintypes.HANDLE * 1)()
        returned = wintypes.DWORD(0)
        if not api.EvtNext(handle, 1, events, 0, 0, ctypes.byref(returned)):
            return None
        if returned.value == 0:
            return None
        try:
            xml = _render_event_xml(api, events[0])
        finally:
            api.EvtClose(events[0])
    finally:
        api.EvtClose(handle)
    if not xml:
        return None
    match = re.search(r'<TimeCreated[^>]*SystemTime="([^"]+)"', xml)
    return match.group(1) if match else None


def sysmon_archiving_recent(channel: str = DEFAULT_CHANNEL,
                            hours: int = _ARCHIVING_WINDOW_HOURS) -> bool:
    """True when the *current* Sysmon config still copies deleted files.

    Directory existence alone is ambiguous: cleanup can leave an empty
    directory behind while Sysmon still holds its handle, and the System-only
    ACL hides whether anything is inside. A ``FileDelete`` (23) newer than the
    newest ``ServiceConfigurationChange`` (16) is the precise signal; the time
    window is only the fallback when no 16 is available.
    """
    if sys.platform != "win32":
        return False
    now = time.monotonic()
    key = (channel, hours)
    cached = _archiving_cache.get(key)
    if cached is not None and now - cached[0] < _ARCHIVE_DIRS_TTL:
        return cached[1]
    result = False
    api = _wevtapi()
    if api is not None:
        since = datetime.now(timezone.utc) - timedelta(hours=hours)
        cutoff = since.strftime("%Y-%m-%dT%H:%M:%SZ")
        result = _archiving_from_times(_latest_event_time(api, channel, 23),
                                       _latest_event_time(api, channel, 16),
                                       cutoff)
    _archiving_cache[key] = (now, result)
    return result


def config_snippet(channel: str = DEFAULT_CHANNEL) -> str:
    """The Sysmon config lines the operator should merge (see configs/sysmon.xml)."""
    return (f"# channel: {channel}\n"
            "# ProcessCreate=1, NetworkConnect=3, FileCreate=11,\n"
            "# FileDeleteDetected=26\n"
            "# Never enable FileDelete=23: it copies every deleted file to\n"
            "# <volume>:\\Sysmon (the default ArchiveDirectory).\n"
            "# NetworkConnect is off by default and must be enabled explicitly.\n")


# ---------------------------------------------------------------------------
# subscription (Windows Event Log API via ctypes)
# ---------------------------------------------------------------------------

_EVT_RENDER_EVENT_XML = 1
_EVT_CHANNEL_CONFIG_ENABLED = 0
_SUBSCRIBE_TO_FUTURE = 1
_SUBSCRIBE_START_OLDEST = 2
_ERROR_INSUFFICIENT_BUFFER = 122
_wevtapi_lock = threading.Lock()
_wevtapi_dll = None


def _render_event_xml(api, event_handle) -> str | None:
    """Render one event handle to its XML string."""
    import ctypes.wintypes as wintypes

    used = wintypes.DWORD(0)
    props = wintypes.DWORD(0)
    if api.EvtRender(None, event_handle, _EVT_RENDER_EVENT_XML, 0, None,
                     ctypes.byref(used), ctypes.byref(props)):
        return None
    if used.value == 0:
        return None
    buffer = ctypes.create_unicode_buffer(used.value // ctypes.sizeof(ctypes.c_wchar) + 1)
    if not api.EvtRender(None, event_handle, _EVT_RENDER_EVENT_XML, used.value,
                         buffer, ctypes.byref(used), ctypes.byref(props)):
        return None
    return buffer.value


def _wevtapi():
    global _wevtapi_dll
    if sys.platform != "win32":
        return None
    with _wevtapi_lock:
        if _wevtapi_dll is None:
            try:
                dll = ctypes.WinDLL("wevtapi.dll")  # type: ignore[attr-defined]
            except OSError:
                return None
            _bind_wevtapi(dll)
            _wevtapi_dll = dll
        return _wevtapi_dll


def _bind_wevtapi(dll) -> None:
    import ctypes.wintypes as wintypes

    dll.EvtQuery.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.LPCWSTR,
                             wintypes.DWORD]
    dll.EvtQuery.restype = wintypes.HANDLE
    dll.EvtNext.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                            ctypes.POINTER(wintypes.HANDLE), wintypes.DWORD,
                            wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    dll.EvtNext.restype = wintypes.BOOL
    dll.EvtClose.argtypes = [wintypes.HANDLE]
    dll.EvtClose.restype = wintypes.BOOL
    dll.EvtRender.argtypes = [wintypes.HANDLE, wintypes.HANDLE, wintypes.DWORD,
                              wintypes.DWORD, ctypes.c_void_p,
                              ctypes.POINTER(wintypes.DWORD),
                              ctypes.POINTER(wintypes.DWORD)]
    dll.EvtRender.restype = wintypes.BOOL
    dll.EvtSubscribe.argtypes = [wintypes.HANDLE, wintypes.HANDLE, wintypes.LPCWSTR,
                                 wintypes.LPCWSTR, wintypes.HANDLE, ctypes.c_void_p,
                                 _CALLBACK_TYPE, wintypes.DWORD]
    dll.EvtSubscribe.restype = wintypes.HANDLE
    dll.EvtOpenChannelConfig.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR,
                                         wintypes.DWORD]
    dll.EvtOpenChannelConfig.restype = wintypes.HANDLE
    dll.EvtGetChannelConfigProperty.argtypes = [wintypes.HANDLE, ctypes.c_int,
                                                wintypes.DWORD, wintypes.DWORD,
                                                ctypes.c_void_p,
                                                ctypes.POINTER(wintypes.DWORD)]
    dll.EvtGetChannelConfigProperty.restype = wintypes.BOOL


_CALLBACK_TYPE = ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p,
                                    ctypes.c_void_p) if sys.platform == "win32" else ctypes.CFUNCTYPE(
    ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_void_p)


class SysmonReader:
    """Live Sysmon subscription: events land in an internal bounded deque."""

    def __init__(self, channel: str = DEFAULT_CHANNEL, *, query: str | None = None,
                 start_from_oldest: bool = False, buffer_size: int = 2000):
        self.channel = channel
        self.query = query or DEFAULT_QUERY
        self.start_from_oldest = start_from_oldest
        self._events: deque[SysmonEvent] = deque(maxlen=buffer_size)
        self._raw: deque[str] = deque(maxlen=buffer_size)
        self._lock = threading.Lock()
        self._api = None
        self._subscription = None
        self._callback = None
        self.unparsed = 0
        self.received = 0

    @property
    def running(self) -> bool:
        return self._subscription is not None

    def start(self) -> None:
        """Subscribe; raises RuntimeError with the availability reason."""
        availability = sysmon_available(self.channel)
        if not availability.available:
            raise RuntimeError(availability.reason)
        api = _wevtapi()
        assert api is not None
        self._api = api
        flags = (_SUBSCRIBE_START_OLDEST if self.start_from_oldest
                 else _SUBSCRIBE_TO_FUTURE)
        self._callback = _CALLBACK_TYPE(self._on_event)
        handle = api.EvtSubscribe(None, None, self.channel, self.query, None, None,
                                  self._callback, flags)
        if not handle:
            raise RuntimeError(f"EvtSubscribe 失败（通道 {self.channel}）")
        self._subscription = handle

    def _on_event(self, action: int, _context, event_handle) -> int:
        try:
            if action == 1 and event_handle:  # EvtSubscribeActionDeliver
                xml = self._render(event_handle)
                if xml:
                    self.received += 1
                    parsed = parse_event_xml(xml)
                    with self._lock:
                        if parsed is not None:
                            self._events.append(parsed)
                        else:
                            self.unparsed += 1
                            self._raw.append(xml)
            elif action == 2:  # EvtSubscribeActionError
                logger.warning("sysmon subscription error, handle=%r", event_handle)
        except Exception:  # a bad event must not kill the subscription
            logger.exception("sysmon callback failed")
        return 0

    def _render(self, event_handle) -> str | None:
        return _render_event_xml(self._api, event_handle)

    def poll(self) -> list[SysmonEvent]:
        with self._lock:
            events = list(self._events)
            self._events.clear()
        return events

    def poll_raw(self) -> list[str]:
        with self._lock:
            raw = list(self._raw)
            self._raw.clear()
        return raw

    def close(self) -> None:
        api, handle = self._api, self._subscription
        self._subscription = None
        if api is not None and handle:
            try:
                api.EvtClose(handle)
            except Exception:  # closing twice must not raise
                logger.debug("sysmon subscription close failed", exc_info=True)
        self._callback = None

    def status(self) -> dict:
        return {"running": self.running, "channel": self.channel,
                "received": self.received, "unparsed": self.unparsed,
                "pending": len(self._events)}


def tail_once(channel: str = DEFAULT_CHANNEL, *, seconds: float = 2.0,
              query: str | None = None) -> list[SysmonEvent]:
    """Subscribe for a short window and return what arrived (used by the CLI)."""
    reader = SysmonReader(channel, query=query)
    reader.start()
    deadline = time.monotonic() + max(seconds, 0.1)
    try:
        while time.monotonic() < deadline:
            time.sleep(0.1)
        return reader.poll()
    finally:
        reader.close()