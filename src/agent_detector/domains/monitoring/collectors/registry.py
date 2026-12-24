"""Collector registry: channel-specific open/read/preflight in one table.

``BehaviorIngestService`` used to branch on ``mode`` in four different methods.
The specs below keep the same behavior but make a new channel a table entry.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path

from agent_detector.contracts.facts import BehaviorFact
from agent_detector.infra.config import (BEHAVIOR_AUDIT_LOG,
                                         SYSMON_CHANNEL, TETRA_LOG)
from agent_detector.infra.fs.log_reader import TailReader
from agent_detector.domains.monitoring.collectors.ebpf.parser import parse_event_json
from agent_detector.domains.monitoring.collectors.ebpf.normalizer import (
    fact_from_event as tetra_fact_from_event)
from agent_detector.domains.monitoring.collectors.host.poll import PollCollector
from agent_detector.domains.monitoring.collectors.host.sysmon import (
    ARCHIVING_EVENTS, SysmonReader, fact_from_event, sysmon_available)


class CollectorUnavailable(RuntimeError):
    """The requested channel cannot be opened (readiness/preflight failure)."""


@dataclass(frozen=True)
class CollectorSpec:
    mode: str
    source: str
    default_log: Path
    preflight: object
    open: object
    read: object

    def wait_seconds(self, service) -> float:
        return service.interval if self.mode == "poll" else 0.5


def _noop_preflight(service, log_path) -> None:
    return None


def _sysmon_preflight(service, log_path) -> None:
    channel = getattr(service, "sysmon_channel", SYSMON_CHANNEL)
    probe = sysmon_available(channel)
    if not probe.available:
        raise CollectorUnavailable(
            f"Sysmon 通道不可用：{probe.reason or '未安装'}")


def _path_preflight(service, log_path) -> None:
    if log_path:
        path = Path(log_path)
    elif service is not None:
        path = service.log_path
    else:
        raise CollectorUnavailable("no log path configured")
    try:
        with path.open("r", encoding="utf-8", errors="replace"):
            pass
    except OSError as exc:
        raise CollectorUnavailable(str(exc)) from exc


def _replay_open(service) -> None:
    return None


def _sysmon_open(service) -> None:
    if service._sysmon is not None or service._stop.is_set():
        return
    service._sysmon = SysmonReader(service.sysmon_channel,
                                   start_from_oldest=service._from_start)
    try:
        service._sysmon.start()
    except RuntimeError as exc:
        service._sysmon = None
        raise CollectorUnavailable(str(exc)) from exc


def _poll_open(service) -> None:
    if service._poll is not None or service._stop.is_set():
        return
    if service._process_lookup is None:
        service._poll = PollCollector(service._snapshot_provider)
    else:
        service._poll = PollCollector(service._snapshot_provider,
                                      lookup=service._process_lookup)
    service._poll.prime()


def _tail_open(service) -> None:
    if service._reader is not None or service._stop.is_set():
        return
    try:
        with service.log_path.open("r", encoding="utf-8", errors="replace"):
            pass
    except OSError as exc:
        raise CollectorUnavailable(str(exc)) from exc
    service._reader = TailReader(service.log_path,
                                 from_start=service._from_start)
    service._last_record_monotonic = time.monotonic()
    service._last_event_epoch = time.time()


def _replay_read(service) -> list[BehaviorFact]:
    return []


def _poll_read(service) -> list[BehaviorFact]:
    return service._poll.poll() if service._poll is not None else []


def _sysmon_read(service) -> list[BehaviorFact]:
    if service._sysmon is None:
        return []
    facts: list[BehaviorFact] = []
    for event in service._sysmon.poll():
        service.records_read += 1
        if event.event_id in ARCHIVING_EVENTS:
            service._warn_archiving_config()
        fact = fact_from_event(event)
        if fact is not None:
            facts.append(fact)
    return facts


def _tetragon_read(service) -> list[BehaviorFact]:
    if service._reader is None:
        return []
    facts: list[BehaviorFact] = []
    for line in service._reader.poll():
        service.records_read += 1
        event = parse_event_json(line)
        if event is None:
            continue
        fact = tetra_fact_from_event(event)
        if fact is not None:
            facts.append(fact)
    return facts


def _auditd_read(service) -> list[BehaviorFact]:
    if service._reader is None:
        return []
    facts: list[BehaviorFact] = []
    keys = set(service.keys)
    for line in service._reader.poll():
        service.records_read += 1
        for event in service._parser.feed(line):
            facts.extend(service._facts_from(event, keys))
    return facts


COLLECTOR_SPECS: dict[str, CollectorSpec] = {
    "sysmon": CollectorSpec("sysmon", "sysmon", BEHAVIOR_AUDIT_LOG,
                            _sysmon_preflight, _sysmon_open, _sysmon_read),
    "auditd": CollectorSpec("auditd", "auditd", BEHAVIOR_AUDIT_LOG,
                            _path_preflight, _tail_open, _auditd_read),
    "tetragon": CollectorSpec("tetragon", "tetragon", TETRA_LOG,
                              _path_preflight, _tail_open, _tetragon_read),
    "poll": CollectorSpec("poll", "poll", BEHAVIOR_AUDIT_LOG,
                          _noop_preflight, _poll_open, _poll_read),
    "replay": CollectorSpec("replay", "auditd", BEHAVIOR_AUDIT_LOG,
                            _noop_preflight, _replay_open, _replay_read),
}


def spec_for(mode: str) -> CollectorSpec:
    try:
        return COLLECTOR_SPECS[mode]
    except KeyError as exc:
        raise CollectorUnavailable(f"unknown behavior mode: {mode}") from exc


__all__ = ["CollectorSpec", "CollectorUnavailable", "COLLECTOR_SPECS",
           "spec_for"]
