"""System behavior ingest: Sysmon / auditd tail / Tetragon tail / replay / psutil polling.

One pipeline, five collectors. Per batch: collect facts → grade risk → derive
the high-level behavior (rule engine) → attribute to an Agent (process graph +
fingerprints) → suppression → store into behavior_events, raising an alert when
the grade crosses the configured bar (design sections 4.1, 6.1).

Semantics: one row means "this behavior was observed within the suppression
window" — it is not an exact call count. Content is never stored; the path/argv
policy is applied at this boundary.
"""
from __future__ import annotations

import hashlib
import json
import logging
import platform
import posixpath
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from agent_detector.monitoring.detection.attribution import AgentAttributor, Attribution
from agent_detector.monitoring.collectors.audit.normalizer import BehaviorFact, normalize_event
from agent_detector.monitoring.collectors.audit.parser import AuditEvent, AuditLogParser
from agent_detector.monitoring.collectors.audit.reader import ReplayReader, TailReader
from agent_detector.monitoring.collectors.ebpf.normalizer import fact_from_event as tetra_fact_from_event
from agent_detector.monitoring.collectors.ebpf.parser import parse_event_json as tetra_parse_event_json
from agent_detector.monitoring.collectors.ebpf.tetragon import tetragon_available
from agent_detector.monitoring.detection.behavior_rules import (DerivedBehavior, load_behavior_rules,
                                                    match_fact)
from agent_detector.monitoring.detection.process_graph import ProcessGraph
from agent_detector.monitoring.services.retention import run_maintenance
from agent_detector.monitoring.services.rollups import backfill_rollups
from agent_detector.monitoring.collectors.host.poll import PollCollector
from agent_detector.monitoring.collectors.host.sysmon import (ARCHIVING_EVENTS,
                                              DEFAULT_CHANNEL as SYSMON_DEFAULT_CHANNEL,
                                              SysmonReader, fact_from_event,
                                              sysmon_available)
from agent_detector.monitoring.detection.risk import grade as grade_risk
from agent_detector.core.config import (BEHAVIOR_AUDIT_KEYS,
                                          BEHAVIOR_AUDIT_LOG,
                                          BEHAVIOR_INCLUDE_UNATTRIBUTED,
                                          BEHAVIOR_IGNORE_PROCS,
                                          BEHAVIOR_MAX_EVENTS_PER_MINUTE,
                                          BEHAVIOR_PATH_POLICY, BEHAVIOR_POLL_INTERVAL,
                                          BEHAVIOR_RETENTION_DAYS, BEHAVIOR_STORE_ARGV,
                                          COLLECTOR_STATUS_PATH,
                                          PROCESS_RESEED_SECONDS,
                                          PROC_SNAPSHOT_PATH, SYSMON_CHANNEL,
                                          TETRA_LOG)
from agent_detector.core.security import redact
from agent_detector.identity import HostIdentityStore, build_process_birth
from agent_detector.monitoring.collectors.host.process import collect_processes
from agent_detector.monitoring.collectors.host.registry_snapshot import write_process_snapshot
from agent_detector.monitoring.services.collector_status import write_collector_status
from agent_detector.core.enums import RiskLevel
from agent_detector.core.models import ProcessInfo
from agent_detector.discovery.fingerprints.loader import load_rules
from sqlalchemy import select

from agent_detector.storage.models import (AgentInstanceRow, BehaviorEventRow,
                                           EntityAttributeRow, utc_now_iso)
from agent_detector.storage.runtime_settings import SettingCache
from agent_detector.interception.policy.engine import risk_at_least
from agent_detector.storage import AlertRepository

logger = logging.getLogger(__name__)

MODES = ("sysmon", "auditd", "poll", "tetragon", "replay")
_SUPPRESSION_CACHE_LIMIT = 4000
_EVIDENCE_ARGV_LIMIT = 400


class BehaviorIngestError(RuntimeError):
    """Raised when the ingest service cannot be started."""


def default_mode() -> str:
    """Best channel for this host: Sysmon on Windows, eBPF/auditd on Linux, else poll.

    Sysmon is only chosen when its event channel is actually readable; claiming
    the channel without it would silently produce an empty feed. On Linux the
    Tetragon export file wins when it exists and is readable — richer facts
    (exit, container id) than auditd — with auditd as the fallback.
    """
    if platform.system() == "Windows":
        return "sysmon" if sysmon_available(SYSMON_CHANNEL).available else "poll"
    if platform.system() == "Linux":
        if tetragon_available(TETRA_LOG).available:
            return "tetragon"
        return "auditd"
    return "poll"


class BehaviorIngestService:
    def __init__(self, engine, *, mode: str | None = None, log_path=None,
                 keys: Iterable[str] | None = None, interval: float | None = None,
                 suppress_seconds: int | None = None, rules_dir=None,
                 from_start: bool = False,
                 process_snapshot: Callable[[], Iterable[ProcessInfo]] | None = None,
                 process_lookup: Callable[[int], ProcessInfo | None] | None = None,
                 graph: ProcessGraph | None = None):
        self.engine = engine
        self.mode = (mode or default_mode()).lower()
        if self.mode not in MODES:
            raise BehaviorIngestError(f"unknown behavior mode: {mode}")
        if log_path:
            self.log_path = Path(log_path)
        else:
            self.log_path = Path(TETRA_LOG if self.mode == "tetragon"
                                 else BEHAVIOR_AUDIT_LOG)
        self.sysmon_channel = SYSMON_CHANNEL
        self.keys = tuple(keys) if keys else BEHAVIOR_AUDIT_KEYS
        self._ignore_procs = frozenset(BEHAVIOR_IGNORE_PROCS)
        self.interval = interval or BEHAVIOR_POLL_INTERVAL
        self._settings = SettingCache()
        # An explicit window is fixed for this instance; otherwise the stored
        # setting applies and is re-read while the collector runs.
        self._suppress_fixed = suppress_seconds is not None
        self.suppress_seconds = (max(int(suppress_seconds), 0) if self._suppress_fixed
                                 else self._suppress_window())
        self._from_start = from_start
        self._snapshot_provider = process_snapshot or collect_processes
        self._process_lookup = process_lookup
        self.graph = graph or ProcessGraph()
        loaded = load_behavior_rules(rules_dir)
        self.loaded_rules = loaded
        fingerprint_rules = load_rules()
        self._client_rules = fingerprint_rules.client_rules
        self._rule_errors = list(loaded.errors) + list(fingerprint_rules.errors)

        self._parser = AuditLogParser()
        self._reader: TailReader | None = None
        self._sysmon: SysmonReader | None = None
        self._poll: PollCollector | None = None
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._source_override: str | None = None
        self._last_seen: dict[tuple[str, str, str, int], float] = {}
        self._recent: list[float] = []
        self._last_maintenance = 0.0
        self._last_rollup = 0.0
        self._last_record_monotonic: float | None = None
        self._last_snapshot_monotonic: float | None = None
        self._last_status_monotonic: float | None = None
        # Wall-clock twins for the status surface: when the last batch read a
        # record (channel-open time until the first record arrives) and when
        # the registry snapshot file was last rewritten.
        self._last_event_epoch: float | None = None
        self._snapshot_epoch: float | None = None
        # Event 23 means the running Sysmon config is copying deleted files
        # into <volume>:\Sysmon; warn once per collector, not per event.
        self._archive_warning_emitted = False
        # First-batch prep (registry seed + retention purge) runs on the
        # collector side, not inside start(): the full process sweep takes
        # seconds on Windows and would freeze the console request thread.
        self._seeded = False
        # Published in the status file when this service runs inside the
        # detached collector child: lets the console manager re-attach to
        # (or stop) a collector that survived a serve restart.
        self.collector_pid: int | None = None
        # P0-C: actor process identity for stored events. A shadow identity
        # failure must not stop the collector; the key is then simply absent.
        self._scope_key = self._resolve_scope_key()
        self._birth_cache: dict[tuple[int, float | None, str | None], str | None] = {}
        # The `collect` CLI drives run_once() inline on its main thread
        # instead of start()'s worker thread — `running` must still say yes
        # or the published health file reports a live collector as stopped.
        self.inline_loop = False

        self.started_at: str | None = None
        self.batches = 0
        self.records_read = 0
        self.facts_seen = 0
        self.exits_seen = 0
        self.ignored_proc = 0
        self.recalibrations = 0
        self.events_stored = 0
        self.suppressed = 0
        self.dropped_no_rule = 0
        self.dropped_unattributed = 0
        self.dropped_rate = 0
        self.alerts_raised = 0
        self.last_error: str | None = None

    # ------------------------------------------------------------------ state
    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    @property
    def source(self) -> str:
        if self._source_override:
            return self._source_override
        return {"poll": "poll", "sysmon": "sysmon",
                "tetragon": "tetragon"}.get(self.mode, "auditd")

    def status(self) -> dict:
        try:
            effective_retention = get_retention_days(self.engine)
        except Exception:
            effective_retention = BEHAVIOR_RETENTION_DAYS
        return {
            "running": self.running or self.inline_loop, "mode": self.mode,
            "collector_pid": self.collector_pid,
            "log_path": str(self.log_path) if self.mode in ("auditd", "tetragon", "replay") else None,
            "log_readable": self._log_readable(),
            "sysmon_channel": self.sysmon_channel if self.mode == "sysmon" else None,
            "sysmon": self._sysmon.status() if self._sysmon else
                      sysmon_available(self.sysmon_channel).to_dict(),
            "alert_risk_level": self._alert_threshold(),
            "alerts_raised": self.alerts_raised,
            "keys": list(self.keys), "interval": self.interval,
            "suppress_seconds": self.suppress_seconds,
            "path_policy": BEHAVIOR_PATH_POLICY, "store_argv": BEHAVIOR_STORE_ARGV,
            "include_unattributed": BEHAVIOR_INCLUDE_UNATTRIBUTED,
            "retention_days": effective_retention,
            "started_at": self.started_at, "batches": self.batches,
            "records_read": self.records_read, "facts": self.facts_seen,
            "exits_seen": self.exits_seen, "ignored_proc": self.ignored_proc,
            "recalibrations": self.recalibrations,
            "last_event_at": self._last_event_epoch,
            "last_event_age_seconds": (round(time.time() - self._last_event_epoch)
                                       if self._last_event_epoch is not None else None),
            "snapshot_written_at": self._snapshot_epoch,
            "events": self.events_stored, "suppressed": self.suppressed,
            "dropped_no_rule": self.dropped_no_rule,
            "dropped_unattributed": self.dropped_unattributed,
            "dropped_rate": self.dropped_rate,
            "rule_count": len(self.loaded_rules.rules.rules),
            "rules_errors": self._rule_errors,
            "graph_nodes": self.graph.node_count,
            "last_error": self.last_error,
        }

    # -------------------------------------------------------------- lifecycle
    def start(self, *, mode: str | None = None, log_path=None,
              from_start: bool | None = None) -> dict:
        if mode:
            mode = mode.lower()
            if mode not in MODES or mode == "replay":
                raise BehaviorIngestError(f"unknown behavior mode: {mode}")
        if self.running:
            # Behavior channels are mutually exclusive: starting one channel
            # switches away from the channel that is currently active. Probe
            # the target first — a broken target must not cost the channel
            # that is still running.
            if mode:
                self._preflight_switch(mode, log_path)
            self.stop()
        with self._lock:
            if mode:
                self.mode = mode
                if not log_path:
                    # mode can switch after __init__ (start(mode=...)); the
                    # default log file must follow the new mode.
                    self.log_path = Path(TETRA_LOG if self.mode == "tetragon"
                                         else BEHAVIOR_AUDIT_LOG)
            if log_path:
                self.log_path = Path(log_path)
            if from_start is not None:
                self._from_start = from_start
            # Clear before the readiness checks: after a previous stop the
            # event is still set, and _ensure_ready refuses to open channel
            # resources while a stop is in effect.
            self._stop.clear()
            self._ensure_ready()
            self.started_at = utc_now_iso()
            self._thread = threading.Thread(target=self._run,
                                            name="agent-detector-behavior", daemon=True)
            self._thread.start()
        return self.status()

    def stop(self) -> dict:
        with self._lock:
            self._stop.set()
            thread = self._thread
            self._thread = None
        if thread is not None:
            thread.join(timeout=max(5.0, self.interval * 3))
        if self._reader is not None:
            self._reader.close()
        if self._sysmon is not None:
            self._sysmon.close()
        # Drop the closed readers: a subsequent start() must re-subscribe
        # instead of finding a live-looking dead object (the sysmon
        # subscription and the tail readers keep no auto-reconnect).
        self._reader = None
        self._sysmon = None
        self._poll = None
        self._seeded = False
        self.started_at = None
        # The periodic writer lives in the worker loop; once the thread is
        # gone the file would keep advertising a running collector until it
        # ages out, so publish the stopped state immediately.
        write_collector_status(self.status(), path=COLLECTOR_STATUS_PATH)
        return self.status()

    def close(self) -> None:
        if self._reader is not None:
            self._reader.close()

    def _preflight_switch(self, mode: str, log_path) -> None:
        """Read-only readiness probe used before stopping the active channel.

        Must raise a helpful error without creating readers or threads: the
        channel that is currently running survives a failed switch.
        """
        if mode in ("replay", "poll"):
            return
        if mode == "sysmon":
            probe = sysmon_available(self.sysmon_channel)
            if not probe.available:
                raise BehaviorIngestError(
                    f"Sysmon 通道不可用：{probe.reason or '未安装'}")
            return
        path = Path(log_path) if log_path else (
            TETRA_LOG if mode == "tetragon" else BEHAVIOR_AUDIT_LOG)
        try:
            with path.open("r", encoding="utf-8", errors="replace"):
                pass
        except OSError as exc:
            if mode == "tetragon":
                raise BehaviorIngestError(self._tetra_hint(exc, path)) from exc
            raise BehaviorIngestError(self._log_hint(exc, path)) from exc

    def _ensure_ready(self) -> None:
        """Cheap readiness: open the channel, raise on failure. Deliberately
        free of the process-registry seed — that sweep takes seconds and lives
        in :meth:`_bootstrap` on the collector side. Resource creation is
        gated on no stop being in effect: an inline run_once (CLI / detached
        runner / tests) opens the channel directly, while a straggler worker
        thread that overshot stop()'s join timeout must not reopen the
        dropped channel."""
        gate_open = not self._stop.is_set()
        if self.mode == "replay":
            return
        if self.mode == "sysmon":
            if self._sysmon is None and gate_open:
                self._sysmon = SysmonReader(self.sysmon_channel,
                                            start_from_oldest=self._from_start)
                try:
                    self._sysmon.start()
                except RuntimeError as exc:
                    self._sysmon = None
                    raise BehaviorIngestError(
                        f"Sysmon 通道不可用：{exc}。请先安装 Sysmon 并按 "
                        f"configs/sysmon.xml 启用所需事件（Event ID 3 默认关闭）。") from exc
            return
        if self.mode == "poll":
            if self._poll is None and gate_open:
                if self._process_lookup is None:
                    self._poll = PollCollector(self._snapshot_provider)
                else:
                    self._poll = PollCollector(self._snapshot_provider,
                                               lookup=self._process_lookup)
                self._poll.prime()
            return
        if self.mode == "tetragon":
            if self._reader is None and gate_open:
                try:
                    with self.log_path.open("r", encoding="utf-8", errors="replace"):
                        pass
                except OSError as exc:
                    raise BehaviorIngestError(self._tetra_hint(exc)) from exc
                self._reader = TailReader(self.log_path, from_start=self._from_start)
                self._last_record_monotonic = time.monotonic()
                self._last_event_epoch = time.time()
            return
        if self._reader is None and gate_open:
            try:
                with self.log_path.open("r", encoding="utf-8", errors="replace"):
                    pass
            except OSError as exc:
                raise BehaviorIngestError(self._log_hint(exc)) from exc
            self._reader = TailReader(self.log_path, from_start=self._from_start)
            self._last_record_monotonic = time.monotonic()
            self._last_event_epoch = time.time()

    def _log_hint(self, exc: OSError, path: Path | None = None) -> str:
        target = path or self.log_path
        return (f"cannot read audit log {target}: {exc}. auditd logs are "
                "usually root-only: run the collector as root, or set log_group in "
                "/etc/audit/auditd.conf to a group this user belongs to.")

    def _tetra_hint(self, exc: OSError, path: Path | None = None) -> str:
        target = path or self.log_path
        return (f"cannot read Tetragon export {target}: {exc}. the file "
                "appears when the tetragon service runs with --export-filename "
                "(default 600 root:root) — start the service or run the collector "
                "as root / relax the permission.")

    def _seed_graph(self) -> None:
        try:
            self.graph.seed(self._snapshot_provider())
        except Exception:
            logger.exception("process snapshot seeding failed")

    def _bootstrap(self) -> None:
        """First-batch prep on the collector side: process-registry seed (one
        full psutil sweep — seconds on Windows, which is why start() must not
        pay it in the request thread) and the forced retention purge."""
        self._seed_graph()
        self._seeded = True
        self._maybe_maintain(time.monotonic(), force=True)

    def _log_readable(self) -> bool:
        try:
            with self.log_path.open("r", encoding="utf-8", errors="replace"):
                return True
        except OSError:
            return False

    # ------------------------------------------------------------------- loop
    def _run(self) -> None:
        while not self._stop.is_set():
            began = time.monotonic()
            try:
                self.run_once()
            except Exception as exc:  # isolate one bad batch
                self.last_error = f"{type(exc).__name__}: {exc}"
                logger.exception("behavior ingest batch failed")
            elapsed = time.monotonic() - began
            wait = max(0.2, self.interval - elapsed) if self.mode == "poll" else 0.5
            self._stop.wait(wait)

    def run_once(self) -> list[dict]:
        """One batch; returns the events stored in this round."""
        self._ensure_ready()
        if not self._seeded:
            self._bootstrap()
        if not self._suppress_fixed:
            self.suppress_seconds = self._suppress_window()
        raw_before = self.records_read
        facts = self._collect_facts()
        if facts:
            self.facts_seen += len(facts)
        if self.records_read > raw_before:
            self._last_record_monotonic = time.monotonic()
            self._last_event_epoch = time.time()
        self._maybe_recalibrate()
        stored = self._process_facts(facts)
        self.batches += 1
        self._maybe_write_snapshot()
        self._maybe_write_status()
        self._maybe_maintain(time.monotonic())
        return stored

    def _maybe_write_status(self) -> None:
        """Publish live counters for the console process: under the systemd
        deployment the console never runs its own ingest, so its /telemetry
        view would only show an idle twin of this service. Throttled to one
        write per minute like the snapshot; the reader applies its own
        freshness gate. Runs even when the graph is empty — a silent
        collector is exactly what the operator needs to see."""
        now = time.monotonic()
        if (self._last_status_monotonic is not None
                and now - self._last_status_monotonic < 60):
            return
        self._last_status_monotonic = now
        write_collector_status(self.status(), path=COLLECTOR_STATUS_PATH)

    def _maybe_write_snapshot(self) -> None:
        """Share the registry with standalone scans: the snapshot file is the
        contract (atomic rewrite, readers never see a partial state). Throttled
        to one write per minute; a scan ignores it when stale."""
        if not self.graph.node_count:
            return
        now = time.monotonic()
        if (self._last_snapshot_monotonic is not None
                and now - self._last_snapshot_monotonic < 60):
            return
        self._last_snapshot_monotonic = now
        self._snapshot_epoch = time.time()
        write_process_snapshot(platform.node() or "localhost",
                               self.graph.snapshot_processes(),
                               path=PROC_SNAPSHOT_PATH)

    def _maybe_recalibrate(self) -> None:
        """Heuristic event-loss recovery: a tail channel (tetragon/auditd)
        silent for PROCESS_RESEED_SECONDS is presumed down or dropping — the
        process registry is recalibrated from one live snapshot so attribution
        keeps working while events are missing. seed() merge semantics keep
        the event-fed identity of processes still alive. A genuinely idle host
        triggers this too; the cost is one snapshot and nothing changes."""
        if PROCESS_RESEED_SECONDS <= 0 or self.mode not in ("tetragon", "auditd"):
            return
        now = time.monotonic()
        if self._last_record_monotonic is None:
            self._last_record_monotonic = now
            return
        if now - self._last_record_monotonic < PROCESS_RESEED_SECONDS:
            return
        self._last_record_monotonic = now  # never spin once per batch
        try:
            # Full recalibration: pids the live sweep no longer sees are
            # evicted (a lost exit event must not leave a ghost in the
            # registry — or in the snapshot file scans consume).
            self.graph.seed(self._snapshot_provider(), prune_absent=True)
            self.recalibrations += 1
            logger.warning("%s tail silent for %ss — process registry "
                           "recalibrated from live snapshot", self.mode,
                           PROCESS_RESEED_SECONDS)
        except Exception:
            logger.exception("process registry recalibration failed")

    def run_replay(self, path, format: str = "auditd") -> dict:
        """One-shot processing of a saved export file (works on any platform).

        ``format`` picks the line parser: ``auditd`` (default, text format) or
        ``tetragon`` (JSON lines). Attribution and storage are identical.
        """
        if format not in ("auditd", "tetragon"):
            raise BehaviorIngestError(f"unknown replay format: {format}")
        with self._lock:
            if self.running:
                raise BehaviorIngestError("stop the running ingest before replay")
            previous_mode = self.mode
            self.mode = "replay"
            # replayed lines keep the channel they came from, not "auditd"
            self._source_override = "tetragon" if format == "tetragon" else None
        try:
            # Ancestry for agents that started before the captured window comes
            # from the live process snapshot; agents that exec inside the log are
            # picked up from the facts themselves.
            self._seed_graph()
            parser = AuditLogParser()
            keys = set(self.keys)
            facts: list[BehaviorFact] = []
            for line in ReplayReader(path).lines():
                self.records_read += 1
                if format == "tetragon":
                    event = tetra_parse_event_json(line)
                    fact = tetra_fact_from_event(event) if event is not None else None
                    if fact is not None:
                        facts.append(fact)
                    continue
                for event in parser.feed(line):
                    fact = normalize_event(event, keys=keys)
                    if fact is not None:
                        facts.append(fact)
            if format != "tetragon":
                for event in parser.flush():
                    fact = normalize_event(event, keys=keys)
                    if fact is not None:
                        facts.append(fact)
            self.facts_seen += len(facts)
            stored = self._process_facts(facts)
            self.batches += 1
        finally:
            with self._lock:
                self.mode = previous_mode
                self._source_override = None
        return {"log_path": str(path), "format": format, "facts": len(facts),
                "events": len(stored), "items": stored}

    # ---------------------------------------------------------------- collect
    def _collect_facts(self) -> list[BehaviorFact]:
        if self.mode == "poll":
            return self._poll.poll() if self._poll is not None else []
        if self.mode == "sysmon":
            if self._sysmon is None:
                return []
            facts: list[BehaviorFact] = []
            for event in self._sysmon.poll():
                self.records_read += 1
                if event.event_id in ARCHIVING_EVENTS:
                    self._warn_archiving_config()
                fact = fact_from_event(event)
                if fact is not None:
                    facts.append(fact)
            return facts
        if self.mode == "tetragon":
            if self._reader is None:
                return []
            facts: list[BehaviorFact] = []
            for line in self._reader.poll():
                self.records_read += 1
                event = tetra_parse_event_json(line)
                if event is None:
                    continue
                fact = tetra_fact_from_event(event)
                if fact is not None:
                    facts.append(fact)
            return facts
        if self.mode == "replay" or self._reader is None:
            return []
        facts: list[BehaviorFact] = []
        keys = set(self.keys)
        for line in self._reader.poll():
            self.records_read += 1
            for event in self._parser.feed(line):
                facts.extend(self._facts_from(event, keys))
        return facts

    def _warn_archiving_config(self) -> None:
        """Sysmon event 23 copies every deleted file to <volume>:\\Sysmon."""
        if self._archive_warning_emitted:
            return
        self._archive_warning_emitted = True
        logger.warning(
            "Sysmon event 23 (FileDelete) is enabled: every matching deleted file "
            "is copied to <volume>:\\Sysmon. Re-apply configs/sysmon.xml "
            "(FileDeleteDetected=26 only) and clean the archive directory as SYSTEM.")

    @staticmethod
    def _facts_from(event: AuditEvent, keys: set[str]) -> list[BehaviorFact]:
        fact = normalize_event(event, keys=keys)
        return [fact] if fact is not None else []

    # ---------------------------------------------------------------- process
    def _process_facts(self, facts: list[BehaviorFact]) -> list[dict]:
        if not facts:
            return []
        rules = self.loaded_rules.rules
        attributor = self._attributor_context()
        rows: list[BehaviorEventRow] = []
        stored: list[dict] = []
        now = time.monotonic()
        for fact in facts:
            if fact.kind == "proc.exit":
                # Lifecycle bookkeeping: keep the registry honest about dead
                # pids, never a stored behavior or a risk signal on its own.
                self.exits_seen += 1
                self.graph.observe_exit(fact.pid, exec_id=fact.exec_id)
                continue
            # Registry update comes before rules, ignore lists and everything
            # else: process lifecycle is independent of behavior matching, and
            # attribution needs the ancestry even when nothing gets stored.
            # Non-exec facts also refresh the acting process's identity — a
            # process that started before the collector may be seen first
            # through a kprobe; the merge semantics only enrich, never clobber.
            # A fact for a just-exited instance (late kprobe after exit) must
            # not resurrect it — the tombstone skips the update, and only the
            # update: the behavior itself is still matched and stored.
            if not self.graph.retired(fact.pid, exec_id=fact.exec_id):
                self.graph.observe_exec(pid=fact.pid, ppid=fact.ppid,
                                        name=fact.process_name, exe=fact.exe,
                                        argv=fact.argv,
                                        create_time=fact.start_time,
                                        exec_id=fact.exec_id,
                                        container_id=fact.container_id)
            if fact.process_name.lower() in self._ignore_procs:
                # Operator-scoped ignore list (BEHAVIOR_IGNORE_PROCS): the
                # process stays in the registry, but its behavior is out of
                # scope — no rules, attribution or storage for its facts.
                self.ignored_proc += 1
                continue
            derived = match_fact(fact, rules)
            if derived is None:
                self.dropped_no_rule += 1
                continue
            attribution = attributor.attribute(pid=fact.pid, ppid=fact.ppid,
                                               process_name=fact.process_name,
                                               container_id=fact.container_id,
                                               start_time=fact.start_time,
                                               exec_id=fact.exec_id)
            if (attribution.asset_id is None and not BEHAVIOR_INCLUDE_UNATTRIBUTED
                    and "unattributed" in attribution.evidence):
                self.dropped_unattributed += 1
                continue
            target = self._target_for(fact, derived)
            # pid in the key: different processes of one agent must not swallow
            # each other, while the same behavior from one process stays one
            # row per window — across channels too (no source in the key).
            key = (attribution.agent_label, derived.operation, target or "",
                   fact.pid)
            last = self._last_seen.get(key)
            if last is not None and now - last < self.suppress_seconds:
                self.suppressed += 1
                continue
            self._last_seen[key] = now
            if not self._rate_ok(now):
                self.dropped_rate += 1
                continue
            risk, risk_reasons = grade_risk(fact.kind, operation=derived.operation,
                                            target=target)
            rows.append(self._to_row(fact, derived, attribution, target,
                                     risk, risk_reasons))
            stored.append(self._event_dict(fact, derived, attribution, target,
                                           risk, risk_reasons, self.source))
        if rows:
            self._write(rows)
            self.events_stored += len(rows)
            self._maybe_alert(stored)
        self._prune_suppression(now)
        return stored

    def _attributor_context(self) -> AgentAttributor:
        pid_map: dict[int, str] = {}
        known: set[str] = set()
        container_map: dict[str, tuple[str, str]] = {}
        try:
            with Session(self.engine) as session:
                attrs = {row.entity_id: row for row in session.scalars(
                    select(EntityAttributeRow))}
                for instance in session.scalars(
                        select(AgentInstanceRow).where(
                            AgentInstanceRow.status == "running")):
                    entity_id = instance.entity_id or instance.asset_id
                    if not entity_id:
                        continue
                    known.add(entity_id)
                    try:
                        pid_map.setdefault(int(instance.pid), entity_id)
                    except (TypeError, ValueError):
                        continue
                    stored = (instance.container_id or "").strip().lower()
                    if stored:
                        name = attrs[entity_id].name if entity_id in attrs else entity_id
                        container_map[stored] = (entity_id, name)
                        container_map.setdefault(stored[:12], (entity_id, name))
                for attr in attrs.values():
                    stored = (attr.container_id or "").strip().lower()
                    if stored:
                        container_map.setdefault(stored, (attr.entity_id, attr.name))
                        container_map.setdefault(stored[:12],
                                                 (attr.entity_id, attr.name))
        except Exception:
            logger.exception("asset attribution lookup failed")
        return AgentAttributor(hostname=platform.node() or "localhost", graph=self.graph,
                               pid_map=pid_map, known_asset_ids=known,
                               client_rules=self._client_rules,
                               home=Path.home(),
                               container_map=container_map)

    def _target_for(self, fact: BehaviorFact, derived: DerivedBehavior) -> str | None:
        if fact.kind == "file.move" and fact.path and fact.path_target:
            return f"{self._policy_path(fact.path)} -> {self._policy_path(fact.path_target)}"
        if fact.path:
            return self._policy_path(fact.path)
        if derived.target:
            return derived.target
        if fact.endpoint:
            return fact.endpoint
        return None

    @staticmethod
    def _policy_path(path: str) -> str:
        if BEHAVIOR_PATH_POLICY != "basename":
            return path
        base = posixpath.basename(path.rstrip("/")) or path
        digest = hashlib.sha256(
            posixpath.dirname(path).encode("utf-8", "replace")).hexdigest()
        return f"{base}#{digest[:12]}"

    def _rate_ok(self, now: float) -> bool:
        if BEHAVIOR_MAX_EVENTS_PER_MINUTE <= 0:
            return True
        while self._recent and now - self._recent[0] > 60.0:
            self._recent.pop(0)
        if len(self._recent) >= BEHAVIOR_MAX_EVENTS_PER_MINUTE:
            return False
        self._recent.append(now)
        return True

    def _prune_suppression(self, now: float) -> None:
        if len(self._last_seen) <= _SUPPRESSION_CACHE_LIMIT:
            return
        cutoff = now - max(self.suppress_seconds, 1)
        self._last_seen = {key: seen for key, seen in self._last_seen.items()
                           if seen >= cutoff}

    def _maybe_maintain(self, now: float, *, force: bool = False) -> None:
        """Hourly rollup backfill; full retention/space pass once a day.

        Rollups run on every collector channel (not only the active source):
        raw retention is per source, but the aggregate series is shared. The
        console writes settings on its own process; the maintenance lease in
        ``run_maintenance`` keeps the two from racing.
        """
        if force or now - self._last_rollup >= 3600.0:
            self._last_rollup = now
            try:
                backfill_rollups(self.engine)
            except Exception:
                logger.exception("behavior rollup backfill failed")
        if not force and now - self._last_maintenance < 86400.0:
            return
        self._last_maintenance = now
        try:
            run_maintenance(self.engine, allow_vacuum=True, trigger="collector")
        except Exception:
            logger.exception("database maintenance failed")

    # ---------------------------------------------------------------- persist
    def _resolve_scope_key(self) -> str | None:
        try:
            return HostIdentityStore.for_engine(self.engine).resolve().scope_key
        except Exception:  # identity failure must not stop the collector
            logger.exception("ingest host identity lookup failed")
            return None

    def _process_key(self, fact: BehaviorFact) -> str | None:
        """Best-effort P0-A process key for the acting process; cached per fact identity."""
        cache_key = (fact.pid, fact.start_time or None, fact.exec_id)
        if cache_key in self._birth_cache:
            return self._birth_cache[cache_key]
        info = ProcessInfo(pid=fact.pid, name=fact.process_name,
                           create_time=fact.start_time or None, ppid=fact.ppid)
        birth = build_process_birth(fact.pid, self._scope_key or "unknown",
                                    process_info=info, source=self.source)
        key = birth.instance_key if birth is not None else None
        self._birth_cache[cache_key] = key
        if len(self._birth_cache) > 4096:
            for stale in list(self._birth_cache)[:2048]:
                del self._birth_cache[stale]
        return key

    @staticmethod
    def _attribution_method(attribution: Attribution) -> str:
        evidence = set(attribution.evidence)
        if "container_id" in evidence:
            return "container_membership"
        if "self_asset_pid" in evidence or "ancestor_asset_pid" in evidence:
            return "pid_snapshot"
        if "process_fingerprint" in evidence:
            return "process_fingerprint"
        return "unattributed"

    @staticmethod
    def _attribution_state(method: str) -> str:
        if method == "container_membership":
            return "verified"
        if method == "unattributed":
            return "unattributed"
        return "candidate"

    def _to_row(self, fact: BehaviorFact, derived: DerivedBehavior,
                attribution: Attribution, target: str | None,
                risk: RiskLevel, risk_reasons: list[str]) -> BehaviorEventRow:
        source = self.source
        flow_id = f"{source}-{fact.serial}"[:64]
        method = self._attribution_method(attribution)
        return BehaviorEventRow(
            observed_at=self._observed_at(fact), source=source,
            agent_label=(attribution.agent_label or f"pid-{fact.pid}")[:80],
            asset_id=attribution.asset_id,
            actor_asset_id=attribution.asset_id,
            actor_entity_id=attribution.asset_id,
            actor_process_key=self._process_key(fact),
            scope_key=self._scope_key,
            attribution_method=method,
            attribution_state=self._attribution_state(method),
            source_event_uid=flow_id,
            flow_id=flow_id,
            upstream_host="", protocol="SYS",
            event_type=fact.kind, operation=derived.operation,
            confidence=derived.confidence,
            endpoint=(fact.endpoint or "")[:150],
            evidence_json=json.dumps(self._evidence(fact, derived, attribution,
                                                    risk_reasons),
                                     ensure_ascii=False),
            pid=fact.pid, ppid=fact.ppid,
            process_name=(fact.process_name or "")[:80] or None,
            target=(target or "")[:512] or None, result=fact.result,
            container_id=fact.container_id[:96] if fact.container_id else None,
            risk_level=risk.value, decision="audit",
            # "started" is a successful exec launch (the audit/sysmon/tetragon
            # normalizers emit it for every completed exec), so it counts as
            # succeeded; "denied"/"failed" mean the operation did not go through.
            execution_status=("succeeded" if fact.result in ("success", "started")
                              else "failed"))

    @staticmethod
    def _evidence(fact: BehaviorFact, derived: DerivedBehavior,
                  attribution: Attribution,
                  risk_reasons: list[str] | None = None) -> list[str]:
        evidence = list(fact.evidence)
        evidence.append(f"rule:{derived.rule_id}")
        evidence.extend(attribution.evidence)
        evidence.extend(f"risk:{reason}" for reason in (risk_reasons or []))
        if derived.detail:
            evidence.append(f"detail:{derived.detail}")
        if BEHAVIOR_STORE_ARGV and fact.argv:
            evidence.append("argv:" + redact(" ".join(fact.argv))[:_EVIDENCE_ARGV_LIMIT])
        return evidence

    @staticmethod
    def _event_dict(fact: BehaviorFact, derived: DerivedBehavior,
                    attribution: Attribution, target: str | None,
                    risk: RiskLevel, risk_reasons: list[str],
                    source: str = "auditd") -> dict:
        method = BehaviorIngestService._attribution_method(attribution)
        return {"observed_at": BehaviorIngestService._observed_at(fact),
                "source": "sysmon" if source == "sysmon" else source,
                "agent_label": attribution.agent_label or f"pid-{fact.pid}",
                "asset_id": attribution.asset_id,
                "actor_asset_id": attribution.asset_id,
                "actor_entity_id": attribution.asset_id,
                "attribution_method": method,
                "attribution_state": BehaviorIngestService._attribution_state(method),
                "pid": fact.pid,
                "container_id": fact.container_id,
                "process_name": fact.process_name, "event_type": fact.kind,
                "operation": derived.operation, "target": target,
                "result": fact.result, "confidence": derived.confidence,
                "risk_level": risk.value, "risk_reasons": list(risk_reasons)}

    @staticmethod
    def _observed_at(fact: BehaviorFact) -> str:
        if fact.ts > 0:
            try:
                return datetime.fromtimestamp(fact.ts, tz=timezone.utc).isoformat(
                    timespec="seconds")
            except (OverflowError, OSError, ValueError):
                pass
        return utc_now_iso()

    def _suppress_window(self) -> int:
        return self._settings.get(self.engine, "behavior.suppress_seconds")

    def refresh_settings(self) -> None:
        """Read the stored settings again on next use (the console calls
        this after a save, instead of waiting out the cache TTL)."""
        self._settings.refresh()

    def _alert_threshold(self) -> str:
        """Stored setting at use time, so the bar moves while collecting."""
        return self._settings.get(self.engine, "alerts.risk_level")

    def _maybe_alert(self, stored: list[dict]) -> None:
        """Raise one alert per event at or above the configured risk bar.

        Reads the plain event dicts, not the ORM rows: those are detached once
        the batch commits. Only the graded risk decides this; a denied tool call
        is alerted by the hook path instead (services/hooks.py), so the two
        feeds never double-report the same call.
        """
        candidates = [item for item in stored
                      if risk_at_least(item.get("risk_level", ""),
                                       self._alert_threshold())]
        if not candidates:
            return
        try:
            with Session(self.engine) as session:
                repo = AlertRepository(session)
                for item in candidates:
                    repo.raise_alert(
                        title=f"{item['agent_label']} · {item['operation']}",
                        reason=f"系统行为风险分级 {item['risk_level']}",
                        risk_level=item["risk_level"], decision="audit",
                        asset_id=item.get("asset_id"),
                        entity_id=item.get("actor_entity_id"),
                        agent_label=item["agent_label"], agent_type=None,
                        detail={"source": item.get("source"),
                                "event_type": item.get("event_type"),
                                "target": item.get("target"),
                                "risk_reasons": item.get("risk_reasons", [])})
                session.commit()
            self.alerts_raised += len(candidates)
        except Exception:
            logger.exception("alert raising failed")

    def _write(self, rows: list[BehaviorEventRow]) -> None:
        if not rows:
            return
        with Session(self.engine) as session:
            source = rows[0].source
            uids = [row.source_event_uid for row in rows
                    if row.source_event_uid]
            existing: set[str] = set()
            if uids:
                existing = set(session.scalars(
                    select(BehaviorEventRow.source_event_uid).where(
                        BehaviorEventRow.source == source,
                        BehaviorEventRow.source_event_uid.in_(uids))))
            seen = set(existing)
            fresh: list[BehaviorEventRow] = []
            for row in rows:
                uid = row.source_event_uid
                if uid and uid in seen:
                    continue  # replay of an already-stored source event
                if uid:
                    seen.add(uid)
                fresh.append(row)
            session.add_all(fresh)
            session.commit()