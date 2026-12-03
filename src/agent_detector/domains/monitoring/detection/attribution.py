"""Attribute behavior facts to agents through the process tree.

The first ancestor that matches wins (the closest agent ancestor). Matching uses
the same fingerprint primitives as the scan detectors, and a candidate asset_id
is only attached when that asset already exists in the database — attribution
never invents assets.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from agent_detector.domains.monitoring.detection.process_graph import ProcNode, ProcessGraph
from agent_detector.contracts.models import ProcessInfo
from agent_detector.contracts.fingerprints_match import (ProcessFingerprint,
                                                         match_process_spec)
from agent_detector.contracts.identity import build_asset_id, normalize_path


@dataclass(frozen=True)
class Attribution:
    agent_label: str
    asset_id: str | None
    evidence: tuple[str, ...]
    ancestor_pid: int | None = None


class AgentAttributor:
    def __init__(self, *, hostname: str, graph: ProcessGraph, pid_map: dict[int, str],
                 known_asset_ids: set[str],
                 fingerprints: Sequence[ProcessFingerprint] = (),
                 home: Path | None = None, max_depth: int = 12,
                 container_map: dict[str, tuple[str, str]] | None = None):
        self.hostname = hostname
        self.graph = graph
        self.pid_map = pid_map
        self.known_asset_ids = known_asset_ids
        self.fingerprints = tuple(fingerprints)
        self.home = home
        self.max_depth = max_depth
        # container hex-ID prefix -> (asset_id, agent name), from the Docker
        # discovery channel's container-origin assets
        self.container_map = dict(container_map or {})

    def attribute(self, *, pid: int, ppid: int | None, process_name: str,
                  container_id: str | None = None,
                  start_time: float | None = None,
                  exec_id: str | None = None) -> Attribution:
        if container_id and self.container_map:
            # Container processes report host-namespace PIDs (Tetragon runs on
            # the host) while Docker discovery stores container-namespace PIDs,
            # so instance-level pid matching is impossible by construction —
            # container events match at the asset level only.
            for prefix, (asset_id, name) in self.container_map.items():
                if prefix and (container_id.startswith(prefix)
                               or prefix.startswith(container_id)):
                    return Attribution(name or process_name or f"pid-{pid}",
                                       asset_id, ("container_id",), None)
        for index, node in enumerate(self.graph.ancestors_of(
                pid, ppid=ppid, max_depth=self.max_depth)):
            if index == 0 and self.graph.verify(node.pid, start_time=start_time,
                                                exec_id=exec_id) is False:
                # Identity gate (verified against the registry): the fact's
                # start instant / exec_id contradicts the live node, i.e. this
                # pid was reused — nothing about the live process (nor the
                # snapshot asset pinned to that pid) applies to the fact.
                continue
            asset_id = self.pid_map.get(node.pid)
            if asset_id:
                label = node.name or process_name or f"pid-{node.pid}"
                tag = "self_asset_pid" if index == 0 else "ancestor_asset_pid"
                return Attribution(label, asset_id, (tag,), node.pid)
            matched = self._fingerprint(node)
            if matched is not None:
                return matched
        return Attribution(process_name or f"pid-{pid}", None, ("unattributed",), None)

    def _fingerprint(self, node: ProcNode) -> Attribution | None:
        proc = ProcessInfo(pid=node.pid, name=node.name, cmdline=tuple(node.cmdline),
                           create_time=node.create_time, ppid=node.ppid)
        for fingerprint in self.fingerprints:
            reason = match_process_spec(fingerprint.spec, proc)
            if reason:
                candidate = None
                if self.home is not None:
                    candidate = build_asset_id(
                        self.hostname, fingerprint.id,
                        f"user-home:{normalize_path(self.home)}")
                return Attribution(fingerprint.name, self._known_asset(candidate),
                                   ("process_fingerprint", f"rule:{fingerprint.id}",
                                    f"match:{reason}"), node.pid)
        return None

    def _known_asset(self, candidate: str | None) -> str | None:
        if candidate and candidate in self.known_asset_ids:
            return candidate
        return None