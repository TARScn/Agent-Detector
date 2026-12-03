"""SPI protocols: the only cross-layer seams.

Implementations live in ``infra`` (I/O), ``domains`` (rules) and
``application`` (orchestration). Nothing in this module imports an upper layer.
"""
from __future__ import annotations

from typing import Protocol, runtime_checkable

from agent_detector.contracts.discovery import (DiscoveryContribution,
                                                ScanContext)
from agent_detector.contracts.facts import BehaviorFact
from agent_detector.contracts.monitoring import CollectorHealth
from agent_detector.contracts.state import ClaimDTO, EntityContext


@runtime_checkable
class DiscoveryProvider(Protocol):
    name: str

    def collect(self, ctx: ScanContext) -> DiscoveryContribution: ...


@runtime_checkable
class FactCollector(Protocol):
    source: str

    def poll_facts(self) -> list[BehaviorFact]: ...

    def health(self) -> CollectorHealth: ...


@runtime_checkable
class StateInputPort(Protocol):
    def entity_context(self, entity_id: str) -> EntityContext: ...

    def claims_for_run(self, entity_id: str, predicate: str,
                       generation_id: int, *, now: str) -> list[ClaimDTO]: ...

    def current_claims(self, entity_id: str, *, now: str) -> list[ClaimDTO]: ...

    def previous_durable_status(self, entity_id: str,
                                before_generation: int) -> str: ...


@runtime_checkable
class DockerClientPort(Protocol):
    """Read-only Docker session used by the docker_layout tool.

    Implemented by ``infra.docker.session.DockerScanSession``: the container
    list and ``top`` output are cached for the whole scan, and every file read
    stays behind the allowlist/denylist gates of ``infra.docker.client``.
    """

    def list_containers(self) -> list: ...

    def inspect_container(self, container_id: str) -> dict: ...

    def top(self, container_id: str) -> list: ...

    def probe_path(self, container_id: str, path: str) -> bool: ...

    def stat_path(self, container_id: str, path: str) -> dict | None: ...

    def read_file(self, container_id: str, path: str,
                  max_bytes: int) -> bytes | None: ...


@runtime_checkable
class HookInspectionPort(Protocol):
    """Read-only hook-configuration inspection, injected by the application.

    The discovery domain cannot import the interception domain (sibling-domain
    rule), so the hook_config_inspect tool talks to this port instead. The
    returned dict mirrors HookInstallation.to_dict().
    """

    def inspect(self, agent_type: str, home: str | None = None) -> dict: ...


@runtime_checkable
class ProcessInspectorPort(Protocol):
    def live_process(self, pid: int): ...


@runtime_checkable
class ProbeCacheStore(Protocol):
    def get(self, key: str): ...

    def put(self, key: str, payload: str) -> None: ...


__all__ = ["DiscoveryProvider", "FactCollector", "StateInputPort",
           "DockerClientPort", "HookInspectionPort", "ProcessInspectorPort",
           "ProbeCacheStore"]
