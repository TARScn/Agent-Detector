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
    def list_containers(self) -> list: ...

    def inspect_container(self, container_id: str) -> dict: ...

    def probe_path(self, container_id: str, path: str) -> bool: ...

    def read_file(self, container_id: str, path: str,
                  max_bytes: int) -> bytes | None: ...


@runtime_checkable
class ProcessInspectorPort(Protocol):
    def live_process(self, pid: int): ...


@runtime_checkable
class ProbeCacheStore(Protocol):
    def get(self, key: str): ...

    def put(self, key: str, payload: str) -> None: ...


__all__ = ["DiscoveryProvider", "FactCollector", "StateInputPort",
           "DockerClientPort", "ProcessInspectorPort", "ProbeCacheStore"]
