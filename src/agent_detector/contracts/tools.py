"""Atomic discovery tool SPI (Layer 0).

A tool collects one kind of objective, read-only fact from a shared scan
runtime. It never decides a product status: it returns evidence, optional
artifacts (version, pids, refs, hints), and the subset of predicates it has
actually proven this round. The manifest runner maps those predicates onto
``DetectedAsset.states``; the evidence ledger and state resolver still own the
final verdict.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, runtime_checkable

from pydantic import BaseModel

from agent_detector.contracts.coverage import CoverageScope
from agent_detector.contracts.models import Evidence, FileFact, HostFacts


@dataclass(frozen=True)
class ToolResult:
    """One tool run's normalized output.

    ``satisfied`` lists the predicates this run actually proved. It exists
    because a tool can declare several ``provides`` (``docker_layout`` proves
    installed+configured+running only when each is independently observed).
    An empty tuple means "all declared predicates this step provides" once
    ``matched`` is true — the common case for single-purpose probes.
    """

    matched: bool
    satisfied: tuple[str, ...] = ()
    evidence: tuple[Evidence, ...] = ()
    artifacts: dict[str, Any] = field(default_factory=dict)
    coverage: tuple[CoverageScope, ...] = ()
    error: str | None = None


@dataclass(frozen=True)
class StdioLaunchHint:
    """In-memory stdio launch facts for process correlation (C10).

    Built from the same parsed config document that produced the persistent
    :class:`McpConfigReference`; never persisted, logged or returned by an API.
    """

    client: str
    config_path: str
    name: str
    command: str
    tokens: tuple[str, ...] = ()

    @property
    def ref_key(self) -> tuple[str, str, str]:
        return (self.client, self.config_path, self.name)


@runtime_checkable
class ToolRuntimePort(Protocol):
    """Shared read-only scan context handed to every tool.

    The concrete implementation lives in ``domains.discovery.tools.runtime``;
    this Protocol only fixes what tools may rely on. ``docker_session`` and
    ``hook_inspector`` are injected by the application composition root.
    """

    hostname: str
    home: Any
    active: bool
    facts: HostFacts

    @property
    def processes(self) -> tuple: ...

    @property
    def sockets(self) -> tuple: ...

    def resolve_path(self, path: str) -> Any: ...

    def stat_path(self, path: str) -> FileFact: ...

    def read_structured_file(self, path: str, fmt: str) -> dict | None: ...

    def find_npm_package(self, package: str) -> tuple[Any, str] | None: ...

    def docker_session(self) -> Any | None: ...

    def hook_inspector(self) -> Any | None: ...


@runtime_checkable
class DiscoveryTool(Protocol):
    """One atomic, read-only collector."""

    name: str
    mode: Literal["passive", "active"]
    params_schema: type[BaseModel]

    def run(self, runtime: ToolRuntimePort, params: BaseModel) -> ToolResult: ...


__all__ = ["ToolResult", "StdioLaunchHint", "ToolRuntimePort", "DiscoveryTool"]