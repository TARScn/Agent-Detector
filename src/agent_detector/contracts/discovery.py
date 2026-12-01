"""Discovery provider DTOs (Layer 0)."""
from __future__ import annotations

from dataclasses import dataclass, field, replace


@dataclass(frozen=True)
class ScanContext:
    hostname: str
    home: object | None = None
    active: bool = False
    docker_enabled: bool = True
    facts: object | None = None
    matrix: object | None = None
    framework_rules: tuple = ()
    client_rules: tuple = ()
    docker_scope_key: str = "local"
    session: object | None = None
    cache_store: object | None = None
    assets: tuple = ()
    bundles: tuple = ()
    mcp_refs: tuple = ()
    docker_context: dict | None = None


@dataclass
class DiscoveryContribution:
    """One provider's normalized output; the workflow merges contributions."""

    provider: str
    assets: list = field(default_factory=list)
    bundles: list = field(default_factory=list)
    observations: list = field(default_factory=list)
    coverage_scopes: list = field(default_factory=list)
    mcp_refs: list = field(default_factory=list)
    mcp_runs: list = field(default_factory=list)
    mcp_probes: list = field(default_factory=list)
    errors: list[dict] = field(default_factory=list)
    stats: dict = field(default_factory=dict)
    context: dict = field(default_factory=dict)
    failed: bool = False


__all__ = ["ScanContext", "DiscoveryContribution"]
