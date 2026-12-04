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
    manifests: tuple = ()
    docker_scope_key: str = "local"
    session: object | None = None
    cache_store: object | None = None
    # One shared tool runtime per scan (file/stat caches, process snapshot,
    # Docker session, hook inspection port). Built by the workflow so every
    # manifest and the workspace MCP provider reuse the same reads.
    tool_runtime: object | None = None
    hook_inspector: object | None = None
    assets: tuple = ()
    bundles: tuple = ()
    mcp_refs: tuple = ()
    stdio_hints: tuple = ()
    enrichments: tuple = ()
    docker_links: dict | None = None
    docker_context: dict | None = None


@dataclass(frozen=True)
class AgentEnrichment:
    """Per-asset facts a manifest collected outside the identity states.

    These feed the inventory view (LLM endpoints, hook configuration) without
    touching the status verdict: claims are still derived from ``states``.
    """

    asset_id: str
    llm_endpoints: tuple[dict, ...] = ()
    hook_state: str | None = None
    hook_config_digest: str = ""
    hook_notes: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {"asset_id": self.asset_id,
                "llm_endpoints": [dict(endpoint)
                                  for endpoint in self.llm_endpoints],
                "hook_state": self.hook_state,
                "hook_config_digest": self.hook_config_digest,
                "hook_notes": list(self.hook_notes)}


@dataclass
class DiscoveryContribution:
    """One provider's normalized output; the workflow merges contributions."""

    provider: str
    assets: list = field(default_factory=list)
    bundles: list = field(default_factory=list)
    observations: list = field(default_factory=list)
    coverage_scopes: list = field(default_factory=list)
    mcp_refs: list = field(default_factory=list)
    stdio_hints: list = field(default_factory=list)
    enrichments: list = field(default_factory=list)
    mcp_runs: list = field(default_factory=list)
    mcp_probes: list = field(default_factory=list)
    docker_links: dict = field(default_factory=dict)
    containers_seen: set = field(default_factory=set)
    candidates_seen: set = field(default_factory=set)
    projects_seen: set = field(default_factory=set)
    # Per-product-rule coverage: COMPLETE / PARTIAL / FAILED.
    detector_statuses: dict = field(default_factory=dict)
    errors: list[dict] = field(default_factory=list)
    stats: dict = field(default_factory=dict)
    context: dict = field(default_factory=dict)
    failed: bool = False


__all__ = ["ScanContext", "AgentEnrichment", "DiscoveryContribution"]