"""Manifest-driven provider: one shared tool runtime, one pass per product."""
from __future__ import annotations

import logging

from agent_detector.contracts.discovery import DiscoveryContribution
from agent_detector.domains.discovery.manifest.runner import ManifestRunner
from agent_detector.domains.discovery.tools.registry import (ToolRegistry,
                                                             default_registry)

logger = logging.getLogger(__name__)


class ManifestProvider:
    name = "manifests"

    def __init__(self, manifests, registry: ToolRegistry | None = None):
        self._manifests = tuple(manifests)
        self._registry = registry or default_registry()

    def collect(self, ctx) -> DiscoveryContribution:
        manifests = tuple(getattr(ctx, "manifests", ()) or self._manifests)
        runtime = getattr(ctx, "tool_runtime", None)
        if runtime is None:
            return DiscoveryContribution(
                provider=self.name, failed=True,
                errors=[{"detector": self.name,
                         "error": "tool runtime is not configured"}],
                stats={"manifests": len(manifests), "assets": 0,
                       "partial": 0, "mcp_refs": 0})
        runner = ManifestRunner(self._registry)
        assets: list = []
        enrichments: list = []
        mcp_refs: list = []
        stdio_hints: list = []
        docker_links: dict = {}
        mcp_diagnostics: dict = {}
        containers_seen: set = set()
        candidates_seen: set = set()
        projects_seen: set = set()
        statuses: dict[str, str] = {}
        errors: list[dict] = []
        partial = 0
        for manifest in manifests:
            result = runner.run(manifest, runtime)
            assets.extend(result.assets)
            if result.enrichment is not None:
                enrichments.append(result.enrichment)
            mcp_refs.extend(result.mcp_refs)
            stdio_hints.extend(result.stdio_hints)
            mcp_diagnostics.update(result.mcp_diagnostics)
            docker_links.update(result.docker_links)
            containers_seen |= result.containers_seen
            candidates_seen |= result.candidates_seen
            projects_seen |= result.projects_seen
            statuses[manifest.detection_key] = result.status
            if result.status == "PARTIAL":
                partial += 1
            if result.status == "FAILED":
                errors.append({"detector": manifest.detection_key,
                               "error": result.error or "manifest failed"})
        return DiscoveryContribution(
            provider=self.name, assets=assets, mcp_refs=mcp_refs,
            stdio_hints=stdio_hints, enrichments=enrichments,
            docker_links=docker_links, containers_seen=containers_seen,
            candidates_seen=candidates_seen, projects_seen=projects_seen,
            detector_statuses=statuses, errors=errors,
            stats={"manifests": len(manifests), "assets": len(assets),
                   "partial": partial, "mcp_refs": len(mcp_refs),
                   "files_unreadable": sum(1 for state in
                                           mcp_diagnostics.values()
                                           if state == "unreadable"),
                   "diagnostics": mcp_diagnostics},
            failed=bool(errors))


__all__ = ["ManifestProvider"]