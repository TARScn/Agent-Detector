"""MCP config and runtime/protocol providers."""
from __future__ import annotations

import logging

from agent_detector.contracts.discovery import DiscoveryContribution

logger = logging.getLogger(__name__)


class McpConfigProvider:
    name = "mcp-config"

    def collect(self, ctx) -> DiscoveryContribution:
        from agent_detector.domains.discovery.stages import _discover_mcp_configs

        refs, stats = _discover_mcp_configs(ctx.home, list(ctx.bundles),
                                            ctx.facts)
        return DiscoveryContribution(
            provider=self.name, mcp_refs=refs, stats=stats,
            failed=bool(stats.get("error")))


class McpRuntimeProvider:
    name = "mcp-runtime"

    def collect(self, ctx) -> DiscoveryContribution:
        from agent_detector.domains.discovery.sources.mcp_process import (
            correlate_stdio_processes)
        from agent_detector.domains.discovery.probes.mcp_protocol import (
            probe_mcp_endpoints)
        from agent_detector.infra.config import (MCP_PROBE_ALLOW_REMOTE,
                                                 MCP_PROBE_MAX_ENDPOINTS,
                                                 MCP_PROBE_TIMEOUT)
        from agent_detector.contracts.enums import AssetType

        refs = list(ctx.mcp_refs)
        agent_pids = {pid for asset in ctx.assets if asset.asset_type in (
            AssetType.AGENT_CLIENT, AssetType.AGENT_PLATFORM)
            for pid in asset.running_pids}
        runs = correlate_stdio_processes(refs, ctx.facts, agent_pids,
                                         home=ctx.home)
        probes = []
        errors = []
        if ctx.active and MCP_PROBE_MAX_ENDPOINTS > 0:
            try:
                probes = probe_mcp_endpoints(
                    refs, timeout=MCP_PROBE_TIMEOUT,
                    max_endpoints=MCP_PROBE_MAX_ENDPOINTS,
                    allow_remote=MCP_PROBE_ALLOW_REMOTE)
            except Exception as exc:
                logger.warning("mcp protocol probe failed: %s", exc)
                errors.append({"detector": "mcp-probe", "error": str(exc)})
        return DiscoveryContribution(
            provider=self.name, mcp_runs=runs,
            mcp_probes=probes, errors=errors,
            stats={"stdio_runs": len(runs), "probes": len(probes),
                   "probes_verified": sum(1 for probe in probes
                                          if probe.status == "verified")},
            failed=bool(errors))
