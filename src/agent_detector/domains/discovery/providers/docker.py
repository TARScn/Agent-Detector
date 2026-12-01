"""Docker container discovery provider."""
from __future__ import annotations

from agent_detector.contracts.discovery import DiscoveryContribution


class DockerProvider:
    name = "docker"

    def collect(self, ctx) -> DiscoveryContribution:
        from agent_detector.domains.discovery.stages import _discover_docker

        bundles, assets, docker_ctx, stats = _discover_docker(
            list(ctx.framework_rules), list(ctx.client_rules), ctx.hostname,
            enabled=ctx.docker_enabled, cache_store=ctx.cache_store,
            engine_key=ctx.docker_scope_key)
        return DiscoveryContribution(
            provider=self.name, bundles=bundles, assets=assets, stats=stats,
            context=docker_ctx, failed=bool(docker_ctx.get("failed")))
