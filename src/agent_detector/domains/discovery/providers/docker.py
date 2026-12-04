"""Docker container discovery provider."""
from __future__ import annotations

from agent_detector.contracts.discovery import DiscoveryContribution


class DockerProvider:
    name = "docker"

    def collect(self, ctx) -> DiscoveryContribution:
        from agent_detector.domains.discovery.stages import _discover_docker

        session = None
        runtime = getattr(ctx, "tool_runtime", None)
        if runtime is not None:
            session = runtime.docker_session()
        client = None
        if session is not None:
            try:
                client = session.raw_client
            except Exception:  # daemon/SDK unavailable: degrade below
                client = None
        bundles, assets, docker_ctx, stats = _discover_docker(
            list(ctx.framework_rules), ctx.hostname,
            enabled=ctx.docker_enabled, cache_store=ctx.cache_store,
            engine_key=ctx.docker_scope_key, client=client,
            snapshot=session)
        return DiscoveryContribution(
            provider=self.name, bundles=bundles, assets=assets, stats=stats,
            context=docker_ctx, failed=bool(docker_ctx.get("failed")))