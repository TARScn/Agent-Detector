"""Self-built project/framework provider."""
from __future__ import annotations

from agent_detector.contracts.discovery import DiscoveryContribution


class FrameworkProvider:
    name = "frameworks"

    def collect(self, ctx) -> DiscoveryContribution:
        from agent_detector.domains.discovery.stages import _discover_self_built

        bundles, stats = _discover_self_built(ctx.facts,
                                             list(ctx.framework_rules))
        return DiscoveryContribution(
            provider=self.name, bundles=bundles, stats=stats,
            failed=bool(stats.get("error")))
