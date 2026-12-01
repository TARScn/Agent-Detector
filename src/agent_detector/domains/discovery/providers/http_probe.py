"""Active HTTP probe provider."""
from __future__ import annotations

import logging

from agent_detector.contracts.discovery import DiscoveryContribution

logger = logging.getLogger(__name__)


class HttpProbeProvider:
    name = "http-probe"

    def collect(self, ctx) -> DiscoveryContribution:
        from agent_detector.domains.discovery.probes.http import probe_facts
        from agent_detector.infra.config import MAX_PROBES

        try:
            assets = probe_facts(ctx.facts, MAX_PROBES)
            return DiscoveryContribution(provider=self.name, assets=assets,
                                         stats={"probes": len(assets)})
        except Exception as exc:
            logger.warning("http probe failed: %s", exc)
            return DiscoveryContribution(
                provider=self.name,
                errors=[{"detector": "http-probe", "error": str(exc)}],
                failed=True)
