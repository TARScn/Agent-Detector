"""Client/framework detector provider (existing ``Detector`` protocol)."""
from __future__ import annotations

import logging

from agent_detector.contracts.discovery import DiscoveryContribution

logger = logging.getLogger(__name__)


class DetectorProvider:
    name = "detectors"

    def __init__(self, detectors):
        self._detectors = list(detectors)

    def collect(self, ctx) -> DiscoveryContribution:
        assets = []
        errors = []
        for detector in self._detectors:
            try:
                assets.extend(detector.detect(ctx.facts))
            except Exception as exc:  # detector isolation
                logger.warning("detector %s failed: %s", detector.name, exc)
                errors.append({"detector": detector.name, "error": str(exc)})
        return DiscoveryContribution(
            provider=self.name, assets=assets, errors=errors,
            stats={"detections": len(assets)}, failed=bool(errors))
