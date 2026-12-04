"""Test helpers: run a packaged AgentManifest with the same detect() shape."""
from __future__ import annotations

from agent_detector.contracts.models import HostFacts
from agent_detector.domains.discovery.manifest.loader import load_manifests
from agent_detector.domains.discovery.manifest.runner import ManifestRunner
from agent_detector.domains.discovery.tools.registry import default_registry
from agent_detector.domains.discovery.tools.runtime import ToolRuntime

MANIFESTS = {manifest.id: manifest for manifest in load_manifests().manifests}


def manifest_for(manifest_id: str):
    return MANIFESTS[manifest_id]


class ManifestDetector:
    """Adapter so manifest tests keep the historical detector_for(...) shape."""

    def __init__(self, manifest, home, npm_global_root=None):
        self.manifest = manifest
        self.name = manifest.detection_key
        self.home = home
        self.npm_global_root = npm_global_root

    def detect(self, facts: HostFacts):
        runtime = ToolRuntime(hostname=facts.hostname, facts=facts,
                              home=self.home,
                              npm_global_root=self.npm_global_root,
                              run_npm_lookup=False)
        return ManifestRunner(default_registry()).run(
            self.manifest, runtime).assets


__all__ = ["MANIFESTS", "manifest_for", "ManifestDetector"]