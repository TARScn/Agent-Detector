"""Discovery provider registry: new sources plug in without touching the workflow."""
from __future__ import annotations

from agent_detector.contracts.discovery import DiscoveryContribution


class ProviderRegistry:
    def __init__(self, providers=()):
        self._providers = list(providers)

    def register(self, provider) -> None:
        self._providers.append(provider)

    def providers(self) -> list:
        return list(self._providers)

    def collect(self, ctx) -> list[DiscoveryContribution]:
        return [provider.collect(ctx) for provider in self._providers]


def default_providers(*, detectors=None, manifests=None, active: bool = False,
                      docker_enabled: bool = True) -> ProviderRegistry:
    from agent_detector.domains.discovery.providers.detector import DetectorProvider
    from agent_detector.domains.discovery.providers.docker import DockerProvider
    from agent_detector.domains.discovery.providers.framework import FrameworkProvider
    from agent_detector.domains.discovery.providers.http_probe import HttpProbeProvider
    from agent_detector.domains.discovery.providers.manifest import ManifestProvider
    from agent_detector.domains.discovery.providers.mcp import McpRuntimeProvider
    from agent_detector.domains.discovery.providers.workspace_mcp import (
        WorkspaceMcpProvider)

    providers = []
    if manifests:
        providers.append(ManifestProvider(manifests))
    if detectors is not None:
        providers.append(DetectorProvider(detectors))
    providers.extend([FrameworkProvider(), DockerProvider()])
    if active:
        providers.append(HttpProbeProvider())
    providers.append(WorkspaceMcpProvider())
    providers.append(McpRuntimeProvider())
    return ProviderRegistry(providers)


__all__ = ["ProviderRegistry", "default_providers"]
