"""Docker container layout tool.

The Docker channel's read-only deep scan already knows how to screen a
container by image/process, read the product's package metadata and merge a
compose project into one asset. This tool reuses that executor for exactly
one manifest, with the shared scan session supplying the container list and
probe cache.
"""
from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from agent_detector.contracts.enums import AssetState, AssetType
from agent_detector.contracts.fingerprints import ConfidenceSpec, ContainerSpec, JsonKeyProbe
from agent_detector.contracts.manifest import ContainerProduct
from agent_detector.contracts.tools import ToolResult

from agent_detector.domains.discovery.tools.runtime import ToolRuntime


class DockerLayoutParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # Injected by the manifest runner; declaration comes from the manifest.
    asset_key: str = ""
    label: str = ""
    asset_type: AssetType = AssetType.AGENT_PLATFORM
    confidence: ConfidenceSpec = Field(default_factory=ConfidenceSpec)

    package: str = ""
    npm_roots: list[str] = Field(default_factory=list)
    python_roots: list[str] = Field(default_factory=list)
    config_json: list[JsonKeyProbe] = Field(default_factory=list)
    config_existing: list[str] = Field(default_factory=list)
    process_tokens: list[str] = Field(default_factory=list)
    image_keywords: list[str] = Field(default_factory=list)
    compose_scope: bool = False


class DockerLayoutTool:
    name = "docker_layout"
    mode = "passive"
    params_schema = DockerLayoutParams

    def run(self, runtime: ToolRuntime,
            params: DockerLayoutParams) -> ToolResult:
        session = runtime.docker_session()
        if session is None:
            return ToolResult(matched=False, error="docker session unavailable")
        try:
            client = getattr(session, "raw_client", session)
        except Exception as exc:
            return ToolResult(matched=False, error=str(exc))
        product = ContainerProduct(
            id=params.asset_key or "docker",
            name=params.label or params.asset_key or "docker",
            asset_type=params.asset_type, confidence=params.confidence,
            container=ContainerSpec(
                package=params.package, npm_roots=params.npm_roots,
                python_roots=params.python_roots, config_json=params.config_json,
                config_existing=params.config_existing,
                process_tokens=params.process_tokens,
                image_keywords=params.image_keywords,
                compose_scope=params.compose_scope))
        from agent_detector.domains.discovery.sources.docker_agents import (
            scan_docker_agents)

        snapshot = session if hasattr(session, "list_containers") else None
        try:
            outcome = scan_docker_agents(
                [], runtime.hostname, container_products=(product,),
                client=client, snapshot=snapshot,
                probe_cache_store=getattr(session, "probe_cache_store", None))
        except Exception as exc:
            return ToolResult(matched=False, error=str(exc))
        if not outcome.assets:
            return ToolResult(
                matched=False,
                artifacts={"diagnostics": dict(outcome.stats)},
                error=outcome.stats.get("error"))
        satisfied: list[str] = []
        evidence = []
        version = ""
        pids: list[int] = []
        config_paths: list[str] = []
        for asset in outcome.assets:
            evidence.extend(asset.evidence)
            if asset.version.known and not version:
                version = asset.version.value
            pids.extend(pid for pid in asset.running_pids if pid not in pids)
            config_paths.extend(path for path in asset.config_paths
                                if path not in config_paths)
            if AssetState.INSTALLED in asset.states:
                satisfied.append("installed")
            if AssetState.CONFIGURED in asset.states:
                satisfied.append("configured")
            if AssetState.RUNNING in asset.states:
                satisfied.append("running")
        if version:
            satisfied.append("version")
        return ToolResult(
            matched=True, satisfied=tuple(dict.fromkeys(satisfied)),
            evidence=tuple(evidence),
            artifacts={
                "detected_assets": tuple(outcome.assets),
                "containers": outcome.container_links,
                "version": version,
                "running_pids": sorted(pids),
                "config_paths": config_paths,
                "docker_links": dict(outcome.container_links),
                "containers_seen": set(outcome.containers_seen),
                "candidates_seen": set(outcome.candidates_seen),
                "projects_seen": set(outcome.projects_seen),
                "diagnostics": dict(outcome.stats),
            },
            error=outcome.stats.get("error"))


__all__ = ["DockerLayoutParams", "DockerLayoutTool"]