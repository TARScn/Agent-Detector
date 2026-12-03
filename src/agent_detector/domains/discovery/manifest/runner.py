"""Execute one AgentManifest: identity -> version -> gated enrichers.

The runner only produces objective facts (states, evidence, artifacts). It
never writes ``agent_status``; the evidence ledger and state resolver keep
that responsibility.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace

from agent_detector.contracts.discovery import AgentEnrichment
from agent_detector.contracts.enums import AssetState
from agent_detector.contracts.identity import build_asset_id, normalize_path
from agent_detector.contracts.manifest import AgentManifest, ToolStepSpec
from agent_detector.contracts.models import DetectedAsset, Evidence, VersionInfo
from agent_detector.contracts.tools import ToolResult

from agent_detector.domains.discovery.tools.registry import ToolRegistry
from agent_detector.domains.discovery.tools.runtime import ToolRuntime

_PREDICATE_STATE = {
    "installed": AssetState.INSTALLED,
    "configured": AssetState.CONFIGURED,
    "running": AssetState.RUNNING,
}


@dataclass
class ManifestResult:
    manifest: AgentManifest
    assets: list[DetectedAsset] = field(default_factory=list)
    enrichment: AgentEnrichment | None = None
    mcp_refs: list = field(default_factory=list)
    stdio_hints: list = field(default_factory=list)
    mcp_diagnostics: dict = field(default_factory=dict)
    docker_links: dict = field(default_factory=dict)
    containers_seen: set = field(default_factory=set)
    candidates_seen: set = field(default_factory=set)
    projects_seen: set = field(default_factory=set)
    status: str = "COMPLETE"          # COMPLETE / PARTIAL / FAILED
    error: str | None = None
    errors: list[str] = field(default_factory=list)


class ManifestRunner:
    def __init__(self, registry: ToolRegistry):
        self._registry = registry

    def run(self, manifest: AgentManifest,
            runtime: ToolRuntime) -> ManifestResult:
        try:
            return self._run(manifest, runtime)
        except Exception as exc:  # isolate one manifest like a detector
            return ManifestResult(manifest=manifest, status="FAILED",
                                  error=str(exc))

    # -- stage execution ----------------------------------------------------

    def _run(self, manifest: AgentManifest,
             runtime: ToolRuntime) -> ManifestResult:
        result = ManifestResult(manifest=manifest)
        states: set[AssetState] = set()
        evidence: list[Evidence] = []
        config_paths: list[str] = []
        running_pids: list[int] = []
        executable: str | None = None
        version = VersionInfo.unknown()
        any_present = False
        docker_assets: list[DetectedAsset] = []

        for step in manifest.identity_steps:
            if not _when_ok(step, states, any_present):
                continue
            outcome = self._run_step(manifest, step, runtime, result)
            if not outcome.matched:
                continue
            any_present = True
            if "detected_assets" in outcome.artifacts:
                # Docker pass-through: the executor already built complete
                # container/compose assets (with their own states, evidence
                # and version). Host-side states must not be inferred from
                # container layout.
                docker_assets.extend(outcome.artifacts["detected_assets"])
                result.docker_links.update(
                    outcome.artifacts.get("docker_links") or {})
                result.containers_seen |= set(
                    outcome.artifacts.get("containers_seen") or ())
                result.candidates_seen |= set(
                    outcome.artifacts.get("candidates_seen") or ())
                result.projects_seen |= set(
                    outcome.artifacts.get("projects_seen") or ())
                continue
            _apply_states(states, step, outcome)
            if "version" in step.provides and not version.known:
                version = _version_from(outcome, step, version)
            evidence.extend(_with_confidence(outcome.evidence,
                                             step.confidence))
            config_paths.extend(_config_paths(step, outcome))
            for pid in outcome.artifacts.get("running_pids") or ():
                if pid not in running_pids:
                    running_pids.append(pid)
            if executable is None:
                executable = outcome.artifacts.get("executable")

        if not version.known:
            for step in manifest.version_steps:
                if not _when_ok(step, states, any_present):
                    continue
                outcome = self._run_step(manifest, step, runtime, result)
                if not outcome.matched:
                    continue
                if not outcome.artifacts.get("version"):
                    # A matched probe without a readable version (e.g. a
                    # package.json lacking the field) is not version evidence.
                    continue
                evidence.extend(_with_confidence(outcome.evidence,
                                                 step.confidence))
                version = _version_from(outcome, step, version)
                break

        llm_endpoints: list[dict] = []
        hook_state: str | None = None
        hook_config_digest = ""
        hook_notes: tuple[str, ...] = ()
        mcp_refs: dict[tuple, object] = {}
        stdio_hints: dict[tuple, object] = {}
        for step in manifest.enrichers:
            if not _when_ok(step, states, any_present):
                continue
            outcome = self._run_step(manifest, step, runtime, result)
            if not outcome.matched:
                continue
            evidence.extend(_with_confidence(outcome.evidence,
                                             step.confidence))
            llm_endpoints.extend(outcome.artifacts.get("llm_endpoints") or ())
            if outcome.artifacts.get("hook_state"):
                hook_state = str(outcome.artifacts["hook_state"])
                hook_config_digest = str(
                    outcome.artifacts.get("hook_config_digest") or "")
                hook_notes = tuple(outcome.artifacts.get("hook_notes") or ())
            for ref in outcome.artifacts.get("mcp_refs") or ():
                mcp_refs.setdefault((ref.client, ref.config_path, ref.name),
                                    ref)
            for hint in outcome.artifacts.get("stdio_hints") or ():
                stdio_hints.setdefault(hint.ref_key, hint)
            result.mcp_diagnostics.update(
                outcome.artifacts.get("diagnostics") or {})

        assets = self._build_assets(manifest, runtime, states, evidence,
                                    config_paths, running_pids, executable,
                                    version, docker_assets)
        result.assets = assets
        result.mcp_refs = sorted(mcp_refs.values(),
                                 key=lambda ref: (ref.client, ref.config_path,
                                                  ref.name))
        result.stdio_hints = [stdio_hints[key] for key in sorted(stdio_hints)]
        if assets and (llm_endpoints or hook_state):
            result.enrichment = AgentEnrichment(
                asset_id=assets[0].asset_id,
                llm_endpoints=tuple(dict(endpoint)
                                    for endpoint in llm_endpoints),
                hook_state=hook_state,
                hook_config_digest=hook_config_digest,
                hook_notes=hook_notes)
        if result.errors:
            result.status = "PARTIAL"
            result.error = "; ".join(result.errors)
        return result

    def _run_step(self, manifest: AgentManifest, step: ToolStepSpec,
                  runtime: ToolRuntime, result: ManifestResult) -> ToolResult:
        tool = self._registry.get(step.tool)
        if tool is None:
            message = f"unknown tool {step.tool!r}"
            result.errors.append(f"{step.id}: {message}")
            return ToolResult(matched=False, error=message)
        try:
            params = self._registry.validate_params(step.tool, step.params)
            params = _inject_runtime_params(manifest, step, params)
            outcome = tool.run(runtime, params)
        except Exception as exc:  # one broken probe degrades the rule
            message = f"{step.id}: {exc}"
            result.errors.append(message)
            return ToolResult(matched=False, error=str(exc))
        if outcome.error:
            result.errors.append(f"{step.id}: {outcome.error}")
        return outcome

    # -- asset construction -------------------------------------------------

    def _build_assets(self, manifest: AgentManifest, runtime: ToolRuntime,
                      states: set[AssetState], evidence: list[Evidence],
                      config_paths: list[str], running_pids: list[int],
                      executable: str | None, version: VersionInfo,
                      docker_assets: list[DetectedAsset]) -> list[DetectedAsset]:
        assets: list[DetectedAsset] = []
        if states:
            scope = normalize_path(runtime.home)
            weights = manifest.confidence
            confidence = (
                weights.base
                + weights.installed * (AssetState.INSTALLED in states)
                + weights.configured * (AssetState.CONFIGURED in states)
                + weights.running * (AssetState.RUNNING in states))
            assets.append(DetectedAsset(
                asset_id=build_asset_id(runtime.hostname,
                                        manifest.detection_key,
                                        f"user-home:{scope}"),
                name=manifest.name, scope_kind="user-home",
                identity_scope=scope, asset_type=manifest.asset_type,
                states=states,
                confidence=round(min(confidence, weights.cap), 2),
                version=version, evidence=evidence,
                running_pids=sorted(set(running_pids)),
                detector=manifest.detection_key,
                config_paths=list(dict.fromkeys(config_paths)),
                executable=executable))
        # Container/compose assets keep their own evidence, version and
        # config paths; host evidence never attaches to them.
        assets.extend(docker_assets)
        return assets


def _when_ok(step: ToolStepSpec, states: set[AssetState],
             any_present: bool) -> bool:
    if step.when == "always":
        return True
    if step.when == "any_present":
        return any_present or bool(states)
    if step.when == "installed":
        return AssetState.INSTALLED in states
    if step.when == "running":
        return AssetState.RUNNING in states
    return False


def _apply_states(states: set[AssetState], step: ToolStepSpec,
                  outcome: ToolResult) -> None:
    if not outcome.matched:
        return
    for predicate in outcome.satisfied or step.provides:
        state = _PREDICATE_STATE.get(predicate)
        if state is not None:
            states.add(state)


def _config_paths(step: ToolStepSpec, outcome: ToolResult) -> list[str]:
    if "configured" not in (outcome.satisfied or step.provides):
        return []
    return [str(path) for path in outcome.artifacts.get("paths") or ()]


def _version_from(outcome: ToolResult, step: ToolStepSpec,
                  current: VersionInfo) -> VersionInfo:
    value = str(outcome.artifacts.get("version") or "")
    if not value:
        return current
    return VersionInfo(value, step.source, step.confidence)


def _with_confidence(evidence: tuple[Evidence, ...],
                     confidence: float) -> list[Evidence]:
    return [replace(item, confidence=confidence) for item in evidence]


def _inject_runtime_params(manifest: AgentManifest, step: ToolStepSpec,
                           params):
    updates: dict = {}
    fields = type(params).model_fields
    if "label" in fields and not getattr(params, "label", ""):
        updates["label"] = manifest.name
    if step.tool == "structured_mcp_extract":
        updates["client"] = manifest.id
    if step.tool == "docker_layout":
        updates.update(asset_key=manifest.detection_key,
                       label=manifest.name,
                       asset_type=manifest.asset_type,
                       confidence=manifest.confidence)
    return params.model_copy(update=updates) if updates else params


__all__ = ["ManifestResult", "ManifestRunner"]