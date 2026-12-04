"""Load Agent Manifest YAML files and validate every step at load time.

Rule sources, in order: packaged ``data/manifests/*.yaml``, then
``AGENT_DETECTOR_MANIFESTS_DIR``, then an explicit extra directory. A later
file with the same manifest id replaces the earlier one. A broken file is
recorded as an error and skipped — it never brings the scanner down.
"""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from importlib.resources import files as resource_files
from pathlib import Path

import yaml

from agent_detector.contracts.enums import VersionSource
from agent_detector.contracts.manifest import AgentManifest
from agent_detector.domains.discovery.tools.registry import (ToolRegistry,
                                                             default_registry)

logger = logging.getLogger(__name__)

MANIFESTS_DIR_ENV = "AGENT_DETECTOR_MANIFESTS_DIR"


@dataclass
class LoadedManifests:
    manifests: list[AgentManifest] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)

    def by_id(self) -> dict[str, AgentManifest]:
        return {manifest.id: manifest for manifest in self.manifests}

    def detection_keys(self) -> set[str]:
        return {manifest.detection_key for manifest in self.manifests}


def packaged_manifests_dir():
    return resource_files("agent_detector.domains.discovery").joinpath(
        "data/manifests")


def load_manifests(extra_dir: Path | str | None = None,
                   registry: ToolRegistry | None = None) -> LoadedManifests:
    registry = registry or default_registry()
    sources: list = [packaged_manifests_dir()]
    env_dir = os.getenv(MANIFESTS_DIR_ENV)
    if env_dir:
        sources.append(Path(env_dir))
    if extra_dir:
        sources.append(Path(extra_dir))

    by_id: dict[str, AgentManifest] = {}
    keys_seen: dict[str, str] = {}
    errors: list[dict[str, str]] = []
    for source in sources:
        for file in _yaml_files(source):
            data, read_error = _read(file)
            if read_error:
                errors.append({"file": str(file), "error": read_error})
                continue
            if not isinstance(data, dict):
                errors.append({"file": str(file),
                               "error": "manifest root must be a mapping"})
                continue
            try:
                if data.get("kind") != "agent_manifest":
                    errors.append({
                        "file": str(file),
                        "error": f"unknown kind {data.get('kind')!r}",
                    })
                    continue
                manifest = AgentManifest.model_validate(data)
                _validate_steps(manifest, registry)
                if manifest.detection_key in keys_seen:
                    raise ValueError(
                        f"duplicate detection key {manifest.detection_key!r} "
                        f"(already used by {keys_seen[manifest.detection_key]})")
                keys_seen[manifest.detection_key] = manifest.id
                by_id[manifest.id] = manifest
            except Exception as exc:
                errors.append({"file": str(file), "error": str(exc)})
    for error in errors:
        logger.warning("manifest skipped: %s: %s",
                       error["file"], error["error"])
    return LoadedManifests(manifests=list(by_id.values()), errors=errors)


def process_fingerprints(manifests: list[AgentManifest]) -> list:
    """Process fingerprints for behavior attribution (same rules as scanning)."""
    from agent_detector.contracts.fingerprints import ProcessSpec
    from agent_detector.contracts.fingerprints_match import ProcessFingerprint

    fingerprints = []
    for manifest in manifests:
        for step in manifest.identity_steps:
            if step.tool != "process_match":
                continue
            spec = ProcessSpec.model_validate(step.params)
            fingerprints.append(ProcessFingerprint(
                id=manifest.detection_key, name=manifest.name, spec=spec))
    return fingerprints


def _validate_steps(manifest: AgentManifest, registry: ToolRegistry) -> None:
    for stage, steps in (("identity", manifest.identity_steps),
                         ("version", manifest.version_steps),
                         ("enricher", manifest.enrichers)):
        for step in steps:
            tool = registry.get(step.tool)
            if tool is None:
                raise ValueError(
                    f"step {step.id!r} in {stage} uses unknown tool "
                    f"{step.tool!r}")
            # Load-time parameter validation: a typo never silently disables
            # a probe at scan time.
            registry.validate_params(step.tool, step.params)
            if step.tool == "cli_version_probe" and step.when != "installed":
                raise ValueError(
                    f"step {step.id!r}: cli_version_probe must declare "
                    "when: installed")
            if "version" in step.provides and step.source is VersionSource.UNKNOWN:
                raise ValueError(
                    f"step {step.id!r} provides version but has no source")
            if step.tool == "docker_layout" and manifest.container is None:
                raise ValueError(
                    f"step {step.id!r}: docker_layout requires a container "
                    "section")


def _yaml_files(directory) -> list:
    try:
        entries = sorted(directory.iterdir(),
                         key=lambda path: getattr(path, "name", str(path)))
    except (OSError, FileNotFoundError):
        return []
    return [entry for entry in entries
            if str(entry).lower().endswith((".yaml", ".yml"))]


def _read(file) -> tuple[object, str | None]:
    try:
        return yaml.safe_load(file.read_text(encoding="utf-8")), None
    except (OSError, UnicodeError) as exc:
        return None, str(exc)
    except yaml.YAMLError as exc:
        return None, str(exc)


__all__ = ["MANIFESTS_DIR_ENV", "LoadedManifests", "packaged_manifests_dir",
           "load_manifests", "process_fingerprints"]