"""Agent Manifest schema (Layer 0).

One named product = one declarative manifest. A manifest says *which tools to
run and which facts they prove*; it never contains scripts, scoring formulas
or a directly written ``agent_status``. Product-specific knowledge lives in
YAML data, so a new product is one file plus a test fixture.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from agent_detector.contracts.enums import AssetType, VersionSource
from agent_detector.contracts.fingerprints import ConfidenceSpec, ContainerSpec

WhenGate = Literal["always", "any_present", "installed", "running"]
Predicate = Literal["installed", "configured", "running", "version", "hook"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class ToolStepSpec(_Strict):
    """One tool invocation inside a manifest stage."""

    id: str
    tool: str
    provides: tuple[Predicate, ...] = ()
    when: WhenGate = "always"
    confidence: float = 0.8
    # Version provenance for steps that provide ``version`` (mirrors the old
    # VersionStep.source so ledger evidence keeps its original vocabulary).
    source: VersionSource = VersionSource.UNKNOWN
    params: dict[str, Any] = Field(default_factory=dict)

    @field_validator("confidence")
    @classmethod
    def _confidence_bounded(cls, value: float) -> float:
        if not 0.0 <= value <= 1.0:
            raise ValueError("confidence must be between 0 and 1")
        return value


class AgentManifest(_Strict):
    """Full static/passive knowledge for one named Agent product."""

    kind: Literal["agent_manifest"] = "agent_manifest"
    id: str
    # Detection/identity key used for asset ids, entity keys, coverage scope
    # keys and behavior attribution. Migrated products keep their legacy rule
    # id here (``claude-code``) so history never forks; new products may omit
    # it and default to ``id``.
    asset_key: str = ""
    name: str
    vendor: str = ""
    asset_type: AssetType
    revision: int = 1
    aliases: list[str] = Field(default_factory=list)
    capabilities: dict[str, str] = Field(default_factory=dict)
    docs: str = ""
    notes: list[str] = Field(default_factory=list)
    hook_adapter: str | None = None
    identity_scope: Literal["user_home", "container", "compose", "host"] = "user_home"
    confidence: ConfidenceSpec = Field(default_factory=ConfidenceSpec)
    identity_steps: list[ToolStepSpec] = Field(default_factory=list)
    # Tried top to bottom; the first step that yields a version wins.
    version_steps: list[ToolStepSpec] = Field(default_factory=list)
    enrichers: list[ToolStepSpec] = Field(default_factory=list)
    # Docker channel layout. Consumed by the docker provider (and by the
    # docker_layout tool when a manifest declares it explicitly).
    container: ContainerSpec | None = None

    @property
    def detection_key(self) -> str:
        """Stable key for asset ids/entity keys; never empty."""
        return self.asset_key or self.id

    @property
    def container_product(self) -> "ContainerProduct | None":
        if self.container is None:
            return None
        return ContainerProduct(id=self.detection_key, name=self.name,
                                asset_type=self.asset_type,
                                confidence=self.confidence,
                                container=self.container)

    @field_validator("id", "asset_key")
    @classmethod
    def _identifiers_clean(cls, value: str) -> str:
        value = value.strip()
        if value and ("--" in value or value != value.replace(" ", "")):
            raise ValueError("id/asset_key must not contain spaces or '--'")
        return value

    @model_validator(mode="after")
    def _step_ids_unique(self) -> "AgentManifest":
        seen: set[str] = set()
        for stage, steps in (("identity", self.identity_steps),
                             ("version", self.version_steps),
                             ("enricher", self.enrichers)):
            for step in steps:
                if step.id in seen:
                    raise ValueError(f"duplicate step id {step.id!r} in {stage}")
                seen.add(step.id)
        return self


@dataclass(frozen=True)
class ContainerProduct:
    """The subset of a manifest the Docker client loop needs.

    Keeps the Docker channel on one narrow value object; container layout is
    data on the manifest, not a hidden rule language.
    """

    id: str
    name: str
    asset_type: AssetType
    confidence: ConfidenceSpec
    container: ContainerSpec


@dataclass
class ManifestSet:
    """Loaded manifests plus the per-file errors that were skipped."""

    manifests: list[AgentManifest] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)

    def by_id(self) -> dict[str, AgentManifest]:
        return {manifest.id: manifest for manifest in self.manifests}

    def detection_keys(self) -> set[str]:
        return {manifest.detection_key for manifest in self.manifests}


__all__ = ["WhenGate", "Predicate", "ToolStepSpec", "AgentManifest",
           "ContainerProduct", "ManifestSet"]