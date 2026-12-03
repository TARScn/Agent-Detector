"""Pydantic models validating declarative rule/data files.

Unknown keys are rejected so typos in hand-edited YAML fail loudly at load
time instead of silently changing detection behavior. Product detection now
lives in Agent Manifests; the models kept here are the shared value objects a
manifest still needs (confidence weights, process fingerprints, container
layout) plus the self-built framework rules.
"""
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class JsonKeyProbe(_Strict):
    path: str
    keys_any: list[str]
    confidence: float = 0.9


class ConfidenceSpec(_Strict):
    """How the three evidence classes combine into one asset confidence."""

    base: float = 0.5
    installed: float = 0.2
    configured: float = 0.2
    running: float = 0.25
    cap: float = 0.95


class ProcessSpec(_Strict):
    executable_names: list[str] = Field(default_factory=list)
    cmdline_tokens: list[str] = Field(default_factory=list)
    exclude_patterns: list[str] = Field(default_factory=list)
    confidence: float = 0.85

    @field_validator("exclude_patterns")
    @classmethod
    def _patterns_compile(cls, value: list[str]) -> list[str]:
        for pattern in value:
            re.compile(pattern)
        return value


class LlmSource(_Strict):
    """One config file to probe for the Agent's LLM base model and provider.

    ``fields`` maps a field name (reserved: ``model`` / ``base_url`` /
    ``provider_id``) to a dotted path into the parsed document. A path may
    reference an earlier field with ``{name}`` (Codex: the provider table is
    picked by the ``model_provider`` value) and may contain ``*`` to expand
    across all keys at that level (OpenCode: a dict of providers).
    """

    path: str
    format: Literal["json", "jsonc", "toml"] = "json"
    fields: dict[str, str] = Field(default_factory=dict)
    default_provider: str = ""


class DependencyProbe(_Strict):
    """Package-name probe against a project's scanned dependency metadata.

    Names are matched after PEP 503 normalization (case / ``-`` ``_`` ``.``
    equivalent). ``any`` hits when at least one package is present, ``all``
    requires every one of them.
    """

    any: list[str] = Field(default_factory=list)
    all: list[str] = Field(default_factory=list)


class FrameworkRule(_Strict):
    """Declarative detection rule for one self-built agent framework.

    Evaluated against dependency metadata resolved per project directory, not
    against process names: self-built agents hide inside ordinary interpreter
    processes (design §2.2/§3.1). A dependency hit alone proves the framework
    *environment*, never a running Agent — states stay honest downstream.
    """

    kind: Literal["framework_rule"]
    id: str
    name: str
    vendor: str = ""
    revision: int = 1
    runtimes: list[Literal["python", "node"]] = Field(default_factory=lambda: ["python"])
    dependencies: DependencyProbe = Field(default_factory=DependencyProbe)
    confidence: ConfidenceSpec = Field(default_factory=ConfidenceSpec)


class ContainerSpec(_Strict):
    """How a product is laid out inside a Docker container.

    The Docker channel reads these with the read-only container client loop
    (sources/docker_agents.py); paths are container-internal absolutes.
    ``package`` names the directory under each ``npm_roots`` entry (defaults
    to the product id). ``image_keywords`` feed candidate screening.
    ``python_roots`` are directories whose ``pyproject.toml`` declares the
    product itself ([project] version = the installed version). When
    ``compose_scope`` is set, all containers of one compose project merge
    into a single asset (multi-container products like Dify) instead of one
    asset per container.
    """

    package: str = ""
    npm_roots: list[str] = Field(default_factory=list)
    python_roots: list[str] = Field(default_factory=list)
    config_json: list[JsonKeyProbe] = Field(default_factory=list)
    config_existing: list[str] = Field(default_factory=list)
    process_tokens: list[str] = Field(default_factory=list)
    image_keywords: list[str] = Field(default_factory=list)
    compose_scope: bool = False


__all__ = ["JsonKeyProbe", "ConfidenceSpec", "ProcessSpec", "LlmSource",
           "DependencyProbe", "FrameworkRule", "ContainerSpec"]