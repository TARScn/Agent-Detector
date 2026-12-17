"""Strict loader for ``resource_classifiers.yaml``.

Same conventions as the existing monitoring rules: YAML is the source of
truth, Pydantic forbids unknown keys, and ``AGENT_DETECTOR_BEHAVIOR_RULES_DIR``
may override the packaged file. A broken override falls back to the packaged
rules with the error recorded.
"""
from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

logger = logging.getLogger(__name__)

_RULES_FILENAME = "resource_classifiers.yaml"
_PACKAGED_DIR = Path(__file__).parent.parent / "data"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


def _lower_tuple(value: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(sorted({item.strip().lower().replace("\\", "/")
                         for item in value if item.strip()}))


class DatabaseSpec(_Strict):
    file_extensions: tuple[str, ...] = ()
    ports: dict[int, str] = Field(default_factory=dict)
    cli_binaries: tuple[str, ...] = ()
    mcp_keywords: tuple[str, ...] = ()

    @field_validator("file_extensions", "cli_binaries", "mcp_keywords")
    @classmethod
    def _normalize(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return _lower_tuple(value)

    @field_validator("ports")
    @classmethod
    def _ports(cls, value: dict[int, str]) -> dict[int, str]:
        for port in value:
            if not 1 <= int(port) <= 65535:
                raise ValueError(f"invalid database port: {port}")
        return {int(port): str(name).strip() for port, name in value.items()}


class SystemSpec(_Strict):
    package_binaries: tuple[str, ...] = ()
    service_binaries: tuple[str, ...] = ()
    privilege_binaries: tuple[str, ...] = ()
    process_binaries: tuple[str, ...] = ()
    persistence_binaries: tuple[str, ...] = ()
    persistence_patterns: tuple[str, ...] = ()
    env_patterns: tuple[str, ...] = ()

    @field_validator("package_binaries", "service_binaries", "privilege_binaries",
                     "process_binaries", "persistence_binaries",
                     "persistence_patterns", "env_patterns")
    @classmethod
    def _normalize(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return _lower_tuple(value)


class FileSpec(_Strict):
    credential_patterns: tuple[str, ...] = ()
    config_patterns: tuple[str, ...] = ()
    temp_patterns: tuple[str, ...] = ()
    config_extensions: tuple[str, ...] = ()
    source_extensions: tuple[str, ...] = ()

    @field_validator("credential_patterns", "config_patterns", "temp_patterns",
                     "config_extensions", "source_extensions")
    @classmethod
    def _normalize(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return _lower_tuple(value)


class ScriptSpec(_Strict):
    interpreters: tuple[str, ...] = ()
    inline_flags: tuple[str, ...] = ()

    @field_validator("interpreters", "inline_flags")
    @classmethod
    def _normalize(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return _lower_tuple(value)


class ResourceClassifierSet(_Strict):
    kind: Literal["resource_classifier_set"] = "resource_classifier_set"
    revision: int = Field(default=1, ge=1)
    database: DatabaseSpec = Field(default_factory=DatabaseSpec)
    system: SystemSpec = Field(default_factory=SystemSpec)
    file: FileSpec = Field(default_factory=FileSpec)
    script: ScriptSpec = Field(default_factory=ScriptSpec)

    @classmethod
    def parse(cls, path: Path) -> "ResourceClassifierSet":
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("resource classifier file must be a mapping")
        return cls.model_validate(raw)


class LoadedResourceClassifiers:
    def __init__(self, rules: ResourceClassifierSet, errors: list[dict[str, str]]):
        self.rules = rules
        self.errors = errors


def _override_dir(extra_dir: Path | str | None) -> Path | None:
    if extra_dir:
        return Path(extra_dir)
    env_dir = os.getenv("AGENT_DETECTOR_BEHAVIOR_RULES_DIR", "").strip()
    return Path(env_dir) if env_dir else None


def load_resource_classifiers(
        extra_dir: Path | str | None = None) -> LoadedResourceClassifiers:
    errors: list[dict[str, str]] = []
    rules: ResourceClassifierSet | None = None
    source = _override_dir(extra_dir)
    if source is not None:
        path = source / _RULES_FILENAME
        try:
            rules = ResourceClassifierSet.parse(path)
        except Exception as exc:  # noqa: BLE001 - broken override must not break ingest
            errors.append({"file": str(path), "error": str(exc)})
            logger.warning("resource classifier override unreadable: %s", exc)
            rules = None
    if rules is None:
        path = _PACKAGED_DIR / _RULES_FILENAME
        try:
            rules = ResourceClassifierSet.parse(path)
        except Exception as exc:  # noqa: BLE001
            errors.append({"file": str(path), "error": str(exc)})
            logger.error("packaged resource classifiers unreadable: %s", exc)
            rules = ResourceClassifierSet()
    return LoadedResourceClassifiers(rules, errors)
