"""Loads self-built framework rules.

Named products live in Agent Manifests (``data/manifests`` and
``AGENT_DETECTOR_MANIFESTS_DIR``); this loader only owns the dependency-driven
``framework_rule`` data. A broken file is recorded as an error and skipped —
it never brings the scanner down (plan section 8.1).
"""
import logging
import os
from dataclasses import dataclass, field
from importlib.resources import files as resource_files
from pathlib import Path
from typing import Any

import yaml

from agent_detector.contracts.fingerprints import FrameworkRule

logger = logging.getLogger(__name__)

RULES_DIR_ENV = "AGENT_DETECTOR_RULES_DIR"


@dataclass(frozen=True)
class RuleError:
    file: str
    error: str


@dataclass
class LoadedRules:
    framework_rules: list[FrameworkRule] = field(default_factory=list)
    errors: list[RuleError] = field(default_factory=list)


def packaged_rules_dir():
    return resource_files("agent_detector.domains.discovery").joinpath("data/fingerprints")


def load_rules(extra_dir: Path | str | None = None) -> LoadedRules:
    sources: list[Any] = [packaged_rules_dir()]
    env_dir = os.getenv(RULES_DIR_ENV)
    if env_dir:
        sources.append(Path(env_dir))
    if extra_dir:
        sources.append(Path(extra_dir))

    frameworks: dict[str, FrameworkRule] = {}
    errors: list[RuleError] = []
    for source in sources:
        for file in _yaml_files(source):
            data = _read(file)
            if isinstance(data, RuleError):
                errors.append(data)
                continue
            try:
                kind = data.get("kind")
                if kind == "framework_rule":
                    rule = FrameworkRule.model_validate(data)
                    frameworks[rule.id] = rule
                elif kind == "client_rule":
                    # Removed in Stage 3; keep the failure visible instead of
                    # silently ignoring an operator's override directory.
                    errors.append(RuleError(
                        str(file),
                        "client_rule is no longer supported; use an "
                        "Agent Manifest"))
                else:
                    errors.append(RuleError(str(file), f"unknown kind {kind!r}"))
            except Exception as exc:
                errors.append(RuleError(str(file), str(exc)))
    for error in errors:
        logger.warning("rule file skipped: %s: %s", error.file, error.error)
    return LoadedRules(framework_rules=list(frameworks.values()), errors=errors)


def _yaml_files(rules_dir) -> list:
    try:
        entries = sorted(rules_dir.iterdir(), key=lambda p: getattr(p, "name", str(p)))
    except (OSError, FileNotFoundError):
        return []
    return [entry for entry in entries
            if str(entry).lower().endswith((".yaml", ".yml"))]


def _read(file) -> Any | RuleError:
    try:
        return yaml.safe_load(file.read_text(encoding="utf-8"))
    except (OSError, UnicodeError) as exc:
        return RuleError(str(file), f"unreadable: {exc}")
    except yaml.YAMLError as exc:
        return RuleError(str(file), f"invalid YAML: {exc}")