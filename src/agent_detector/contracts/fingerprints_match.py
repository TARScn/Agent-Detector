"""Process-matching primitives shared by manifests and behavior attribution.

Extracted from the old scan engine so the discovery and monitoring channels
agree on one definition of "this process looks like <product>".
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from agent_detector.contracts.models import ProcessInfo
from agent_detector.contracts.fingerprints import ClientRule, ProcessSpec


@dataclass(frozen=True)
class ProcessFingerprint:
    """Product-level process matching facts (Manifest/attribution seam)."""

    id: str
    name: str
    spec: ProcessSpec


def process_text(proc: ProcessInfo) -> str:
    return " ".join((proc.name, *proc.cmdline))


def compile_excludes(spec: ProcessSpec | None) -> tuple[re.Pattern, ...]:
    if spec is None:
        return ()
    return tuple(re.compile(pattern) for pattern in spec.exclude_patterns)


def match_process_spec(spec: ProcessSpec | None, proc: ProcessInfo,
                       excludes: tuple[re.Pattern, ...] | None = None
                       ) -> str | None:
    """Match one process against a ProcessSpec.

    Returns the match reason (``executable-name`` / ``executable-path`` /
    ``package-path``) or None; exclude patterns win first.
    """
    if spec is None:
        return None
    patterns = excludes if excludes is not None else compile_excludes(spec)
    text = process_text(proc).replace("\\", "/").lower()
    if any(pattern.search(text) for pattern in patterns):
        return None
    exe_names = {name.lower() for name in spec.executable_names}
    if proc.name.lower() in exe_names:
        return "executable-name"
    if proc.cmdline:
        stem = proc.cmdline[0].replace("\\", "/").lower().rsplit("/", 1)[-1]
        if stem in exe_names:
            return "executable-path"
    tokens = [token.lower() for token in spec.cmdline_tokens]
    for arg in proc.cmdline:
        lowered = arg.replace("\\", "/").lower()
        if any(token in lowered for token in tokens):
            return "package-path"
    return None


def match_client_process(rule: ClientRule, proc: ProcessInfo,
                         excludes: tuple[re.Pattern, ...] | None = None) -> str | None:
    """Legacy client-rule entry point (removed with the old engine)."""
    return match_process_spec(rule.process, proc, excludes)


__all__ = ["ProcessFingerprint", "process_text", "compile_excludes",
           "match_process_spec", "match_client_process"]