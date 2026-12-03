"""Filesystem/version atomic tools: stat, JSON key peek, npm, semver, CLI."""
from __future__ import annotations

import re
import subprocess
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from agent_detector.contracts.enums import EvidenceKind
from agent_detector.contracts.models import Evidence
from agent_detector.contracts.tools import ToolResult

from agent_detector.domains.discovery.tools.primitives import leading_semver
from agent_detector.domains.discovery.tools.runtime import ToolRuntime


class _Params(BaseModel):
    model_config = ConfigDict(extra="forbid")


class FsStatParams(_Params):
    paths: list[str] = Field(min_length=1)
    kind: Literal["any", "file", "dir"] = "any"
    evidence: Literal["install", "file"] = "install"


class JsonKeysParams(_Params):
    path: str
    keys_any: list[str] = Field(min_length=1)


class NpmPackageParams(_Params):
    package: str


class SemverDirParams(_Params):
    dirs: list[str] = Field(min_length=1)


class CliVersionParams(_Params):
    paths: list[str] = Field(min_length=1)
    argv: list[str] = Field(default_factory=lambda: ["--version"])
    pattern: str = r"\d+\.\d+\.\d+"
    timeout_ms: int = 5000

    @field_validator("pattern")
    @classmethod
    def _pattern_compiles(cls, value: str) -> str:
        re.compile(value)
        return value

    @field_validator("timeout_ms")
    @classmethod
    def _timeout_bounded(cls, value: int) -> int:
        if not 500 <= value <= 15000:
            raise ValueError("timeout_ms must be between 500 and 15000")
        return value


class FsStatTool:
    name = "fs_stat"
    mode = "passive"
    params_schema = FsStatParams

    def run(self, runtime: ToolRuntime, params: FsStatParams) -> ToolResult:
        evidence: list[Evidence] = []
        paths: list[str] = []
        for rule_path in params.paths:
            fact = runtime.stat_path(rule_path)
            if not fact.exists:
                continue
            if params.kind == "file" and fact.is_dir:
                continue
            if params.kind == "dir" and not fact.is_dir:
                continue
            paths.append(fact.path)
            if params.evidence == "install":
                if fact.is_dir:
                    evidence.append(Evidence(
                        EvidenceKind.FILE_METADATA,
                        f"directory {fact.path} exists",
                        {"path": fact.path, "is_dir": True}))
                else:
                    evidence.append(Evidence(
                        EvidenceKind.INSTALL_METADATA,
                        f"installed file {fact.path}",
                        {"path": fact.path, "size": fact.size}))
            else:
                evidence.append(Evidence(
                    EvidenceKind.FILE_METADATA,
                    f"{rule_path} exists",
                    {"path": fact.path, "size": fact.size,
                     **({"is_dir": True} if fact.is_dir else {})}))
        return ToolResult(matched=bool(evidence), evidence=tuple(evidence),
                          artifacts={"paths": paths})


class JsonKeysProbeTool:
    name = "json_keys_probe"
    mode = "passive"
    params_schema = JsonKeysParams

    def run(self, runtime: ToolRuntime, params: JsonKeysParams) -> ToolResult:
        fact = runtime.stat_path(params.path)
        interesting = tuple(key for key in fact.json_top_keys
                            if key in params.keys_any)
        if not interesting:
            return ToolResult(matched=False, artifacts={"config_paths": []})
        evidence = Evidence(
            EvidenceKind.FILE_CONTENT_KEYS,
            f"{params.path} carries configured keys (values not stored)",
            {"path": fact.path, "keys": list(interesting)})
        return ToolResult(matched=True, evidence=(evidence,),
                          artifacts={"paths": [fact.path],
                                     "matched_keys": list(interesting)})


class NpmPackageTool:
    name = "npm_package"
    mode = "passive"
    params_schema = NpmPackageParams

    def run(self, runtime: ToolRuntime, params: NpmPackageParams) -> ToolResult:
        found = runtime.find_npm_package(params.package)
        if found is None:
            return ToolResult(matched=False)
        package_json, version = found
        evidence = Evidence(
            EvidenceKind.INSTALL_METADATA,
            f"npm package {params.package} ({package_json})",
            {"path": str(package_json), "package": params.package,
             "version": version or "UNKNOWN"})
        return ToolResult(
            matched=True, evidence=(evidence,),
            artifacts={"version": version, "package_path": str(package_json)})


class SemverDirVersionTool:
    name = "semver_dir_version"
    mode = "passive"
    params_schema = SemverDirParams

    def run(self, runtime: ToolRuntime, params: SemverDirParams) -> ToolResult:
        best: tuple[tuple[int, int, int], str, str] | None = None
        for rule_dir in params.dirs:
            resolved = runtime.resolve_path(rule_dir)
            try:
                entries = list(resolved.iterdir())
            except OSError:
                continue
            for entry in entries:
                found = leading_semver(entry.name.lower())
                if found is None:
                    continue
                key = tuple(int(part) for part in found.split("."))
                if best is None or key > best[0]:
                    best = (key, found, str(entry))
        if best is None:
            return ToolResult(matched=False)
        value, entry_path = best[1], best[2]
        evidence = Evidence(
            EvidenceKind.INSTALL_METADATA,
            f"installer version {value} ({entry_path})",
            {"version": value, "path": entry_path})
        return ToolResult(matched=True, evidence=(evidence,),
                          artifacts={"version": value,
                                     "entry_path": entry_path})


class CliVersionProbeTool:
    """Run a rule's fixed read-only version probe on a claimed binary.

    The manifest loader forces ``when: installed``: a passive identity probe
    must have claimed the binary as this product before anything executes.
    No shell, hard timeout, first regex match wins.
    """

    name = "cli_version_probe"
    mode = "passive"
    params_schema = CliVersionParams

    def run(self, runtime: ToolRuntime, params: CliVersionParams) -> ToolResult:
        pattern = re.compile(params.pattern)
        for rule_path in params.paths:
            target = runtime.resolve_path(rule_path)
            if not target.is_file():
                continue
            try:
                completed = subprocess.run(
                    [str(target), *params.argv], capture_output=True, text=True,
                    timeout=params.timeout_ms / 1000, cwd=str(target.parent),
                    check=False)
            except (OSError, subprocess.SubprocessError):
                continue
            output = f"{completed.stdout or ''}\n{completed.stderr or ''}"
            match = pattern.search(output)
            if match is None:
                continue
            value = match.group(1) if match.groups() else match.group(0)
            evidence = Evidence(
                EvidenceKind.INSTALL_METADATA,
                f"--version probe reported {value} ({target})",
                {"version": value, "path": str(target),
                 "argv": list(params.argv)})
            return ToolResult(matched=True, evidence=(evidence,),
                              artifacts={"version": value,
                                         "path": str(target)})
        return ToolResult(matched=False)


__all__ = ["FsStatParams", "FsStatTool", "JsonKeysParams", "JsonKeysProbeTool",
           "NpmPackageParams", "NpmPackageTool", "SemverDirParams",
           "SemverDirVersionTool", "CliVersionParams", "CliVersionProbeTool"]