"""Host process matching tool (same primitives as behavior attribution)."""
from __future__ import annotations

import re

from pydantic import BaseModel, ConfigDict, Field, field_validator

from agent_detector.contracts.enums import EvidenceKind
from agent_detector.contracts.fingerprints import ProcessSpec
from agent_detector.contracts.fingerprints_match import (compile_excludes,
                                                         match_process_spec)
from agent_detector.contracts.models import Evidence
from agent_detector.contracts.security import redact
from agent_detector.contracts.tools import ToolResult

from agent_detector.domains.discovery.tools.runtime import ToolRuntime

_CMDLINE_TEXT_LIMIT = 400


class ProcessMatchParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    executable_names: list[str] = Field(default_factory=list)
    cmdline_tokens: list[str] = Field(default_factory=list)
    exclude_patterns: list[str] = Field(default_factory=list)
    # Injected by the manifest runner from manifest.name; used only in the
    # human-readable evidence summary.
    label: str = ""

    @field_validator("exclude_patterns")
    @classmethod
    def _patterns_compile(cls, value: list[str]) -> list[str]:
        for pattern in value:
            re.compile(pattern)
        return value

    def to_spec(self) -> ProcessSpec:
        return ProcessSpec(executable_names=self.executable_names,
                           cmdline_tokens=self.cmdline_tokens,
                           exclude_patterns=self.exclude_patterns)


class ProcessMatchTool:
    name = "process_match"
    mode = "passive"
    params_schema = ProcessMatchParams

    def run(self, runtime: ToolRuntime, params: ProcessMatchParams) -> ToolResult:
        spec = params.to_spec()
        excludes = compile_excludes(spec)
        evidence: list[Evidence] = []
        pids: list[int] = []
        executable: str | None = None
        for proc in runtime.processes:
            if proc.container_id:
                # Container process (host /proc cgroup tag): the Docker
                # channel owns it — a host-side match would mint a duplicate.
                continue
            reason = match_process_spec(spec, proc, excludes)
            if reason is None:
                continue
            pids.append(proc.pid)
            if executable is None:
                executable = proc.exe or (proc.cmdline[0] if proc.cmdline else None)
            label = params.label or "a known agent"
            evidence.append(Evidence(
                EvidenceKind.PROCESS,
                f"process {proc.pid} looks like {label} ({reason})",
                {"pid": proc.pid, "name": proc.name,
                 "cmdline": redact(" ".join(proc.cmdline))[:_CMDLINE_TEXT_LIMIT],
                 "match": reason}))
        return ToolResult(
            matched=bool(pids), evidence=tuple(evidence),
            artifacts={"running_pids": sorted(pids), "executable": executable})


__all__ = ["ProcessMatchParams", "ProcessMatchTool"]