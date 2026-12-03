"""Workspace/project-level MCP provider.

Only generic project-root files live here (``.mcp.json``, ``.cursor/mcp.json``,
``.vscode/mcp.json``, ``opencode.json(c)``). User-level configs belong to the
named product manifests; this split keeps one owner per config file.
"""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from agent_detector.contracts.discovery import DiscoveryContribution
from agent_detector.domains.discovery.tools.structured_mcp import (
    McpEntrySpec, StructuredMcpExtractTool, StructuredMcpParams)

logger = logging.getLogger(__name__)


class WorkspaceSource(BaseModel):
    model_config = ConfigDict(extra="forbid")

    client: str
    path: str
    format: Literal["json", "jsonc", "toml"] = "json"
    entries: list[McpEntrySpec] = Field(min_length=1)


class WorkspaceSourceFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["mcp_workspace_sources"]
    revision: int = 1
    sources: list[WorkspaceSource] = Field(default_factory=list)


def packaged_sources_file() -> Path:
    return Path(__file__).resolve().parent.parent / "data" / \
        "mcp_workspace_sources.yaml"


def load_workspace_sources(path: Path | str | None = None
                           ) -> list[WorkspaceSource]:
    target = Path(path) if path else packaged_sources_file()
    try:
        raw = yaml.safe_load(target.read_text(encoding="utf-8")) or {}
        payload = WorkspaceSourceFile.model_validate(raw)
    except Exception as exc:
        logger.warning("workspace MCP sources unreadable: %s", exc)
        return []
    return payload.sources


def project_roots(ctx) -> list[Path]:
    """Project roots resolved earlier in the scan (bundles + live cwds)."""
    roots: set[str] = set()
    for bundle in getattr(ctx, "bundles", ()) or ():
        root = getattr(getattr(bundle, "project", None), "root", "")
        if root:
            roots.add(str(root))
    facts = getattr(ctx, "facts", None)
    for proc in getattr(facts, "processes", ()) or ():
        if getattr(proc, "cwd", None) and not getattr(proc, "container_id", None):
            roots.add(proc.cwd)
    return sorted(Path(root) for root in roots if Path(root).is_dir())


class WorkspaceMcpProvider:
    name = "mcp-workspace"

    def __init__(self, sources=None):
        self._sources = list(sources) if sources is not None else None

    def collect(self, ctx) -> DiscoveryContribution:
        runtime = getattr(ctx, "tool_runtime", None)
        if runtime is None:
            return DiscoveryContribution(
                provider=self.name, failed=True,
                errors=[{"detector": self.name,
                         "error": "tool runtime is not configured"}],
                stats={"refs": 0, "roots": 0, "stdio": 0, "network": 0,
                       "files_unreadable": 0, "diagnostics": {}})
        sources = (self._sources if self._sources is not None
                   else load_workspace_sources())
        roots = project_roots(ctx)
        if not roots:
            return DiscoveryContribution(
                provider=self.name,
                stats={"refs": 0, "roots": 0, "stdio": 0, "network": 0,
                       "files_unreadable": 0, "diagnostics": {}})
        tool = StructuredMcpExtractTool()
        refs: list = []
        hints: list = []
        diagnostics: dict[str, str] = {}
        found: dict[tuple, object] = {}
        found_hints: dict[tuple, object] = {}
        for source in sources:
            params = StructuredMcpParams(
                client=source.client,
                sources=[{"path": str(root / source.path),
                          "format": source.format,
                          "entries": [entry.model_dump() for entry in source.entries]}
                         for root in roots])
            outcome = tool.run(runtime, params)
            diagnostics.update(outcome.artifacts.get("diagnostics") or {})
            for ref in outcome.artifacts.get("mcp_refs") or ():
                found.setdefault((ref.client, ref.config_path, ref.name), ref)
            for hint in outcome.artifacts.get("stdio_hints") or ():
                found_hints.setdefault(hint.ref_key, hint)
        refs = sorted(found.values(),
                      key=lambda ref: (ref.client, ref.config_path, ref.name))
        hints = [found_hints[key] for key in sorted(found_hints)]
        stats = {"refs": len(refs), "roots": len(roots),
                 "stdio": sum(1 for ref in refs if ref.transport == "stdio"),
                 "network": sum(1 for ref in refs
                                if ref.transport not in ("stdio", "unknown")),
                 "files_unreadable": sum(1 for state in diagnostics.values()
                                         if state == "unreadable"),
                 "diagnostics": diagnostics}
        return DiscoveryContribution(
            provider=self.name, mcp_refs=refs, stdio_hints=hints,
            stats=stats, failed=False)


__all__ = ["WorkspaceSource", "WorkspaceSourceFile", "load_workspace_sources",
           "project_roots", "WorkspaceMcpProvider"]