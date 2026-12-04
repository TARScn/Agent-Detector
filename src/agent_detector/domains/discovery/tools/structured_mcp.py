"""Structured MCP extraction tool: one parsed read -> refs + in-memory hints."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from agent_detector.contracts.tools import StdioLaunchHint, ToolResult

from agent_detector.domains.discovery.sources.mcp import McpConfigReference
from agent_detector.domains.discovery.sources.mcp_parse import (
    command_and_args, enabled_of, expand_virtual_path, launch_tokens,
    looks_like_server_spec, spec_digest, transport_and_endpoint,
    walk_key_chain)
from agent_detector.domains.discovery.tools.runtime import ToolRuntime


class McpEntrySpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    key_chain: list[str] = Field(min_length=1)
    scope: Literal["user", "project"] = "user"
    # Optional virtual path template for nested per-project declarations:
    # ``{path}::projects:{key}``. ``{key}`` requires a ``*`` in key_chain.
    virtual_path: str = ""

    @model_validator(mode="after")
    def _key_placeholder_needs_wildcard(self) -> "McpEntrySpec":
        if "{key}" in self.virtual_path and "*" not in self.key_chain:
            raise ValueError("virtual_path {key} requires '*' in key_chain")
        return self


class McpSourceSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    format: Literal["json", "jsonc", "toml"] = "json"
    entries: list[McpEntrySpec] = Field(min_length=1)


class StructuredMcpParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # Canonical product id (claude_code, ...), injected by the manifest runner.
    client: str = ""
    sources: list[McpSourceSpec] = Field(min_length=1)


class StructuredMcpExtractTool:
    name = "structured_mcp_extract"
    mode = "passive"
    params_schema = StructuredMcpParams

    def run(self, runtime: ToolRuntime,
            params: StructuredMcpParams) -> ToolResult:
        found: dict[tuple[str, str, str], McpConfigReference] = {}
        hints: dict[tuple[str, str, str], StdioLaunchHint] = {}
        diagnostics: dict[str, str] = {}
        for source in params.sources:
            resolved = runtime.resolve_path(source.path)
            doc = runtime.read_structured_file(source.path, source.format)
            if doc is None:
                diagnostics[str(resolved)] = (
                    "unreadable" if resolved.is_file() else "missing")
                continue
            diagnostics[str(resolved)] = "ok"
            for entry in source.entries:
                for mapping, keys in walk_key_chain(doc, entry.key_chain):
                    config_path = (
                        expand_virtual_path(entry.virtual_path,
                                            str(resolved), keys)
                        if entry.virtual_path else str(resolved))
                    for name, spec in mapping.items():
                        if not isinstance(name, str) or not name:
                            continue
                        if not looks_like_server_spec(spec):
                            continue
                        key = (params.client, config_path, name)
                        if key in found:
                            continue
                        transport, endpoint = transport_and_endpoint(spec)
                        found[key] = McpConfigReference(
                            client=params.client, name=name,
                            scope=entry.scope, config_path=config_path,
                            transport=transport, endpoint=endpoint,
                            enabled=enabled_of(spec),
                            config_digest=spec_digest(spec))
                        if transport == "stdio":
                            command, args = command_and_args(spec)
                            if command:
                                hints[key] = StdioLaunchHint(
                                    client=params.client, config_path=config_path,
                                    name=name, command=command,
                                    tokens=launch_tokens(args))
        refs = sorted(found.values(),
                      key=lambda ref: (ref.client, ref.config_path, ref.name))
        ordered_hints = [hints[key] for key in sorted(hints)]
        return ToolResult(
            matched=bool(refs),
            artifacts={"mcp_refs": refs, "stdio_hints": ordered_hints,
                       "diagnostics": diagnostics},
            coverage=())


__all__ = ["McpEntrySpec", "McpSourceSpec", "StructuredMcpParams",
           "StructuredMcpExtractTool"]