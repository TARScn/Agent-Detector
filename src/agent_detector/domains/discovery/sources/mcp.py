"""MCP config reference model shared by manifests and the inventory view.

Config discovery itself lives in the ``structured_mcp_extract`` tool (user
scope: Agent Manifests; project scope: WorkspaceMcpProvider). This module only
keeps the persisted reference DTO and the legacy name-only view the inventory
builder consumes.

Privacy (contract C10): only server names, transport and sanitized endpoints
are carried — never commands, arguments, environment blocks or tokens, which
is where MCP credentials live. ``config_digest`` is a one-way hash over the
raw spec dict, safe to persist and stable across scans.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from agent_detector.contracts.identity import canonical_json, digest


@dataclass(frozen=True)
class McpConfigReference:
    """One MCP server entry as declared in one client config file."""

    client: str          # claude_code / cursor / codex_cli / vscode / ...
    name: str
    scope: str           # "user" | "project"
    config_path: str
    transport: str       # stdio / http / sse / streamable_http / unknown
    endpoint: str        # sanitized URL (query/fragment stripped); "" for stdio
    enabled: str         # "true" / "false" / "unknown"
    config_digest: str   # sha256 over the raw spec dict (one-way)

    def to_dict(self) -> dict:
        return {"client": self.client, "name": self.name, "scope": self.scope,
                "config_path": self.config_path, "transport": self.transport,
                "endpoint": self.endpoint, "enabled": self.enabled,
                "config_digest": self.config_digest}


@dataclass(frozen=True)
class McpServer:
    """Legacy name-only view (inventory ``mcp_servers`` lists)."""

    name: str
    transport: str
    agent_type: str
    source: str

    def to_dict(self) -> dict:
        return {"name": self.name, "transport": self.transport,
                "agent_type": self.agent_type, "source": self.source}


# Clients the legacy inventory knows as Agent types; the rest keep their own
# client name (their servers surface via mcp_config_refs, not legacy lists).
_AGENT_TYPE_BY_CLIENT = {"claude_code": "claude_code", "cursor": "cursor",
                         "codex_cli": "codex_cli"}


def mcp_ref_id(host_key: str, config_path: str, server_name: str) -> str:
    """Stable persistence id: one host + config path + server entry."""
    return "mcr-" + digest(canonical_json({"host": host_key, "path": config_path,
                                           "name": server_name}), length=20)


def legacy_servers(refs: Iterable[McpConfigReference]) -> list[McpServer]:
    """Derive the legacy name-only view from references."""
    found: dict[tuple[str, str], McpServer] = {}
    for ref in refs:
        agent_type = _AGENT_TYPE_BY_CLIENT.get(ref.client, ref.client)
        found.setdefault((agent_type, ref.name),
                         McpServer(name=ref.name, transport=ref.transport,
                                   agent_type=agent_type, source=ref.config_path))
    return sorted(found.values(), key=lambda item: (item.agent_type, item.name))


def for_agent(servers: list[McpServer], agent_type: str) -> list[dict]:
    return [server.to_dict() for server in servers if server.agent_type == agent_type]


__all__ = ["McpConfigReference", "McpServer", "mcp_ref_id", "legacy_servers",
           "for_agent"]