"""MCP config discovery through manifests and the workspace provider.

Covers scopes, sanitization, digests, the legacy name-only view and stdio
launch hints — the behavior the removed registry-driven scanner used to own.
"""
from __future__ import annotations

import json
from types import SimpleNamespace

from agent_detector.contracts.models import HostFacts
from agent_detector.domains.discovery.manifest.loader import load_manifests
from agent_detector.domains.discovery.providers.workspace_mcp import (
    WorkspaceMcpProvider)
from agent_detector.domains.discovery.sources.mcp import legacy_servers, mcp_ref_id
from agent_detector.domains.discovery.tools.runtime import ToolRuntime
from agent_detector.domains.discovery.tools.structured_mcp import (
    StructuredMcpExtractTool, StructuredMcpParams)

MANIFESTS = {manifest.id: manifest for manifest in load_manifests().manifests}


def _write(path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")


def _refs_by_key(refs) -> dict:
    return {(ref.client, ref.scope, ref.name): ref for ref in refs}


def _manifest_params(manifest_id):
    manifest = MANIFESTS[manifest_id]
    step = next(step for step in manifest.enrichers
                if step.tool == "structured_mcp_extract")
    return StructuredMcpParams.model_validate(step.params).model_copy(
        update={"client": manifest.id})


def _extract(home, params):
    runtime = ToolRuntime(hostname="h", facts=HostFacts("h"), home=home)
    return StructuredMcpExtractTool().run(runtime, params).artifacts


def _refs_for(home, *manifest_ids):
    refs = []
    for manifest_id in manifest_ids:
        refs.extend(_extract(home, _manifest_params(manifest_id))["mcp_refs"])
    return refs


def test_user_configs_across_clients(tmp_path):
    _write(tmp_path / ".claude.json", {"mcpServers": {
        "filesystem": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem"]},
        "remote": {"type": "http", "url": "https://mcp.example.com/sse?token=secret"}}})
    _write(tmp_path / ".cursor" / "mcp.json", {"mcpServers": {
        "filesystem": {"command": "npx"},       # same name, different client
        "off": {"command": "node", "disabled": True}}})
    (tmp_path / ".codex").mkdir(parents=True, exist_ok=True)
    (tmp_path / ".codex" / "config.toml").write_text(
        '[mcp_servers.search]\ncommand = "uvx"\n', encoding="utf-8")
    _write(tmp_path / ".codeium" / "windsurf" / "mcp_config.json",
           {"mcpServers": {"windsurf-fs": {"command": "node"}}})
    _write(tmp_path / "AppData" / "Roaming" / "Claude" / "claude_desktop_config.json",
           {"mcpServers": {"desktop-fs": {"command": "node"}}})

    refs = _refs_for(tmp_path, "claude_code", "cursor", "codex_cli",
                     "windsurf", "claude_desktop")
    by_key = _refs_by_key(refs)

    claude_fs = by_key[("claude_code", "user", "filesystem")]
    assert claude_fs.transport == "stdio"
    assert claude_fs.endpoint == ""
    assert claude_fs.config_digest  # spec hashed, command content not carried

    remote = by_key[("claude_code", "user", "remote")]
    assert remote.transport == "http"
    assert remote.endpoint == "https://mcp.example.com/sse"  # query stripped
    assert "secret" not in json.dumps([ref.to_dict() for ref in refs])

    cursor_fs = by_key[("cursor", "user", "filesystem")]
    assert cursor_fs.client == "cursor"  # same name, separate reference
    assert by_key[("cursor", "user", "off")].enabled == "false"

    assert by_key[("codex_cli", "user", "search")].transport == "stdio"
    assert by_key[("windsurf", "user", "windsurf-fs")].client == "windsurf"
    assert by_key[("claude_desktop", "user", "desktop-fs")].client == "claude_desktop"


def test_project_scope_configs_via_workspace_provider(tmp_path):
    home = tmp_path / "home"
    project = tmp_path / "proj"
    _write(project / ".mcp.json", {"mcpServers": {"proj-fs": {"command": "npx"}}})
    (project / ".vscode" / "mcp.json").parent.mkdir(parents=True, exist_ok=True)
    # JSONC: comments and a trailing comma — must parse, not silently drop.
    (project / ".vscode" / "mcp.json").write_text(
        '{\n  // workspace MCP\n  "servers": {\n    "vscode-fs":'
        ' {"command": "node",},\n  },\n}\n', encoding="utf-8")

    runtime = ToolRuntime(hostname="h", facts=HostFacts("h"), home=home)
    ctx = SimpleNamespace(
        tool_runtime=runtime, facts=HostFacts("h"),
        bundles=[SimpleNamespace(project=SimpleNamespace(root=str(project)))])
    contribution = WorkspaceMcpProvider().collect(ctx)
    by_key = _refs_by_key(contribution.mcp_refs)
    assert by_key[("claude_code", "project", "proj-fs")].scope == "project"
    assert by_key[("claude_code", "project", "proj-fs")].config_path.endswith(".mcp.json")
    assert by_key[("vscode", "project", "vscode-fs")].transport == "stdio"

    empty_ctx = SimpleNamespace(tool_runtime=runtime, facts=HostFacts("h"),
                                bundles=[])
    assert WorkspaceMcpProvider().collect(empty_ctx).mcp_refs == []


def test_broken_config_hides_only_itself(tmp_path):
    _write(tmp_path / ".claude.json", {"mcpServers": {"good": {"command": "npx"}}})
    (tmp_path / ".cursor").mkdir(parents=True, exist_ok=True)
    (tmp_path / ".cursor" / "mcp.json").write_text("{not json", encoding="utf-8")
    claude = _extract(tmp_path, _manifest_params("claude_code"))
    cursor = _extract(tmp_path, _manifest_params("cursor"))
    refs = claude["mcp_refs"] + cursor["mcp_refs"]
    assert {(ref.client, ref.name) for ref in refs} == {("claude_code", "good")}
    assert any(state == "unreadable"
               for state in cursor["diagnostics"].values())


def test_vscode_user_settings_jsonc(tmp_path):
    settings = tmp_path / ".config" / "Code" / "User" / "settings.json"
    settings.parent.mkdir(parents=True, exist_ok=True)
    settings.write_text(
        '{\n  "editor.fontSize": 14, // keep this\n'
        '  "mcp": {"servers": {"ref": {"type": "sse", "url": "http://127.0.0.1:9000/sse?t=1"}}}\n}\n',
        encoding="utf-8")
    ref = _refs_by_key(_extract(tmp_path,
                                _manifest_params("vscode"))["mcp_refs"])[
        ("vscode", "user", "ref")]
    assert ref.transport == "sse"
    assert ref.endpoint == "http://127.0.0.1:9000/sse"


def test_claude_local_scope_projects(tmp_path):
    """`claude mcp add` default (local scope) lives under
    projects.<root>.mcpServers in ~/.claude.json — project refs with a
    virtual config path and an in-memory stdio hint."""
    project = tmp_path / "work" / "demo"
    _write(tmp_path / ".claude.json", {
        "projects": {str(project): {"mcpServers": {
            "local-fs": {"command": "npx"}}}}})
    artifacts = _extract(tmp_path, _manifest_params("claude_code"))
    (ref,) = artifacts["mcp_refs"]
    assert (ref.client, ref.scope, ref.name) == ("claude_code", "project",
                                                 "local-fs")
    assert "::projects:" in ref.config_path
    assert ".claude.json::projects:" in ref.config_path
    hint = artifacts["stdio_hints"][0]
    assert hint.command == "npx"


def test_legacy_view_and_ref_id(tmp_path):
    _write(tmp_path / ".claude.json", {"mcpServers": {"fs": {"command": "npx"}}})
    _write(tmp_path / ".cursor" / "mcp.json",
           {"mcpServers": {"fs": {"command": "npx"}}})
    refs = _refs_for(tmp_path, "claude_code", "cursor")
    derived = legacy_servers(refs)
    assert [(server.agent_type, server.name) for server in derived] == [
        ("claude_code", "fs"), ("cursor", "fs")]
    ids = {mcp_ref_id("host-a", ref.config_path, ref.name) for ref in refs}
    assert len(ids) == len(refs)  # same name, different clients: distinct ids
    assert mcp_ref_id("host-a", "p", "n") != mcp_ref_id("host-b", "p", "n")


def test_opencode_v2_mcp_servers_and_sanitization(tmp_path):
    config = tmp_path / ".config" / "opencode" / "opencode.jsonc"
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text(
        '{\n  // V2 nests server entries under mcp.servers\n'
        '  "mcp": {\n'
        '    "timeout": {"startup": 45000},\n'
        '    "servers": {\n'
        '      "local": {"type": "local", "command": ["npx", "-y", '
        '"@scope/pkg"], "disabled": false},\n'
        '      "remote": {"type": "remote", "url": '
        '"https://user:pass@mcp.example.com/mcp?token=sk-secret#frag"},\n'
        '      "off": {"type": "local", "command": ["uvx", "mcp-server-foo"], '
        '"disabled": true}\n'
        '    }\n  }\n}\n',
        encoding="utf-8")
    refs = _extract(tmp_path, _manifest_params("opencode"))["mcp_refs"]
    by_key = _refs_by_key(refs)
    local = by_key[("opencode", "user", "local")]
    assert local.transport == "stdio"
    assert local.enabled == "true"
    remote = by_key[("opencode", "user", "remote")]
    assert remote.transport == "streamable_http"
    assert remote.endpoint == "https://mcp.example.com/mcp"
    assert by_key[("opencode", "user", "off")].enabled == "false"
    assert ("opencode", "user", "timeout") not in by_key  # helper, not a server
    dumped = json.dumps([ref.to_dict() for ref in refs])
    for secret in ("sk-secret", "user:pass", "token="):
        assert secret not in dumped


def test_opencode_project_config_and_launch_hint(tmp_path):
    home = tmp_path / "home"
    project = tmp_path / "proj"
    project.mkdir()
    (project / "opencode.jsonc").write_text(
        '{"mcp": {"servers": {"proj": {"type": "local", '
        '"command": ["python", "server.py"]}}}}', encoding="utf-8")
    runtime = ToolRuntime(hostname="h", facts=HostFacts("h"), home=home)
    ctx = SimpleNamespace(
        tool_runtime=runtime, facts=HostFacts("h"),
        bundles=[SimpleNamespace(project=SimpleNamespace(root=str(project)))])
    artifacts = WorkspaceMcpProvider().collect(ctx)
    ref = _refs_by_key(artifacts.mcp_refs)[("opencode", "project", "proj")]
    assert ref.transport == "stdio"
    hint = next(hint for hint in artifacts.stdio_hints if hint.name == "proj")
    assert hint.command == "python"
    assert "server.py" in hint.tokens


def test_url_userinfo_is_not_persisted(tmp_path):
    _write(tmp_path / ".claude.json", {"mcpServers": {
        "remote": {"type": "http",
                   "url": "https://user:pass@mcp.example.com/mcp?token=sk-x"}}})
    ref = _refs_by_key(_extract(tmp_path,
                                _manifest_params("claude_code"))["mcp_refs"])[
        ("claude_code", "user", "remote")]
    assert ref.endpoint == "https://mcp.example.com/mcp"
    assert "user:pass" not in ref.endpoint
    assert "sk-x" not in ref.endpoint


def test_zcode_nested_mcp_structure(tmp_path):
    _write(tmp_path / ".zcode" / "settings.json", {"mcp": {"servers": {
        "zfs": {"command": "npx", "args": ["-y", "mcp-server-fs"]}}}})
    ref = _refs_by_key(_extract(tmp_path,
                                _manifest_params("zcode"))["mcp_refs"])[
        ("zcode", "user", "zfs")]
    assert ref.transport == "stdio"