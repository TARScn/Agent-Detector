"""Atomic discovery tools: denylist, parsing, sanitization, shared reads."""
from __future__ import annotations

import json
import sys
from pathlib import Path

from agent_detector.contracts.models import HostFacts, ProcessInfo
from agent_detector.contracts.tools import ToolResult

from agent_detector.domains.discovery.tools.fs_tools import (CliVersionParams,
                                                              CliVersionProbeTool,
                                                              FsStatParams,
                                                              FsStatTool,
                                                              JsonKeysParams,
                                                              JsonKeysProbeTool,
                                                              NpmPackageParams,
                                                              NpmPackageTool,
                                                              SemverDirParams,
                                                              SemverDirVersionTool)
from agent_detector.domains.discovery.tools.hook_tool import (HookConfigInspectTool,
                                                              HookInspectParams)
from agent_detector.domains.discovery.tools.process_tool import (ProcessMatchParams,
                                                                ProcessMatchTool)
from agent_detector.domains.discovery.tools.runtime import ToolRuntime
from agent_detector.domains.discovery.tools.structured_llm import (
    StructuredLlmExtractTool, StructuredLlmParams)
from agent_detector.domains.discovery.tools.structured_mcp import (
    StructuredMcpExtractTool, StructuredMcpParams)


def _runtime(tmp_path, processes=(), npm_root=None):
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    facts = HostFacts("host-a", tuple(processes), ())
    return ToolRuntime(hostname="host-a", facts=facts, home=home,
                       npm_global_root=npm_root, run_npm_lookup=False), home


def test_fs_stat_denies_secret_paths(tmp_path):
    runtime, home = _runtime(tmp_path)
    (home / ".ssh").mkdir()
    (home / ".ssh" / "id_rsa").write_text("PRIVATE", encoding="utf-8")
    (home / ".env").write_text("TOKEN=1", encoding="utf-8")
    result = FsStatTool().run(runtime, FsStatParams(
        paths=["~/.ssh/id_rsa", "~/.env"], kind="any"))
    assert result.matched is False


def test_json_keys_probe_reports_keys_only(tmp_path):
    runtime, home = _runtime(tmp_path)
    (home / ".claude.json").write_text(json.dumps({
        "projects": {"secret-project": {"token": "sk-canary-value"}},
        "userID": "alice"}), encoding="utf-8")
    result = JsonKeysProbeTool().run(runtime, JsonKeysParams(
        path="~/.claude.json", keys_any=["projects", "mcpServers"]))
    assert result.matched is True
    assert result.artifacts["matched_keys"] == ["projects"]
    assert "sk-canary-value" not in json.dumps(
        [item.detail for item in result.evidence])


def test_npm_package_and_semver_version(tmp_path):
    npm_root = tmp_path / "npm-root" / "node_modules"
    package_dir = npm_root / "@scope" / "pkg"
    package_dir.mkdir(parents=True)
    (package_dir / "package.json").write_text(
        json.dumps({"name": "@scope/pkg", "version": "1.2.3"}),
        encoding="utf-8")
    runtime, home = _runtime(tmp_path, npm_root=npm_root)
    found = NpmPackageTool().run(runtime, NpmPackageParams(package="@scope/pkg"))
    assert found.matched and found.artifacts["version"] == "1.2.3"

    versions = home / "updates"
    (versions / "1.0.0").mkdir(parents=True)
    (versions / "2.0.1").mkdir()
    versioned = SemverDirVersionTool().run(
        runtime, SemverDirParams(dirs=["~/updates"]))
    assert versioned.artifacts["version"] == "2.0.1"


def test_cli_version_probe_runs_fixed_argv(tmp_path):
    runtime, _home = _runtime(tmp_path)
    result = CliVersionProbeTool().run(runtime, CliVersionParams(
        paths=[sys.executable], argv=["-c", "print('v7.8.9')"],
        pattern=r"v(\d+\.\d+\.\d+)"))
    assert result.matched is True
    assert result.artifacts["version"] == "7.8.9"


def test_process_match_skips_container_processes(tmp_path):
    proc = ProcessInfo(pid=10, name="claude", cmdline=("claude",))
    container = ProcessInfo(pid=11, name="claude", cmdline=("claude",),
                            container_id="abc123")
    runtime, _home = _runtime(tmp_path, processes=(proc, container))
    result = ProcessMatchTool().run(runtime, ProcessMatchParams(
        executable_names=["claude"]))
    assert result.artifacts["running_pids"] == [10]


def test_structured_llm_drops_secret_values(tmp_path):
    runtime, home = _runtime(tmp_path)
    settings = home / ".claude" / "settings.json"
    settings.parent.mkdir()
    settings.write_text(json.dumps({
        "model": "claude-sonnet",
        "env": {"ANTHROPIC_BASE_URL": "https://api.example.com/v1",
                "ANTHROPIC_API_KEY": "sk-canary-secret-value"}}),
        encoding="utf-8")
    result = StructuredLlmExtractTool().run(runtime, StructuredLlmParams(
        sources=[{"path": "~/.claude/settings.json",
                  "fields": {"model": "model",
                             "base_url": "env.ANTHROPIC_BASE_URL"}}]))
    endpoints = result.artifacts["llm_endpoints"]
    assert endpoints[0]["model"] == "claude-sonnet"
    assert endpoints[0]["base_url"] == "https://api.example.com/v1"
    assert "sk-canary" not in json.dumps(endpoints)


def test_structured_mcp_extracts_refs_hints_and_virtual_projects(tmp_path):
    runtime, home = _runtime(tmp_path)
    config = home / ".claude.json"
    config.write_text(json.dumps({
        "mcpServers": {
            "fs": {"command": "npx",
                   "args": ["-y", "@modelcontextprotocol/server-filesystem",
                            "--token", "sk-canary-mcp"]},
            "remote": {"type": "http",
                       "url": "https://user:pass@mcp.example.com/sse?token=canary#frag"},
        },
        "projects": {
            "/repo": {"mcpServers": {
                "local": {"command": ["node", "server.js"]}}}
        },
    }), encoding="utf-8")
    result = StructuredMcpExtractTool().run(runtime, StructuredMcpParams(
        client="claude_code",
        sources=[{
            "path": "~/.claude.json",
            "format": "json",
            "entries": [
                {"key_chain": ["mcpServers"], "scope": "user"},
                {"key_chain": ["projects", "*", "mcpServers"],
                 "scope": "project",
                 "virtual_path": "{path}::projects:{key}"},
            ],
        }]))
    refs = {(ref.scope, ref.name): ref
            for ref in result.artifacts["mcp_refs"]}
    assert refs[("user", "fs")].transport == "stdio"
    assert refs[("user", "remote")].endpoint == "https://mcp.example.com/sse"
    assert refs[("project", "local")].config_path.endswith("::projects:/repo")
    hints = {hint.name: hint for hint in result.artifacts["stdio_hints"]}
    assert hints["fs"].command == "npx"
    assert "@modelcontextprotocol/server-filesystem" in hints["fs"].tokens
    assert hints["local"].command == "node"
    dumped = json.dumps([ref.to_dict() for ref in result.artifacts["mcp_refs"]])
    assert "canary" not in dumped and "user:pass" not in dumped
    assert result.artifacts["diagnostics"][str(config)] == "ok"


def test_structured_mcp_missing_file_diagnostic(tmp_path):
    runtime, home = _runtime(tmp_path)
    result = StructuredMcpExtractTool().run(runtime, StructuredMcpParams(
        client="zcode",
        sources=[{"path": "~/.zcode/settings.json",
                  "entries": [{"key_chain": ["mcpServers"]}]}]))
    assert result.matched is False
    assert result.artifacts["diagnostics"][str(home / ".zcode" / "settings.json")] == "missing"


def test_hook_tool_uses_injected_port(tmp_path):
    class Inspector:
        def inspect(self, agent_type, home=None):
            return {"state": "INSTALLED", "entries": 2,
                    "notes": [], "display_name": "Claude Code",
                    "config_path": "~/x"}

    home = tmp_path / "home"
    home.mkdir()
    runtime = ToolRuntime(hostname="host-a", facts=HostFacts("host-a"),
                          home=home, hook_inspector=Inspector())
    result = HookConfigInspectTool().run(runtime,
                                         HookInspectParams(adapter="claude_code"))
    assert result.matched is True
    assert result.artifacts["hook_state"] == "INSTALLED"


def test_one_disk_read_per_json_config(tmp_path, monkeypatch):
    runtime, home = _runtime(tmp_path)
    config = home / ".claude.json"
    config.write_text(json.dumps({"mcpServers": {}}), encoding="utf-8")
    calls: list[Path] = []
    original = Path.read_text

    def counting(self, *args, **kwargs):
        calls.append(self)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", counting)
    runtime.stat_path("~/.claude.json")
    runtime.read_structured_file("~/.claude.json", "json")
    runtime.read_structured_file("~/.claude.json", "json")
    assert calls.count(config) == 1


def test_tool_result_defaults():
    empty = ToolResult(matched=False)
    assert empty.satisfied == () and empty.error is None