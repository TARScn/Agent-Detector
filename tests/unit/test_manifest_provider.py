"""ManifestProvider wiring: assets, enrichments, MCP refs, per-rule status."""
from __future__ import annotations

import json
from types import SimpleNamespace

from agent_detector.application.workflows.scan_workflow import ScanWorkflow
from agent_detector.contracts.models import HostFacts
from agent_detector.domains.discovery.manifest.loader import load_manifests
from agent_detector.domains.discovery.providers.manifest import ManifestProvider
from agent_detector.domains.discovery.tools.runtime import ToolRuntime
from agent_detector.infra.db.engine import make_engine


class _Inspector:
    def inspect(self, agent_type, home=None):
        return {"state": "INSTALLED", "entries": 2, "notes": [],
                "display_name": "Claude Code", "config_path": "~/x"}


def _home_with_claude(tmp_path):
    home = tmp_path / "home"
    package = home / "npm-root" / "node_modules" / "@anthropic-ai" / "claude-code"
    package.mkdir(parents=True)
    (package / "package.json").write_text(
        json.dumps({"name": "@anthropic-ai/claude-code", "version": "2.1.0"}),
        encoding="utf-8")
    (home / ".claude").mkdir()
    (home / ".claude" / "settings.json").write_text(json.dumps({
        "model": "claude-sonnet",
        "env": {"ANTHROPIC_BASE_URL": "https://api.anthropic.com"},
        "mcpServers": {"filesystem": {"command": "npx"}},
    }), encoding="utf-8")
    (home / ".claude.json").write_text(json.dumps({
        "mcpServers": {"remote": {"type": "http",
                                  "url": "https://mcp.example.com/sse?token=x"}},
        "projects": {"/repo": {"mcpServers": {"local": {"command": "node"}}}},
    }), encoding="utf-8")
    return home


def test_manifest_provider_collects_asset_enrichment_and_refs(tmp_path):
    home = _home_with_claude(tmp_path)
    manifests = [manifest for manifest in load_manifests().manifests
                 if manifest.id == "claude_code"]
    facts = HostFacts("host-a", (), ())
    runtime = ToolRuntime(hostname="host-a", facts=facts, home=home,
                          hook_inspector=_Inspector(),
                          npm_global_root=home / "npm-root" / "node_modules",
                          run_npm_lookup=False)
    ctx = SimpleNamespace(manifests=tuple(manifests), tool_runtime=runtime)

    contribution = ManifestProvider(manifests).collect(ctx)

    assert contribution.failed is False
    assert contribution.detector_statuses == {"claude-code": "COMPLETE"}
    (asset,) = contribution.assets
    assert asset.asset_id.startswith("claude-code--")
    assert asset.detector == "claude-code"
    assert asset.version.value == "2.1.0"
    (enrichment,) = contribution.enrichments
    assert enrichment.asset_id == asset.asset_id
    assert enrichment.hook_state == "INSTALLED"
    assert enrichment.llm_endpoints[0]["base_url"] == "https://api.anthropic.com"
    refs = {(ref.scope, ref.name): ref for ref in contribution.mcp_refs}
    assert refs[("user", "remote")].endpoint == "https://mcp.example.com/sse"
    assert refs[("project", "local")].config_path.endswith("::projects:/repo")
    hints = {hint.name for hint in contribution.stdio_hints}
    assert hints == {"filesystem", "local"}


def test_scan_workflow_runs_manifests_without_legacy_detector(tmp_path):
    home = _home_with_claude(tmp_path)
    manifests = [manifest for manifest in load_manifests().manifests
                 if manifest.id == "claude_code"]
    facts = HostFacts("host-a", (), ())
    runtime = ToolRuntime(hostname="host-a", facts=facts, home=home,
                          hook_inspector=_Inspector(),
                          npm_global_root=home / "npm-root" / "node_modules",
                          run_npm_lookup=False)
    engine = make_engine(tmp_path / "db.sqlite3")
    workflow = ScanWorkflow(
        engine, detectors=[], home=home, framework_rules=[],
        manifests=manifests, docker_enabled=False,
        facts_provider=lambda: facts, tool_runtime=runtime)

    result = workflow.run(active=False)

    assert result["detections"] == 1
    assert result["entity_inventory"][0]["agent_type"] == "claude_code"
    assert result["entity_inventory"][0]["hook_state"] == "INSTALLED"


def test_manifest_failure_is_isolated_per_rule(tmp_path):
    class Broken:
        name = "npm_package"
        mode = "passive"
        from agent_detector.domains.discovery.tools.fs_tools import (
            NpmPackageParams as params_schema)

        def run(self, runtime, params):
            raise RuntimeError("boom")

    from agent_detector.domains.discovery.manifest.runner import ManifestRunner
    from agent_detector.domains.discovery.tools.registry import (ToolRegistry,
                                                                 default_registry)

    manifest = load_manifests().by_id()["claude_code"]
    runtime = ToolRuntime(hostname="host-a", facts=HostFacts("host-a"),
                          home=tmp_path / "home")
    tools = [Broken()] + [tool for tool in default_registry().tools()
                          if tool.name != "npm_package"]
    registry = ToolRegistry(tools)
    result = ManifestRunner(registry).run(manifest, runtime)
    assert result.status == "PARTIAL"
    assert any("boom" in error for error in result.errors)