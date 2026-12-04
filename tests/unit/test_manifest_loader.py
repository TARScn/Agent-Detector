"""Manifest loader: schema strictness, load-time params validation, overrides."""
from __future__ import annotations

import yaml

from agent_detector.domains.discovery.manifest.loader import load_manifests
from agent_detector.domains.discovery.tools.registry import default_registry


def _write(directory, name, payload):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_text(yaml.safe_dump(payload), encoding="utf-8")


def _translated():
    """A known-good payload based on the packaged Codex manifest, re-keyed so
    it does not collide with the packaged detection key."""
    payload = load_manifests().by_id()["codex_cli"].model_dump(mode="json")
    payload["id"] = "codex_cli_site"
    payload["asset_key"] = "codex-cli-site"
    payload["name"] = "Codex CLI (site)"
    return payload


def test_translated_manifest_loads(tmp_path):
    _write(tmp_path, "codex_cli.yaml", _translated())
    loaded = load_manifests(extra_dir=tmp_path)
    assert loaded.errors == []
    codex = [manifest for manifest in loaded.manifests
             if manifest.id == "codex_cli_site"]
    assert len(codex) == 1
    assert codex[0].asset_key == "codex-cli-site"


def test_unknown_tool_fails_at_load_time(tmp_path):
    payload = _translated()
    payload["identity_steps"][0]["tool"] = "does_not_exist"
    _write(tmp_path, "broken.yaml", payload)
    loaded = load_manifests(extra_dir=tmp_path)
    assert not any(manifest.id == "codex_cli_site"
                   for manifest in loaded.manifests)
    assert "unknown tool" in loaded.errors[0]["error"]


def test_bad_params_fail_at_load_time(tmp_path):
    payload = _translated()
    payload["identity_steps"][0]["params"] = {"package": 123}
    _write(tmp_path, "broken.yaml", payload)
    loaded = load_manifests(extra_dir=tmp_path)
    assert not any(manifest.id == "codex_cli_site"
                   for manifest in loaded.manifests)
    assert "package" in loaded.errors[0]["error"]


def test_cli_probe_requires_installed_gate(tmp_path):
    payload = _translated()
    for step in payload["version_steps"]:
        if step["tool"] == "cli_version_probe":
            step["when"] = "always"
            break
    _write(tmp_path, "broken.yaml", payload)
    loaded = load_manifests(extra_dir=tmp_path)
    assert not any(manifest.id == "codex_cli_site"
                   for manifest in loaded.manifests)
    assert "when: installed" in loaded.errors[0]["error"]


def test_duplicate_detection_key_is_skipped(tmp_path):
    payload = _translated()
    other = dict(payload)
    other["id"] = "codex_cli_site_copy"
    _write(tmp_path, "a.yaml", payload)
    _write(tmp_path, "b.yaml", other)
    loaded = load_manifests(extra_dir=tmp_path)
    assert sum(1 for manifest in loaded.manifests
               if manifest.id in ("codex_cli_site",
                                  "codex_cli_site_copy")) == 1
    assert any("duplicate detection key" in error["error"]
               for error in loaded.errors)


def test_registry_covers_documented_tools():
    assert set(default_registry().names()) == {
        "fs_stat", "json_keys_probe", "npm_package", "semver_dir_version",
        "cli_version_probe", "process_match", "docker_layout",
        "structured_llm_extract", "structured_mcp_extract",
        "hook_config_inspect",
    }


def test_all_packaged_manifests_validate():
    """Architecture gate: every shipped product manifest loads and every step
    resolves against the tool registry (no silent typo/fallback)."""
    loaded = load_manifests()
    assert loaded.errors == []
    assert {manifest.id for manifest in loaded.manifests} == {
        "antigravity", "claude_code", "claude_desktop", "cline", "codex_cli",
        "copilot_cli", "cursor", "dify", "hermes", "kiro_cli", "n8n",
        "openclaw", "opencode", "vscode", "windsurf", "zcode"}
    for manifest in loaded.manifests:
        assert manifest.identity_steps or manifest.enrichers, manifest.id


def test_no_legacy_client_rule_files_remain():
    """Architecture gate: the legacy engine's rule files must not return."""
    from agent_detector.domains.discovery.fingerprints.loader import (
        packaged_rules_dir)

    files = sorted(packaged_rules_dir().iterdir())
    assert files  # framework rules stay packaged
    for file in files:
        if not str(file).lower().endswith((".yaml", ".yml")):
            continue
        data = yaml.safe_load(file.read_text(encoding="utf-8"))
        assert data.get("kind") == "framework_rule", str(file)