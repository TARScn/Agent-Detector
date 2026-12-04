"""LLM base-model probe tests: the manifest's structured_llm_extract step drives
extraction against fabricated config files, and secret values are never kept."""
import json

import pytest

from agent_detector.contracts.models import HostFacts
from agent_detector.domains.discovery.manifest.loader import load_manifests
from agent_detector.domains.discovery.tools.runtime import ToolRuntime
from agent_detector.domains.discovery.tools.structured_llm import (
    LlmEndpoint, StructuredLlmExtractTool, StructuredLlmParams,
    load_provider_map, resolve_provider)

MANIFESTS = {manifest.id: manifest for manifest in load_manifests().manifests}


def llm_params(manifest_id):
    manifest = MANIFESTS[manifest_id]
    step = next(step for step in manifest.enrichers
                if step.tool == "structured_llm_extract")
    return StructuredLlmParams.model_validate(step.params)


def endpoints_for(manifest_id, home):
    runtime = ToolRuntime(hostname="host-a", facts=HostFacts("host-a"),
                          home=home)
    result = StructuredLlmExtractTool().run(runtime, llm_params(manifest_id))
    return [LlmEndpoint(**endpoint)
            for endpoint in result.artifacts["llm_endpoints"]]


def test_codex_toml_provider_ref_resolution(tmp_path):
    """{provider_id} 引用：按 model_provider 的值查 provider 表拿 base_url。"""
    home = tmp_path / "home"
    state = home / ".codex"
    state.mkdir(parents=True)
    (state / "config.toml").write_text(
        'model = "glm-5.3-flash"\nmodel_provider = "custom"\n'
        '\n[model_providers.custom]\nname = "zhipu"\n'
        'base_url = "https://open.bigmodel.cn/api/v1"\n', encoding="utf-8")
    endpoints = endpoints_for("codex_cli", home)
    assert len(endpoints) == 1
    endpoint = endpoints[0]
    assert endpoint.model == "glm-5.3-flash"
    assert endpoint.base_url == "https://open.bigmodel.cn/api/v1"
    assert endpoint.provider == "智谱 Z.ai"
    assert endpoint.provider_id == "custom"
    assert endpoint.source.endswith("config.toml")


def test_opencode_jsonc_star_expansion(tmp_path):
    """provider 字典 + * 展开：每个 provider 一条端点，模型挂到每条上。"""
    home = tmp_path / "home"
    config_dir = home / ".config" / "opencode"
    config_dir.mkdir(parents=True)
    (config_dir / "opencode.jsonc").write_text(
        '// 用户配置\n{"model": "glm-5.3-flash",\n'
        ' "provider": {\n'
        '   "zai": {"options": {"baseURL": "https://open.bigmodel.cn/api/paas/v4"}},\n'
        '   "relay": {"options": {"baseURL": "http://127.0.0.1:9/v1"}}}}',
        encoding="utf-8")
    endpoints = endpoints_for("opencode", home)
    assert len(endpoints) == 2
    by_url = {e.base_url: e for e in endpoints}
    assert by_url["https://open.bigmodel.cn/api/paas/v4"].provider == "智谱 Z.ai"
    assert by_url["https://open.bigmodel.cn/api/paas/v4"].model == "glm-5.3-flash"
    assert by_url["http://127.0.0.1:9/v1"].provider == "本地中转（上游未知）"


def test_opencode_v2_providers_settings(tmp_path):
    """v2 把 provider 改成 providers，端点放在 settings.baseURL。"""
    home = tmp_path / "home"
    config_dir = home / ".config" / "opencode"
    config_dir.mkdir(parents=True)
    (config_dir / "opencode.jsonc").write_text(
        '{"model": "opencodego/deepseek-v4.1-flash",\n'
        ' "providers": {"opencodego": {"settings": '
        '{"baseURL": "http://127.0.0.1:8799/v1"}}}}',
        encoding="utf-8")
    endpoints = endpoints_for("opencode", home)
    # 旧字段形状只解析出顶层 model；新形状的 baseURL 必须胜出，不能留下
    # 一条没有端点的重复记录。
    assert len(endpoints) == 1
    endpoint = endpoints[0]
    assert endpoint.model == "opencodego/deepseek-v4.1-flash"
    assert endpoint.base_url == "http://127.0.0.1:8799/v1"
    assert endpoint.provider == "本地中转（上游未知）"


def test_cline_providers_json_endpoint(tmp_path):
    home = tmp_path / "home"
    settings = home / ".cline" / "data" / "settings"
    settings.mkdir(parents=True)
    (settings / "providers.json").write_text(json.dumps({
        "version": 1,
        "providers": {"openai-compatible": {"settings": {
            "provider": "openai-compatible",
            "model": "deepseek-v4.1-flash",
            "baseUrl": "http://127.0.0.1:8799/v1",
            "apiKey": "sk-local"}}}}), encoding="utf-8")
    endpoints = endpoints_for("cline", home)
    assert len(endpoints) == 1
    endpoint = endpoints[0]
    assert endpoint.model == "deepseek-v4.1-flash"
    assert endpoint.base_url == "http://127.0.0.1:8799/v1"
    assert endpoint.provider == "本地中转（上游未知）"
    serialized = json.dumps([e.to_dict() for e in endpoints])
    assert "sk-local" not in serialized


def test_claude_settings_env_endpoint(tmp_path):
    home = tmp_path / "home"
    claude_dir = home / ".claude"
    claude_dir.mkdir(parents=True)
    (claude_dir / "settings.json").write_text(json.dumps({
        "env": {"ANTHROPIC_BASE_URL": "https://api.anthropic.com",
                "ANTHROPIC_AUTH_TOKEN": "sk-ant-secret-value-12345678"}}),
        encoding="utf-8")
    endpoints = endpoints_for("claude_code", home)
    assert len(endpoints) == 1
    endpoint = endpoints[0]
    assert endpoint.base_url == "https://api.anthropic.com"
    assert endpoint.provider == "Anthropic"
    serialized = json.dumps([e.to_dict() for e in endpoints])
    assert "sk-ant-secret-value" not in serialized


def test_cursor_default_provider_without_base_url(tmp_path):
    home = tmp_path / "home"
    cursor_dir = home / ".cursor"
    cursor_dir.mkdir(parents=True)
    (cursor_dir / "cli-config.json").write_text(
        json.dumps({"model": {"modelId": "default", "displayModelId": "auto"}}),
        encoding="utf-8")
    endpoints = endpoints_for("cursor", home)
    assert len(endpoints) == 1
    endpoint = endpoints[0]
    assert endpoint.model == "auto"
    assert endpoint.base_url == ""
    assert endpoint.provider == "Cursor 自营（账号托管）"


def test_manifest_without_llm_section_yields_nothing(tmp_path):
    assert "structured_llm_extract" not in {
        step.tool for step in MANIFESTS["hermes"].enrichers}
    runtime = ToolRuntime(hostname="host-a", facts=HostFacts("host-a"),
                          home=tmp_path)
    result = StructuredLlmExtractTool().run(
        runtime, StructuredLlmParams(sources=[]))
    assert result.artifacts["llm_endpoints"] == []


def test_missing_config_files_yield_nothing(tmp_path):
    assert endpoints_for("codex_cli", tmp_path / "home") == []


def test_secret_shaped_values_are_never_captured(tmp_path):
    """路径直接指向密钥形值时，提取结果必须为空而不是把密钥带出来。"""
    home = tmp_path / "home"
    state = home / ".codex"
    state.mkdir(parents=True)
    (state / "config.toml").write_text(
        'model = "c5cd6301581143b387533b5bb58bf37f.PK02pDgqpOSKxvXx"\n',
        encoding="utf-8")
    assert endpoints_for("codex_cli", home) == []


def test_provider_map_and_resolution():
    providers = load_provider_map()
    assert ("bigmodel.cn", "智谱 Z.ai") in providers
    assert resolve_provider("https://open.bigmodel.cn/api/v1", providers) == "智谱 Z.ai"
    assert resolve_provider("http://127.0.0.1:15721/v1", providers) == "本地中转（上游未知）"
    assert resolve_provider("https://example.internal/v1", providers) == ""
    assert resolve_provider("not a url", providers) == ""


def test_packaged_manifests_declare_llm_sources():
    for manifest_id in ("claude_code", "codex_cli", "cursor", "opencode"):
        assert any(step.tool == "structured_llm_extract"
                   for step in MANIFESTS[manifest_id].enrichers), manifest_id


def test_real_machine_inventory_includes_endpoints():
    """实机冒烟：本机 Codex/OpenCode 应能读出智谱端点（无网络请求）。"""
    from agent_detector.domains.discovery.providers.manifest import (
        ManifestProvider)
    from agent_detector.infra.process.inspector import collect_host_facts

    facts = collect_host_facts()
    runtime = ToolRuntime(hostname=facts.hostname, facts=facts,
                          home=None, run_npm_lookup=False)
    manifests = [MANIFESTS["codex_cli"], MANIFESTS["opencode"]]
    contribution = ManifestProvider(manifests).collect(
        type("Ctx", (), {"manifests": manifests, "tool_runtime": runtime})())
    by_asset = {enrichment.asset_id: enrichment.llm_endpoints
                for enrichment in contribution.enrichments}
    endpoints = [endpoint for values in by_asset.values() for endpoint in values]
    if not endpoints:
        pytest.skip("Codex/OpenCode exposes no LLM endpoint on this machine")
    assert any(e.get("base_url") or e.get("provider") for e in endpoints)