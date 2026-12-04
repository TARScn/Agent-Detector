"""OpenCode v2 thin-plugin adapter and generated-plugin installer."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_detector.contracts.enums import (Decision, HookEvent, HookState,
                                            RiskLevel)
from agent_detector.contracts.models import PolicyVerdict
from agent_detector.domains.interception.hooks.installer import (inspect,
                                                                 install,
                                                                 uninstall)
from agent_detector.domains.interception.hooks.registry import get_adapter

FIXTURES = (Path(__file__).resolve().parents[1] / "fixtures" / "hooks"
            / "opencode")


def _fixture(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _verdict(decision: Decision) -> PolicyVerdict:
    return PolicyVerdict(decision=decision, risk=RiskLevel.HIGH,
                         reason="命中测试策略", matched_rules=("r1",),
                         policy_id="r1")


def test_pre_shell_payload_maps_to_a_tool_call():
    call = get_adapter("opencode").parse(_fixture("pre_tool_use.json"))
    assert call is not None
    assert call.event_type is HookEvent.PRE_TOOL_USE
    assert call.tool_name == "shell"
    assert call.command == "ls -la"
    assert call.session_id == "ses_fixture"


def test_post_payload_maps_status_to_execution_status():
    adapter = get_adapter("opencode")
    ok = adapter.parse(_fixture("post_tool_use.json"))
    assert ok is not None and ok.event_type is HookEvent.POST_TOOL_USE
    assert "error" not in ok.tool_input
    failed = adapter.parse(_fixture("post_tool_use_error.json"))
    assert failed is not None
    assert failed.tool_input["error"]


def test_responses_are_silent_for_allow_and_post():
    adapter = get_adapter("opencode")
    allow = adapter.response(_verdict(Decision.ALLOW))
    assert allow["decision"] == "allow" and not allow["should_block"]
    post = adapter.parse(_fixture("post_tool_use.json"))
    assert adapter.response(_verdict(Decision.DENY), post)["decision"] == "allow"
    deny = adapter.response(_verdict(Decision.DENY))
    assert deny["decision"] == "deny" and deny["should_block"]
    ask = adapter.response(_verdict(Decision.ASK))
    assert ask["decision"] == "deny" and ask["should_block"]
    assert ask["reason"].startswith("需要人工确认")


def test_failure_response_respects_fail_closed():
    adapter = get_adapter("opencode")
    assert adapter.failure_response("down", fail_closed=True)["should_block"]
    assert not adapter.failure_response("down", fail_closed=False)["should_block"]


def test_generated_plugin_has_no_runtime_placeholders_or_token():
    text = get_adapter("opencode").render_plugin(
        runtime_file="/tmp/hook-runtime.json", fail_closed=True)
    assert "agent-detector-managed:v1" in text
    assert "const RUNTIME_FILE = \"/tmp/hook-runtime.json\";" in text
    assert "const FAIL_CLOSED = true;" in text
    assert "__RUNTIME_FILE__" not in text and "__FAIL_CLOSED__" not in text
    assert "hook_bridge" not in text
    assert "X-Agent-Detector-Token" in text
    assert "AbortSignal.timeout" in text


def test_plugin_install_inspects_and_uninstalls(home):
    config = home / ".config" / "opencode" / "opencode.jsonc"
    config.parent.mkdir(parents=True)
    config.write_text('{"model":"fixture"}\n', encoding="utf-8")

    result = install("opencode", home=home, apply=True)
    path = home / ".config" / "opencode" / "plugins" / "agent-detector.js"
    text = path.read_text(encoding="utf-8")
    assert result["written"] is True
    assert "agent-detector-managed:v1" in text
    assert "ctx.tool.hook(\"execute.before\"" in text
    assert "ctx.tool.hook(\"execute.after\"" in text
    assert config.read_text(encoding="utf-8") == '{"model":"fixture"}\n'

    state = inspect(get_adapter("opencode"), home)
    assert state.state is HookState.INSTALLED
    assert state.entries == 1
    assert state.config_digest

    removed = uninstall("opencode", home=home, apply=True)
    assert removed["removed"] == 1
    assert not path.exists()
    assert config.exists()


def test_plugin_install_refuses_a_foreign_same_named_file(home):
    path = home / ".config" / "opencode" / "plugins" / "agent-detector.js"
    path.parent.mkdir(parents=True)
    path.write_text("console.log('user plugin');\n", encoding="utf-8")
    with pytest.raises(ValueError, match="不是本工具写入"):
        install("opencode", home=home, apply=True)
    assert "user plugin" in path.read_text(encoding="utf-8")