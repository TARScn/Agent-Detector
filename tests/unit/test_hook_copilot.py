"""Copilot CLI 1.0.119 adapter and drop-in installer semantics."""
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
            / "copilot_cli")


def _fixture(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _verdict(decision: Decision) -> PolicyVerdict:
    return PolicyVerdict(decision=decision, risk=RiskLevel.HIGH,
                         reason="命中测试策略", matched_rules=("r1",),
                         policy_id="r1")


def test_pre_payload_uses_camel_case_and_structured_args():
    call = get_adapter("copilot_cli").parse(_fixture("pre_tool_use.json"))
    assert call is not None
    assert call.event_type is HookEvent.PRE_TOOL_USE
    assert call.tool_name == "bash"
    assert call.command == "touch /tmp/hook-lab/copilot-probe-ok.txt"
    assert call.session_id == "fixture-copilot-session"
    assert call.cwd == "/tmp"


def test_tool_args_can_arrive_as_a_json_string():
    payload = _fixture("pre_tool_use.json")
    payload["toolArgs"] = json.dumps({"command": "rm -rf /tmp/example"})
    call = get_adapter("copilot_cli").parse(payload)
    assert call is not None
    assert call.command == "rm -rf /tmp/example"


def test_post_payload_maps_tool_result_to_execution_status():
    adapter = get_adapter("copilot_cli")
    ok = adapter.parse(_fixture("post_tool_use.json"))
    assert ok is not None and ok.event_type is HookEvent.POST_TOOL_USE
    assert ok.tool_input["tool_response"]["is_error"] is False
    failed = adapter.parse(_fixture("post_tool_use_error.json"))
    assert failed is not None
    assert failed.tool_input["tool_response"]["is_error"] is True


def test_responses_are_silent_for_allow_and_post():
    adapter = get_adapter("copilot_cli")
    assert adapter.response(_verdict(Decision.ALLOW)) == {}
    assert adapter.response(_verdict(Decision.AUDIT)) == {}
    post = adapter.parse(_fixture("post_tool_use.json"))
    assert adapter.response(_verdict(Decision.DENY), post) == {}
    assert adapter.response(_verdict(Decision.DENY))["permissionDecision"] == "deny"
    assert adapter.response(_verdict(Decision.ASK))["permissionDecision"] == "ask"


def test_failure_response_fails_closed_only_when_configured():
    adapter = get_adapter("copilot_cli")
    closed = adapter.failure_response("决策服务不可达", fail_closed=True)
    assert closed["permissionDecision"] == "deny"
    assert adapter.failure_response("决策服务不可达", fail_closed=False) == {}


def test_dropin_install_inspects_and_uninstalls_without_touching_user_files(home):
    sibling = home / ".copilot" / "hooks" / "user.json"
    sibling.parent.mkdir(parents=True)
    sibling.write_text(json.dumps({
        "version": 1,
        "hooks": {"preToolUse": [{"type": "command", "command": "echo user"}]},
    }), encoding="utf-8")

    result = install("copilot_cli", home=home, apply=True)
    path = home / ".copilot" / "hooks" / "agent-detector.json"
    written = json.loads(path.read_text(encoding="utf-8"))
    assert result["written"] is True
    assert written["version"] == 1
    assert set(written["hooks"]) == {"preToolUse", "postToolUse"}
    pre = written["hooks"]["preToolUse"][0]
    post = written["hooks"]["postToolUse"][0]
    assert pre["type"] == "command" and post["type"] == "command"
    assert "--agent copilot_cli" in pre["command"]
    assert "--event preToolUse" in pre["command"]
    assert "--event postToolUse" in post["command"]
    assert pre["timeoutSec"] == 15
    assert "__agentDetector" not in json.dumps(written)

    state = inspect(get_adapter("copilot_cli"), home)
    assert state.state is HookState.INSTALLED
    assert state.entries == 2
    assert state.config_digest

    removed = uninstall("copilot_cli", home=home, apply=True)
    assert removed["removed"] == 2
    assert not path.exists()
    assert sibling.exists()
    assert "echo user" in sibling.read_text(encoding="utf-8")


def test_dropin_install_refuses_a_foreign_same_named_file(home):
    path = home / ".copilot" / "hooks" / "agent-detector.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({
        "version": 1,
        "hooks": {"preToolUse": [{"type": "command", "command": "echo user"}]},
    }), encoding="utf-8")
    with pytest.raises(ValueError, match="不是本工具写入"):
        install("copilot_cli", home=home, apply=True)