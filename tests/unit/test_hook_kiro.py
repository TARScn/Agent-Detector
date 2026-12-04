"""Kiro CLI v1 adapter: documented contract, not yet real-machine verified."""
from __future__ import annotations

import json

import pytest

from agent_detector.contracts.enums import (Decision, HookEvent, HookState,
                                            RiskLevel)
from agent_detector.contracts.models import PolicyVerdict
from agent_detector.domains.interception.hooks.installer import (inspect,
                                                                 install,
                                                                 plan,
                                                                 uninstall)
from agent_detector.domains.interception.hooks.registry import get_adapter

PRE = {
    "hook_event_name": "PreToolUse",
    "session_id": "kiro-session-1",
    "cwd": "/work/project",
    "tool_name": "shell",
    "tool_input": {"command": "git status"},
}


def _verdict(decision: Decision) -> PolicyVerdict:
    return PolicyVerdict(decision=decision, risk=RiskLevel.HIGH,
                         reason="命中测试策略", matched_rules=("r1",),
                         policy_id="r1")


def test_pre_payload_normalizes():
    call = get_adapter("kiro_cli").parse(PRE)
    assert call is not None
    assert call.event_type is HookEvent.PRE_TOOL_USE
    assert call.tool_name == "shell"
    assert call.command == "git status"
    assert call.session_id == "kiro-session-1"
    assert call.cwd == "/work/project"


def test_post_payload_marks_failed_execution():
    payload = {"hook_event_name": "PostToolUse", "tool_name": "shell",
               "tool_input": {"command": "false"},
               "tool_response": {"is_error": True}}
    call = get_adapter("kiro_cli").parse(payload)
    assert call is not None and call.event_type is HookEvent.POST_TOOL_USE
    assert call.tool_input["tool_response"]["is_error"] is True


def test_exit_code_contract():
    adapter = get_adapter("kiro_cli")
    assert adapter.response(_verdict(Decision.DENY)) == {}
    assert adapter.process_result(_verdict(Decision.ALLOW)) == (0, "")
    code, stderr = adapter.process_result(_verdict(Decision.DENY))
    assert code == 2 and stderr.startswith("[Agent Detector]")
    ask_code, ask_stderr = adapter.process_result(_verdict(Decision.ASK))
    assert ask_code == 2 and "需要人工确认" in ask_stderr
    post = adapter.parse({"hook_event_name": "PostToolUse",
                          "tool_name": "shell", "tool_input": {}})
    assert adapter.process_result(_verdict(Decision.DENY), post) == (0, "")


def test_failure_response_is_empty_because_the_bridge_controls_the_exit():
    adapter = get_adapter("kiro_cli")
    assert adapter.failure_response("down", fail_closed=True) == {}
    assert adapter.failure_response("down", fail_closed=False) == {}


def test_plan_writes_a_v1_trigger_list(home):
    result = plan("kiro_cli", home=home)
    document = result["merged"]
    assert document["version"] == "v1"
    assert [entry["trigger"] for entry in document["hooks"]] == [
        "PreToolUse", "PostToolUse"]
    for entry in document["hooks"]:
        assert entry["matcher"] == "*"
        assert entry["action"]["type"] == "command"
        assert "hook_bridge" in entry["action"]["command"].replace("\\", "/")
    assert not (home / ".kiro").exists()


def test_apply_and_inspect(home):
    install("kiro_cli", home=home, apply=True)
    path = home / ".kiro" / "hooks" / "agent-detector.json"
    assert json.loads(path.read_text(encoding="utf-8"))["version"] == "v1"
    state = inspect(get_adapter("kiro_cli"), home)
    assert state.state is HookState.INSTALLED
    assert state.entries == 2
    assert state.schema_verified is False
    assert any("待验证" in note for note in state.notes)


def test_foreign_file_is_not_overwritten(home):
    path = home / ".kiro" / "hooks" / "agent-detector.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"version": "v1", "hooks": [
        {"trigger": "PreToolUse", "matcher": "*",
         "action": {"type": "command", "command": "echo user"}}]}),
        encoding="utf-8")
    with pytest.raises(ValueError, match="非本工具写入"):
        install("kiro_cli", home=home, apply=True)
    assert "echo user" in path.read_text(encoding="utf-8")
    assert inspect(get_adapter("kiro_cli"), home).state is HookState.CONFLICT


def test_uninstall_removes_only_owned_entries(home):
    install("kiro_cli", home=home, apply=True)
    result = uninstall("kiro_cli", home=home, apply=True)
    assert result["removed"] == 2 and result["written"] is True
    assert not (home / ".kiro" / "hooks" / "agent-detector.json").exists()
    assert inspect(get_adapter("kiro_cli"), home).state is HookState.NOT_INSTALLED


def test_manifest_declares_kiro_hook_support():
    from manifest_support import manifest_for

    manifest = manifest_for("kiro_cli")
    assert manifest.capabilities["protect"] == "P0"
    assert manifest.hook_adapter == "kiro_cli"
    adapter = get_adapter(manifest.detection_key)
    assert adapter is not None
    assert adapter.spec.config_mode == "dropin_list"
    assert adapter.spec.schema_verified is False
