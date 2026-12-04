"""Cline CLI 3.0.76 script-hook adapter and installer.

The payloads under ``tests/fixtures/hooks/cline`` were captured from a real
``cline`` run against the lab project; the tool names and the stringified
``parameters`` copy are Cline's, not ours.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from agent_detector.contracts.enums import (Decision, HookEvent, HookState,
                                            RiskLevel)
from agent_detector.contracts.models import PolicyVerdict
from agent_detector.domains.interception.hooks.installer import (inspect,
                                                                 install,
                                                                 plan,
                                                                 uninstall)
from agent_detector.domains.interception.hooks.normalizer import detect_agent_type
from agent_detector.domains.interception.hooks.registry import get_adapter

FIXTURES = (Path(__file__).resolve().parents[1] / "fixtures" / "hooks" / "cline")


def _fixture(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _verdict(decision: Decision) -> PolicyVerdict:
    return PolicyVerdict(decision=decision, risk=RiskLevel.HIGH,
                         reason="命中测试策略", matched_rules=("r1",),
                         policy_id="r1")


def test_pre_tool_call_maps_commands_to_a_shell_command():
    call = get_adapter("cline").parse(_fixture("pre_run_commands.json"))
    assert call is not None
    assert call.event_type is HookEvent.PRE_TOOL_USE
    assert call.tool_name == "run_commands"
    assert call.command == "ls -la /tmp/cline-hook-lab"
    assert call.session_id == "session_fixture"
    assert call.cwd == "/tmp/cline-hook-lab"


def test_post_tool_call_maps_to_the_post_event():
    call = get_adapter("cline").parse(_fixture("post_run_commands.json"))
    assert call is not None
    assert call.event_type is HookEvent.POST_TOOL_USE
    assert call.tool_name == "run_commands"
    assert "tool_response" not in call.tool_input


def test_failed_post_marks_the_execution_as_failed():
    payload = _fixture("post_run_commands.json")
    payload["postToolUse"]["success"] = False
    call = get_adapter("cline").parse(payload)
    assert call is not None
    assert call.tool_input["tool_response"]["is_error"] is True


def test_read_files_exposes_paths_for_policy_matching():
    call = get_adapter("cline").parse(_fixture("pre_read_files.json"))
    assert call is not None
    assert call.tool_name == "read_files"
    assert call.tool_input["file_path"] == "/tmp/cline-hook-lab/protected/keep.txt"
    assert call.tool_input["paths"] == ["/tmp/cline-hook-lab/protected/keep.txt"]


def test_responses_use_cancel_and_never_ask():
    adapter = get_adapter("cline")
    allow = adapter.response(_verdict(Decision.ALLOW))
    assert allow == {"cancel": False}
    deny = adapter.response(_verdict(Decision.DENY))
    assert deny["cancel"] is True
    assert deny["errorMessage"].startswith("[Agent Detector]")
    ask = adapter.response(_verdict(Decision.ASK))
    assert ask["cancel"] is True
    assert "需要人工确认" in ask["errorMessage"]
    post = adapter.parse(_fixture("post_run_commands.json"))
    assert adapter.response(_verdict(Decision.DENY), post) == {}


def test_failure_response_respects_fail_closed():
    adapter = get_adapter("cline")
    closed = adapter.failure_response("服务不可用", fail_closed=True)
    assert closed["cancel"] is True and "fail-closed" in closed["errorMessage"]
    opened = adapter.failure_response("服务不可用", fail_closed=False)
    assert opened == {"cancel": False}


def test_payload_shape_is_detected_as_cline():
    assert detect_agent_type(_fixture("pre_run_commands.json")) == "cline"


def test_plan_is_a_dry_run_until_apply(home):
    result = plan("cline", home=home)
    assert result["changed"] is True
    assert set(result["scripts"]) == {"PreToolUse", "PostToolUse"}
    assert not (home / ".cline" / "hooks").exists()
    script = result["scripts"]["PreToolUse"]
    assert "agent-detector-managed:v1" in script
    assert "--agent cline" in script
    assert "--event PreToolUse" in script
    assert "hook_bridge" in script.replace("\\", "/")


def test_apply_writes_two_executable_managed_scripts(home):
    result = install("cline", home=home, apply=True)
    assert result["written"] is True
    directory = home / ".cline" / "hooks"
    assert sorted(path.name for path in directory.iterdir()) == [
        "PostToolUse", "PreToolUse"]
    for name in ("PreToolUse", "PostToolUse"):
        text = (directory / name).read_text(encoding="utf-8")
        assert "agent-detector-managed:v1" in text
        if os.name != "nt":
            assert (directory / name).stat().st_mode & 0o111


def test_foreign_script_is_never_overwritten(home):
    directory = home / ".cline" / "hooks"
    directory.mkdir(parents=True)
    (directory / "PreToolUse").write_text("#!/bin/sh\necho user\n",
                                          encoding="utf-8")
    with pytest.raises(ValueError, match="不是本工具写入"):
        install("cline", home=home, apply=True)
    assert (directory / "PreToolUse").read_text(encoding="utf-8") == \
        "#!/bin/sh\necho user\n"
    state = inspect(get_adapter("cline"), home)
    assert state.state is HookState.CONFLICT


def test_partial_state_and_digest_change(home):
    install("cline", home=home, apply=True)
    first = inspect(get_adapter("cline"), home)
    assert first.state is HookState.INSTALLED
    assert first.entries == 2 and first.config_digest

    (home / ".cline" / "hooks" / "PostToolUse").unlink()
    partial = inspect(get_adapter("cline"), home)
    assert partial.state is HookState.PARTIAL

    (home / ".cline" / "hooks" / "PreToolUse").write_text(
        (home / ".cline" / "hooks" / "PreToolUse").read_text(encoding="utf-8")
        + "# touched\n", encoding="utf-8")
    assert inspect(get_adapter("cline"), home).config_digest != first.config_digest


def test_uninstall_removes_only_managed_scripts(home):
    install("cline", home=home, apply=True)
    directory = home / ".cline" / "hooks"
    (directory / "TaskStart").write_text("#!/bin/sh\necho user\n",
                                         encoding="utf-8")
    result = uninstall("cline", home=home, apply=True)
    assert result["removed"] == 2 and result["written"] is True
    assert not (directory / "PreToolUse").exists()
    assert not (directory / "PostToolUse").exists()
    assert (directory / "TaskStart").exists()
    assert inspect(get_adapter("cline"), home).state is HookState.NOT_INSTALLED


def test_manifest_declares_cline_hook_support():
    from manifest_support import manifest_for

    manifest = manifest_for("cline")
    assert manifest.capabilities["protect"] == "P0"
    assert manifest.hook_adapter == "cline"
    adapter = get_adapter(manifest.detection_key)
    assert adapter is not None
    assert adapter.spec.config_mode == "script"
