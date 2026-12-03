"""hook_bridge is stdlib-only and fails closed by default.

The v12-era skipped console test module held the only bridge tests; these
replace them without importing FastAPI or the database.
"""
from __future__ import annotations

import io
import json

import pytest

from hook_bridge import entry, transport


def _stdin(monkeypatch, payload) -> None:
    raw = payload if isinstance(payload, str) else json.dumps(payload)
    monkeypatch.setattr(entry.sys, "stdin", io.StringIO(raw))


def _token(monkeypatch) -> None:
    monkeypatch.setenv("AGENT_DETECTOR_HOOK_TOKEN", "tok")


def test_read_token_prefers_argument_then_env_then_file(tmp_path, monkeypatch):
    assert transport.read_token("  arg  ") == "arg"
    monkeypatch.setenv("AGENT_DETECTOR_HOOK_TOKEN", "env")
    assert transport.read_token() == "env"
    monkeypatch.delenv("AGENT_DETECTOR_HOOK_TOKEN")
    path = tmp_path / "hook.token"
    path.write_text("file-token\n", encoding="utf-8")
    assert transport.read_token(token_file=str(path)) == "file-token"


def test_successful_decision_is_printed_unchanged(monkeypatch, capsys):
    _token(monkeypatch)
    _stdin(monkeypatch, {"hook_event_name": "PreToolUse", "tool_name": "Bash"})
    calls = {}

    def fake_post(url, *, payload, agent_type, token, timeout, parent_pid):
        calls.update(url=url, payload=payload, agent_type=agent_type,
                     token=token, timeout=timeout, parent_pid=parent_pid)
        return {"response": {"hookSpecificOutput": {"permissionDecision": "deny"}}}

    monkeypatch.setattr(entry, "post_decision", fake_post)

    assert entry.main(["--agent", "claude_code",
                       "--url", "http://127.0.0.1:8787/decide"]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output == {"hookSpecificOutput": {"permissionDecision": "deny"}}
    assert calls["agent_type"] == "claude_code"
    assert calls["token"] == "tok"
    assert calls["timeout"] == 8.0
    assert calls["parent_pid"] > 0


def test_transport_failure_blocks_by_default(monkeypatch, capsys):
    _token(monkeypatch)
    _stdin(monkeypatch, {"hook_event_name": "PreToolUse"})
    monkeypatch.setattr(entry, "post_decision",
                        lambda *args, **kwargs: (_ for _ in ()).throw(
                            transport.TransportError("down")))

    assert entry.main(["--agent", "claude_code"]) == 0
    captured = capsys.readouterr()
    output = json.loads(captured.out)
    assert output["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "down" in captured.err


def test_transport_failure_can_be_audit_only(monkeypatch, capsys):
    _token(monkeypatch)
    _stdin(monkeypatch, {"hook_event_name": "PreToolUse"})
    monkeypatch.setattr(entry, "post_decision",
                        lambda *args, **kwargs: (_ for _ in ()).throw(
                            transport.TransportError("down")))

    assert entry.main(["--agent", "cursor", "--failure-mode", "allow"]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["permission"] == "allow"


def test_invalid_json_fails_closed(monkeypatch, capsys):
    _token(monkeypatch)
    _stdin(monkeypatch, "{not json")

    assert entry.main(["--agent", "codex_cli"]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["decision"] == "deny"
