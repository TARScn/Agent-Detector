"""Runtime descriptor/token bootstrap and hook doctor tests."""
from __future__ import annotations

import io
import json
import os
import stat
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from agent_detector.application.workflows.hook_doctor import run_doctor
from agent_detector.domains.interception.hooks.installer import (HOOK_RUNTIME_PATH,
                                                                 install, plan)
from agent_detector.infra import config
from hook_bridge import entry
from hook_bridge import runtime as hook_runtime


def _stdin(monkeypatch, payload) -> None:
    monkeypatch.setattr(entry.sys, "stdin", io.StringIO(json.dumps(payload)))


def _private(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    if os.name != "nt":
        os.chmod(path, 0o600)
    return path


def test_runtime_state_normalizes_wildcard_and_writes_private_files(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "HOOK_TOKEN_PATH", tmp_path / "state" / "hook.token")
    monkeypatch.setattr(config, "HOOK_RUNTIME_PATH", tmp_path / "state" / "hook-runtime.json")
    monkeypatch.delenv("AGENT_DETECTOR_HOOK_TOKEN", raising=False)

    runtime = config.ensure_runtime_state(host="0.0.0.0", port=8790)
    assert runtime["url"] == "http://127.0.0.1:8790/internal/v1/hooks/decide"
    assert runtime["token_file"] == str(config.HOOK_TOKEN_PATH.resolve())
    stored = json.loads(config.HOOK_RUNTIME_PATH.read_text(encoding="utf-8"))
    assert stored["url"] == runtime["url"]
    if os.name != "nt":
        assert stat.S_IMODE(config.HOOK_TOKEN_PATH.stat().st_mode) == 0o600
        assert stat.S_IMODE(config.HOOK_RUNTIME_PATH.stat().st_mode) == 0o600


def test_env_token_is_persisted_and_loader_accepts_it(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "HOOK_TOKEN_PATH", tmp_path / "hook.token")
    monkeypatch.setattr(config, "HOOK_RUNTIME_PATH", tmp_path / "hook-runtime.json")
    monkeypatch.setenv("AGENT_DETECTOR_HOOK_TOKEN", "env-token")
    config.ensure_runtime_state(host="127.0.0.1", port=8787)
    assert config.HOOK_TOKEN_PATH.read_text(encoding="utf-8") == "env-token"
    loaded = hook_runtime.load_runtime(config.HOOK_RUNTIME_PATH)
    assert loaded.url.endswith("/internal/v1/hooks/decide")
    assert loaded.token_file == str(config.HOOK_TOKEN_PATH.resolve())


def test_runtime_loader_rejects_non_loopback_url(tmp_path):
    token = _private(tmp_path / "hook.token", "tok")
    runtime = _private(tmp_path / "hook-runtime.json", json.dumps(
        {"url": "http://example.com/internal/v1/hooks/decide",
         "token_file": str(token)}))
    with pytest.raises(hook_runtime.RuntimeFileError):
        hook_runtime.load_runtime(runtime)


def test_bridge_uses_runtime_url_and_token(tmp_path, monkeypatch, capsys):
    token = _private(tmp_path / "hook.token", "runtime-token")
    runtime = _private(tmp_path / "hook-runtime.json", json.dumps(
        {"url": "http://127.0.0.1:8790/internal/v1/hooks/decide",
         "token_file": str(token)}))
    monkeypatch.delenv("AGENT_DETECTOR_HOOK_TOKEN", raising=False)
    monkeypatch.delenv("AGENT_DETECTOR_HOOK_URL", raising=False)
    _stdin(monkeypatch, {"hook_event_name": "PreToolUse", "tool_name": "Bash"})
    calls = {}

    def fake_post(url, *, payload, agent_type, token, timeout, parent_pid):
        calls.update(url=url, token=token, timeout=timeout)
        return {"response": {"hookSpecificOutput": {"permissionDecision": "allow"}}}

    monkeypatch.setattr(entry, "post_decision", fake_post)
    assert entry.main(["--agent", "claude_code",
                       "--runtime-file", str(runtime)]) == 0
    assert calls["url"] == "http://127.0.0.1:8790/internal/v1/hooks/decide"
    assert calls["token"] == "runtime-token"


def test_bridge_rejects_non_loopback_explicit_url(monkeypatch, capsys):
    monkeypatch.setenv("AGENT_DETECTOR_HOOK_TOKEN", "tok")
    _stdin(monkeypatch, {"hook_event_name": "PreToolUse"})
    assert entry.main(["--agent", "claude_code",
                       "--url", "http://example.com/decide"]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "回环" in output["hookSpecificOutput"]["permissionDecisionReason"]


def test_dash_s_entry_bootstraps_import_path():
    completed = subprocess.run(
        [sys.executable, "-S", str(Path(entry.__file__)), "--help"],
        capture_output=True, text=True, timeout=30)
    assert completed.returncode == 0
    assert "hook_bridge" in completed.stdout


class _DecisionHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        self.server.seen_token = self.headers.get("X-Agent-Detector-Token")
        body = json.dumps({"response": {"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "allow",
            "permissionDecisionReason": "doctor"}}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def test_hook_doctor_runs_the_installed_command(tmp_path, home, monkeypatch):
    monkeypatch.setattr(config, "HOOK_TOKEN_PATH", tmp_path / "hook.token")
    monkeypatch.setattr(config, "HOOK_RUNTIME_PATH", tmp_path / "hook-runtime.json")
    monkeypatch.setattr("agent_detector.domains.interception.hooks.installer.HOOK_RUNTIME_PATH",
                        tmp_path / "hook-runtime.json")
    monkeypatch.delenv("AGENT_DETECTOR_HOOK_TOKEN", raising=False)
    server = ThreadingHTTPServer(("127.0.0.1", 0), _DecisionHandler)
    server.seen_token = None
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        token = _private(tmp_path / "hook.token", "doctor-token")
        _private(tmp_path / "hook-runtime.json", json.dumps({
            "url": f"http://127.0.0.1:{server.server_address[1]}/internal/v1/hooks/decide",
            "token_file": str(token)}))
        install("claude_code", home=home, apply=True)
        result = run_doctor("claude_code", home=home, timeout=15)
        assert result["ok"] is True, result
        assert result["decision"] == "allow"
        assert server.seen_token == "doctor-token"
    finally:
        server.shutdown()
        server.server_close()