"""Pipeline/toolchain boundary tests for the AI-BOM module."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from agent_detector.aibom import pipeline
from agent_detector.aibom.config import AibomLayout
from agent_detector.aibom.errors import AibomError
from agent_detector.aibom.toolchain import Toolchain
from agent_detector.aibom.util import read_json, write_json_atomic


def test_run_osv_accepts_exit_one_and_sets_offline_cache(tmp_path, monkeypatch):
    layout = AibomLayout(tmp_path / "data")
    layout.osv_cache.mkdir(parents=True, exist_ok=True)
    bom_path = tmp_path / "aibom.cdx.json"
    bom_path.write_text("{}", encoding="utf-8")
    out = tmp_path / "osv.json"
    recorded: dict = {}

    def fake_run(cmd, *, env=None, timeout=0, check=True):
        recorded["cmd"] = [str(item) for item in cmd]
        recorded["env"] = env
        recorded["timeout"] = timeout
        recorded["check"] = check
        target = Path(cmd[cmd.index("--output-file") + 1])
        target.write_text(json.dumps({"results": []}), encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

    monkeypatch.setattr(pipeline, "run_command", fake_run)
    toolchain = SimpleNamespace(osv_exe=tmp_path / "osv-scanner")
    data = pipeline.run_osv(bom_path, out, toolchain, layout)
    assert data == {"results": []}
    assert recorded["cmd"][:4] == [str(tmp_path / "osv-scanner"), "scan", "source", "--offline"]
    assert recorded["env"]["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] == str(layout.osv_cache.resolve())
    assert recorded["check"] is False
    assert out.is_file()


def test_run_osv_rejects_runtime_failure(tmp_path, monkeypatch):
    layout = AibomLayout(tmp_path / "data")
    bom_path = tmp_path / "aibom.cdx.json"
    bom_path.write_text("{}", encoding="utf-8")

    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 127, stdout="", stderr="missing db")

    monkeypatch.setattr(pipeline, "run_command", fake_run)
    toolchain = SimpleNamespace(osv_exe=tmp_path / "osv-scanner")
    with pytest.raises(AibomError) as exc_info:
        pipeline.run_osv(bom_path, tmp_path / "osv.json", toolchain, layout)
    assert "127" in str(exc_info.value)


def test_toolchain_cdxgen_command_from_package_metadata(tmp_path, monkeypatch):
    layout = AibomLayout(tmp_path / "data")
    package_dir = layout.cdxgen_dir / "node_modules" / "@cdxgen" / "cdxgen"
    package_dir.mkdir(parents=True)
    write_json_atomic(
        package_dir / "package.json",
        {"name": "@cdxgen/cdxgen", "version": "13.11.0", "bin": {"cdxgen": "bin/cdxgen.js"}},
    )
    toolchain = Toolchain(layout, environ={"AIBOM_NODE": "node", "PATH": ""})
    monkeypatch.setattr(toolchain, "node_version", lambda: "v24.0.0")
    command, version = toolchain.cdxgen_command()
    assert command == ["node", str(package_dir / "bin" / "cdxgen.js")]
    assert version == "13.11.0"


def test_toolchain_status_reports_missing_and_ready(tmp_path, monkeypatch):
    layout = AibomLayout(tmp_path / "data")
    package_dir = layout.cdxgen_dir / "node_modules" / "@cdxgen" / "cdxgen"
    package_dir.mkdir(parents=True)
    write_json_atomic(
        package_dir / "package.json",
        {"name": "@cdxgen/cdxgen", "version": "13.11.0", "bin": {"cdxgen": "bin/cdxgen.js"}},
    )
    layout.venv_python.parent.mkdir(parents=True, exist_ok=True)
    layout.venv_python.write_bytes(b"")
    layout.osv_exe.parent.mkdir(parents=True, exist_ok=True)
    layout.osv_exe.write_bytes(b"")

    toolchain = Toolchain(layout, environ={"AIBOM_NODE": "node", "PATH": ""})
    monkeypatch.setattr(toolchain, "node_version", lambda: "v24.0.0")
    monkeypatch.setattr(toolchain, "osv_version", lambda: "osv-scanner version: 2.8.0")
    monkeypatch.setattr(toolchain, "_radar_version", lambda: "0.14.2")
    status = toolchain.status(force=True)
    assert status["ready"] is True
    assert status["missing"] == []

    toolchain2 = Toolchain(layout, environ={"PATH": ""})
    monkeypatch.setattr(toolchain2, "osv_version", lambda: None)
    monkeypatch.setattr(toolchain2, "_radar_version", lambda: "0.13.0")
    status2 = toolchain2.status(force=True)
    assert status2["ready"] is False
    assert status2["missing"] == ["cdxgen", "osv-scanner", "agentic-radar"]
    details = {item["key"]: item["detail"] for item in status2["components"]}
    assert details["cdxgen"] == "缺少 Node.js"
    assert "版本不匹配" in details["agentic-radar"]

    toolchain3 = Toolchain(layout, environ={"AIBOM_NODE": "node", "PATH": ""})
    monkeypatch.setattr(toolchain3, "node_version", lambda: "v22.12.0")
    status3 = toolchain3.status(force=True)
    details3 = {item["key"]: item["detail"] for item in status3["components"]}
    assert status3["ready"] is False
    assert "Node.js 版本过低" in details3["cdxgen"]


def test_build_bom_uses_evidence_without_appsec_or_babel(tmp_path, monkeypatch):
    target = tmp_path / "target"
    target.mkdir()
    output = tmp_path / "aibom.cdx.json"
    recorded: dict = {}

    class FakeToolchain:
        def cdxgen_command(self):
            return ["node", "cdxgen.js"], "13.11.0"

    def fake_run(cmd, *, env=None, timeout=0, check=True):
        recorded["cmd"] = [str(item) for item in cmd]
        recorded["env"] = env
        output.write_text(
            json.dumps({"components": [{"purl": "pkg:npm/a@1.0.0"}]}),
            encoding="utf-8",
        )
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(pipeline, "run_command", fake_run)
    data = pipeline.build_bom(target, output, FakeToolchain())
    assert data["components"][0]["purl"] == "pkg:npm/a@1.0.0"
    cmd = recorded["cmd"]
    assert "--evidence" in cmd
    assert "--no-install-deps" in cmd
    assert "--no-babel" not in cmd
    assert "--profile" not in cmd
    assert "--bom-audit" not in cmd
    assert "--include-formulation" not in cmd
    assert recorded["env"]["FETCH_LICENSE"] == "false"


def test_build_ai_bom_failure_is_best_effort(tmp_path, monkeypatch):
    target = tmp_path / "target"
    target.mkdir()

    class FakeToolchain:
        def cdxgen_command(self):
            return ["node", "cdxgen.js"], "13.11.0"

    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 2, stdout="", stderr="ai scan failed")

    monkeypatch.setattr(pipeline, "run_command", fake_run)
    assert pipeline.build_ai_bom(target, tmp_path / "aibom.ai.json", FakeToolchain()) is None


def test_build_bom_falls_back_to_fast_scan_on_evidence_timeout(tmp_path, monkeypatch):
    target = tmp_path / "target"
    target.mkdir()
    output = tmp_path / "aibom.cdx.json"
    calls: list[list[str]] = []

    class FakeToolchain:
        def cdxgen_command(self):
            return ["node", "cdxgen.js"], "13.11.0"

    def fake_run(cmd, *, env=None, timeout=0, check=True):
        calls.append([str(item) for item in cmd])
        if "--evidence" in cmd:
            raise AibomError("命令执行超时（300s）: node.EXE")
        output.write_text(
            json.dumps({"components": [{"purl": "pkg:npm/a@1.0.0"}]}),
            encoding="utf-8",
        )
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(pipeline, "run_command", fake_run)
    warnings: list[str] = []
    data = pipeline.build_bom(target, output, FakeToolchain(), warnings=warnings)
    assert data["components"][0]["purl"] == "pkg:npm/a@1.0.0"
    assert len(calls) == 2
    assert "--evidence" in calls[0]
    assert "--no-babel" in calls[1]
    assert "--evidence" not in calls[1]
    assert warnings and "降级为快速清单扫描" in warnings[0]
