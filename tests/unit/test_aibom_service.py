"""Service-level tests for jobs, persistence, settings and auto updates."""
from __future__ import annotations

import json
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from agent_detector.aibom.config import AibomLayout
from agent_detector.aibom.errors import AibomBusyError, AibomError, AibomInputError
from agent_detector.aibom.service import AibomService
from agent_detector.aibom.util import iso_time, read_json, read_json_safe, write_json_atomic

NOW = datetime(2026, 12, 21, 8, 0, tzinfo=timezone.utc)


class MutableClock:
    def __init__(self, value: datetime = NOW):
        self.value = value

    def __call__(self) -> datetime:
        return self.value

    def advance(self, **kwargs) -> None:
        self.value = self.value + timedelta(**kwargs)


class FakeToolchain:
    def __init__(self, ready: bool = True):
        self.ready = ready
        self.invalidations = 0

    def status(self, *, force: bool = False) -> dict:
        return {
            "ready": self.ready,
            "components": [],
            "missing": [] if self.ready else ["cdxgen"],
        }

    def invalidate(self) -> None:
        self.invalidations += 1


def _seed_cache(layout: AibomLayout, *, synced_at: str | None = None) -> None:
    cache = layout.osv_cache_file("npm")
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_bytes(b"zip")
    layout.kev_file.parent.mkdir(parents=True, exist_ok=True)
    layout.kev_file.write_text(json.dumps({"vulnerabilities": []}), encoding="utf-8")
    if synced_at is not None:
        write_json_atomic(
            layout.sync_meta,
            {"synced_at": synced_at, "osv_ecosystems": ["npm"], "kev_count": 1},
        )


def _write_scan_result(run_dir: Path, target: Path, summary: dict) -> dict:
    topology = {
        "meta": {
            "schema_version": 1,
            "repo": target.name,
            "framework": "langgraph",
            "offline_db_date": "2026-12-21",
            "summary": summary,
            "hidden_components": [],
        },
        "nodes": [],
        "edges": [],
        "risk_paths": [],
    }
    write_json_atomic(run_dir / "risk_topology.json", topology)
    dossier = {
        "schema_version": 2,
        "generated_at": iso_time(NOW),
        "target": {
            "repo": target.name,
            "frameworks": ["langgraph"],
            "entry_points": [],
            "models": [],
            "system_prompts": [],
            "mcp_exposure": [],
        },
        "risk_paths": [],
    }
    write_json_atomic(run_dir / "redteam_dossier.json", dossier)
    scan_meta = {
        "target_dir": str(target),
        "finished_at": iso_time(NOW),
        "summary": summary,
    }
    write_json_atomic(run_dir / "scan_meta.json", scan_meta)
    return {"topology": topology, "dossier": dossier, "summary": summary, "scan_meta": scan_meta}


def _make_service(
    tmp_path: Path,
    *,
    clock: MutableClock | None = None,
    toolchain: FakeToolchain | None = None,
    scan_runner=None,
    setup_runner=None,
    sync_runner=None,
    ready_cache: bool = True,
    config: dict | None = None,
) -> tuple[AibomService, Path]:
    data_dir = tmp_path / "aibom"
    layout = AibomLayout(data_dir)
    if ready_cache:
        _seed_cache(layout)
    if config is not None:
        write_json_atomic(layout.config, config)
    service = AibomService(
        data_dir,
        ecosystems=("npm",),
        clock=clock or MutableClock(),
        toolchain=toolchain or FakeToolchain(),
        scan_runner=scan_runner,
        setup_runner=setup_runner,
        sync_runner=sync_runner,
    )
    return service, data_dir


def test_scan_publishes_latest_atomically(tmp_path):
    target = tmp_path / "target"
    target.mkdir()

    def runner(target_path, run_dir, progress):
        progress("生成 AI-BOM")
        progress("完成")
        return _write_scan_result(run_dir, target_path, {"components": 2})

    service, data_dir = _make_service(tmp_path, scan_runner=runner)
    try:
        state = service.start_scan(str(target))
        assert state["operation"]["kind"] == "scan"
        assert service.wait_for_idle(5)
        state = service.state()
        assert state["operation"]["error"] is None
        assert state["operation"]["step"] == "完成"
        assert state["latest"]["summary"] == {"components": 2}
        assert state["latest"]["target_dir"] == str(target.resolve())
        latest = read_json(data_dir / "latest.json")
        run_dir = data_dir / "runs" / latest["run_id"]
        assert (run_dir / "risk_topology.json").is_file()
        assert (run_dir / "redteam_dossier.json").is_file()
        assert latest["dossier"] == f"runs/{latest['run_id']}/redteam_dossier.json"
        assert service.get_topology()["meta"]["summary"] == {"components": 2}
        assert service.get_dossier()["schema_version"] == 2
        assert state["default_dir"] == str(target.resolve())
    finally:
        service.close()


def test_only_one_operation_runs_and_conflicts_raise_busy(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    started = threading.Event()
    release = threading.Event()

    def runner(target_path, run_dir, progress):
        progress("生成 AI-BOM")
        started.set()
        assert release.wait(5)
        return _write_scan_result(run_dir, target_path, {"components": 1})

    service, _ = _make_service(tmp_path, scan_runner=runner)
    try:
        service.start_scan(str(target))
        assert started.wait(2)
        with pytest.raises(AibomBusyError):
            service.start_scan(str(target))
        with pytest.raises(AibomBusyError):
            service.start_setup()
        release.set()
        assert service.wait_for_idle(5)
        assert service.state()["operation"]["finished_at"] is not None
    finally:
        release.set()
        service.close()


def test_failed_scan_keeps_previous_latest(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    calls = {"count": 0}

    def runner(target_path, run_dir, progress):
        calls["count"] += 1
        if calls["count"] == 1:
            return _write_scan_result(run_dir, target_path, {"components": 1})
        raise AibomError("cdxgen failed")

    service, _ = _make_service(tmp_path, scan_runner=runner)
    try:
        service.start_scan(str(target))
        assert service.wait_for_idle(5)
        first_latest = service.state()["latest"]

        service.start_scan(str(target))
        assert service.wait_for_idle(5)
        state = service.state()
        assert state["operation"]["error"] == "cdxgen failed"
        assert state["operation"]["step"] == "失败"
        assert state["latest"] == first_latest
        assert service.get_topology()["meta"]["summary"] == {"components": 1}
    finally:
        service.close()


def test_scan_validation_and_readiness_errors(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    file_target = tmp_path / "file.txt"
    file_target.write_text("x", encoding="utf-8")

    service, _ = _make_service(tmp_path)
    try:
        with pytest.raises(AibomInputError, match="不存在"):
            service.start_scan(str(tmp_path / "missing"))
        with pytest.raises(AibomInputError, match="不是目录"):
            service.start_scan(str(file_target))
        with pytest.raises(AibomInputError, match="工作目录"):
            service.start_scan("")
    finally:
        service.close()

    no_tools, _ = _make_service(tmp_path / "no-tools", toolchain=FakeToolchain(ready=False))
    try:
        target2 = tmp_path / "no-tools" / "target"
        target2.mkdir()
        with pytest.raises(AibomInputError, match="运行环境"):
            no_tools.start_scan(str(target2))
    finally:
        no_tools.close()

    no_db, _ = _make_service(tmp_path / "no-db", ready_cache=False)
    try:
        target3 = tmp_path / "no-db" / "target"
        target3.mkdir(parents=True)
        with pytest.raises(AibomInputError, match="离线漏洞库"):
            no_db.start_scan(str(target3))
    finally:
        no_db.close()


def test_setup_runner_progress_and_invalidation(tmp_path):
    seen: list[str] = []

    def setup_runner(progress):
        progress("安装 cdxgen")
        progress("下载离线漏洞库")
        seen.append("done")
        return {"ecosystems": 16, "kev_count": 2}

    toolchain = FakeToolchain(ready=False)
    service, _ = _make_service(
        tmp_path, toolchain=toolchain, setup_runner=setup_runner, ready_cache=False
    )
    try:
        service.start_setup()
        assert service.wait_for_idle(5)
        state = service.state()
        assert state["operation"]["kind"] == "setup"
        assert state["operation"]["error"] is None
        assert state["operation"]["summary"] == {"ecosystems": 16, "kev_count": 2}
        assert "安装 cdxgen" in state["operation"]["logs"]
        assert seen == ["done"]
        assert toolchain.invalidations == 1
    finally:
        service.close()


def test_settings_persist_in_module_config(tmp_path):
    service, data_dir = _make_service(tmp_path)
    try:
        assert service.get_settings() == {"auto_update_offline_db": False}
        assert service.set_auto_update(True) == {"auto_update_offline_db": True}
        assert read_json(data_dir / "config.json") == {"auto_update_offline_db": True}
    finally:
        service.close()

    reloaded = AibomService(
        data_dir,
        ecosystems=("npm",),
        clock=MutableClock(),
        toolchain=FakeToolchain(),
    )
    try:
        assert reloaded.get_settings() == {"auto_update_offline_db": True}
        reloaded.set_auto_update(False)
        assert read_json(data_dir / "config.json") == {"auto_update_offline_db": False}
    finally:
        reloaded.close()


def test_list_directory_filters_hidden_and_files(tmp_path):
    root = tmp_path / "browse"
    (root / "alpha").mkdir(parents=True)
    (root / "beta").mkdir()
    (root / "file.txt").write_text("x", encoding="utf-8")
    (root / ".hidden").mkdir()
    (root / "node_modules").mkdir()
    service, _ = _make_service(tmp_path / "svc")
    try:
        listing = service.list_directory(str(root))
        names = [item["name"] for item in listing["directories"]]
        assert names == ["alpha", "beta"]
        assert listing["path"] == str(root.resolve())
        with pytest.raises(AibomInputError, match="不存在"):
            service.list_directory(str(tmp_path / "missing"))
    finally:
        service.close()


def test_auto_update_due_every_24h(tmp_path):
    clock = MutableClock()
    calls: list[dict] = []

    def sync_runner(offline_db_dir, ecosystems, *, force, progress, now):
        calls.append({"force": force})
        progress("下载离线漏洞库")
        meta = {
            "synced_at": iso_time(now()),
            "osv_ecosystems": list(ecosystems),
            "kev_count": 1,
        }
        write_json_atomic(offline_db_dir / "sync_meta.json", meta)
        return meta

    service, _ = _make_service(tmp_path, clock=clock, sync_runner=sync_runner)
    try:
        assert service.maybe_run_auto_sync() is False
        service.set_auto_update(True)
        assert service.maybe_run_auto_sync() is True
        assert service.wait_for_idle(5)
        assert calls == [{"force": True}]
        assert service.state()["offline_db"]["synced_at"] == iso_time(NOW)
        assert service.maybe_run_auto_sync() is False

        clock.advance(hours=23, minutes=59)
        assert service.maybe_run_auto_sync() is False
        clock.advance(minutes=1)
        assert service.maybe_run_auto_sync() is True
        assert service.wait_for_idle(5)
        assert len(calls) == 2
    finally:
        service.close()


def test_auto_update_failure_keeps_cache_and_backs_off(tmp_path):
    clock = MutableClock()
    layout = AibomLayout(tmp_path / "aibom")
    old_time = iso_time(NOW - timedelta(hours=48))
    calls: list[int] = []

    def failing_sync(offline_db_dir, ecosystems, *, force, progress, now):
        calls.append(1)
        progress("下载离线漏洞库")
        raise AibomError("network down")

    service, data_dir = _make_service(
        tmp_path, clock=clock, sync_runner=failing_sync
    )
    try:
        _seed_cache(layout, synced_at=old_time)
        service.set_auto_update(True)
        assert service.maybe_run_auto_sync() is True
        assert service.wait_for_idle(5)
        status = service.state()["offline_db"]
        assert status["error"] == "network down"
        assert status["retry_after"] is not None
        assert read_json_safe(layout.sync_meta)["synced_at"] == old_time
        assert (layout.osv_cache_file("npm")).read_bytes() == b"zip"

        # One hour later retry succeeds, then failure count resets.
        assert service.maybe_run_auto_sync() is False
        clock.advance(hours=1)
        assert service.maybe_run_auto_sync() is True
        assert service.wait_for_idle(5)
        state = service.state()["offline_db"]
        assert state["error"] == "network down"
        assert len(calls) == 2
        retry_after = datetime.fromisoformat(state["retry_after"])
        assert retry_after - clock.value == timedelta(hours=2)

        write_json_atomic(
            layout.sync_meta,
            {"synced_at": iso_time(clock.value), "osv_ecosystems": ["npm"], "kev_count": 1},
        )
        clock.advance(days=1, hours=3)
        assert service.maybe_run_auto_sync() is True
        assert service.wait_for_idle(5)
    finally:
        service.close()


def test_auto_update_waits_for_running_scan(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    started = threading.Event()
    release = threading.Event()

    def scan_runner(target_path, run_dir, progress):
        started.set()
        assert release.wait(5)
        return _write_scan_result(run_dir, target_path, {"components": 1})

    def sync_runner(offline_db_dir, ecosystems, *, force, progress, now):
        meta = {
            "synced_at": iso_time(now()),
            "osv_ecosystems": list(ecosystems),
            "kev_count": 1,
        }
        write_json_atomic(offline_db_dir / "sync_meta.json", meta)
        return meta

    service, _ = _make_service(
        tmp_path, scan_runner=scan_runner, sync_runner=sync_runner
    )
    try:
        service.set_auto_update(True)
        service.start_scan(str(target))
        assert started.wait(2)
        assert service.maybe_run_auto_sync() is False
        assert service.state()["operation"]["kind"] == "scan"
        release.set()
        assert service.wait_for_idle(5)
        assert service.maybe_run_auto_sync() is True
        assert service.wait_for_idle(5)
        assert service.state()["operation"]["kind"] == "sync"
    finally:
        release.set()
        service.close()


def test_auto_update_scheduler_starts_with_service(tmp_path):
    clock = MutableClock()
    done = threading.Event()

    def sync_runner(offline_db_dir, ecosystems, *, force, progress, now):
        meta = {
            "synced_at": iso_time(now()),
            "osv_ecosystems": list(ecosystems),
            "kev_count": 1,
        }
        write_json_atomic(offline_db_dir / "sync_meta.json", meta)
        done.set()
        return meta

    service, _ = _make_service(
        tmp_path,
        clock=clock,
        sync_runner=sync_runner,
        config={"auto_update_offline_db": True},
    )
    try:
        service.start()
        assert done.wait(3)
        assert service.wait_for_idle(5)
        assert read_json_safe(AibomLayout(tmp_path / "aibom").sync_meta)["synced_at"] == iso_time(NOW)
    finally:
        service.close()


def test_get_dossier_rejects_path_outside_data_root(tmp_path):
    data_dir = tmp_path / "aibom"
    layout = AibomLayout(data_dir)
    layout.root.mkdir(parents=True, exist_ok=True)
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps({"schema_version": 2, "risk_paths": []}), encoding="utf-8")
    write_json_atomic(
        layout.latest,
        {
            "run_id": "run-1",
            "topology": "runs/run-1/risk_topology.json",
            "dossier": "../outside.json",
        },
    )
    service = AibomService(data_dir, ecosystems=("npm",), toolchain=FakeToolchain())
    try:
        with pytest.raises(AibomError):
            service.get_dossier()
    finally:
        service.close()
