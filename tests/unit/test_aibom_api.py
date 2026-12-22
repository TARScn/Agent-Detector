"""HTTP contract tests for the AI-BOM console endpoints."""
from __future__ import annotations

import json
import threading
from pathlib import Path

from fastapi.testclient import TestClient

from agent_detector.aibom.config import AibomLayout
from agent_detector.aibom.service import AibomService
from agent_detector.aibom.util import write_json_atomic
from agent_detector.application.container import AppContainer
from agent_detector.console.api.app import create_app
from agent_detector.infra.db.engine import make_engine


class FakeToolchain:
    def status(self, *, force: bool = False) -> dict:        return {
            "ready": True,
            "components": [
                {"key": "cdxgen", "label": "cdxgen", "ready": True, "detail": "13.11.0"},
                {"key": "osv-scanner", "label": "osv-scanner", "ready": True, "detail": "2.8.0"},
                {"key": "agentic-radar", "label": "agentic-radar", "ready": True, "detail": "0.14.2"},
            ],
            "missing": [],
        }

    def invalidate(self) -> None:
        return None


def _make_app(tmp_path: Path, *, scan_runner=None, setup_runner=None, attach: bool = True):
    data_dir = tmp_path / "aibom"
    layout = AibomLayout(data_dir)
    cache = layout.osv_cache_file("npm")
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_bytes(b"zip")
    layout.kev_file.parent.mkdir(parents=True, exist_ok=True)
    layout.kev_file.write_text(json.dumps({"vulnerabilities": []}), encoding="utf-8")

    service = AibomService(
        data_dir,
        ecosystems=("npm",),
        toolchain=FakeToolchain(),
        scan_runner=scan_runner,
        setup_runner=setup_runner,
    ) if attach else None
    container = AppContainer(
        make_engine(tmp_path / "db.sqlite3"),
        aibom=service,
    )
    app = create_app(serve_console=False, container=container)
    return app, service, container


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
        "generated_at": "2026-12-21T08:00:00+00:00",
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
    meta = {
        "target_dir": str(target),
        "finished_at": "2026-12-21T08:00:00+00:00",
        "summary": summary,
    }
    write_json_atomic(run_dir / "scan_meta.json", meta)
    return {"topology": topology, "dossier": dossier, "summary": summary, "scan_meta": meta}


def test_state_scan_topology_and_directory_listing(tmp_path):
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    (target / "file.txt").write_text("x", encoding="utf-8")

    def runner(target_path, run_dir, progress):
        progress("生成 AI-BOM")
        return _write_scan_result(run_dir, target_path, {"components": 3})

    app, service, container = _make_app(tmp_path, scan_runner=runner)
    client = TestClient(app, client=("127.0.0.1", 50000))
    try:
        state = client.get("/api/v1/aibom/state")
        assert state.status_code == 200
        body = state.json()
        assert body["toolchain"]["ready"] is True
        assert body["offline_db"]["ready"] is True
        assert body["latest"] is None
        assert body["settings"] == {"auto_update_offline_db": False}
        assert body["operation"]["kind"] is None

        assert client.get("/api/v1/aibom/topology").status_code == 404
        assert client.get("/api/v1/aibom/dossier").status_code == 404

        listing = client.get("/api/v1/aibom/fs", params={"path": str(target)})
        assert listing.status_code == 200
        assert [item["name"] for item in listing.json()["directories"]] == ["src"]
        assert client.get("/api/v1/aibom/fs", params={"path": str(tmp_path / "missing")}).status_code == 400

        started = client.post("/api/v1/aibom/scans", json={"directory": str(target)})
        assert started.status_code == 202
        assert started.json()["operation"]["kind"] == "scan"
        assert service.wait_for_idle(5)

        state = client.get("/api/v1/aibom/state").json()
        assert state["operation"]["error"] is None
        assert state["latest"]["summary"] == {"components": 3}
        topology = client.get("/api/v1/aibom/topology")
        assert topology.status_code == 200
        assert topology.json()["meta"]["summary"] == {"components": 3}
        dossier = client.get("/api/v1/aibom/dossier")
        assert dossier.status_code == 200
        assert dossier.json()["schema_version"] == 2
        assert dossier.json()["target"]["repo"] == target.name
    finally:
        container.shutdown()


def test_mutations_require_loopback_client(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    app, service, container = _make_app(tmp_path)
    remote = TestClient(app, client=("10.0.0.8", 50000))
    local = TestClient(app, client=("127.0.0.1", 50000))
    try:
        assert remote.get("/api/v1/aibom/state").status_code == 200
        assert remote.get("/api/v1/aibom/fs", params={"path": str(target)}).status_code == 403
        assert remote.post("/api/v1/aibom/scans", json={"directory": str(target)}).status_code == 403
        assert remote.post("/api/v1/aibom/setup").status_code == 403
        assert remote.put(
            "/api/v1/aibom/settings", json={"auto_update_offline_db": True}
        ).status_code == 403

        updated = local.put(
            "/api/v1/aibom/settings", json={"auto_update_offline_db": True}
        )
        assert updated.status_code == 200
        assert updated.json() == {"auto_update_offline_db": True}
        assert local.get("/api/v1/aibom/settings").json() == {"auto_update_offline_db": True}
        assert read_config(tmp_path) == {"auto_update_offline_db": True}
    finally:
        container.shutdown()


def read_config(tmp_path: Path) -> dict:
    return json.loads((tmp_path / "aibom" / "config.json").read_text(encoding="utf-8"))


def test_busy_conflicts_and_setup_endpoint(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    started = threading.Event()
    release = threading.Event()

    def blocking_runner(target_path, run_dir, progress):
        started.set()
        assert release.wait(5)
        return _write_scan_result(run_dir, target_path, {"components": 1})

    def setup_runner(progress):
        progress("安装 cdxgen")
        return {"ecosystems": 1}

    app, service, container = _make_app(
        tmp_path, scan_runner=blocking_runner, setup_runner=setup_runner
    )
    client = TestClient(app, client=("127.0.0.1", 50000))
    try:
        assert client.post(
            "/api/v1/aibom/scans", json={"directory": str(target)}
        ).status_code == 202
        assert started.wait(2)
        assert client.post(
            "/api/v1/aibom/scans", json={"directory": str(target)}
        ).status_code == 409
        assert client.post("/api/v1/aibom/setup").status_code == 409
        release.set()
        assert service.wait_for_idle(5)

        setup = client.post("/api/v1/aibom/setup")
        assert setup.status_code == 202
        assert setup.json()["operation"]["kind"] == "setup"
        assert service.wait_for_idle(5)
        state = client.get("/api/v1/aibom/state").json()
        assert state["operation"]["kind"] == "setup"
        assert state["operation"]["summary"] == {"ecosystems": 1}
    finally:
        release.set()
        container.shutdown()


def test_missing_service_returns_503(tmp_path):
    app, _service, container = _make_app(tmp_path, attach=False)
    client = TestClient(app, client=("127.0.0.1", 50000))
    try:
        response = client.get("/api/v1/aibom/state")
        assert response.status_code == 503
        assert response.json()["detail"] == "AI-BOM 模块未启用"
    finally:
        container.shutdown()
