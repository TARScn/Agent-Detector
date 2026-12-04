"""CLI serve wiring: the global ``--db`` must reach the default container."""
from __future__ import annotations

import sys
from types import SimpleNamespace

from agent_detector.application import container as container_module
from agent_detector.application.cli import main as cli


def test_default_container_uses_given_db(tmp_path):
    db = tmp_path / "isolated.sqlite3"
    container = container_module.create_default_container(db)
    try:
        assert db.name in str(container.engine.url)
        assert container.collector is not None
    finally:
        container.shutdown()


def test_serve_passes_db_override_to_app_factory(monkeypatch, tmp_path):
    captured: dict = {}

    def fake_runtime(**kwargs):
        return {"url": "http://127.0.0.1:9/decide",
                "token_file": str(tmp_path / "hook.token")}

    monkeypatch.setattr(
        "agent_detector.infra.config.ensure_runtime_state", fake_runtime)

    class FakeUvicorn:
        @staticmethod
        def run(app, **kwargs):
            captured["app"] = app
            captured.update(kwargs)

    monkeypatch.setitem(sys.modules, "uvicorn", FakeUvicorn)
    db = tmp_path / "isolated.sqlite3"
    args = SimpleNamespace(host="127.0.0.1", port=9999, db=str(db))

    def factory(**kwargs):
        captured["factory_kwargs"] = kwargs
        return object()

    assert cli._serve(args, None, app_factory=factory) == 0
    assert captured["factory_kwargs"] == {"db_path": str(db)}
    assert captured["port"] == 9999