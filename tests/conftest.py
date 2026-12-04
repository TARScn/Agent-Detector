"""Shared test fixtures: temporary database, service container, API client."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from agent_detector.console.api.app import create_app
from agent_detector.application.container import AppContainer
from agent_detector.infra.db.engine import make_engine


@pytest.fixture
def engine(tmp_path):
    return make_engine(tmp_path / "db.sqlite3")


@pytest.fixture
def services(engine):
    container = AppContainer(engine)
    try:
        yield container
    finally:
        container.shutdown()


@pytest.fixture
def client(services):
    """API client without the static console mount (API-only tests)."""
    return TestClient(create_app(serve_console=False, container=services))


@pytest.fixture
def home(tmp_path):
    """Fake user home so hook installation never touches the real config."""
    path = tmp_path / "home"
    path.mkdir()
    return path


@pytest.fixture(autouse=True)
def _docker_channel_off(monkeypatch):
    """Unit tests never touch the real Docker daemon.

    When a local daemon IS running, every ``run_scan`` would otherwise deep
    scan the host's real containers (seconds per scan, dozens of scans per
    suite). Tests that exercise the docker channel monkeypatch
    ``scan_service.scan_docker_agents`` themselves — their patch is applied
    after this one, so theirs wins.
    """
    from agent_detector.domains.discovery import stages as scan_service
    from agent_detector.domains.discovery.sources.docker_agents import DockerScanOutcome

    monkeypatch.setattr(
        scan_service, "scan_docker_agents",
        lambda rules, hostname, **kwargs: DockerScanOutcome(
            stats={"containers_total": 0, "candidates": 0, "agents": 0,
                   "error": "docker disabled in unit tests"}))