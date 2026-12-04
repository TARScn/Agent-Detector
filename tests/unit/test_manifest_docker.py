"""docker_layout tool: same asset as the Docker container-product path."""
from __future__ import annotations

from agent_detector.contracts.models import HostFacts
from agent_detector.domains.discovery.manifest.loader import load_manifests
from agent_detector.domains.discovery.sources.docker_agents import (
    scan_docker_agents)
from agent_detector.domains.discovery.tools.docker_tool import (
    DockerLayoutParams, DockerLayoutTool)
from agent_detector.domains.discovery.tools.runtime import ToolRuntime
from test_docker_agents import HINTS, dify_client


class _Session:
    def __init__(self, client):
        self.raw_client = client
        self.probe_cache_store = None


def _manifest():
    return load_manifests().by_id()["dify"]


def _params(manifest):
    step = manifest.identity_steps[0]
    return DockerLayoutParams.model_validate(step.params).model_copy(update={
        "asset_key": manifest.detection_key, "label": manifest.name,
        "asset_type": manifest.asset_type, "confidence": manifest.confidence})


def test_docker_layout_equals_legacy_container_rule(tmp_path):
    manifest = _manifest()
    runtime = ToolRuntime(hostname="h", facts=HostFacts("h"),
                          home=tmp_path, docker_session=_Session(dify_client()))
    result = DockerLayoutTool().run(runtime, _params(manifest))
    assert result.matched is True
    assert set(result.satisfied) == {"installed", "configured", "running",
                                     "version"}
    (asset,) = result.artifacts["detected_assets"]

    legacy = scan_docker_agents(
        [], "h", container_products=(manifest.container_product,),
        client=dify_client(), hints=HINTS)
    (expected,) = legacy.assets

    assert asset.asset_id == expected.asset_id
    assert asset.name == expected.name == "Dify"
    assert asset.detector == expected.detector == "dify"
    assert asset.asset_type == expected.asset_type
    assert asset.states == expected.states
    assert asset.confidence == expected.confidence
    assert asset.version.to_dict() == expected.version.to_dict()
    assert sorted(asset.running_pids) == sorted(expected.running_pids)
    assert sorted(asset.config_paths) == sorted(expected.config_paths)
    assert len(asset.evidence) == len(expected.evidence)
    assert result.artifacts["containers"] == legacy.container_links


def test_docker_layout_without_session_returns_error(tmp_path):
    runtime = ToolRuntime(hostname="h", facts=HostFacts("h"), home=tmp_path)
    result = DockerLayoutTool().run(runtime, _params(_manifest()))
    assert result.matched is False
    assert "docker session" in (result.error or "")


def test_shared_session_lists_and_tops_once(tmp_path):
    from agent_detector.infra.docker.session import DockerScanSession

    class CountingSession(DockerScanSession):
        def __init__(self):
            super().__init__(client=dify_client())
            self.lists = 0
            self.tops = 0

        def list_containers(self):
            if self._containers is None:
                self.lists += 1
            return super().list_containers()

        def top(self, container_id):
            if container_id not in self._tops:
                self.tops += 1
            return super().top(container_id)

    session = CountingSession()
    runtime = ToolRuntime(hostname="h", facts=HostFacts("h"),
                          home=tmp_path, docker_session=session)
    first = DockerLayoutTool().run(runtime, _params(_manifest()))
    assert first.matched is True
    tops_after_first = session.tops
    second = DockerLayoutTool().run(runtime, _params(_manifest()))
    assert second.matched is True
    assert session.lists == 1  # container list fetched once per scan
    assert tops_after_first == len(session._tops)  # one top per container
    assert session.tops == tops_after_first  # second manifest reuses the cache