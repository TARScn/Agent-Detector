"""One shared read-only Docker session per scan.

The docker_layout tool and the Docker framework provider both read through
this object, so the container list, inspect payloads and ``docker top``
output are fetched once per scan instead of once per manifest. All file
reads still go through the allowlist/denylist gates in ``client.py``.
"""
from __future__ import annotations

from agent_detector.infra.config import (DOCKER_MAX_CONTAINERS,
                                         DOCKER_TIMEOUT_S)
from agent_detector.infra.docker import client as dockerapi


class DockerScanSession:
    def __init__(self, *, client=None, cache_store=None):
        self._raw = client
        self._error: Exception | None = None
        self.cache_store = cache_store
        self._containers: list | None = None
        self._inspects: dict[str, dict] = {}
        self._tops: dict[str, list] = {}
        self._probes: dict[tuple[str, str], bool] = {}
        self._stats: dict[tuple[str, str], dict | None] = {}
        self._reads: dict[tuple[str, str, int], bytes | None] = {}

    @property
    def raw_client(self):
        """Build the SDK client lazily; raises DockerUnavailable when absent.

        A failed handshake is cached: every manifest/provider in this scan
        sees the same failure instead of retrying the daemon each time.
        """
        if self._raw is None:
            if self._error is not None:
                raise self._error
            try:
                self._raw = dockerapi.build_client(DOCKER_TIMEOUT_S)
            except Exception as exc:
                self._error = exc
                raise
        return self._raw

    @property
    def probe_cache_store(self):
        return self.cache_store

    def list_containers(self) -> list:
        if self._containers is None:
            self._containers = dockerapi.list_all_containers(
                self.raw_client, DOCKER_MAX_CONTAINERS)
        return self._containers

    def inspect_container(self, container_id: str) -> dict:
        if container_id not in self._inspects:
            self._inspects[container_id] = dockerapi.inspect_container(
                self.raw_client, container_id)
        return self._inspects[container_id]

    def top(self, container_id: str) -> list:
        if container_id not in self._tops:
            self._tops[container_id] = dockerapi.container_top(
                self.raw_client, container_id)
        return self._tops[container_id]

    def probe_path(self, container_id: str, path: str) -> bool:
        key = (container_id, path)
        if key not in self._probes:
            self._probes[key] = dockerapi.probe_path(
                self.raw_client, container_id, path)
        return self._probes[key]

    def stat_path(self, container_id: str, path: str) -> dict | None:
        key = (container_id, path)
        if key not in self._stats:
            self._stats[key] = dockerapi.stat_path(
                self.raw_client, container_id, path)
        return self._stats[key]

    def read_file(self, container_id: str, path: str,
                  max_bytes: int) -> bytes | None:
        key = (container_id, path, max_bytes)
        if key not in self._reads:
            self._reads[key] = dockerapi.read_container_file(
                self.raw_client, container_id, path, max_bytes)
        return self._reads[key]


__all__ = ["DockerScanSession"]