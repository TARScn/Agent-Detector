"""Best-effort container attribution for a loopback MCP endpoint.

Only a published-port mapping proves that the endpoint lives in a container;
when the loop never closes the caller keeps the existing attribution.
"""
from __future__ import annotations

from urllib.parse import urlsplit


def endpoint_port(endpoint: str) -> int | None:
    try:
        parsed = urlsplit(endpoint or "")
        port = parsed.port
    except ValueError:
        return None
    if port is None:
        return None
    host = (parsed.hostname or "").lower()
    if host not in ("127.0.0.1", "localhost", "::1"):
        return None
    return port


def container_entity_for_endpoint(endpoint: str, docker_context: dict,
                                  inventory_by_asset: dict,
                                  entity_by_asset: dict[str, str]) -> str | None:
    port = endpoint_port(endpoint)
    if port is None:
        return None
    links = (docker_context or {}).get("links") or {}
    for link in links.values():
        candidates = [link, *(link.get("containers") or ())]
        for candidate in candidates:
            published = candidate.get("published_ports") or {}
            if port not in published:
                continue
            container_id = candidate.get("container_id") or link.get("container_id")
            return _entity_for_container(container_id, inventory_by_asset,
                                         entity_by_asset)
    return None


def _entity_for_container(container_id: str | None, inventory_by_asset: dict,
                          entity_by_asset: dict[str, str]) -> str | None:
    if not container_id:
        return None
    for asset_id, entity_id in entity_by_asset.items():
        item = inventory_by_asset.get(asset_id) or {}
        if item.get("container_id") == container_id:
            return entity_id
    return None


__all__ = ["endpoint_port", "container_entity_for_endpoint"]
