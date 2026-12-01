"""Container MCP attribution only when a published port closes the loop."""
from __future__ import annotations

from agent_detector.application.workflows.scan.attribution import (
    container_entity_for_endpoint, endpoint_port)


def _context(port=18124, container_id="c1"):
    return {"links": {"asset-c1": {
        "container_id": container_id,
        "published_ports": {port: 8000},
    }}}


def _entities():
    inventory = {"asset-c1": {"container_id": "c1"}}
    entities = {"asset-c1": "ent-c1"}
    return inventory, entities


def test_endpoint_port_only_accepts_loopback():
    assert endpoint_port("http://127.0.0.1:18124/mcp") == 18124
    assert endpoint_port("http://localhost:9000/mcp") == 9000
    assert endpoint_port("http://10.0.0.5:18124/mcp") is None
    assert endpoint_port("not a url") is None


def test_published_port_maps_to_the_container_entity():
    inventory, entities = _entities()
    assert container_entity_for_endpoint(
        "http://127.0.0.1:18124/mcp", _context(), inventory, entities) == "ent-c1"


def test_unmapped_port_stays_unattributed():
    inventory, entities = _entities()
    assert container_entity_for_endpoint(
        "http://127.0.0.1:19999/mcp", _context(), inventory, entities) is None


def test_remote_endpoint_is_never_attributed():
    inventory, entities = _entities()
    assert container_entity_for_endpoint(
        "http://10.0.0.5:18124/mcp", _context(), inventory, entities) is None
