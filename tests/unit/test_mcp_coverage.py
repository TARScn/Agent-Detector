"""MCP coverage semantics: skipped is "not attempted", never "failed"."""
from __future__ import annotations

from agent_detector.domains.coverage.build import _add_mcp_scopes
from agent_detector.contracts.coverage import CoverageGraph, CoverageStatus


def _status(graph: CoverageGraph, scope_type: str, scope_key: str):
    scope = graph.get(scope_type, scope_key)
    return scope.own_status if scope is not None else None


def test_skipped_endpoint_is_not_run_and_aggregate_partial():
    graph = CoverageGraph()
    _add_mcp_scopes(graph, set(), {"refs": 2},
                    {"http://127.0.0.1:1/mcp": "skipped",
                     "http://127.0.0.1:2/mcp": "verified"}, True)
    assert _status(graph, "mcp_endpoint_probe",
                   "http://127.0.0.1:1/mcp") == CoverageStatus.NOT_RUN
    assert _status(graph, "mcp_endpoint_probe",
                   "http://127.0.0.1:2/mcp") == CoverageStatus.COMPLETE
    assert _status(graph, "mcp_endpoint_probing",
                   "scan") == CoverageStatus.PARTIAL


def test_all_skipped_aggregate_is_not_run():
    graph = CoverageGraph()
    _add_mcp_scopes(graph, set(), {"refs": 1},
                    {"http://127.0.0.1:1/mcp": "skipped"}, True)
    assert _status(graph, "mcp_endpoint_probing",
                   "scan") == CoverageStatus.NOT_RUN


def test_unauthorized_stays_failed():
    graph = CoverageGraph()
    _add_mcp_scopes(graph, set(), {"refs": 1},
                    {"http://127.0.0.1:1/mcp": "unauthorized"}, True)
    assert _status(graph, "mcp_endpoint_probe",
                   "http://127.0.0.1:1/mcp") == CoverageStatus.FAILED
