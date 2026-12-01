"""Coverage DAG semantics: own vs effective status, predicates, absence gate.

Replaces the v12-era skipped ``test_coverage.py`` module with tests against the
current pure coverage model (no database, no scan orchestration).
"""
from __future__ import annotations

from agent_detector.domains.coverage import (CoverageGraph, CoverageScope,
                                     CoverageStatus)

COMPLETE = CoverageStatus.COMPLETE
PARTIAL = CoverageStatus.PARTIAL
FAILED = CoverageStatus.FAILED
NOT_RUN = CoverageStatus.NOT_RUN
DISABLED = CoverageStatus.DISABLED


def _scope(scope_type, scope_key, status=COMPLETE, *, predicates=(),
           parents=(), source="test"):
    return CoverageScope(scope_type, scope_key, source=source,
                         own_status=status, predicates=tuple(predicates),
                         parents=tuple(parents))


def test_effective_status_propagates_the_worst_parent():
    graph = CoverageGraph()
    graph.add(_scope("docker_engine_enumeration", "local", PARTIAL,
                     predicates=(("container_presence", PARTIAL),)))
    graph.add(_scope("container_deep_scan", "c1", COMPLETE,
                     predicates=(("component_presence", COMPLETE),),
                     parents=(("docker_engine_enumeration", "local"),)))

    assert graph.effective_status("container_deep_scan", "c1") is PARTIAL
    assert graph.predicate_status("container_deep_scan", "c1",
                                  "component_presence") is PARTIAL
    assert not graph.is_complete("container_deep_scan", "c1",
                                 "component_presence")


def test_missing_parent_is_not_run_not_complete():
    graph = CoverageGraph()
    graph.add(_scope("container_deep_scan", "c1", COMPLETE,
                     predicates=(("component_presence", COMPLETE),),
                     parents=(("docker_engine_enumeration", "missing"),)))

    assert graph.effective_status("container_deep_scan", "c1") is NOT_RUN
    assert graph.predicate_status("container_deep_scan", "c1",
                                  "component_presence") is NOT_RUN


def test_cycle_is_failed_not_complete():
    graph = CoverageGraph()
    graph.add(_scope("a", "1", COMPLETE, parents=(("b", "1"),)))
    graph.add(_scope("b", "1", COMPLETE, parents=(("a", "1"),)))

    assert graph.effective_status("a", "1") is FAILED
    assert graph.effective_status("b", "1") is FAILED


def test_predicate_without_entry_defaults_to_not_run():
    graph = CoverageGraph()
    graph.add(_scope("host_process_enumeration", "host", COMPLETE,
                     predicates=(("process_inventory", COMPLETE),)))

    assert graph.predicate_status("host_process_enumeration", "host",
                                  "process_inventory") is COMPLETE
    assert graph.predicate_status("host_process_enumeration", "host",
                                  "application_presence") is NOT_RUN


def test_disabled_scope_is_never_absence_eligible():
    graph = CoverageGraph()
    graph.add(_scope("mcp_endpoint_probing", "scan", DISABLED,
                     predicates=(("mcp_probe", DISABLED),)))

    assert not graph.is_complete("mcp_endpoint_probing", "scan", "mcp_probe")
    assert not graph.eligible_for_absence(
        (("mcp_endpoint_probing", "scan", "mcp_probe"),))


def test_absence_requires_all_required_predicates_complete():
    graph = CoverageGraph()
    graph.add(_scope("host_process_enumeration", "host", COMPLETE,
                     predicates=(("process_inventory", COMPLETE),)))
    graph.add(_scope("product_rule", "claude_code", COMPLETE,
                     predicates=(("product_presence", COMPLETE),)))

    required = (("host_process_enumeration", "host", "process_inventory"),
                ("product_rule", "claude_code", "product_presence"))
    assert graph.eligible_for_absence(required)
    assert not graph.eligible_for_absence(required, positive_evidence=True)


def test_summary_counts_effective_statuses():
    graph = CoverageGraph()
    graph.add(_scope("a", "1", COMPLETE))
    graph.add(_scope("b", "1", PARTIAL))
    graph.add(_scope("c", "1", COMPLETE, parents=(("b", "1"),)))

    summary = graph.summary()
    assert summary["scopes"] == 3
    assert summary["COMPLETE"] == 1
    assert summary["PARTIAL"] == 2
