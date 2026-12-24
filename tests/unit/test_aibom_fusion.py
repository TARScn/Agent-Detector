"""Golden regression tests for the AI-BOM fusion layer."""
from __future__ import annotations

import json
from pathlib import Path

from agent_detector.aibom import fusion, pipeline
from agent_detector.aibom.config import AibomLayout, DEFAULT_OSV_ECOSYSTEMS

ROOT = Path(__file__).resolve().parents[2]
INPUTS = ROOT / "tests" / "fixtures" / "aibom" / "inputs"
FIXTURE = ROOT / "tests" / "fixtures" / "aibom" / "demo-langgraph-agent"


def _input(name: str) -> dict:
    return json.loads((INPUTS / name).read_text(encoding="utf-8"))


def _topology() -> dict:
    return fusion.build_topology(
        _input("aibom.cdx.json"),
        fusion.load_osv(_input("osv.json")),
        _input("radar_graph.json"),
        fusion.load_kev(_input("known_exploited_vulnerabilities.json")),
        offline_db_date="2026-12-21",
        target_root=FIXTURE,
    )


def test_fixture_topology_matches_validated_counts():
    topology = _topology()
    summary = topology["meta"]["summary"]
    assert summary == {
        "components": 10,
        "vulns": 27,
        "kev_count": 1,
        "risk_paths": 9,
        "tool_risks": 4,
        "nodes": 13,
        "edges": 14,
        "hidden_transitive": 3,
    }
    assert topology["meta"]["schema_version"] == 2
    assert topology["meta"]["repo"] == "demo-langgraph-agent"
    assert topology["meta"]["offline_db_date"] == "2026-12-21"

    nodes = {node["id"]: node for node in topology["nodes"]}
    minimist = nodes["pkg:npm/minimist@1.2.5"]
    assert minimist["layer"] == 3
    assert minimist["in_scope"] is True
    assert any(vuln["fixed"] == "1.2.6" for vuln in minimist["vulns"])

    expected_minimist_path = [
        "agent:agent",
        "mcp:filesystem",
        "pkg:npm/demo-mcp-server@1.0.0",
        "pkg:npm/minimist@1.2.5",
    ]
    assert expected_minimist_path in topology["risk_paths"]
    minimist_edges = [
        edge
        for edge in topology["edges"]
        if edge["source"] == "mcp:filesystem"
        and edge["target"] == "pkg:npm/demo-mcp-server@1.0.0"
    ]
    assert minimist_edges and minimist_edges[0]["confidence"] == "mcp_runtime"

    hidden = topology["meta"]["hidden_components"]
    assert hidden == [
        {
            "id": "pkg:npm/tiny-invariant@1.3.3",
            "label": "tiny-invariant",
            "version": "1.3.3",
            "ecosystem": "npm",
            "reason": "harmless_transitive",
        },
        {
            "id": "pkg:pypi/langchain-community@0.4.2",
            "label": "langchain-community",
            "version": "0.4.2",
            "ecosystem": "pypi",
            "reason": "harmless_direct",
        },
        {
            "id": "pkg:pypi/langchain-openai@1.8.11",
            "label": "langchain-openai",
            "version": "1.8.11",
            "ecosystem": "pypi",
            "reason": "harmless_direct",
        },
    ]

    jquery = nodes["pkg:npm/jquery@3.4.1"]
    kev_vulns = [vuln for vuln in jquery["vulns"] if vuln["is_kev"]]
    assert kev_vulns and kev_vulns[0]["cve"] == "CVE-2020-11023"
    assert jquery["boundary"] == "separate"
    assert jquery["in_scope"] is False
    assert not any("pkg:npm/jquery@3.4.1" in path for path in topology["risk_paths"])
    jquery_edges = [
        edge for edge in topology["edges"] if edge["target"] == "pkg:npm/jquery@3.4.1"
    ]
    assert jquery_edges and jquery_edges[0]["confidence"] == "separate_boundary"

    shell = nodes["tool:execute_shell"]
    assert shell["risk_level"] == "C"
    assert shell["capabilities"] == ["exec_shell"]
    assert shell["sink_evidence"][0]["line"] == 23
    assert shell["sink_evidence"][0]["kind"] == "exec_shell"

    reader = nodes["tool:read_workspace_file"]
    assert reader["risk_level"] == "H"
    assert reader["sink_evidence"][0]["line"] == 29
    assert reader["sink_evidence"][0]["kind"] == "fs_read_unrestricted"

    mcp = nodes["mcp:filesystem"]
    assert mcp["transport"] == "stdio"
    assert mcp["env_keys"] == []
    assert mcp["mount_paths"] == ["/workspace"]
    assert mcp["package_spec"] == "demo-mcp-server@1.0.0"

    risky = {node["label"]: node["risk_level"] for node in topology["nodes"] if node.get("risk_level")}
    assert risky == {
        "Shell (bash)": "H",
        "OpenAI": "M",
        "execute_shell": "C",
        "read_workspace_file": "H",
    }
    assert topology["edges"]
    assert all(edge["in_scope"] == (not edge["dashed"]) for edge in topology["edges"])


def test_multi_agent_graph_does_not_cross_link_every_tool():
    bom = {"components": [{"purl": "pkg:npm/example@1.0.0"}]}
    radar = {
        "repo": "multi",
        "framework": "crewai",
        "agents": [
            {"id": "agent:planner", "name": "planner"},
            {"id": "agent:worker", "name": "worker"},
        ],
        "tools": [
            {"id": "tool:search", "name": "search", "risk_level": "H"},
            {"id": "tool:writer", "name": "writer", "risk_level": "H"},
        ],
        "mcp_servers": [],
        "edges": [],
    }
    topology = fusion.build_topology(
        bom,
        {},
        radar,
        {},
        offline_db_date="2026-12-21",
    )
    pairs = {(edge["source"], edge["target"]) for edge in topology["edges"]}
    assert ("agent:planner", "tool:search") in pairs
    assert ("agent:planner", "tool:writer") in pairs
    assert not any(source == "agent:worker" for source, _ in pairs)
    inferred = [
        edge for edge in topology["edges"] if edge["target"].startswith("tool:")
    ]
    assert inferred and all(edge["confidence"] == "inferred" for edge in inferred)


def test_ecosystem_normalization_and_defaults():
    assert "PyPI" in DEFAULT_OSV_ECOSYSTEMS
    assert "crates.io" in DEFAULT_OSV_ECOSYSTEMS
    bom = {
        "components": [
            {"purl": "pkg:npm/a@1.0.0"},
            {"purl": "pkg:pypi/requests@2.0.0"},
            {"purl": "pkg:golang/example.com/x@v1.0.0"},
            {"purl": "pkg:cargo/serde@1.0.0"},
            {"purl": "pkg:maven/org.example/lib@1.0"},
        ]
    }
    assert pipeline.bom_ecosystems(bom) == {"npm", "PyPI", "Go", "crates.io", "Maven"}

    layout = AibomLayout(ROOT / "tests" / "fixtures" / "aibom" / "cache-check")
    missing = pipeline.missing_ecosystem_caches(bom, layout)
    assert missing == ["Go", "Maven", "PyPI", "crates.io", "npm"]


def test_risk_centric_pruning_keeps_all_risk_nodes_without_node_limit():
    nodes = {
        "agent:a": {
            "id": "agent:a",
            "layer": 0,
            "kind": "agent",
            "label": "a",
            "vulns": [],
            "risk_tags": [],
            "risk_level": None,
        },
        "pkg:npm/risky@1.0.0": {
            "id": "pkg:npm/risky@1.0.0",
            "layer": 2,
            "kind": "dependency",
            "label": "risky",
            "version": "1.0.0",
            "ecosystem": "npm",
            "boundary": "separate",
            "vulns": [{"id": "GHSA-risk", "severity": "H"}],
            "risk_tags": [],
            "risk_level": None,
        },
    }
    edges = [
        {
            "source": "agent:a",
            "target": "pkg:npm/risky@1.0.0",
            "kind": "direct",
            "confidence": "separate_boundary",
            "evidence": [],
        }
    ]
    for index in range(120):
        node_id = f"pkg:npm/harmless-{index}@1.0.0"
        nodes[node_id] = {
            "id": node_id,
            "layer": 2,
            "kind": "dependency",
            "label": f"harmless-{index}",
            "version": "1.0.0",
            "ecosystem": "npm",
            "boundary": "same",
            "vulns": [],
            "risk_tags": [],
            "risk_level": None,
        }
        edges.append(
            {
                "source": "agent:a",
                "target": node_id,
                "kind": "direct",
                "confidence": "manifest",
                "evidence": [],
            }
        )
    graph = {
        "nodes": nodes,
        "edges": edges,
        "in_scope_nodes": {"agent:a"},
        "edge_in_scope": set(),
        "primary_agent": "agent:a",
        "repo": "x",
        "framework": "langgraph",
        "frameworks": ["langgraph"],
        "offline_db_date": "2026-12-21",
        "summary_base": {
            "components": 121,
            "vulns": 1,
            "kev_count": 0,
            "risk_paths": 0,
            "tool_risks": 0,
        },
        "risk_paths": [],
    }
    topology = fusion.finalize_topology(graph)
    visible = {node["id"] for node in topology["nodes"]}
    assert "pkg:npm/risky@1.0.0" in visible
    assert len(visible) == 2
    assert len(topology["meta"]["hidden_components"]) == 120
    assert all(
        item["reason"] == "harmless_direct"
        for item in topology["meta"]["hidden_components"]
    )
    assert all(
        item["reason"] != "node_limit"
        for item in topology["meta"]["hidden_components"]
    )
