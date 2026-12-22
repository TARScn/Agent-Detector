"""Tests for ranked dangerous paths and the red-team dossier."""
from __future__ import annotations

import copy
import json

from agent_detector.aibom import attack_paths


def _graph():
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
        "tool:shell": {
            "id": "tool:shell",
            "layer": 1,
            "kind": "tool",
            "label": "shell",
            "file": "agent.py",
            "line": 3,
            "args": ["command"],
            "capabilities": ["untrusted_web", "exec_shell"],
            "sink_evidence": [
                {
                    "kind": "exec_shell",
                    "line": 5,
                    "call": "subprocess.run",
                    "severity": "C",
                    "detail": "subprocess.run(command, shell=True)",
                }
            ],
            "confidence": "verified_code",
            "risk_level": "C",
            "vulns": [],
            "risk_tags": ["exec_shell · C"],
        },
        "mcp:fs": {
            "id": "mcp:fs",
            "layer": 1,
            "kind": "mcp",
            "label": "fs",
            "file": ".mcp.json",
            "line": None,
            "env_keys": ["API_TOKEN"],
            "mount_paths": ["/workspace"],
            "url": None,
            "source": ".mcp.json",
            "transport": "stdio",
            "package_spec": "demo@1.0.0",
            "vulns": [],
            "risk_tags": [],
            "risk_level": None,
        },
        "pkg:npm/demo@1.0.0": {
            "id": "pkg:npm/demo@1.0.0",
            "layer": 2,
            "kind": "dependency",
            "label": "demo",
            "boundary": "same",
            "file": "package-lock.json",
            "vulns": [],
        },
        "pkg:npm/minimist@1.2.5": {
            "id": "pkg:npm/minimist@1.2.5",
            "layer": 3,
            "kind": "dependency",
            "label": "minimist",
            "version": "1.2.5",
            "ecosystem": "npm",
            "boundary": "same",
            "file": "package-lock.json",
            "vulns": [
                {
                    "id": "GHSA-test",
                    "cve": "CVE-2020-0001",
                    "aliases": [],
                    "severity": "H",
                    "score": 7.5,
                    "is_kev": True,
                    "fixed": "1.2.6",
                    "fixed_versions": ["1.2.6"],
                }
            ],
        },
        "pkg:npm/separate@1.0.0": {
            "id": "pkg:npm/separate@1.0.0",
            "layer": 2,
            "kind": "dependency",
            "label": "separate",
            "boundary": "separate",
            "file": "frontend/package-lock.json",
            "vulns": [
                {
                    "id": "GHSA-sep",
                    "cve": "CVE-2020-9999",
                    "aliases": [],
                    "severity": "C",
                    "score": 9.8,
                    "is_kev": True,
                    "fixed": "2.0.0",
                    "fixed_versions": ["2.0.0"],
                }
            ],
        },
    }
    edges = [
        {
            "source": "agent:a",
            "target": "tool:shell",
            "kind": "semantic",
            "confidence": "inferred",
            "evidence": [],
        },
        {
            "source": "agent:a",
            "target": "mcp:fs",
            "kind": "semantic",
            "confidence": "inferred",
            "evidence": [],
        },
        {
            "source": "mcp:fs",
            "target": "pkg:npm/demo@1.0.0",
            "kind": "direct",
            "confidence": "mcp_runtime",
            "evidence": [{"file": None, "line": None, "detail": "MCP package demo@1.0.0"}],
        },
        {
            "source": "pkg:npm/demo@1.0.0",
            "target": "pkg:npm/minimist@1.2.5",
            "kind": "transitive",
            "confidence": "manifest",
            "evidence": [],
        },
        {
            "source": "agent:a",
            "target": "pkg:npm/separate@1.0.0",
            "kind": "direct",
            "confidence": "separate_boundary",
            "evidence": [],
        },
    ]
    return {
        "nodes": nodes,
        "edges": edges,
        "primary_agent": "agent:a",
        "repo": "demo",
        "framework": "langgraph",
        "frameworks": ["langgraph"],
    }


def _analysis():
    return {
        "repo": "demo",
        "frameworks": ["langgraph"],
        "prompts": [
            {
                "agent": "a",
                "file": "agent.py",
                "line": 1,
                "text": None,
                "truncated": False,
                "weaknesses": ["missing_explicit_system_prompt", "no_tool_approval_guardrail"],
                "source": "inferred",
            }
        ],
        "models": [{"name": "gpt-4o", "file": "agent.py", "line": 2}],
        "entry_points": [{"kind": "graph", "symbol": "graph", "file": "agent.py", "line": 9}],
        "mcp_servers": [
            {
                "id": "mcp:fs",
                "name": "fs",
                "transport": "stdio",
                "package_spec": "demo@1.0.0",
                "url": None,
                "env_keys": ["API_TOKEN"],
                "mount_paths": ["/workspace"],
                "source": ".mcp.json",
            }
        ],
    }


def test_direct_sink_lethal_trifecta_supply_chain_and_mcp_paths():
    dossier = attack_paths.build_dossier(
        _graph(),
        _analysis(),
        generated_at="2026-12-21T08:00:00+00:00",
    )
    assert dossier["schema_version"] == 2
    assert dossier["generated_at"] == "2026-12-21T08:00:00+00:00"
    assert dossier["target"]["repo"] == "demo"
    assert dossier["target"]["frameworks"] == ["langgraph"]
    assert dossier["target"]["models"][0]["name"] == "gpt-4o"
    assert dossier["target"]["mcp_exposure"][0]["env_keys"] == ["API_TOKEN"]
    assert dossier["target"]["system_prompts"][0]["weaknesses"]

    by_class: dict[str, list[dict]] = {}
    for path in dossier["risk_paths"]:
        by_class.setdefault(path["path_class"], []).append(path)

    direct = next(
        path
        for path in by_class["direct_high_priv_sink"]
        if path["chain"] == ["agent:a", "tool:shell"]
    )
    assert direct["score"] == 75
    assert direct["severity"] == "C"
    assert direct["confidence"] == "verified_code"
    assert direct["title"] == "shell 暴露系统命令执行风险"
    assert direct["assessment_guidance"]["target_component"] == "shell"
    assert direct["assessment_guidance"]["controllable_args"] == ["command"]
    assert direct["evidence"][0]["call_snippet"] == "subprocess.run(command, shell=True)"
    assert direct["evidence"][0]["controllable_args"] == ["command"]

    lethal = next(
        path
        for path in by_class["lethal_trifecta"]
        if path["chain"] == ["agent:a", "tool:shell"]
    )
    assert lethal["score"] == 95
    assert lethal["severity"] == "C"
    assert lethal["confidence"] == "verified_code"
    assert lethal["title"] == "经 shell 注入可触发 shell 系统命令执行"
    assert any(item.get("call_snippet") for item in lethal["evidence"])
    assert any(item.get("source_tool") == "shell" for item in lethal["evidence"])

    supply = [
        path
        for path in by_class["reachable_supply_chain_cve"]
        if path["chain"][-1] == "pkg:npm/minimist@1.2.5"
    ]
    assert len(supply) == 1
    assert supply[0]["confidence"] == "mcp_runtime"
    assert supply[0]["severity"] == "H"
    assert supply[0]["score"] == round(65 * 0.9 + 10)
    assert supply[0]["chain"] == [
        "agent:a",
        "mcp:fs",
        "pkg:npm/demo@1.0.0",
        "pkg:npm/minimist@1.2.5",
    ]
    assert "1.2.6" in supply[0]["assessment_guidance"]["remediation"]
    assert supply[0]["title"] == "minimist 存在在野利用漏洞 CVE-2020-0001"
    supply_evidence = supply[0]["evidence"][0]
    assert supply_evidence["source_file"] == "package-lock.json"
    assert supply_evidence["vuln_id"] == "CVE-2020-0001"
    assert supply_evidence["cve"] == "CVE-2020-0001"
    assert supply_evidence["fixed"] == "1.2.6"
    assert supply_evidence["is_kev"] is True

    mcp = by_class["mcp_privilege_exposure"][0]
    assert mcp["confidence"] == "mcp_runtime"
    assert mcp["severity"] == "C"
    assert mcp["score"] == round(50 * 0.9 + 10 + 10)
    assert mcp["title"] == "MCP fs 透传敏感环境变量且挂载本地目录"
    assert "API_TOKEN" in mcp["evidence"][0]["detail"]
    mcp_evidence = mcp["evidence"][0]
    assert mcp_evidence["source_file"] == ".mcp.json"
    assert mcp_evidence["mount_paths"] == ["/workspace"]
    assert mcp_evidence["env_keys"] == ["API_TOKEN"]
    assert mcp_evidence["remote_url"] is None
    assert mcp_evidence["downstream_vuln_count"] == 1
    assert mcp_evidence["downstream_max_severity"] == "H"
    assert "mount_paths=" not in mcp_evidence["detail"]
    assert "env_keys=" not in mcp_evidence["detail"]

    # A separate-boundary dependency stays out of the high-confidence paths.
    assert all(
        "pkg:npm/separate@1.0.0" not in path["chain"] for path in dossier["risk_paths"]
    )
    ids = [path["id"] for path in dossier["risk_paths"]]
    assert ids == [f"RP-{index:03d}" for index in range(1, len(ids) + 1)]
    scores = [path["score"] for path in dossier["risk_paths"]]
    assert scores == sorted(scores, reverse=True)


def test_dossier_truncates_prompts_and_never_contains_env_values():
    analysis = _analysis()
    analysis["prompts"] = [
        {
            "agent": "a",
            "file": "agent.py",
            "line": 1,
            "text": "x" * 2000,
            "truncated": False,
            "weaknesses": [],
            "source": "python_ast",
        }
    ]
    analysis["mcp_servers"][0]["env_keys"] = ["API_TOKEN"]
    dossier = attack_paths.build_dossier(
        _graph(),
        analysis,
        generated_at="2026-12-21T08:00:00+00:00",
    )
    prompt = dossier["target"]["system_prompts"][0]
    assert len(prompt["text"]) == 1000
    assert prompt["truncated"] is True
    serialized = json.dumps(dossier, ensure_ascii=False)
    assert "env-secret" not in serialized
    assert "API_TOKEN" in serialized


def test_empty_graph_produces_valid_dossier():
    dossier = attack_paths.build_dossier(
        {"nodes": {}, "edges": [], "primary_agent": "agent:x", "repo": "empty"},
        {"repo": "empty", "prompts": [], "models": [], "entry_points": [], "mcp_servers": []},
        generated_at="2026-12-21T08:00:00+00:00",
    )
    assert dossier["risk_paths"] == []
    assert dossier["target"]["repo"] == "empty"
    assert dossier["target"]["frameworks"] == []


def test_mcp_title_uses_mount_and_severe_downstream_reason():
    graph = copy.deepcopy(_graph())
    graph["nodes"]["mcp:fs"]["env_keys"] = []
    graph["nodes"]["mcp:fs"]["url"] = None
    graph["nodes"]["pkg:npm/minimist@1.2.5"]["vulns"][0]["severity"] = "C"
    dossier = attack_paths.build_dossier(
        graph,
        _analysis(),
        generated_at="2026-12-21T08:00:00+00:00",
    )
    mcp = next(
        path
        for path in dossier["risk_paths"]
        if path["path_class"] == "mcp_privilege_exposure"
    )
    assert mcp["title"] == "MCP fs 挂载本地目录且下游依赖含严重漏洞"
    assert mcp["evidence"][0]["downstream_max_severity"] == "C"
    assert mcp["evidence"][0]["downstream_vuln_count"] == 1
