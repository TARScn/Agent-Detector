"""Tests for the standalone multi-framework radar worker helpers."""
from __future__ import annotations

import json

from agent_detector.aibom import radar_worker


def test_framework_aliases_and_detection(tmp_path):
    assert radar_worker.canonical_framework("openai-agents") == "openai_agents"
    assert radar_worker.canonical_framework("autogen-agentchat") == "autogen"
    assert radar_worker.canonical_framework("langchain") == "langgraph"
    assert radar_worker.canonical_framework("unknown") is None

    detected = radar_worker.detect_frameworks(
        tmp_path, {"pkg:pypi/langgraph@0.2.0", "pkg:pypi/crewai@0.1.0"}
    )
    assert {"langgraph", "crewai"}.issubset(set(detected))

    workflow = {"nodes": [{"name": "Start"}], "connections": {"Start": {"main": []}}}
    (tmp_path / "workflow.json").write_text(json.dumps(workflow), encoding="utf-8")
    assert "n8n" in radar_worker.detect_frameworks(tmp_path, set())


def test_normalize_keeps_real_edges_without_full_connections(tmp_path):
    raw = {
        "agents": [{"name": "planner", "llm": "gpt-4o", "system_prompt": "be safe"}],
        "tools": [{"name": "search", "node_type": "tool"}],
        "nodes": [
            {"node_type": "agent", "name": "planner"},
            {"node_type": "tool", "name": "search"},
            {"node_type": "basic", "name": "START"},
        ],
        "edges": [
            {"start": "planner", "end": "search", "condition": "tool_call"},
            {"start": "START", "end": "planner", "condition": None},
        ],
    }
    data = radar_worker._normalize(tmp_path, [("openai_agents", raw)], [])
    assert data["framework"] == "openai_agents"
    assert data["frameworks"] == ["openai_agents"]
    assert data["agents"][0]["id"] == "agent:planner"
    assert data["agents"][0]["system_prompt"] == "be safe"
    assert data["edges"] == [
        {
            "source": "agent:planner",
            "target": "tool:search",
            "kind": "framework_ast",
            "confidence": "framework_ast",
        }
    ]
    assert data["prompts"][0]["text"] == "be safe"
    assert data["models"][0]["name"] == "gpt-4o"


def test_normalize_adds_no_edges_when_framework_has_none(tmp_path):
    raw = {
        "agents": [{"name": "agent"}],
        "tools": [{"name": "shell"}, {"name": "reader"}],
        "nodes": [],
        "edges": [],
    }
    data = radar_worker._normalize(tmp_path, [("langgraph", raw)], [])
    assert data["edges"] == []
    assert len(data["tools"]) == 2
