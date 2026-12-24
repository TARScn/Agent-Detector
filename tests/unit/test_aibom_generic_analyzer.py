"""Tests for the standard-library generic static analyzer."""
from __future__ import annotations

import json
from pathlib import Path

from agent_detector.aibom import generic_analyzer

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "tests" / "fixtures" / "aibom" / "demo-langgraph-agent"


def test_fixture_analysis_finds_tools_sinks_and_prompt_gaps():
    result = generic_analyzer.analyze_repo(FIXTURE)
    tools = {tool["name"]: tool for tool in result["tools"]}

    shell = tools["execute_shell"]
    assert shell["risk_level"] == "C"
    assert shell["capabilities"] == ["exec_shell"]
    assert shell["sink_evidence"][0]["kind"] == "exec_shell"
    assert shell["sink_evidence"][0]["line"] == 23
    assert shell["file"] == "agent.py"
    assert shell["confidence"] == "verified_code"

    reader = tools["read_workspace_file"]
    assert reader["risk_level"] == "H"
    assert reader["sink_evidence"][0]["kind"] == "fs_read_unrestricted"
    assert reader["sink_evidence"][0]["line"] == 29

    assert result["mcp_servers"] == [
        {
            "id": "mcp:filesystem",
            "name": "filesystem",
            "command": "npx",
            "args": ["-y", "demo-mcp-server@1.0.0", "/workspace"],
            "package_name": "demo-mcp-server",
            "package_version": "1.0.0",
            "package_spec": "demo-mcp-server@1.0.0",
            "package_ecosystem": "npm",
            "transport": "stdio",
            "url": None,
            "env_keys": [],
            "mount_paths": ["/workspace"],
            "source": ".mcp.json",
            "description": "",
        }
    ]
    assert result["prompts"]
    weaknesses = set(result["prompts"][0]["weaknesses"])
    assert "missing_explicit_system_prompt" in weaknesses
    assert "no_tool_approval_guardrail" in weaknesses
    assert result["models"][0]["name"] == "gpt-4o-mini"
    assert result["models"][0]["line"] == 36
    assert any(entry["symbol"] == "graph" for entry in result["entry_points"])


def test_python_ast_detects_sources_sinks_prompts_and_models(tmp_path):
    (tmp_path / "agent.py").write_text(
        """
import os
import pickle
import subprocess
import yaml
from langchain_core.messages import SystemMessage
from langchain_openai import ChatOpenAI
from langchain_core.tools import tool

llm = ChatOpenAI(model="gpt-4o")

def setup(name):
    return SystemMessage(content=f"You are {name}")

@tool
def run_shell(command: str):
    return subprocess.check_output(command, shell=True)

@tool
def read_file(path: str):
    return open(path, "r").read()

@tool
def load_blob(blob: str):
    return pickle.loads(blob)

@tool
def load_yaml(blob: str):
    return yaml.load(blob)

@tool
def load_yaml_safe(blob: str):
    return yaml.load(blob, Loader=yaml.SafeLoader)

@tool
def query(cursor, value: str):
    cursor.execute(f"select * from t where x = {value}")

@tool
def fetch(url: str):
    import requests
    return requests.get(url)

@tool
def env_value():
    return os.getenv("API_TOKEN")
""".strip(),
        encoding="utf-8",
    )
    result = generic_analyzer.analyze_repo(tmp_path)
    tools = {tool["name"]: tool for tool in result["tools"]}

    assert tools["run_shell"]["sink_evidence"][0]["kind"] == "exec_shell"
    assert tools["run_shell"]["sink_evidence"][0]["severity"] == "C"
    assert tools["read_file"]["sink_evidence"][0]["kind"] == "fs_read_unrestricted"
    assert tools["load_blob"]["sink_evidence"][0]["kind"] == "unsafe_deser"
    assert tools["load_yaml"]["sink_evidence"][0]["kind"] == "unsafe_deser"
    assert "unsafe_deser" not in [item["kind"] for item in tools["load_yaml_safe"]["sink_evidence"]]
    assert tools["query"]["sink_evidence"][0]["kind"] == "sql_exec"
    assert tools["fetch"]["sink_evidence"][0]["kind"] == "network_egress"
    assert "untrusted_web" in tools["fetch"]["capabilities"]
    assert tools["env_value"]["sink_evidence"][0]["kind"] == "secret_access"

    assert result["models"][0]["name"] == "gpt-4o"
    assert any(
        "dynamic_interpolation_in_system_prompt" in prompt["weaknesses"]
        for prompt in result["prompts"]
    )


def test_mcp_config_discovery_redacts_secrets(tmp_path):
    (tmp_path / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "filesystem": {
                        "command": "npx",
                        "args": ["--token", "arg-secret-value", "-y", "server@1.0.0", "/workspace"],
                        "env": {"API_TOKEN": "env-secret-value", "SAFE_MODE": "1"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / ".cursor").mkdir()
    (tmp_path / ".cursor" / "mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "remote": {
                        "type": "sse",
                        "url": "https://user:pass@example.com/sse?token=url-secret-value",
                        "env": {"PASSWORD": "another-secret"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / ".vscode").mkdir()
    (tmp_path / ".vscode" / "mcp.json").write_text(
        json.dumps(
            {
                "servers": {
                    "vscode-server": {
                        "command": "uvx",
                        "args": ["--from", "mcp-server-pkg@2.0.0", "serve", "/data"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    result = generic_analyzer.analyze_repo(tmp_path)
    servers = {server["name"]: server for server in result["mcp_servers"]}
    assert set(servers) == {"filesystem", "remote", "vscode-server"}

    filesystem = servers["filesystem"]
    assert filesystem["transport"] == "stdio"
    assert filesystem["env_keys"] == ["API_TOKEN", "SAFE_MODE"]
    assert filesystem["mount_paths"] == ["/workspace"]
    assert filesystem["args"][0] == "--token"
    assert filesystem["args"][1] == "***"

    remote = servers["remote"]
    assert remote["transport"] == "sse"
    assert "user:pass" not in (remote["url"] or "")
    assert "url-secret-value" not in (remote["url"] or "")
    assert "token=***" in (remote["url"] or "")
    assert remote["env_keys"] == ["PASSWORD"]

    vscode = servers["vscode-server"]
    assert vscode["package_spec"] == "mcp-server-pkg@2.0.0"
    assert vscode["package_ecosystem"] == "pypi"
    assert vscode["mount_paths"] == ["/data"]

    serialized = json.dumps(result, ensure_ascii=False)
    for secret in ("env-secret-value", "arg-secret-value", "url-secret-value", "another-secret"):
        assert secret not in serialized


def test_js_lightweight_analysis_marks_heuristic(tmp_path):
    (tmp_path / "agent.ts").write_text(
        """
import { tool } from "langchain/tools";
export const shell = tool({
  description: "run",
  execute: async (cmd) => child_process.exec(cmd),
});
""".strip(),
        encoding="utf-8",
    )
    result = generic_analyzer.analyze_repo(tmp_path)
    tool = next(item for item in result["tools"] if item["name"] == "shell")
    assert tool["analysis_source"] == "js_regex"
    assert tool["confidence"] == "heuristic"
    assert tool["sink_evidence"][0]["kind"] == "exec_shell"
    assert tool["risk_level"] == "C"


def test_merge_analysis_combines_radar_and_generic_tool_fields():
    radar = {
        "framework": "langgraph",
        "frameworks": ["langgraph"],
        "agents": [{"id": "agent:agent", "name": "agent"}],
        "tools": [
            {
                "id": "tool:run_shell",
                "name": "run_shell",
                "node_type": "custom_tool",
                "description": "from radar",
                "vulnerabilities": [],
                "risk_level": None,
            }
        ],
        "mcp_servers": [
            {
                "id": "mcp:filesystem",
                "name": "filesystem",
                "package_name": "demo-mcp-server",
                "package_spec": "demo-mcp-server@1.0.0",
                "source": ".mcp.json",
            }
        ],
        "edges": [],
    }
    generic = {
        "tools": [
            {
                "id": "tool:run_shell",
                "name": "run_shell",
                "file": "agent.py",
                "line": 10,
                "imports": ["subprocess"],
                "capabilities": ["exec_shell"],
                "sink_evidence": [
                    {"kind": "exec_shell", "line": 12, "call": "subprocess.run", "severity": "C"}
                ],
                "risk_level": "C",
                "confidence": "verified_code",
            }
        ],
        "mcp_servers": [
            {
                "id": "mcp:filesystem",
                "name": "filesystem",
                "transport": "stdio",
                "env_keys": [],
                "mount_paths": ["/workspace"],
                "package_ecosystem": "npm",
                "source": ".mcp.json",
            }
        ],
        "prompts": [],
        "models": [],
        "entry_points": [],
        "edges": [],
    }
    merged = generic_analyzer.merge_analysis(radar, generic)
    tool = merged["tools"][0]
    assert tool["risk_level"] == "C"
    assert tool["confidence"] == "verified_code"
    assert tool["file"] == "agent.py"
    assert tool["capabilities"] == ["exec_shell"]
    assert tool["sink_evidence"][0]["line"] == 12
    mcp = merged["mcp_servers"][0]
    assert mcp["transport"] == "stdio"
    assert mcp["mount_paths"] == ["/workspace"]
    assert mcp["package_ecosystem"] == "npm"
    assert merged["frameworks"] == ["langgraph"]
