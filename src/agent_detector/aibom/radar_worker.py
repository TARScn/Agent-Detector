#!/usr/bin/env python
"""Standalone multi-framework agentic-radar worker for the AI-BOM venv.

This file must not import the main ``agent_detector`` package: it runs with the
dedicated ``agentic-radar`` virtualenv Python, which does not install the app.
MCP configuration parsing lives in the main process generic analyzer so this
worker only normalizes framework analysis output.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

FRAMEWORK_ANALYZERS = {
    "langgraph": "LangGraphAnalyzer",
    "crewai": "CrewAIAnalyzer",
    "autogen": "AutogenAgentChatAnalyzer",
    "openai_agents": "OpenAIAgentsAnalyzer",
    "n8n": "N8nAnalyzer",
}
FRAMEWORK_ALIASES = {
    "langchain": "langgraph",
    "langgraph": "langgraph",
    "crewai": "crewai",
    "crew": "crewai",
    "autogen": "autogen",
    "autogen-agentchat": "autogen",
    "autogen_agentchat": "autogen",
    "pyautogen": "autogen",
    "openai-agents": "openai_agents",
    "openai_agents": "openai_agents",
    "openaiagents": "openai_agents",
    "n8n": "n8n",
}
SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    "dist",
    "build",
    "target",
    "coverage",
}
MAX_DETECT_FILES = 800
MAX_DETECT_BYTES = 300_000


def log(message: str) -> None:
    print(f"[radar] {message}", flush=True)


def write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def canonical_framework(value: str) -> str | None:
    return FRAMEWORK_ALIASES.get(value.strip().lower())


def load_bom_names(path: Path | None) -> set[str]:
    if path is None or not path.is_file():
        return set()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return set()
    names: set[str] = set()
    for component in data.get("components") or []:
        if not isinstance(component, dict):
            continue
        for field in ("name", "purl"):
            value = str(component.get(field) or "").lower()
            if value:
                names.add(value)
    return names


def _iter_files(root: Path, suffixes: set[str], limit: int = MAX_DETECT_FILES):
    count = 0
    for current, dirs, files in os_walk(root):
        for name in sorted(files):
            path = Path(current) / name
            if path.suffix.lower() not in suffixes:
                continue
            count += 1
            if count > limit:
                return
            yield path


def os_walk(root: Path):
    import os

    for current, dirs, files in os.walk(root):
        dirs[:] = sorted(name for name in dirs if name not in SKIP_DIRS)
        yield current, dirs, files


def _read_limited(path: Path, limit: int = MAX_DETECT_BYTES) -> str | None:
    try:
        if path.stat().st_size > limit:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def detect_frameworks(repo: Path, bom_names: set[str]) -> list[str]:
    detected: set[str] = set()
    joined = " ".join(sorted(bom_names))

    def has(*needles: str) -> bool:
        return any(needle in joined for needle in needles)

    if has("langgraph") or has("langchain"):
        detected.add("langgraph")
    if has("crewai"):
        detected.add("crewai")
    if has("autogen"):
        detected.add("autogen")
    if has("openai-agents", "openai_agents", "openai/agents"):
        detected.add("openai_agents")

    # Source fingerprints cover projects without a lockfile/BOM entry.
    for path in _iter_files(repo, {".py", ".js", ".ts", ".mjs", ".cjs"}):
        text = _read_limited(path, 180_000)
        if not text:
            continue
        lowered = text.lower()
        if "langgraph" in lowered or "stategraph(" in lowered:
            detected.add("langgraph")
        if "from crewai" in lowered or "import crewai" in lowered:
            detected.add("crewai")
        if "autogen" in lowered:
            detected.add("autogen")
        if "from agents import" in lowered or "openai-agents" in lowered:
            detected.add("openai_agents")

    for path in _iter_files(repo, {".json"}, limit=300):
        text = _read_limited(path, 500_000)
        if not text:
            continue
        try:
            data = json.loads(text)
        except ValueError:
            continue
        if isinstance(data, dict) and isinstance(data.get("nodes"), list) and isinstance(
            data.get("connections"), dict
        ):
            detected.add("n8n")
            break

    return sorted(detected)


def _import_analyzer(class_name: str):
    import agentic_radar.analysis as analysis_module

    analyzer_cls = getattr(analysis_module, class_name, None)
    if analyzer_cls is None:
        raise ImportError(f"agentic_radar.analysis 缺少 {class_name}")
    return analyzer_cls


def _run_analyzer(repo: Path, framework: str, warnings: list[str]) -> dict[str, Any] | None:
    from agentic_radar.mapper import map_vulnerabilities
    from agentic_radar.utils import sanitize_graph

    class_name = FRAMEWORK_ANALYZERS[framework]
    try:
        analyzer = _import_analyzer(class_name)()
        graph = analyzer.analyze(str(repo))
        sanitize_graph(graph)
        map_vulnerabilities(graph)
        raw = graph.model_dump(mode="json")
        if isinstance(raw, dict):
            return raw
        warnings.append(f"{framework}: 分析结果不是对象")
    except Exception as exc:  # noqa: BLE001 - arbitrary work directories may not match a framework
        message = f"{framework}: 分析失败: {exc}"
        warnings.append(message)
        print(f"[radar] warning: {message}", file=sys.stderr, flush=True)
    return None


def _merge_raw_agents(raw_agents: list[dict[str, Any]], framework: str, agents: list[dict[str, Any]], index: dict[str, dict[str, Any]]) -> None:
    for raw in raw_agents or []:
        if not isinstance(raw, dict):
            continue
        name = str(raw.get("name") or "agent")
        agent_id = f"agent:{name}"
        item = {
            "id": agent_id,
            "name": name,
            "node_type": "agent",
            "llm": str(raw.get("llm") or ""),
            "system_prompt": str(raw.get("system_prompt") or ""),
            "is_guardrail": bool(raw.get("is_guardrail", False)),
            "vulnerabilities": raw.get("vulnerabilities") or [],
            "framework": framework,
        }
        existing = index.get(agent_id)
        if existing is None:
            agents.append(item)
            index[agent_id] = item
            continue
        for field in ("llm", "system_prompt"):
            if not existing.get(field) and item.get(field):
                existing[field] = item[field]
        existing["is_guardrail"] = bool(existing.get("is_guardrail")) or item["is_guardrail"]
        existing["vulnerabilities"] = _merge_list(
            existing.get("vulnerabilities") or [], item["vulnerabilities"], key=("name",)
        )


def _merge_list(left: list[Any], right: list[Any], *, key: tuple[str, ...]) -> list[Any]:
    result: list[Any] = []
    seen: set[tuple[Any, ...]] = set()
    for item in [*left, *right]:
        if isinstance(item, dict):
            marker = tuple(item.get(name) for name in key)
        else:
            marker = (str(item),)
        if marker in seen:
            continue
        seen.add(marker)
        result.append(item)
    return result


def _normalize(
    repo: Path,
    framework_results: list[tuple[str, dict[str, Any]]],
    warnings: list[str],
) -> dict[str, Any]:
    agents: list[dict[str, Any]] = []
    agent_index: dict[str, dict[str, Any]] = {}
    tools: list[dict[str, Any]] = []
    tool_index: dict[str, dict[str, Any]] = {}
    mcp_servers: list[dict[str, Any]] = []
    mcp_index: dict[str, dict[str, Any]] = {}
    graph_nodes: list[dict[str, Any]] = []
    graph_edges: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    edge_seen: set[tuple[str, str, str, str]] = set()
    prompts: list[dict[str, Any]] = []
    models: list[dict[str, Any]] = []

    for framework, raw in framework_results:
        _merge_raw_agents(raw.get("agents") or [], framework, agents, agent_index)
        raw_nodes = raw.get("nodes") or []
        raw_tools = list(raw.get("tools") or [])
        # Some analyzers only expose tools through graph nodes.
        known_tool_names = {str(item.get("name") or "") for item in raw_tools if isinstance(item, dict)}
        for node in raw_nodes:
            if not isinstance(node, dict):
                continue
            node_type = str(node.get("node_type") or "")
            if node_type in {"tool", "custom_tool"} and str(node.get("name") or "") not in known_tool_names:
                raw_tools.append(node)
                known_tool_names.add(str(node.get("name") or ""))

        for tool in raw_tools:
            if not isinstance(tool, dict):
                continue
            name = str(tool.get("name") or "unnamed_tool")
            tool_id = f"tool:{name}"
            vulnerabilities = tool.get("vulnerabilities") or []
            category = tool.get("category")
            risk_level = None
            if vulnerabilities:
                risk_level = "H" if category == "code_interpreter" else "M"
            item = {
                "id": tool_id,
                "name": name,
                "node_type": tool.get("node_type") or "tool",
                "category": category,
                "description": tool.get("description") or "",
                "vulnerabilities": vulnerabilities,
                "risk_level": risk_level,
                "framework": framework,
            }
            existing = tool_index.get(tool_id)
            if existing is None:
                tools.append(item)
                tool_index[tool_id] = item
                continue
            existing["vulnerabilities"] = _merge_list(
                existing.get("vulnerabilities") or [], vulnerabilities, key=("name",)
            )
            if existing.get("risk_level") is None and risk_level is not None:
                existing["risk_level"] = risk_level
            if not existing.get("description") and item.get("description"):
                existing["description"] = item["description"]

        for node in raw_nodes:
            if not isinstance(node, dict) or str(node.get("node_type") or "") != "mcp_server":
                continue
            name = str(node.get("name") or "mcp_server")
            mcp_id = f"mcp:{name}"
            if mcp_id in mcp_index:
                continue
            item = {
                "id": mcp_id,
                "name": name,
                "command": "",
                "args": [],
                "package_name": None,
                "package_version": None,
                "package_spec": None,
                "package_ecosystem": None,
                "transport": "unknown",
                "url": None,
                "env_keys": [],
                "mount_paths": [],
                "source": "agentic-radar",
                "description": node.get("description") or "",
                "framework": framework,
            }
            mcp_servers.append(item)
            mcp_index[mcp_id] = item

        graph_nodes = _merge_list(graph_nodes, raw_nodes, key=("node_type", "name"))
        graph_edges = _merge_list(graph_edges, raw.get("edges") or [], key=("start", "end", "condition"))

        # Map framework graph edges only when both endpoints resolve to known
        # Agent/Tool/MCP nodes. START/tools/END and other basic nodes are skipped.
        name_to_id: dict[str, str] = {}
        for agent in agents:
            name_to_id[str(agent.get("name"))] = agent["id"]
        for tool in tools:
            name_to_id[str(tool.get("name"))] = tool["id"]
        for mcp in mcp_servers:
            name_to_id[str(mcp.get("name"))] = mcp["id"]
        for node in raw_nodes:
            if not isinstance(node, dict):
                continue
            node_type = str(node.get("node_type") or "")
            name = str(node.get("name") or "")
            if not name:
                continue
            if node_type == "agent":
                name_to_id[name] = f"agent:{name}"
            elif node_type in {"tool", "custom_tool"}:
                name_to_id[name] = f"tool:{name}"
            elif node_type == "mcp_server":
                name_to_id[name] = f"mcp:{name}"
        for edge in raw.get("edges") or []:
            if not isinstance(edge, dict):
                continue
            start = name_to_id.get(str(edge.get("start") or ""))
            end = name_to_id.get(str(edge.get("end") or ""))
            if not start or not end or start == end:
                continue
            key = (start, end, "framework_ast", "framework_ast")
            if key in edge_seen:
                continue
            edge_seen.add(key)
            edges.append(
                {
                    "source": start,
                    "target": end,
                    "kind": "framework_ast",
                    "confidence": "framework_ast",
                }
            )

        for agent in raw.get("agents") or []:
            if not isinstance(agent, dict):
                continue
            prompt_text = str(agent.get("system_prompt") or "").strip()
            if prompt_text:
                truncated = len(prompt_text) > 1000
                prompts.append(
                    {
                        "agent": str(agent.get("name") or ""),
                        "file": None,
                        "line": None,
                        "text": prompt_text[:1000],
                        "truncated": truncated,
                        "weaknesses": [],
                        "source": f"agentic_radar:{framework}",
                    }
                )
            model_name = str(agent.get("llm") or "").strip()
            if model_name:
                models.append(
                    {
                        "name": model_name,
                        "file": None,
                        "line": None,
                        "source": f"agentic_radar:{framework}",
                    }
                )

    if not agents:
        agents = [
            {
                "id": f"agent:{repo.name}",
                "name": repo.name,
                "node_type": "agent",
                "llm": "",
                "system_prompt": "",
                "is_guardrail": False,
                "vulnerabilities": [],
                "framework": "",
            }
        ]
    if not tools and not mcp_servers and not agents:
        warnings.append("未识别到 Agent 框架或工具")

    return {
        "framework": framework_results[0][0] if framework_results else "unknown",
        "frameworks": [framework for framework, _ in framework_results],
        "source": "",
        "repo": repo.name,
        "agents": agents,
        "tools": tools,
        "mcp_servers": mcp_servers,
        "prompts": prompts,
        "models": models,
        "entry_points": [],
        "graph_nodes": graph_nodes,
        "graph_edges": graph_edges,
        "edges": edges,
        "warnings": warnings,
    }


def extract(repo: Path, *, bom_path: Path | None = None, frameworks: list[str] | None = None) -> dict[str, Any]:
    try:
        from agentic_radar import __version__ as radar_version
    except ImportError as exc:  # pragma: no cover - environment setup guard
        raise SystemExit(
            "agentic-radar is not available in this interpreter "
            f"(missing: {exc})"
        )

    warnings: list[str] = []
    requested = [canonical_framework(item) for item in (frameworks or [])]
    selected = sorted({item for item in requested if item})
    if not selected:
        selected = detect_frameworks(repo, load_bom_names(bom_path))
    if not selected:
        warnings.append("未检测到支持的 Agent 框架")

    results: list[tuple[str, dict[str, Any]]] = []
    for framework in selected:
        raw = _run_analyzer(repo, framework, warnings)
        if raw is not None:
            results.append((framework, raw))

    data = _normalize(repo, results, warnings)
    data["source"] = f"agentic-radar {radar_version}"
    return data


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--bom", type=Path, default=None)
    parser.add_argument("--frameworks", default="")
    args = parser.parse_args()
    frameworks = [item for item in args.frameworks.split(",") if item.strip()]
    data = extract(args.repo.resolve(), bom_path=args.bom, frameworks=frameworks)
    write_json(args.out, data)
    risky = [tool["name"] for tool in data["tools"] if tool.get("risk_level")]
    log(
        f"radar graph: {len(data['agents'])} agents, {len(data['tools'])} tools, "
        f"{len(data['mcp_servers'])} MCP servers, {len(risky)} risky tools, "
        f"frameworks={','.join(data['frameworks']) or 'none'}"
    )


if __name__ == "__main__":
    main()
