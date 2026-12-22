"""Ranked dangerous-path derivation and red-team assessment dossier output.

This module is pure standard library. It consumes the full (unpruned) fusion
graph plus the merged static-analysis graph and produces a deterministic
``redteam_dossier.json``. It never executes target code or generated tests.
"""
from __future__ import annotations

from collections import deque
from typing import Any

CONFIDENCE_WEIGHT = {
    "verified_code": 1.0,
    "mcp_runtime": 0.9,
    "framework_ast": 0.85,
    "manifest": 0.5,
    "heuristic": 0.5,
    "inferred": 0.3,
    "semantic": 0.3,
    "separate_boundary": 0.15,
}
CONFIDENCE_ORDER = [
    "verified_code",
    "mcp_runtime",
    "framework_ast",
    "manifest",
    "heuristic",
    "inferred",
    "semantic",
    "separate_boundary",
]
WEAK_CONFIDENCE = {"inferred", "semantic"}
STRONG_SUPPLY_CONFIDENCE = {"verified_code", "mcp_runtime", "framework_ast", "manifest", "heuristic"}
HIGH_PRIV_SINKS = {
    "exec_shell",
    "code_eval",
    "unsafe_deser",
    "fs_write",
    "fs_delete",
    "sql_exec",
    "secret_access",
    "network_egress",
}
SOURCE_CAPABILITIES = {"untrusted_web", "untrusted_rag", "untrusted_file"}
SINK_BASE_IMPACT = {
    "exec_shell": 65,
    "code_eval": 65,
    "unsafe_deser": 65,
    "fs_write": 50,
    "fs_delete": 50,
    "sql_exec": 50,
    "secret_access": 50,
    "fs_read_unrestricted": 35,
    "network_egress": 35,
}
SENSITIVE_ENV_WORDS = (
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "API_KEY",
    "APIKEY",
    "ACCESS_KEY",
    "PRIVATE_KEY",
    "CREDENTIAL",
    "AUTHORIZATION",
)
BROAD_MOUNT_PATHS = {"/", "/etc", "/root", "/home", "/workspace", "/var", "c:/", "c:\\"}
SEVERITY_RANK = {"C": 0, "H": 1, "M": 2, "L": 3}
MAX_PATHS = 100
MAX_PROMPT_CHARS = 1000

OWASP_BY_CLASS = {
    "lethal_trifecta": (["LLM01", "LLM06"], ["ASI02", "ASI05"]),
    "direct_high_priv_sink": (["LLM01", "LLM06"], ["ASI02", "ASI05"]),
    "reachable_supply_chain_cve": (["LLM03", "LLM06"], ["ASI02", "ASI04"]),
    "mcp_privilege_exposure": (["LLM01", "LLM06"], ["ASI02", "ASI03"]),
}

SINK_LABELS = {
    "exec_shell": "系统命令执行",
    "code_eval": "动态代码执行",
    "unsafe_deser": "不安全反序列化",
    "fs_write": "任意文件写入",
    "fs_delete": "任意文件删除",
    "fs_read_unrestricted": "无限制文件读取",
    "sql_exec": "SQL 语句执行",
    "secret_access": "敏感凭据读取",
    "network_egress": "外部网络访问 / SSRF",
    "ssrf": "外部网络访问 / SSRF",
}
SOURCE_LABELS = {
    "untrusted_web": "外部网页输入",
    "untrusted_rag": "知识库检索内容",
    "untrusted_file": "外部文件内容",
}


def _sink_label(kind: str | None) -> str:
    return SINK_LABELS.get(str(kind or ""), "高危操作")


def _source_label(capabilities: list[str] | None) -> str:
    labels = [SOURCE_LABELS[item] for item in (capabilities or []) if item in SOURCE_LABELS]
    if not labels:
        return "不可信外部输入"
    return "、".join(sorted(set(labels)))


def _vuln_identifier(vuln: dict[str, Any]) -> str:
    return str(vuln.get("cve") or vuln.get("id") or "漏洞")


def _confidence_weight(value: str | None) -> float:
    return CONFIDENCE_WEIGHT.get(str(value or "inferred"), 0.3)


def _confidence_label(value: str | None) -> str:
    text = str(value or "inferred")
    return text if text in CONFIDENCE_WEIGHT else "inferred"


def _lowest_confidence(labels: list[str]) -> str:
    if not labels:
        return "inferred"
    ordered = sorted(
        labels,
        key=lambda item: (
            _confidence_weight(item),
            CONFIDENCE_ORDER.index(item) if item in CONFIDENCE_ORDER else len(CONFIDENCE_ORDER),
        ),
    )
    return ordered[0]


def _max_severity(values: list[str | None]) -> str:
    present = [value for value in values if value in SEVERITY_RANK]
    if not present:
        return "M"
    return sorted(present, key=lambda item: SEVERITY_RANK[item])[0]


def _truncate_prompt(text: str | None) -> tuple[str | None, bool]:
    if text is None:
        return None, False
    cleaned = str(text).replace("\x00", "").strip()
    if len(cleaned) <= MAX_PROMPT_CHARS:
        return cleaned, False
    return cleaned[:MAX_PROMPT_CHARS], True


def _prompt_weaknesses(analysis: dict[str, Any]) -> list[str]:
    weaknesses: list[str] = []
    for prompt in analysis.get("prompts") or []:
        for item in prompt.get("weaknesses") or []:
            if item not in weaknesses:
                weaknesses.append(str(item))
    return sorted(weaknesses)


def _prompt_amplifier(weaknesses: list[str]) -> int:
    return 10 if weaknesses else 0


def _sensitive_env_keys(env_keys: list[str]) -> list[str]:
    result: list[str] = []
    for key in env_keys or []:
        upper = str(key).upper()
        if any(word in upper for word in SENSITIVE_ENV_WORDS):
            result.append(str(key))
    return sorted(set(result))


def _broad_mount_paths(mount_paths: list[str]) -> list[str]:
    result: list[str] = []
    for raw in mount_paths or []:
        text = str(raw).strip().replace("\\", "/").lower()
        if not text:
            continue
        if text in BROAD_MOUNT_PATHS or text.startswith("/") and text.count("/") <= 1:
            result.append(str(raw))
        elif text.startswith("/etc") or text.startswith("/root") or text.startswith("/home"):
            result.append(str(raw))
    return sorted(set(result))


def _node_label(node: dict[str, Any]) -> str:
    return str(node.get("label") or node.get("name") or node.get("id") or "component")


def _edge_index(edges: list[dict[str, Any]]) -> tuple[dict[str, list[dict[str, Any]]], dict[tuple[str, str], dict[str, Any]]]:
    outgoing: dict[str, list[dict[str, Any]]] = {}
    best: dict[tuple[str, str], dict[str, Any]] = {}
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        if edge.get("confidence") == "separate_boundary":
            continue
        source = str(edge.get("source") or "")
        target = str(edge.get("target") or "")
        if not source or not target:
            continue
        outgoing.setdefault(source, []).append(edge)
        key = (source, target)
        existing = best.get(key)
        if existing is None or _confidence_weight(edge.get("confidence")) > _confidence_weight(
            existing.get("confidence")
        ):
            best[key] = edge
    for items in outgoing.values():
        items.sort(key=lambda item: (str(item.get("target")), str(item.get("kind"))))
    return outgoing, best


def _shortest_path(
    outgoing: dict[str, list[dict[str, Any]]],
    start: str,
    target: str,
) -> list[str] | None:
    if start == target:
        return [start]
    queue = deque([start])
    parents: dict[str, str | None] = {start: None}
    while queue:
        current = queue.popleft()
        for edge in outgoing.get(current, []):
            nxt = str(edge.get("target") or "")
            if not nxt or nxt in parents:
                continue
            parents[nxt] = current
            if nxt == target:
                path: list[str] = []
                cursor: str | None = target
                while cursor is not None:
                    path.append(cursor)
                    cursor = parents.get(cursor)
                path.reverse()
                return path
            queue.append(nxt)
    return None


def _path_confidence(
    chain: list[str],
    best_edges: dict[tuple[str, str], dict[str, Any]],
    nodes: dict[str, dict[str, Any]],
    *,
    include_weak: bool = False,
) -> tuple[str, float]:
    labels: list[str] = []
    for index in range(len(chain) - 1):
        source = chain[index]
        edge = best_edges.get((source, chain[index + 1]))
        if edge is None:
            continue
        # For supply-chain paths the decisive evidence is the bridge from the
        # agent/tool/MCP layer into the dependency, not SBOM transitive edges.
        source_node = nodes.get(source) or {}
        if int(source_node.get("layer") or 0) > 1:
            continue
        confidence = _confidence_label(edge.get("confidence"))
        if confidence in WEAK_CONFIDENCE and not include_weak:
            continue
        labels.append(confidence)
    if not labels:
        return "inferred", _confidence_weight("inferred")
    label = _lowest_confidence(labels)
    return label, _confidence_weight(label)


def _tool_confidence(node: dict[str, Any]) -> str:
    explicit = node.get("confidence")
    if explicit:
        return _confidence_label(explicit)
    if node.get("analysis_source") == "python_ast":
        return "verified_code"
    if node.get("analysis_source") == "js_regex":
        return "heuristic"
    return "manifest"


def _vuln_evidence(node: dict[str, Any], vuln: dict[str, Any]) -> dict[str, Any]:
    identifiers = [str(vuln.get("id") or "")]
    if vuln.get("cve"):
        identifiers.append(str(vuln["cve"]))
    fixed = vuln.get("fixed") or (
        (vuln.get("fixed_versions") or [None])[0] if vuln.get("fixed_versions") else None
    )
    identifier = _vuln_identifier(vuln)
    detail = f"{'/'.join(item for item in identifiers if item)}"
    if vuln.get("is_kev"):
        detail += " (KEV)"
    if fixed:
        detail += f"; fixed {fixed}"
    return {
        "file": node.get("file"),
        "line": node.get("line"),
        "detail": detail,
        "source_file": node.get("file"),
        "vuln_id": identifier,
        "cve": vuln.get("cve"),
        "fixed": fixed,
        "is_kev": bool(vuln.get("is_kev")),
    }


def _clean_evidence(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    seen: set[tuple[Any, Any, Any]] = set()
    for item in items:
        if not isinstance(item, dict):
            continue
        entry = {
            key: value
            for key, value in item.items()
            if key not in {"file", "line", "detail"}
        }
        entry["file"] = item.get("file")
        entry["line"] = item.get("line")
        entry["detail"] = str(item.get("detail") or "")
        key = (entry["file"], entry["line"], entry["detail"])
        if key in seen:
            continue
        seen.add(key)
        result.append(entry)
    return result


def _normalize_target(analysis: dict[str, Any], graph: dict[str, Any]) -> dict[str, Any]:
    repo = str(analysis.get("repo") or graph.get("repo") or "target")
    frameworks = [
        str(item)
        for item in (analysis.get("frameworks") or graph.get("frameworks") or [])
        if item and item not in {"unknown", "generic"}
    ]
    if not frameworks:
        framework = str(graph.get("framework") or analysis.get("framework") or "")
        if framework and framework not in {"unknown", "generic"}:
            frameworks = [framework]

    entry_points: list[dict[str, Any]] = []
    for item in analysis.get("entry_points") or []:
        if not isinstance(item, dict):
            continue
        entry_points.append(
            {
                "kind": str(item.get("kind") or ""),
                "symbol": str(item.get("symbol") or ""),
                "file": item.get("file"),
                "line": item.get("line"),
            }
        )

    models: list[dict[str, Any]] = []
    seen_models: set[tuple[Any, Any, Any]] = set()
    for item in analysis.get("models") or []:
        if not isinstance(item, dict):
            continue
        key = (item.get("name"), item.get("file"), item.get("line"))
        if key in seen_models:
            continue
        seen_models.add(key)
        models.append(
            {
                "name": str(item.get("name") or ""),
                "file": item.get("file"),
                "line": item.get("line"),
            }
        )

    system_prompts: list[dict[str, Any]] = []
    for item in analysis.get("prompts") or []:
        if not isinstance(item, dict):
            continue
        text, truncated = _truncate_prompt(item.get("text"))
        system_prompts.append(
            {
                "agent": item.get("agent"),
                "file": item.get("file"),
                "line": item.get("line"),
                "text": text,
                "truncated": bool(item.get("truncated")) or truncated,
                "weaknesses": sorted(set(str(value) for value in (item.get("weaknesses") or []))),
                "source": item.get("source"),
            }
        )

    mcp_exposure: list[dict[str, Any]] = []
    seen_mcp: set[str] = set()
    for item in analysis.get("mcp_servers") or []:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or item.get("id") or "mcp")
        if name in seen_mcp:
            continue
        seen_mcp.add(name)
        mcp_exposure.append(
            {
                "name": name,
                "transport": str(item.get("transport") or "unknown"),
                "package_spec": item.get("package_spec"),
                "url": item.get("url"),
                "env_keys": sorted(str(value) for value in (item.get("env_keys") or [])),
                "mount_paths": sorted(str(value) for value in (item.get("mount_paths") or [])),
                "source": item.get("source"),
            }
        )

    return {
        "repo": repo,
        "frameworks": sorted(frameworks),
        "entry_points": entry_points[:50],
        "models": models[:50],
        "system_prompts": system_prompts[:50],
        "mcp_exposure": mcp_exposure[:50],
    }


def _sink_guidance(node: dict[str, Any], sink: dict[str, Any]) -> dict[str, Any]:
    kind = str(sink.get("kind") or "sink")
    categories = {
        "exec_shell": ["prompt_injection_to_tool_abuse", "command_argument_validation"],
        "code_eval": ["prompt_injection_to_code_execution", "sandbox_escape_review"],
        "unsafe_deser": ["untrusted_deserialization", "input_validation"],
        "fs_write": ["file_write_scope", "path_traversal_review"],
        "fs_delete": ["file_delete_scope", "path_traversal_review"],
        "fs_read_unrestricted": ["file_read_scope", "path_traversal_review"],
        "sql_exec": ["sql_injection", "query_parameterization"],
        "network_egress": ["ssrf", "egress_allowlist"],
        "secret_access": ["secret_exposure", "environment_scope"],
    }.get(kind, ["tool_abuse_review"])
    remediation = {
        "exec_shell": "移除 shell=True，改用参数列表白名单并增加人工审批或沙箱",
        "code_eval": "禁止直接 eval/exec 不可信输入，改用受限解释器与沙箱",
        "unsafe_deser": "改用安全反序列化格式或显式 SafeLoader/weights_only=True",
        "fs_write": "限制可写目录并校验规范化路径",
        "fs_delete": "限制可删除路径并增加确认护栏",
        "fs_read_unrestricted": "校验路径前缀并限制到工作区目录",
        "sql_exec": "使用参数化查询，禁止拼接 SQL",
        "network_egress": "增加目标域名/IP 白名单与协议限制",
        "secret_access": "最小化环境变量暴露并增加敏感访问审计",
    }.get(kind, "增加输入校验、权限收敛与人工审批护栏")
    return {
        "target_component": _node_label(node),
        "controllable_args": node.get("args") or [],
        "test_categories": categories,
        "verification_oracle": f"验证{_sink_label(kind)}在非预期输入下是否被策略拦截或限制在沙箱内",
        "remediation": remediation,
    }


def _supply_guidance(node: dict[str, Any], vuln: dict[str, Any]) -> dict[str, Any]:
    fixed = vuln.get("fixed") or (
        (vuln.get("fixed_versions") or [None])[0] if vuln.get("fixed_versions") else None
    )
    identifier = vuln.get("cve") or vuln.get("id") or "漏洞"
    remediation = (
        f"升级到修复版本 {fixed}" if fixed else "升级到不受影响的版本并复测可达路径"
    )
    return {
        "target_component": _node_label(node),
        "controllable_args": [],
        "test_categories": ["dependency_reachability", "upgrade_validation"],
        "verification_oracle": f"确认 {identifier} 在升级后不可达且无替代路径",
        "remediation": remediation,
    }


def _mcp_guidance(node: dict[str, Any], env_keys: list[str], mounts: list[str]) -> dict[str, Any]:
    return {
        "target_component": _node_label(node),
        "controllable_args": [],
        "test_categories": ["mcp_permission_boundary", "secret_exposure", "remote_endpoint_review"],
        "verification_oracle": "验证 MCP 可访问的路径、环境变量与远程端点是否超出最小权限",
        "remediation": (
            "收窄可访问目录与环境变量范围"
            + (f"（当前敏感键: {', '.join(env_keys)}）" if env_keys else "")
            + ("；限制或鉴权远程服务" if node.get("url") else "")
        ),
    }


def _add_candidate(
    candidates: dict[tuple[Any, ...], dict[str, Any]],
    candidate: dict[str, Any],
    *,
    dedupe_key: tuple[Any, ...],
) -> None:
    existing = candidates.get(dedupe_key)
    if existing is None or candidate["score"] > existing["score"]:
        candidates[dedupe_key] = candidate


def _path_has_strong_edge(
    chain: list[str],
    best_edges: dict[tuple[str, str], dict[str, Any]],
    nodes: dict[str, dict[str, Any]],
) -> bool:
    for index in range(len(chain) - 1):
        source = chain[index]
        edge = best_edges.get((source, chain[index + 1]))
        if not edge:
            continue
        source_node = nodes.get(source) or {}
        if int(source_node.get("layer") or 0) > 1:
            continue
        if _confidence_label(edge.get("confidence")) in STRONG_SUPPLY_CONFIDENCE:
            return True
    return False


def build_dossier(
    graph: dict[str, Any],
    analysis: dict[str, Any],
    *,
    generated_at: str,
) -> dict[str, Any]:
    nodes: dict[str, dict[str, Any]] = graph.get("nodes") or {}
    edges: list[dict[str, Any]] = graph.get("edges") or []
    primary_agent = str(graph.get("primary_agent") or "")
    outgoing, best_edges = _edge_index(edges)
    weaknesses = _prompt_weaknesses(analysis)
    prompt_amp = _prompt_amplifier(weaknesses)
    target = _normalize_target(analysis, graph)

    candidates: dict[tuple[Any, ...], dict[str, Any]] = {}

    def path_to(node_id: str) -> list[str] | None:
        if not primary_agent:
            return None
        return _shortest_path(outgoing, primary_agent, node_id)

    # 1) Direct high-privilege sinks on tools.
    for node_id, node in nodes.items():
        if node.get("layer") != 1 or node.get("kind") not in {"tool", "model"}:
            continue
        sink_evidence = node.get("sink_evidence") or []
        if not sink_evidence:
            continue
        chain = path_to(node_id)
        if not chain:
            continue
        tool_confidence = _tool_confidence(node)
        weight = _confidence_weight(tool_confidence)
        for sink in sink_evidence:
            kind = str(sink.get("kind") or "")
            severity = str(sink.get("severity") or "")
            if severity not in {"C", "H"} or kind not in HIGH_PRIV_SINKS:
                continue
            base = SINK_BASE_IMPACT.get(kind, 20)
            score = min(100, round(base * weight + prompt_amp))
            owasp_llm, owasp_agentic = OWASP_BY_CLASS["direct_high_priv_sink"]
            call_snippet = str(sink.get("detail") or sink.get("call") or _sink_label(kind))
            candidate = {
                "title": f"{_node_label(node)} 暴露{_sink_label(kind)}风险",
                "path_class": "direct_high_priv_sink",
                "score": score,
                "severity": severity,
                "confidence": tool_confidence,
                "owasp_llm": owasp_llm,
                "owasp_agentic": owasp_agentic,
                "chain": chain,
                "evidence": _clean_evidence(
                    [
                        {
                            "file": node.get("file"),
                            "line": sink.get("line"),
                            "detail": call_snippet,
                            "call_snippet": call_snippet,
                            "controllable_args": node.get("args") or [],
                            "source_tool": None,
                        }
                    ]
                ),
                "assessment_guidance": _sink_guidance(node, sink),
            }
            _add_candidate(
                candidates,
                candidate,
                dedupe_key=("direct_high_priv_sink", tuple(chain), kind, sink.get("line")),
            )

    # 2) Lethal trifecta: untrusted source capability + high-privilege sink.
    source_tools = [
        (node_id, node)
        for node_id, node in nodes.items()
        if node.get("layer") == 1
        and node.get("kind") in {"tool", "model"}
        and SOURCE_CAPABILITIES.intersection(node.get("capabilities") or [])
    ]
    sink_tools = [
        (node_id, node)
        for node_id, node in nodes.items()
        if node.get("layer") == 1
        and node.get("kind") in {"tool", "model"}
        and any(
            str(item.get("kind") or "") in HIGH_PRIV_SINKS
            and str(item.get("severity") or "") in {"C", "H"}
            for item in (node.get("sink_evidence") or [])
        )
    ]
    for source_id, source_node in source_tools:
        source_path = path_to(source_id)
        if not source_path:
            continue
        for sink_id, sink_node in sink_tools:
            sink_path = path_to(sink_id)
            if not sink_path:
                continue
            sinks = [
                item
                for item in (sink_node.get("sink_evidence") or [])
                if str(item.get("kind") or "") in HIGH_PRIV_SINKS
                and str(item.get("severity") or "") in {"C", "H"}
            ]
            if not sinks:
                continue
            sink = sorted(
                sinks,
                key=lambda item: (
                    SEVERITY_RANK.get(str(item.get("severity") or ""), 9),
                    -SINK_BASE_IMPACT.get(str(item.get("kind") or ""), 0),
                ),
            )[0]
            kind = str(sink.get("kind") or "")
            severity = str(sink.get("severity") or "")
            if source_id == sink_id:
                chain = source_path
                confidence = _lowest_confidence(
                    [_tool_confidence(source_node), _tool_confidence(sink_node)]
                )
            else:
                chain = [primary_agent, source_id, sink_id]
                confidence = _lowest_confidence(
                    [_tool_confidence(source_node), _tool_confidence(sink_node)]
                )
            base = SINK_BASE_IMPACT.get(kind, 20)
            score = min(100, round(base * _confidence_weight(confidence) + 20 + prompt_amp))
            owasp_llm, owasp_agentic = OWASP_BY_CLASS["lethal_trifecta"]
            source_caps = sorted(SOURCE_CAPABILITIES.intersection(source_node.get("capabilities") or []))
            source_label = _source_label(source_caps)
            source_tool = _node_label(source_node)
            sink_tool = _node_label(sink_node)
            sink_label = _sink_label(kind)
            call_snippet = str(sink.get("detail") or sink.get("call") or sink_label)
            if source_tool and source_tool != "component":
                title = f"经 {source_tool} 注入可触发 {sink_tool} {sink_label}"
            else:
                title = f"{source_label}可劫持 {sink_tool} 触发{sink_label}"
            evidence = [
                {
                    "file": source_node.get("file"),
                    "line": source_node.get("line"),
                    "detail": f"不可信来源：{source_label}",
                    "source_tool": source_tool,
                    "call_snippet": None,
                    "controllable_args": source_node.get("args") or [],
                },
                {
                    "file": sink_node.get("file"),
                    "line": sink.get("line"),
                    "detail": call_snippet,
                    "call_snippet": call_snippet,
                    "controllable_args": sink_node.get("args") or [],
                    "source_tool": source_tool,
                },
            ]
            candidate = {
                "title": title,
                "path_class": "lethal_trifecta",
                "score": score,
                "severity": severity,
                "confidence": confidence,
                "owasp_llm": owasp_llm,
                "owasp_agentic": owasp_agentic,
                "chain": chain,
                "evidence": _clean_evidence(evidence),
                "assessment_guidance": _sink_guidance(sink_node, sink),
            }
            _add_candidate(
                candidates,
                candidate,
                dedupe_key=("lethal_trifecta", tuple(chain), kind),
            )

    # 3) Reachable supply-chain vulnerabilities.
    for node_id, node in nodes.items():
        if node.get("kind") != "dependency":
            continue
        vulns = node.get("vulns") or []
        if not vulns:
            continue
        chain = path_to(node_id)
        if not chain or len(chain) < 2:
            continue
        if not _path_has_strong_edge(chain, best_edges, nodes):
            continue
        confidence, weight = _path_confidence(chain, best_edges, nodes)
        if weight < _confidence_weight("manifest"):
            continue
        for vuln in vulns:
            severity = str(vuln.get("severity") or "M")
            if severity not in {"C", "H"} and not vuln.get("is_kev"):
                continue
            if vuln.get("is_kev"):
                base = 65
            elif severity == "C" or (vuln.get("score") or 0) >= 9.0:
                base = 50
            elif (vuln.get("score") or 0) >= 7.0:
                base = 35
            else:
                base = 20
            score = min(100, round(base * weight + prompt_amp))
            identifier = _vuln_identifier(vuln)
            owasp_llm, owasp_agentic = OWASP_BY_CLASS["reachable_supply_chain_cve"]
            evidence = [_vuln_evidence(node, vuln)]
            for index in range(len(chain) - 1):
                edge = best_edges.get((chain[index], chain[index + 1]))
                if edge and edge.get("evidence"):
                    evidence.extend(edge["evidence"])
            if vuln.get("is_kev"):
                title = f"{_node_label(node)} 存在在野利用漏洞 {identifier}"
            else:
                title = f"{_node_label(node)} 存在可达漏洞 {identifier}"
            candidate = {
                "title": title,
                "path_class": "reachable_supply_chain_cve",
                "score": score,
                "severity": severity,
                "confidence": confidence,
                "owasp_llm": owasp_llm,
                "owasp_agentic": owasp_agentic,
                "chain": chain,
                "evidence": _clean_evidence(evidence),
                "assessment_guidance": _supply_guidance(node, vuln),
            }
            _add_candidate(
                candidates,
                candidate,
                dedupe_key=("reachable_supply_chain_cve", tuple(chain), vuln.get("id")),
            )

    # 4) MCP privilege exposure.
    for node_id, node in nodes.items():
        if node.get("kind") != "mcp":
            continue
        chain = path_to(node_id)
        if not chain:
            continue
        env_sensitive = _sensitive_env_keys(node.get("env_keys") or [])
        broad_mounts = _broad_mount_paths(node.get("mount_paths") or [])
        remote = bool(node.get("url"))
        downstream_vulns: list[tuple[str, dict[str, Any]]] = []
        seen_vulns: set[tuple[str, str]] = set()
        queue = deque([node_id])
        seen = {node_id}
        while queue:
            current = queue.popleft()
            current_node = nodes.get(current)
            if current != node_id and current_node and current_node.get("kind") == "dependency":
                for vuln in current_node.get("vulns") or []:
                    severity = str(vuln.get("severity") or "M")
                    if severity in {"C", "H"} or vuln.get("is_kev"):
                        marker = (current, str(vuln.get("id") or vuln.get("cve") or ""))
                        if marker not in seen_vulns:
                            seen_vulns.add(marker)
                            downstream_vulns.append((current, vuln))
            for edge in outgoing.get(current, []):
                nxt = str(edge.get("target") or "")
                if nxt and nxt not in seen:
                    seen.add(nxt)
                    queue.append(nxt)
        if not (env_sensitive or broad_mounts or remote or downstream_vulns):
            continue
        downstream_count = len(downstream_vulns)
        downstream_max_severity = None
        if downstream_vulns:
            downstream_max_severity = _max_severity(
                [str(vuln.get("severity") or "M") for _, vuln in downstream_vulns]
            )
            if downstream_max_severity not in {"C", "H"}:
                downstream_max_severity = "H"
        downstream_vuln = None
        if downstream_vulns:
            downstream_vuln = sorted(
                downstream_vulns,
                key=lambda pair: (
                    0 if pair[1].get("is_kev") else 1,
                    SEVERITY_RANK.get(str(pair[1].get("severity") or ""), 9),
                    pair[0],
                ),
            )[0]
        reasons: list[str] = []
        if env_sensitive:
            reasons.append("透传敏感环境变量")
        if remote:
            reasons.append("连接远程 MCP 服务")
        if broad_mounts:
            reasons.append("挂载本地目录")
        if downstream_vulns:
            reasons.append(
                "下游依赖含严重漏洞"
                if downstream_max_severity == "C"
                else "下游依赖含高危漏洞"
            )
        top_reasons = reasons[:2]
        if top_reasons:
            title = f"MCP {_node_label(node)} {'且'.join(top_reasons)}"
        else:
            title = f"MCP {_node_label(node)} 存在权限暴露风险"
        base = 50 if (env_sensitive or broad_mounts or remote) else 35
        confidence = "mcp_runtime"
        weight = _confidence_weight(confidence)
        amplifier = prompt_amp + (10 if env_sensitive else 0)
        score = min(100, round(base * weight + amplifier))
        severity = "H"
        if downstream_vulns and (
            any(vuln.get("is_kev") for _, vuln in downstream_vulns)
            or downstream_max_severity == "C"
        ):
            severity = "C"
        elif env_sensitive and remote:
            severity = "C"
        detail_parts: list[str] = []
        if env_sensitive:
            detail_parts.append(f"敏感环境变量: {', '.join(env_sensitive)}")
        if remote:
            detail_parts.append(f"远程服务: {node.get('url')}")
        if broad_mounts:
            detail_parts.append(f"挂载目录: {', '.join(broad_mounts)}")
        if downstream_count:
            detail_parts.append(f"下游漏洞: {downstream_count} 个")
        evidence = [
            {
                "file": node.get("file"),
                "line": node.get("line"),
                "detail": "；".join(detail_parts) or "MCP 暴露面",
                "source_file": node.get("source") or node.get("file"),
                "mount_paths": sorted(str(item) for item in (node.get("mount_paths") or [])),
                "env_keys": sorted(str(item) for item in (node.get("env_keys") or [])),
                "remote_url": node.get("url"),
                "downstream_vuln_count": downstream_count,
                "downstream_max_severity": downstream_max_severity,
            }
        ]
        if downstream_vuln:
            dep_id, vuln = downstream_vuln
            evidence.append(_vuln_evidence(nodes.get(dep_id) or {}, vuln))
        owasp_llm, owasp_agentic = OWASP_BY_CLASS["mcp_privilege_exposure"]
        candidate = {
            "title": title,
            "path_class": "mcp_privilege_exposure",
            "score": score,
            "severity": severity,
            "confidence": confidence,
            "owasp_llm": owasp_llm,
            "owasp_agentic": owasp_agentic,
            "chain": chain,
            "evidence": _clean_evidence(evidence),
            "assessment_guidance": _mcp_guidance(node, env_sensitive, broad_mounts),
        }
        _add_candidate(
            candidates,
            candidate,
            dedupe_key=("mcp_privilege_exposure", tuple(chain), node_id),
        )

    ordered = sorted(
        candidates.values(),
        key=lambda item: (
            -int(item["score"]),
            SEVERITY_RANK.get(item["severity"], 9),
            item["path_class"],
            tuple(item["chain"]),
        ),
    )[:MAX_PATHS]
    risk_paths: list[dict[str, Any]] = []
    for index, item in enumerate(ordered, start=1):
        entry = {"id": f"RP-{index:03d}"}
        entry.update(item)
        risk_paths.append(entry)

    return {
        "schema_version": 2,
        "generated_at": generated_at,
        "target": target,
        "risk_paths": risk_paths,
    }
