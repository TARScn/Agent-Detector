"""Agent behavior profile and deterministic, explainable patterns."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

_MECHANISMS = (
    "native_tool", "terminal_cmd", "script_exec", "mcp_tool", "direct_proc",
    "unknown",
)
_DOMAINS = ("file", "database", "system", "network", "other")
_KERNEL_COVERAGE = {"kernel_observed", "mixed"}
_MIN_PATTERN_CHAINS = 2


@dataclass(frozen=True)
class ProfileChain:
    chain_id: str
    entity_id: str | None
    started_at: str
    entry_mechanism: str
    primary_mechanism: str
    carrier: str
    resource_domains: tuple[str, ...]
    effects: tuple[tuple[str, str, str, tuple[str, ...]], ...]
    has_blocked: bool
    coverage: str
    link_confidence: str
    summary: str
    event_count: int


def _insight(code: str, title: str, basis: str,
             chains: list[ProfileChain]) -> dict:
    return {
        "code": code, "title": title, "basis": basis,
        "chain_count": len(chains),
        "chain_ids": [chain.chain_id for chain in chains[:50]],
    }


def _file_io_pattern(chains: list[ProfileChain]) -> list[ProfileChain]:
    return [
        chain for chain in chains
        if any(domain == "file" and mechanism in ("terminal_cmd", "script_exec")
               for mechanism, domain, _kind, _targets in chain.effects)
    ]


def _script_db_pattern(chains: list[ProfileChain]) -> list[ProfileChain]:
    return [
        chain for chain in chains
        if any(domain == "database" and mechanism == "script_exec"
               for mechanism, domain, _kind, _targets in chain.effects)
    ]


def _network_followup_pattern(chains: list[ProfileChain]) -> list[ProfileChain]:
    result = []
    for chain in chains:
        domains = {domain for _mech, domain, _kind, _targets in chain.effects}
        if "network" not in domains or chain.coverage not in _KERNEL_COVERAGE:
            continue
        if domains & {"file", "system", "database"}:
            result.append(chain)
    return result


def _system_change_pattern(chains: list[ProfileChain]) -> list[ProfileChain]:
    return [
        chain for chain in chains
        if any(domain == "system"
               and mechanism in ("terminal_cmd", "script_exec")
               for mechanism, domain, _kind, _targets in chain.effects)
    ]


def insights(chains: list[ProfileChain]) -> list[dict]:
    candidates = [
        ("SHELL_FILE_IO", "脚本或终端读写文件",
         "终端命令或脚本产生了文件操作",
         _file_io_pattern(chains), _MIN_PATTERN_CHAINS),
        ("SCRIPT_DB_ACCESS", "脚本直接访问数据库",
         "脚本执行产生了数据库操作",
         _script_db_pattern(chains), _MIN_PATTERN_CHAINS),
        ("NETWORK_EXEC_SEQUENCE", "联网后出现本地操作",
         "同一行为链中同时观测到网络连接和本地文件、系统或数据库操作",
         _network_followup_pattern(chains), 1),
        ("BACKGROUND_SYSTEM_CHANGE", "脚本或终端触发系统变更",
         "脚本或终端命令产生了系统服务、权限、持久化或进程控制操作",
         _system_change_pattern(chains), 1),
    ]
    result = []
    for code, title, basis, matched, threshold in candidates:
        if len(matched) >= threshold:
            result.append(_insight(code, title, basis, matched))
    return result


def _mechanism_order(value: str) -> int:
    return _MECHANISMS.index(value) if value in _MECHANISMS else len(_MECHANISMS)


def _domain_order(value: str) -> int:
    return _DOMAINS.index(value) if value in _DOMAINS else len(_DOMAINS)


def build_profile(chains: list[ProfileChain]) -> dict:
    matrix: dict[tuple[str, str], dict] = {}
    carriers: dict[tuple[str, str], dict] = {}
    resources: dict[tuple[str, str, str], dict] = {}
    for chain in chains:
        pairs: set[tuple[str, str]] = set()
        chain_targets: dict[tuple[str, str], list[str]] = defaultdict(list)
        for mechanism, domain, kind, targets in chain.effects:
            pairs.add((mechanism, domain))
            for target in targets:
                chain_targets[(mechanism, domain)].append(target)
                key = (domain, kind, target)
                entry = resources.setdefault(key, {
                    "domain": domain, "kind": kind, "target": target,
                    "chain_count": 0, "blocked_count": 0, "_chains": set(),
                })
                if chain.chain_id not in entry["_chains"]:
                    entry["_chains"].add(chain.chain_id)
                    entry["chain_count"] += 1
                    if chain.has_blocked:
                        entry["blocked_count"] += 1
        for mechanism, domain in pairs:
            cell = matrix.setdefault((mechanism, domain), {
                "mechanism": mechanism, "resource_domain": domain,
                "chain_count": 0, "blocked_count": 0, "_targets": set(),
                "_chains": set(),
            })
            if chain.chain_id not in cell["_chains"]:
                cell["_chains"].add(chain.chain_id)
                cell["chain_count"] += 1
                if chain.has_blocked:
                    cell["blocked_count"] += 1
            cell["_targets"].update(chain_targets.get((mechanism, domain), ()))
        carrier_key = (chain.carrier or "行为", chain.primary_mechanism)
        entry = carriers.setdefault(carrier_key, {
            "carrier": chain.carrier or "行为",
            "mechanism": chain.primary_mechanism,
            "chain_count": 0, "blocked_count": 0, "_chains": set(),
        })
        if chain.chain_id not in entry["_chains"]:
            entry["_chains"].add(chain.chain_id)
            entry["chain_count"] += 1
            if chain.has_blocked:
                entry["blocked_count"] += 1

    matrix_items = [
        {"mechanism": cell["mechanism"],
         "resource_domain": cell["resource_domain"],
         "chain_count": cell["chain_count"],
         "blocked_count": cell["blocked_count"],
         "target_count": len(cell["_targets"])}
        for cell in matrix.values()
    ]
    matrix_items.sort(key=lambda item: (
        _mechanism_order(item["mechanism"]),
        _domain_order(item["resource_domain"])))
    top_carriers = sorted(
        ({key: value for key, value in item.items() if key != "_chains"}
         for item in carriers.values()),
        key=lambda item: (-item["chain_count"], item["carrier"]))[:10]
    top_resources = sorted(
        ({key: value for key, value in item.items() if key != "_chains"}
         for item in resources.values()),
        key=lambda item: (-item["chain_count"], item["domain"],
                          item["kind"], item["target"]))[:15]
    return {
        "matrix": matrix_items,
        "top_carriers": top_carriers,
        "top_resources": top_resources,
        "insights": insights(chains),
        "chain_count": len(chains),
    }


def coverage_summary(chains: list[ProfileChain]) -> dict:
    states: dict[str, int] = defaultdict(int)
    for chain in chains:
        states[chain.coverage or "unknown"] += 1
    has_hook_only = any(chain.coverage == "hook_only" for chain in chains)
    has_kernel = any(chain.coverage in _KERNEL_COVERAGE for chain in chains)
    if chains and not has_kernel and has_hook_only:
        state = "hook_only"
    elif has_kernel:
        state = "kernel_observed"
    else:
        state = "unknown"
    return {"state": state, "chains": dict(states),
            "hook_only_chains": states.get("hook_only", 0),
            "kernel_observed_chains": sum(states.get(item, 0)
                                          for item in _KERNEL_COVERAGE)}


def build_overview(chains: list[ProfileChain]) -> dict:
    profile = build_profile(chains)
    by_mechanism: dict[str, int] = defaultdict(int)
    for item in profile["matrix"]:
        by_mechanism[item["mechanism"]] += item["chain_count"]
    return {
        "chain_count": len(chains),
        "mechanisms": [{"mechanism": key, "chain_count": value}
                       for key, value in sorted(
                           by_mechanism.items(),
                           key=lambda pair: (-pair[1], pair[0]))],
        "matrix": profile["matrix"],
        "top_resources": profile["top_resources"],
        "insights": profile["insights"],
    }
