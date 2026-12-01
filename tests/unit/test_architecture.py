"""Architecture guard: the 5-layer contract from the refactor blueprint.

The target tree is ``contracts <- infra <- domains <- application <- console``.
During the strangler migration the legacy flat packages still violate some of
those rules; every known violation is listed in ``LEGACY_ALLOWED`` and the test
fails both when a *new* violation appears and when an allowlisted one is fixed
without removing its entry. That is what keeps the allowlist shrinking.

No third-party dependency: the checker is a plain ``ast`` walk over ``src``.
"""
from __future__ import annotations

import ast
from pathlib import Path

SRC = Path(__file__).resolve().parents[2] / "src"
PKG = SRC / "agent_detector"

NEW_LAYERS = {"contracts": 0, "infra": 1, "domains": 2,
              "application": 3, "console": 4}

ROUTE_MODULES = {
    "agents", "alerts", "attention", "discovery", "events", "evidence",
    "hooks", "internal", "policies", "system", "telemetry",
}

# Pair of (source file relative to src, forbidden import prefix).
# Generated from the tree at Phase 0 and shrink-only from here on.
LEGACY_ALLOWED: set[tuple[str, str]] = {
    ("agent_detector/aggregation/scan_evidence.py", "agent_detector.discovery"),
    ("agent_detector/aggregation/trace_evidence.py", "agent_detector.monitoring"),
    ("agent_detector/console/api/agents.py", "agent_detector.console.api.evidence"),
    ("agent_detector/console/api/agents.py", "agent_detector.storage"),
    ("agent_detector/console/api/agents.py", "sqlalchemy"),
    ("agent_detector/console/api/alerts.py", "agent_detector.storage"),
    ("agent_detector/console/api/alerts.py", "sqlalchemy"),
    ("agent_detector/console/api/attention.py", "agent_detector.console.api.telemetry"),
    ("agent_detector/console/api/attention.py", "agent_detector.storage"),
    ("agent_detector/console/api/attention.py", "sqlalchemy"),
    ("agent_detector/console/api/deps.py", "agent_detector.storage"),
    ("agent_detector/console/api/deps.py", "sqlalchemy"),
    ("agent_detector/console/api/discovery.py", "agent_detector.storage"),
    ("agent_detector/console/api/discovery.py", "sqlalchemy"),
    ("agent_detector/console/api/events.py", "agent_detector.storage"),
    ("agent_detector/console/api/events.py", "sqlalchemy"),
    ("agent_detector/console/api/evidence.py", "agent_detector.storage"),
    ("agent_detector/console/api/evidence.py", "sqlalchemy"),
    ("agent_detector/console/api/policies.py", "agent_detector.storage"),
    ("agent_detector/console/api/policies.py", "sqlalchemy"),
    ("agent_detector/console/api/system.py", "agent_detector.storage"),
    ("agent_detector/console/api/system.py", "sqlalchemy"),
    ("agent_detector/discovery/probes/mcp_protocol.py", "agent_detector.identity"),
    ("agent_detector/discovery/scanner/identity_shadow.py", "agent_detector.identity"),
    ("agent_detector/discovery/scanner/inventory.py", "agent_detector.aggregation"),
    ("agent_detector/discovery/scanner/inventory.py", "agent_detector.coverage"),
    ("agent_detector/discovery/scanner/inventory.py", "agent_detector.interception"),
    ("agent_detector/discovery/scanner/scan.py", "agent_detector.aggregation"),
    ("agent_detector/discovery/scanner/scan.py", "agent_detector.coverage"),
    ("agent_detector/discovery/scanner/scan.py", "agent_detector.monitoring"),
    ("agent_detector/discovery/sources/mcp.py", "agent_detector.identity"),
    ("agent_detector/interception/policy/decision.py", "agent_detector.aggregation"),
    ("agent_detector/interception/policy/decision.py", "agent_detector.monitoring"),
    ("agent_detector/storage/behavior_event_repository.py", "agent_detector.monitoring"),
    ("agent_detector/storage/component_repository.py", "agent_detector.identity"),
    ("agent_detector/storage/coverage_repository.py", "agent_detector.coverage"),
    ("agent_detector/storage/endpoint_repository.py", "agent_detector.identity"),
    ("agent_detector/storage/identity_repository.py", "agent_detector.identity"),
}


def _imports(path: Path) -> list[tuple[str, int]]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: list[tuple[str, int]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.extend((alias.name, node.lineno) for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.append((node.module, node.lineno))
    return found


def _relative(path: Path) -> str:
    return path.relative_to(SRC).as_posix()


def _new_layer(module: str) -> tuple[int, str, str] | None:
    parts = module.split(".")
    if len(parts) < 2 or parts[0] != "agent_detector":
        return None
    top = parts[1]
    if top not in NEW_LAYERS:
        return None
    domain = parts[2] if top == "domains" and len(parts) > 2 else ""
    return NEW_LAYERS[top], top, domain


def _legacy_violations(path: Path, imports: list[tuple[str, int]]) -> set[tuple[str, str]]:
    """The pre-migration rules; only the exact allowlisted set may fire."""
    source = _relative(path)
    parts = source.split("/")
    pkg = parts[1] if len(parts) > 1 else ""
    sub = parts[2] if len(parts) > 2 else ""
    out: set[tuple[str, str]] = set()

    def add(target: str) -> None:
        out.add((source, target))

    for name, _line in imports:
        if name.startswith("sqlalchemy"):
            if "console/api" in source:
                add("sqlalchemy")
            continue
        if not name.startswith("agent_detector."):
            continue
        target = name.split(".")[1]
        # Persistence may only depend on storage itself (and the shared kernel
        # until it moves to contracts).
        if pkg == "storage" and target not in ("storage", "core"):
            add(f"agent_detector.{target}")
        if pkg == "correlation" and target == "discovery":
            add(f"agent_detector.{target}")
        if pkg == "monitoring" and sub == "collectors" and target == "monitoring" \
                and ".detection" in name:
            add("agent_detector.monitoring")
        if "monitoring/collectors/ebpf" in source and \
                name.startswith("agent_detector.monitoring.collectors.audit"):
            add("agent_detector.monitoring.collectors.audit")
        if pkg == "aggregation" and target in ("discovery", "monitoring"):
            add(f"agent_detector.{target}")
        if pkg == "interception" and target in ("aggregation", "monitoring"):
            add(f"agent_detector.{target}")
        if pkg == "discovery" and target in ("aggregation", "coverage",
                                             "interception", "identity",
                                             "monitoring"):
            add(f"agent_detector.{target}")
        if "console/api" in source and target == "storage":
            add(f"agent_detector.{target}")
        if name.startswith("agent_detector.console.api."):
            other = name.removeprefix("agent_detector.console.api.").split(".")[0]
            if path.stem in ROUTE_MODULES and other in ROUTE_MODULES \
                    and other != path.stem:
                add(f"agent_detector.console.api.{other}")
    return out


def _layer_violations(path: Path, imports: list[tuple[str, int]]) -> list[str]:
    """Strict target-tree rules; only applied once a module is in a new layer."""
    source = _relative(path)
    parts = source.split("/")
    if len(parts) > 1 and parts[1] in NEW_LAYERS:
        importer = NEW_LAYERS[parts[1]]
        importer_domain = parts[2] if parts[1] == "domains" and len(parts) > 2 else ""
    else:
        importer = None
        importer_domain = ""

    problems: list[str] = []
    for name, line in imports:
        if importer is None:
            continue
        if name.startswith("sqlalchemy") or name.startswith("fastapi"):
            if "domains" in parts or "contracts" in parts:
                problems.append(f"{source}:{line} imports {name} in a pure layer")
            continue
        target = _new_layer(name)
        if target is None:
            continue
        target_layer, target_top, target_domain = target
        if target_layer > importer:
            problems.append(
                f"{source}:{line} {parts[1]} must not import upper layer "
                f"{name}")
        if importer == NEW_LAYERS["domains"] and target_top == "domains" \
                and target_domain != importer_domain:
            problems.append(
                f"{source}:{line} sibling domain import {name}")
        if parts[1] == "console" and target_top in ("infra", "domains"):
            problems.append(
                f"{source}:{line} console must call application, not {name}")
    return problems


def _hook_bridge_violations() -> list[str]:
    problems: list[str] = []
    root = SRC / "hook_bridge"
    for path in sorted(root.rglob("*.py")):
        for name, line in _imports(path):
            if name.split(".")[0] in ("hook_bridge",):
                continue
            if name.split(".")[0] in _STDLIB:
                continue
            problems.append(f"{_relative(path)}:{line} imports {name}")
    return problems


_STDLIB = {
    "argparse", "json", "os", "sys", "pathlib", "urllib", "typing", "time",
    "dataclasses", "collections", "enum", "subprocess", "__future__",
}


def test_layer_direction_and_purity():
    problems: list[str] = []
    for path in sorted(PKG.rglob("*.py")):
        problems.extend(_layer_violations(path, _imports(path)))
    assert problems == [], "layering violations:\n" + "\n".join(problems)


def test_legacy_allowlist_is_exact():
    actual: set[tuple[str, str]] = set()
    for path in sorted(PKG.rglob("*.py")):
        actual |= _legacy_violations(path, _imports(path))
    added = sorted(actual - LEGACY_ALLOWED)
    stale = sorted(LEGACY_ALLOWED - actual)
    assert not added, (
        "new architecture violations; fix them or (only with a phase note) "
        "add to LEGACY_ALLOWED:\n" + "\n".join(map(str, added)))
    assert not stale, (
        "allowlist entries no longer violate the rule; remove them:\n"
        + "\n".join(map(str, stale)))


def test_hook_bridge_is_stdlib_only():
    assert _hook_bridge_violations() == []


def test_no_relative_imports():
    problems: list[str] = []
    for root in (PKG, SRC / "hook_bridge"):
        for path in sorted(root.rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.level:
                    problems.append(f"{_relative(path)}:{node.lineno}")
    assert problems == [], "relative imports are forbidden:\n" + "\n".join(problems)
