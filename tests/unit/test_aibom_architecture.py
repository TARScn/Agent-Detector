"""Isolation guard for the vertical AI-BOM module."""
from __future__ import annotations

import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
PKG = SRC / "agent_detector"
AIBOM = PKG / "aibom"

# Only these core files may reference the isolated module.
CORE_REFERENCES = {
    "application/container.py": {"agent_detector.aibom.config", "agent_detector.aibom.service"},
    "console/api/aibom.py": {"agent_detector.aibom.errors"},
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


def test_aibom_module_is_self_contained():
    stdlib = set(sys.stdlib_module_names) | {"__future__"}
    for path in sorted(AIBOM.rglob("*.py")):
        for name, line in _imports(path):
            root = name.split(".")[0]
            if name == "agent_detector.aibom" or name.startswith("agent_detector.aibom."):
                continue
            if root == "agent_detector":
                raise AssertionError(f"{path.relative_to(ROOT)}:{line} imports project module {name}")
            if root in stdlib:
                continue
            if path.name == "radar_worker.py" and root == "agentic_radar":
                continue
            raise AssertionError(f"{path.relative_to(ROOT)}:{line} imports non-stdlib {name}")


def test_only_allowlisted_core_files_reference_aibom():
    references: set[tuple[str, str]] = set()
    for path in sorted(PKG.rglob("*.py")):
        try:
            relative = path.relative_to(PKG).as_posix()
        except ValueError:
            continue
        if relative.startswith("aibom/"):
            continue
        for name, _line in _imports(path):
            if name == "agent_detector.aibom" or name.startswith("agent_detector.aibom."):
                references.add((relative, name))

    for relative, name in sorted(references):
        if relative not in CORE_REFERENCES:
            raise AssertionError(f"{relative} must not import {name}")
        if name not in CORE_REFERENCES[relative]:
            raise AssertionError(f"unexpected AI-BOM import in {relative}: {name}")
