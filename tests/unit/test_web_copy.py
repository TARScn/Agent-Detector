"""Guardrail: the console must not reintroduce the old near-synonym vocabulary."""
from __future__ import annotations

from pathlib import Path

BANNED = ("未核实", "未复核", "未验证", "未确认", "待复核", "无法确认")
FRONTEND_SRC = Path(__file__).resolve().parents[2] / "frontend" / "src"


def test_frontend_has_no_legacy_state_words():
    hits: list[str] = []
    for path in sorted(FRONTEND_SRC.rglob("*")):
        if path.suffix not in (".ts", ".tsx"):
            continue
        if path.name == "openapi-types.ts":  # generated from the contract
            continue
        text = path.read_text(encoding="utf-8")
        for word in BANNED:
            if word in text:
                hits.append(f"{path.relative_to(FRONTEND_SRC)}: {word}")
    assert not hits, "legacy state vocabulary remains:\n" + "\n".join(hits)
