"""Display-only derivations for the asset read model.

Each helper answers exactly one question; none of them changes the stored
state. They are applied after ``attach_protection`` so the console list,
detail and overview all render the same vocabulary.
"""
from __future__ import annotations

from datetime import datetime, timezone

RUNNING = "RUNNING"
STOPPED = "STOPPED"
REMOVED = "REMOVED"

CURRENT = "current"
ATTENTION = "attention"
ARCHIVED = "archived"

_FAULT_SUBSTATES = ("PARTIAL", "CONFLICT")


def run_state(row: dict) -> str:
    """Two main run states plus removal; deployment shape stays in detail."""
    if row.get("presence") == "ABSENT":
        return REMOVED
    if row.get("agent_status") == "RUNNING":
        return RUNNING
    return STOPPED


def residual_config(row: dict) -> bool:
    """True when the program is gone but configuration residue remains."""
    basis = row.get("status_basis") or {}
    return basis.get("installed") is False and basis.get("configured") is True


def freshness_notice(row: dict, *, now: datetime | None = None) -> dict | None:
    """Structured reason for a non-fresh result; ``None`` when VERIFIED."""
    verification = row.get("verification")
    if verification == "VERIFIED":
        return None
    if row.get("snapshot_generation_id") is None:
        code = "not_projected"
    elif not row.get("snapshot_current", True):
        code = "stale_snapshot"
    elif verification == "PARTIAL":
        code = "partial_scan"
    elif verification == "STALE":
        code = "stale_result"
    elif verification == "NOT_CHECKED":
        code = "not_scanned"
    elif verification == "FAILED":
        code = "scan_failed"
    else:
        code = "not_projected"

    notice: dict = {"code": code}
    age = _age_seconds(row.get("snapshot_projected_at"), now=now)
    if age is not None:
        notice["age_seconds"] = age
    reason_code = row.get("reason_code")
    if not reason_code:
        basis = row.get("status_basis") or {}
        reason_code = basis.get("unverified_code") or basis.get("reason_code")
    if reason_code:
        notice["reason_code"] = reason_code
    return notice


def attention_reasons(row: dict) -> list[str]:
    """Stable codes for the ``需关注`` bucket (freshness is not one)."""
    reasons: list[str] = []
    if row.get("lifecycle") == "WATCH":
        reasons.append("watch")
    basis = row.get("status_basis") or {}
    if basis.get("conflicts"):
        reasons.append("evidence_conflict")
    if row.get("entity_alias_status") not in (None, "OK"):
        reasons.append("identity_conflict")
    substate = str((row.get("protection") or {}).get("substate") or "")
    if substate in _FAULT_SUBSTATES:
        reasons.append("hook_attach_fault")
    return reasons


def bucket(row: dict) -> str:
    """Mutually exclusive inventory bucket: current / attention / archived."""
    if row.get("lifecycle") == "ARCHIVED":
        return ARCHIVED
    return ATTENTION if attention_reasons(row) else CURRENT


def enrich_agent_row(row: dict) -> dict:
    """Attach all display derivations in place and return the row."""
    row["run_state"] = run_state(row)
    row["residual_config"] = residual_config(row)
    row["protection_display"] = (row.get("protection") or {}).get(
        "display") or "MONITOR_ONLY"
    row["protection_substate"] = (row.get("protection") or {}).get(
        "substate") or "UNSUPPORTED"
    row["freshness_notice"] = freshness_notice(row)
    row["attention_reasons"] = attention_reasons(row)
    row["bucket"] = bucket(row)
    return row


def _age_seconds(value: str | None, *, now: datetime | None) -> int | None:
    if not value:
        return None
    try:
        stamp = datetime.fromisoformat(value)
    except ValueError:
        return None
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    current = now or datetime.now(timezone.utc)
    return max(0, int((current - stamp).total_seconds()))


__all__ = [
    "RUNNING", "STOPPED", "REMOVED", "CURRENT", "ATTENTION", "ARCHIVED",
    "run_state", "residual_config", "freshness_notice", "attention_reasons",
    "bucket", "enrich_agent_row",
]
