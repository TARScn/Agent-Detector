"""Pure snapshot freshness/degradation shared by the writer and the reader.

This lives in the shared kernel because both the SQL read model and the
application projection must apply exactly the same rules.
"""
from __future__ import annotations

from agent_detector.contracts.state import SnapshotDTO, SnapshotView

_DURABLE = ("CONFIGURED", "INSTALLED")


def evaluate_snapshot_freshness(snapshot: SnapshotDTO | None,
                                latest_generation: int | None,
                                scope_runs: dict[tuple[str, str], int]) -> bool:
    """A snapshot is current when its owner scope ran at/after its generation."""
    if snapshot is None:
        return False
    owner = (snapshot.owner_scope_type, snapshot.owner_scope_key)
    if owner[0] and owner[1]:
        latest_run = scope_runs.get(owner)
        if latest_run is not None:
            return snapshot.generation_id >= latest_run
    return (latest_generation is None
            or snapshot.generation_id == latest_generation)


def normalize_status_basis(value: dict) -> dict:
    """Legacy databases stored ``false`` for "no evidence"; keep it tri-state."""
    if not value:
        return {}
    result = dict(value)
    for key in ("installed", "configured", "running"):
        if result.get(key) is False and not result.get("basis_version"):
            result[key] = None
    return result


def durable_from_snapshot(snapshot: SnapshotDTO | None) -> str:
    """Recover the durable part of a snapshot written before V1.3.

    RUNNING is never durable: it describes one observation window.
    """
    if snapshot is None:
        return "UNKNOWN"
    basis = snapshot.status_basis or {}
    if basis.get("configured") is True or snapshot.agent_status == "CONFIGURED":
        return "CONFIGURED"
    if basis.get("installed") is True or snapshot.agent_status == "INSTALLED":
        return "INSTALLED"
    return "UNKNOWN"


def degrade_snapshot(snapshot: SnapshotDTO | None, *,
                     current: bool) -> SnapshotView:
    """The exact view the console should show for one stored snapshot."""
    if snapshot is None:
        return SnapshotView(
            agent_status=None, presence="UNKNOWN", verification="STALE",
            lifecycle="ACTIVE", reason_code="", reason="",
            last_known_status="UNKNOWN", status_basis={}, current=False)

    presence = snapshot.presence
    verification = snapshot.verification
    lifecycle = snapshot.lifecycle
    if lifecycle == "ACTIVE":
        # Pre-v3 rows have no lifecycle column; their removal verdict carries
        # the same meaning.
        if snapshot.removal_verdict == "CONFIRMED":
            lifecycle = "ARCHIVED"
        elif snapshot.removal_verdict == "CANDIDATE":
            lifecycle = "WATCH"

    last_known = snapshot.last_known_status or "UNKNOWN"
    if last_known == "UNKNOWN":
        last_known = durable_from_snapshot(snapshot)

    if current:
        agent_status = snapshot.agent_status
        status_basis = normalize_status_basis(snapshot.status_basis or {})
        reason_code = snapshot.reason_code or ""
        reason = str(status_basis.get("reason") or "")
    else:
        agent_status = last_known if last_known in _DURABLE else "UNKNOWN"
        verification = "STALE"
        reason_code = "stale_snapshot"
        reason = "该资产在最近一次扫描中没有被覆盖"
        status_basis = {
            "basis_version": 3, "installed": None, "configured": None,
            "running": None, "claim_ids": {}, "conflicts": [],
            "stale": True,
            "last_generation_id": snapshot.generation_id,
            "last_known_status": last_known,
            "verification": "STALE",
            "presence": presence,
            "lifecycle": lifecycle,
            "reason_code": reason_code,
            "reason": reason,
            "verified": False,
        }

    if agent_status == "RUNNING" and verification not in ("VERIFIED", "PARTIAL"):
        # RUNNING never survives a run that did not verify it.
        agent_status = last_known if last_known in _DURABLE else "UNKNOWN"

    return SnapshotView(
        agent_status=agent_status, presence=presence, verification=verification,
        lifecycle=lifecycle, reason_code=reason_code, reason=reason,
        last_known_status=last_known, status_basis=status_basis,
        current=current)


__all__ = ["evaluate_snapshot_freshness", "normalize_status_basis",
           "durable_from_snapshot", "degrade_snapshot"]
