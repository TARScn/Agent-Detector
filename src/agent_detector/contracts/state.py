"""State DTOs shared by the pure rules, the SQL port and the read model."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class ScopeRef:
    scope_type: str
    scope_key: str
    predicate: str

    def as_dict(self) -> dict:
        return {"scope_type": self.scope_type, "scope_key": self.scope_key,
                "predicate": self.predicate}


@dataclass(frozen=True)
class ScopeCheck:
    scope_type: str
    scope_key: str
    predicate: str
    status: str

    @property
    def complete(self) -> bool:
        return self.status == "COMPLETE"

    def as_dict(self) -> dict:
        return {"scope_type": self.scope_type, "scope_key": self.scope_key,
                "predicate": self.predicate, "status": self.status}


@dataclass(frozen=True)
class EntityContext:
    entity_kind: str
    agent_type: str
    container_id: str | None
    project: str | None
    has_location: bool


@dataclass(frozen=True)
class ClaimDTO:
    claim_id: str
    predicate: str
    object_ref: str
    polarity: str
    collection_run_id: int
    valid_to: str | None
    status: str = "supported"


@dataclass(frozen=True)
class SnapshotDTO:
    entity_id: str
    generation_id: int
    agent_status: str
    status_basis: dict = field(default_factory=dict)
    capability_tags: tuple[str, ...] = ()
    hook_state: str = "UNKNOWN"
    removal_verdict: str = "NONE"
    coverage_summary: dict = field(default_factory=dict)
    presence: str = "UNKNOWN"
    verification: str = "STALE"
    lifecycle: str = "ACTIVE"
    reason_code: str = ""
    last_known_status: str = "UNKNOWN"
    owner_scope_type: str | None = None
    owner_scope_key: str | None = None
    verified_scopes: tuple[dict, ...] = ()
    projected_at: str | None = None


@dataclass(frozen=True)
class SnapshotView:
    """What the reader shows after freshness/degradation is applied."""

    agent_status: str | None
    presence: str
    verification: str
    lifecycle: str
    reason_code: str
    reason: str
    last_known_status: str
    status_basis: dict
    current: bool


@dataclass(frozen=True)
class ResolvedState:
    entity_id: str
    presence: str
    agent_status: str
    verification: str
    lifecycle: str
    reason_code: str
    reason: str
    last_known_status: str
    hook_state: str
    basis: dict
    coverage_summary: dict
    scope_checks: tuple[ScopeCheck, ...]
    owner_scope_type: str | None
    owner_scope_key: str | None


__all__ = ["ScopeRef", "ScopeCheck", "EntityContext", "ClaimDTO",
           "SnapshotDTO", "SnapshotView", "ResolvedState"]
