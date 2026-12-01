"""SQL implementation of ``StateInputPort`` (ORM rows -> contracts DTOs)."""
from __future__ import annotations

import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from agent_detector.contracts.enums import AgentStatus
from agent_detector.contracts.freshness import durable_from_snapshot
from agent_detector.contracts.state import ClaimDTO, EntityContext, SnapshotDTO
from agent_detector.infra.db.tables import (ClaimRow, EntityAttributeRow,
                                           EntityLocationRow, EntityRow,
                                           EntitySnapshotRow, utc_now_iso)

_KIND_COMPOSE = "COMPOSE_DEPLOYMENT"
_KIND_CONTAINER = "CONTAINER_DEPLOYMENT"
_KIND_APPLICATION = "SELF_BUILT_APPLICATION"
_KIND_PRODUCT = "PRODUCT_INSTALL"


class SqlStateInput:
    def __init__(self, session: Session):
        self._session = session

    def entity_context(self, entity_id: str) -> EntityContext:
        attr = self._session.get(EntityAttributeRow, entity_id)
        entity = self._session.get(EntityRow, entity_id)
        location = self._session.get(EntityLocationRow, entity_id)
        kind = (entity.entity_kind if entity is not None else "") or ""
        if not kind:
            kind = self._infer_kind(attr, location)
        return EntityContext(
            entity_kind=kind,
            agent_type=(attr.agent_type if attr is not None else "") or "",
            container_id=(attr.container_id if attr is not None else None),
            project=(location.root_path if location is not None
                     and kind == _KIND_COMPOSE else None),
            has_location=location is not None,
        )

    @staticmethod
    def _infer_kind(attr, location) -> str:
        if attr is None:
            return _KIND_PRODUCT
        if attr.origin == "docker":
            return _KIND_CONTAINER if attr.container_id else _KIND_COMPOSE
        return _KIND_APPLICATION if location is not None else _KIND_PRODUCT

    def claims_for_run(self, entity_id: str, predicate: str,
                       generation_id: int, *, now: str | None = None
                       ) -> list[ClaimDTO]:
        now = now or utc_now_iso()
        rows = self._session.scalars(
            select(ClaimRow).where(
                ClaimRow.subject_ref == entity_id,
                ClaimRow.predicate == predicate,
                ClaimRow.collection_run_id == generation_id,
                ClaimRow.status == "supported",
                ClaimRow.valid_from <= now,
            ).order_by(ClaimRow.observed_at.desc()))
        return [_claim(row) for row in rows
                if row.valid_to is None or row.valid_to > now]

    def current_claims(self, entity_id: str, *,
                       now: str | None = None) -> list[ClaimDTO]:
        now = now or utc_now_iso()
        rows = self._session.scalars(
            select(ClaimRow).where(
                ClaimRow.subject_ref == entity_id,
                ClaimRow.status == "supported",
                ClaimRow.valid_from <= now,
            ).order_by(ClaimRow.observed_at.desc()))
        return [_claim(row) for row in rows
                if row.valid_to is None or row.valid_to > now]

    def previous_durable_status(self, entity_id: str,
                                before_generation: int) -> str:
        history = self._session.scalars(
            select(EntitySnapshotRow).where(
                EntitySnapshotRow.entity_id == entity_id,
                EntitySnapshotRow.generation_id < before_generation).order_by(
                    EntitySnapshotRow.generation_id.desc(),
                    EntitySnapshotRow.id.desc()).limit(20))
        for previous in history:
            stored = getattr(previous, "last_known_status", None)
            if stored and stored != AgentStatus.UNKNOWN.value:
                return stored
            recovered = durable_from_snapshot(_snapshot(previous))
            if recovered != AgentStatus.UNKNOWN.value:
                return recovered
        return AgentStatus.UNKNOWN.value


def _claim(row: ClaimRow) -> ClaimDTO:
    return ClaimDTO(claim_id=row.claim_id, predicate=row.predicate,
                    object_ref=row.object_ref, polarity=row.polarity,
                    collection_run_id=row.collection_run_id,
                    valid_to=row.valid_to, status=row.status)


def _snapshot(row: EntitySnapshotRow) -> SnapshotDTO:
    try:
        basis = json.loads(row.status_basis_json or "{}")
    except (TypeError, ValueError):
        basis = {}
    return SnapshotDTO(
        entity_id=row.entity_id, generation_id=row.generation_id,
        agent_status=row.agent_status, status_basis=basis,
        hook_state=row.hook_state, removal_verdict=row.removal_verdict,
        presence=row.presence, verification=row.verification,
        lifecycle=row.lifecycle, reason_code=row.reason_code,
        last_known_status=row.last_known_status,
        owner_scope_type=row.owner_scope_type,
        owner_scope_key=row.owner_scope_key)


__all__ = ["SqlStateInput"]
