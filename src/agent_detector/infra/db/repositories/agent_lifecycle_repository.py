"""Operator actions on the inventory: manual archive and hard delete.

Archive is a durable override stored beside the canonical attributes, so a
later scan projection cannot silently unarchive the entity. Delete is only
allowed after the entity is archived; it removes the inventory and its
entity-owned evidence but keeps behavior events, alerts and scan coverage as
historical audit records.
"""
from __future__ import annotations

from sqlalchemy import delete, or_, select
from sqlalchemy.orm import Session

from agent_detector.infra.db.tables import (
    AgentInstanceRow, AgentSessionRow, ClaimEvidenceRow, ClaimRow,
    ComponentRelationRow, EndpointBindingRow, EndpointRow, EntityAliasRow,
    EntityAttributeRow, EntityKeyRow, EntityLocationRow, EntityRow,
    EntitySnapshotRow, IdentityReviewCaseRow, McpConfigRefRow,
    McpToolSnapshotRow, RelationRow, RemovalCandidateRow,
)


class AgentLifecycleRepository:
    def __init__(self, session: Session):
        self._session = session

    def archive(self, entity_id: str) -> bool:
        attr = self._session.get(EntityAttributeRow, entity_id)
        if attr is None:
            return False
        attr.manual_lifecycle = "ARCHIVED"
        return True

    def delete(self, entity_id: str) -> bool:
        attr = self._session.get(EntityAttributeRow, entity_id)
        if attr is None:
            return False

        claim_ids = select(ClaimRow.claim_id).where(
            ClaimRow.subject_ref == entity_id)
        self._session.execute(delete(ClaimEvidenceRow).where(
            ClaimEvidenceRow.claim_id.in_(claim_ids)))
        self._session.execute(delete(ClaimRow).where(
            ClaimRow.subject_ref == entity_id))

        ref_ids = select(McpConfigRefRow.ref_id).where(
            McpConfigRefRow.entity_id == entity_id)
        self._session.execute(delete(McpToolSnapshotRow).where(
            McpToolSnapshotRow.ref_id.in_(ref_ids)))
        self._session.execute(delete(McpConfigRefRow).where(
            McpConfigRefRow.entity_id == entity_id))

        self._session.execute(delete(ComponentRelationRow).where(
            ComponentRelationRow.entity_id == entity_id))
        self._session.execute(delete(RelationRow).where(or_(
            RelationRow.from_ref == entity_id,
            RelationRow.to_ref == entity_id)))

        endpoint_ids = select(EndpointRow.endpoint_id).where(
            EndpointRow.owner_entity_id == entity_id)
        self._session.execute(delete(EndpointBindingRow).where(or_(
            EndpointBindingRow.host_endpoint_id.in_(endpoint_ids),
            EndpointBindingRow.container_endpoint_id.in_(endpoint_ids))))
        self._session.execute(delete(EndpointRow).where(
            EndpointRow.owner_entity_id == entity_id))

        self._session.execute(delete(AgentInstanceRow).where(
            AgentInstanceRow.entity_id == entity_id))
        self._session.execute(delete(AgentSessionRow).where(
            AgentSessionRow.entity_id == entity_id))
        self._session.execute(delete(RemovalCandidateRow).where(
            RemovalCandidateRow.entity_id == entity_id))
        self._session.execute(delete(IdentityReviewCaseRow).where(
            IdentityReviewCaseRow.entity_id == entity_id))

        self._session.execute(delete(EntitySnapshotRow).where(
            EntitySnapshotRow.entity_id == entity_id))
        self._session.execute(delete(EntityLocationRow).where(
            EntityLocationRow.entity_id == entity_id))
        self._session.execute(delete(EntityKeyRow).where(
            EntityKeyRow.entity_id == entity_id))
        self._session.execute(delete(EntityAliasRow).where(
            EntityAliasRow.entity_id == entity_id))

        self._session.delete(attr)
        self._session.execute(delete(EntityRow).where(
            EntityRow.entity_id == entity_id))
        return True


__all__ = ["AgentLifecycleRepository"]
