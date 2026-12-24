"""Persistence for derived behavior chains and their event links."""
from __future__ import annotations

import json

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from agent_detector.contracts.behavior_analysis import BehaviorChain
from agent_detector.infra.db.tables.behavior_analysis import (
    BehaviorChainEventRow,
    BehaviorChainRow,
)
from agent_detector.infra.db.tables.monitoring import BehaviorEventRow


class BehaviorAnalysisRepository:
    def __init__(self, session: Session):
        self._session = session

    # ------------------------------------------------------------ writes
    def replace_entity_chains(self, entity_id: str | None,
                              chains: list[BehaviorChain]) -> int:
        old_ids = list(self._session.scalars(
            select(BehaviorChainRow.chain_id)
            .where(BehaviorChainRow.entity_id == entity_id)))
        if old_ids:
            self._session.execute(delete(BehaviorChainEventRow)
                                  .where(BehaviorChainEventRow.chain_id.in_(old_ids)))
            self._session.execute(delete(BehaviorChainRow)
                                  .where(BehaviorChainRow.chain_id.in_(old_ids)))
        for chain in chains:
            self._session.add(BehaviorChainRow(
                chain_id=chain.chain_id, entity_id=chain.entity_id,
                scope_key=chain.scope_key,
                root_event_id=(chain.members[0].event.event_id
                               if chain.members else 0),
                started_at=chain.started_at, ended_at=chain.ended_at,
                entry_mechanism=chain.entry_mechanism.value,
                primary_mechanism=chain.primary_mechanism.value,
                carrier=chain.carrier,
                resource_domains_json=json.dumps(
                    [item.value for item in chain.resource_domains],
                    ensure_ascii=False),
                effects_json=json.dumps([
                    {"mechanism": item.mechanism.value,
                     "domain": item.resource_domain.value,
                     "kind": item.resource_kind.value,
                     "targets": list(item.targets)}
                    for item in chain.effects], ensure_ascii=False),
                summary=chain.summary, event_count=chain.event_count,
                has_blocked=1 if chain.has_blocked else 0,
                risk_level=chain.risk_level,
                coverage=chain.coverage.value,
                link_confidence=chain.link_confidence,
                builder_revision=chain.builder_revision))
            for member in chain.members:
                self._session.add(BehaviorChainEventRow(
                    chain_id=chain.chain_id, event_id=member.event.event_id,
                    role=member.role.value, ordinal=member.ordinal))
        self._session.flush()
        return len(chains)

    def delete_entity_chains(self, entity_id: str | None) -> int:
        old_ids = list(self._session.scalars(
            select(BehaviorChainRow.chain_id)
            .where(BehaviorChainRow.entity_id == entity_id)))
        if not old_ids:
            return 0
        self._session.execute(delete(BehaviorChainEventRow)
                              .where(BehaviorChainEventRow.chain_id.in_(old_ids)))
        self._session.execute(delete(BehaviorChainRow)
                              .where(BehaviorChainRow.chain_id.in_(old_ids)))
        return len(old_ids)

    # ------------------------------------------------------------ reads
    def chain_rows(self, entity_id: str, since: str | None = None,
                   until: str | None = None,
                   mechanism: str | None = None,
                   domain: str | None = None,
                   kind: str | None = None) -> list[BehaviorChainRow]:
        statement = select(BehaviorChainRow).where(
            BehaviorChainRow.entity_id == entity_id)
        if since:
            statement = statement.where(BehaviorChainRow.started_at >= since)
        if until:
            statement = statement.where(BehaviorChainRow.started_at < until)
        statement = statement.order_by(BehaviorChainRow.started_at.desc(),
                                       BehaviorChainRow.chain_id)
        rows = list(self._session.scalars(statement))
        if mechanism or domain or kind:
            rows = [row for row in rows
                    if self._row_matches(row, mechanism, domain, kind)]
        return rows

    def chain_rows_all(self, since: str | None = None,
                       until: str | None = None) -> list[BehaviorChainRow]:
        statement = select(BehaviorChainRow).where(
            BehaviorChainRow.entity_id.is_not(None))
        if since:
            statement = statement.where(BehaviorChainRow.started_at >= since)
        if until:
            statement = statement.where(BehaviorChainRow.started_at < until)
        return list(self._session.scalars(statement.order_by(
            BehaviorChainRow.started_at.desc(), BehaviorChainRow.chain_id)))

    def get_chain_row(self, chain_id: str) -> BehaviorChainRow | None:
        return self._session.get(BehaviorChainRow, chain_id)

    def chain_event_rows(self, chain_id: str) -> list[tuple[BehaviorChainEventRow,
                                                              BehaviorEventRow]]:
        statement = (
            select(BehaviorChainEventRow, BehaviorEventRow)
            .join(BehaviorEventRow,
                  BehaviorEventRow.id == BehaviorChainEventRow.event_id)
            .where(BehaviorChainEventRow.chain_id == chain_id)
            .order_by(BehaviorChainEventRow.ordinal))
        return [(link, event) for link, event in self._session.execute(statement)]

    def linked_event_ids(self, chain_id: str) -> list[int]:
        return list(self._session.scalars(
            select(BehaviorChainEventRow.event_id)
            .where(BehaviorChainEventRow.chain_id == chain_id)
            .order_by(BehaviorChainEventRow.ordinal)))

    def entity_ids(self) -> list[str]:
        return [entity_id for entity_id in self._session.scalars(
            select(BehaviorEventRow.actor_entity_id)
            .where(BehaviorEventRow.actor_entity_id.is_not(None))
            .distinct()) if entity_id]

    def latest_event_id(self, entity_id: str) -> int:
        value = self._session.scalar(
            select(BehaviorEventRow.id)
            .where(BehaviorEventRow.actor_entity_id == entity_id)
            .order_by(BehaviorEventRow.id.desc()).limit(1))
        return int(value or 0)

    def latest_chain_event_id(self, entity_id: str) -> int:
        return self._session.scalar(
            select(BehaviorEventRow.id)
            .join(BehaviorChainEventRow,
                  BehaviorChainEventRow.event_id == BehaviorEventRow.id)
            .join(BehaviorChainRow,
                  BehaviorChainRow.chain_id == BehaviorChainEventRow.chain_id)
            .where(BehaviorChainRow.entity_id == entity_id)
            .order_by(BehaviorEventRow.id.desc()).limit(1)) or 0

    def events_for_entity(self, entity_id: str, *, since: str | None = None,
                          until: str | None = None) -> list[BehaviorEventRow]:
        statement = select(BehaviorEventRow).where(
            BehaviorEventRow.actor_entity_id == entity_id)
        if since:
            statement = statement.where(BehaviorEventRow.observed_at >= since)
        if until:
            statement = statement.where(BehaviorEventRow.observed_at < until)
        statement = statement.order_by(BehaviorEventRow.observed_at,
                                       BehaviorEventRow.id)
        return list(self._session.scalars(statement))

    # ----------------------------------------------------------- filters
    @staticmethod
    def effects(row: BehaviorChainRow) -> list[dict]:
        try:
            parsed = json.loads(row.effects_json or "[]")
        except (TypeError, ValueError):
            return []
        return parsed if isinstance(parsed, list) else []

    @staticmethod
    def resource_domains(row: BehaviorChainRow) -> list[str]:
        try:
            parsed = json.loads(row.resource_domains_json or "[]")
        except (TypeError, ValueError):
            return []
        return parsed if isinstance(parsed, list) else []

    def _row_matches(self, row: BehaviorChainRow, mechanism: str | None,
                     domain: str | None, kind: str | None) -> bool:
        for effect in self.effects(row):
            if mechanism and effect.get("mechanism") != mechanism:
                continue
            if domain and effect.get("domain") != domain:
                continue
            if kind and effect.get("kind") != kind:
                continue
            return True
        return False
