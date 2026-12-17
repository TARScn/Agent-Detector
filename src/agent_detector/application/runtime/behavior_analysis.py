"""Materialize behavior chains on demand from retained raw events.

Chains are a derived view: rebuilding one entity deletes only that entity's
chains and re-partitions its current events. Callers invoke
:func:`ensure_entity_chains` before reading a profile or chain list, so the
view is fresh without a new background daemon or middleware.
"""
from __future__ import annotations

import logging

from sqlalchemy import select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from agent_detector.application.runtime.classification import (
    evidence_list,
    semantics_for_row,
)
from agent_detector.contracts.behavior_analysis import (
    BEHAVIOR_ANALYSIS_REVISION,
    ActionVerb,
    ChainEvent,
    Mechanism,
    ResourceDomain,
    ResourceKind,
)
from agent_detector.domains.monitoring.analysis.chain_builder import build_chains
from agent_detector.domains.monitoring.analysis.classifier import default_classifier
from agent_detector.infra.db.repositories.behavior_analysis_repository import (
    BehaviorAnalysisRepository,
)
from agent_detector.infra.db.tables import BehaviorChainRow, BehaviorEventRow

logger = logging.getLogger(__name__)


def chain_event_from_row(row: BehaviorEventRow) -> ChainEvent:
    semantics = semantics_for_row(row)
    if (row.classification_revision or 0) >= BEHAVIOR_ANALYSIS_REVISION \
            and row.mechanism and row.resource_domain and row.resource_kind \
            and row.action_verb:
        mechanism = Mechanism(row.mechanism)
        domain = ResourceDomain(row.resource_domain)
        kind = ResourceKind(row.resource_kind)
        action = ActionVerb(row.action_verb)
    else:
        classified = default_classifier().classify(semantics)
        mechanism = classified.mechanism
        domain = classified.resource_domain
        kind = classified.resource_kind
        action = classified.action
    return ChainEvent(
        event_id=row.id, observed_at=row.observed_at or "",
        source=row.source or "", event_type=row.event_type or "",
        operation=row.operation or "", target=row.target,
        endpoint=row.endpoint or "", process_name=row.process_name,
        tool=row.tool, mcp_server=row.mcp_server,
        upstream_host=row.upstream_host or "",
        actor_entity_id=row.actor_entity_id,
        scope_key=row.scope_key, actor_process_key=row.actor_process_key,
        parent_process_key=row.parent_process_key,
        pid=row.pid, ppid=row.ppid, container_id=row.container_id,
        session_id=row.session_id, decision=row.decision,
        execution_status=row.execution_status,
        evidence=evidence_list(row.evidence_json),
        mechanism=mechanism, resource_domain=domain,
        resource_kind=kind, action=action, risk_level=row.risk_level)


def rebuild_entity_chains(engine: Engine, entity_id: str, *,
                          since: str | None = None,
                          until: str | None = None) -> int:
    """Rebuild and persist all chains for one entity.

    Returns the number of chains now stored. Raises on database errors so the
    caller can surface them; the previous chains remain unless the transaction
    commits.
    """
    with Session(engine) as session:
        repository = BehaviorAnalysisRepository(session)
        rows = repository.events_for_entity(entity_id, since=since, until=until)
        events = [chain_event_from_row(row) for row in rows]
        chains = build_chains(events)
        repository.replace_entity_chains(entity_id, chains)
        session.commit()
        return len(chains)


def _needs_rebuild(session: Session, entity_id: str) -> bool:
    repository = BehaviorAnalysisRepository(session)
    latest_event = repository.latest_event_id(entity_id)
    if latest_event == 0:
        return False
    latest_linked = repository.latest_chain_event_id(entity_id)
    if latest_linked < latest_event:
        return True
    revisions = list(session.scalars(
        select(BehaviorChainRow.builder_revision)
        .where(BehaviorChainRow.entity_id == entity_id)))
    if not revisions:
        return True
    return any(int(revision or 0) < BEHAVIOR_ANALYSIS_REVISION
               for revision in revisions)


def ensure_entity_chains(engine: Engine, entity_id: str) -> int:
    """Rebuild only when new events or a new builder revision exist."""
    with Session(engine) as session:
        needs = _needs_rebuild(session, entity_id)
    if not needs:
        return 0
    return rebuild_entity_chains(engine, entity_id)


def rebuild_all_chains(engine: Engine) -> dict[str, int]:
    with Session(engine) as session:
        entity_ids = BehaviorAnalysisRepository(session).entity_ids()
    result: dict[str, int] = {}
    for entity_id in entity_ids:
        try:
            result[entity_id] = rebuild_entity_chains(engine, entity_id)
        except Exception:  # noqa: BLE001 - one bad entity must not stop backfill
            logger.exception("behavior chain rebuild failed for %s", entity_id)
    return result
