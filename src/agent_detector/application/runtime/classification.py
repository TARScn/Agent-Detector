"""Backfill three-dimensional semantics for retained behavior events."""
from __future__ import annotations

import json
import logging

from sqlalchemy import or_, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from agent_detector.contracts.behavior_analysis import (
    BEHAVIOR_ANALYSIS_REVISION,
    EventSemanticsInput,
)
from agent_detector.domains.monitoring.analysis.classifier import default_classifier
from agent_detector.infra.db.tables import BehaviorEventRow

logger = logging.getLogger(__name__)


def evidence_list(raw: str | None) -> tuple[str, ...]:
    if not raw:
        return ()
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        return ()
    return tuple(str(item) for item in parsed) if isinstance(parsed, list) else ()


def semantics_for_row(row: BehaviorEventRow) -> EventSemanticsInput:
    return EventSemanticsInput(
        source=row.source or "", event_type=row.event_type or "",
        operation=row.operation or "", target=row.target,
        endpoint=row.endpoint or "", process_name=row.process_name,
        tool=row.tool, mcp_server=row.mcp_server,
        upstream_host=row.upstream_host or "",
        evidence=evidence_list(row.evidence_json))


def backfill_classifications(
        engine: Engine, *, batch_size: int = 500,
        revision: int = BEHAVIOR_ANALYSIS_REVISION) -> int:
    """Classify rows whose revision is older than the current rules.

    Idempotent and resumable: only rows below ``revision`` are touched and each
    batch is committed by its own id range. No source data is modified.
    """
    classifier = default_classifier()
    updated = 0
    last_id = 0
    while True:
        with Session(engine) as session:
            rows = list(session.scalars(
                select(BehaviorEventRow)
                .where(BehaviorEventRow.id > last_id)
                .where(or_(BehaviorEventRow.classification_revision.is_(None),
                           BehaviorEventRow.classification_revision < revision))
                .order_by(BehaviorEventRow.id)
                .limit(batch_size)))
            if not rows:
                break
            for row in rows:
                result = classifier.classify(semantics_for_row(row))
                row.mechanism = result.mechanism.value
                row.resource_domain = result.resource_domain.value
                row.resource_kind = result.resource_kind.value
                row.action_verb = result.action.value
                row.classification_revision = result.revision
                last_id = row.id
            session.commit()
            updated += len(rows)
    return updated
