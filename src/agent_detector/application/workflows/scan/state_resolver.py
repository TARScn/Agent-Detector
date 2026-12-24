"""Compatibility adapter: evidence + coverage -> resolved state.

The rules are pure in :mod:`agent_detector.domains.aggregation.state_rules`;
this module keeps the historical ``resolve(session, ...)`` entry point and
re-exports the DTOs for existing callers.
"""
from __future__ import annotations

from sqlalchemy.orm import Session

from agent_detector.infra.db.repositories.evidence_ledger import EvidenceLedger
from agent_detector.contracts.state import (ClaimDTO, EntityContext,
                                            ResolvedState, ScopeCheck,
                                            ScopeRef)
from agent_detector.domains.aggregation.state_rules import (
    ABSENT, ACTIVE, ARCHIVED, COMPLETE, FAILED, NOT_CHECKED, PARTIAL,
    PRESENCE_PREDICATE, PRESENT, STALE, UNKNOWN_PRESENCE, VERIFIED, WATCH,
    default_scopes, durable_from_snapshot, evaluate_scopes, evaluate_verification,
    normalize_marker, presence_from_claims, product_scope_refs, resolve_state)
from agent_detector.infra.db.repositories.state_input import SqlStateInput
from agent_detector.infra.db.tables import utc_now_iso

_INVALIDATED_ON_ABSENCE = (
    "installed", "configured", "running",
    "component_installed", "component_configured", "component_running",
    "service_running", "hook_configured",
)


def entity_context(session: Session, entity_id: str) -> EntityContext:
    return SqlStateInput(session).entity_context(entity_id)


def resolve(session: Session, *, entity_id: str, generation_id: int,
            context: EntityContext | None = None,
            coverage=None, coverage_summary: dict | None = None,
            docker_scope_key: str = "local",
            required: tuple[ScopeRef, ...] | None = None,
            presence_verdict: str | None = None,
            unverified: dict | None = None,
            removal_verdict: str = "NONE",
            hook_state: str = "UNKNOWN") -> ResolvedState:
    """Resolve one entity's state from claims + coverage for this run."""
    source = SqlStateInput(session)
    context = context or source.entity_context(entity_id)
    now = utc_now_iso()
    run_claims = source.claims_for_run(
        entity_id, PRESENCE_PREDICATE, generation_id, now=now)
    current = source.current_claims(entity_id, now=now)
    refs = (required if required is not None
            else default_scopes(coverage, context,
                                docker_scope_key=docker_scope_key))
    checks = evaluate_scopes(coverage, refs)
    previous = source.previous_durable_status(entity_id, generation_id)
    return resolve_state(
        entity_id=entity_id, generation_id=generation_id, context=context,
        run_claims=run_claims, current_claims=current, checks=checks,
        previous_durable=previous, presence_verdict=presence_verdict,
        marker=normalize_marker(unverified), now=now,
        removal_verdict=removal_verdict, hook_state=hook_state,
        coverage_summary=coverage_summary)


def legacy_removal_verdict(state: ResolvedState) -> str:
    """Deprecated alias written to the old snapshot column.

    Kept only so existing databases keep a readable ``removal_verdict`` value;
    new code must use ``lifecycle``/``bucket`` semantics instead.
    """
    if state.lifecycle == ARCHIVED:
        return "CONFIRMED"
    if state.lifecycle == WATCH and state.presence == ABSENT:
        return "CANDIDATE"
    return "NONE"


def invalidate_on_absence(session: Session, entity_id: str, *,
                          generation_id: int) -> int:
    """Retire state claims once a complete enumeration proves absence."""
    ledger = EvidenceLedger(session)
    return ledger.invalidate_claims(
        entity_id, predicates=_INVALIDATED_ON_ABSENCE,
        reason=f"absence confirmed in run {generation_id}")


__all__ = [
    "PRESENCE_PREDICATE", "PRESENT", "ABSENT", "UNKNOWN_PRESENCE", "VERIFIED",
    "PARTIAL", "FAILED", "NOT_CHECKED", "STALE", "ACTIVE", "WATCH",
    "ARCHIVED", "COMPLETE", "ScopeRef", "ScopeCheck", "EntityContext",
    "ClaimDTO", "ResolvedState", "entity_context", "product_scope_refs",
    "default_scopes", "evaluate_scopes", "evaluate_verification",
    "presence_from_claims", "normalize_marker", "durable_from_snapshot",
    "resolve", "legacy_removal_verdict", "invalidate_on_absence",
]
