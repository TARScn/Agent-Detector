"""Pure state-rule matrix: no database, no SQLAlchemy session."""
from __future__ import annotations

from agent_detector.contracts.state import ClaimDTO, EntityContext, ScopeCheck
from agent_detector.domains.aggregation.state_rules import (
    ABSENT, ACTIVE, ARCHIVED, COMPLETE, FAILED, NOT_CHECKED, PRESENT,
    VERIFIED, WATCH, resolve_state)


def _claim(predicate, *, run=7, polarity="support", valid_to=None, claim_id=None):
    return ClaimDTO(claim_id=claim_id or f"c-{predicate}-{run}",
                    predicate=predicate, object_ref="x", polarity=polarity,
                    collection_run_id=run, valid_to=valid_to)


def _check(status=COMPLETE):
    return ScopeCheck("product_rule", "claude_code", "product_presence", status)


CONTEXT = EntityContext(entity_kind="PRODUCT_INSTALL", agent_type="claude_code",
                        container_id=None, project=None, has_location=False)


def _resolve(claims, *, run=7, checks=None, previous="UNKNOWN",
             presence=None, removal="NONE"):
    return resolve_state(
        entity_id="ent-1", generation_id=run, context=CONTEXT,
        run_claims=[claim for claim in claims
                    if claim.predicate == "entity_presence"],
        current_claims=claims, checks=tuple(checks or [_check()]),
        previous_durable=previous, presence_verdict=presence,
        removal_verdict=removal)


def test_running_requires_a_claim_from_the_current_generation():
    old = [_claim("installed", run=6), _claim("running", run=6),
           _claim("entity_presence", run=7)]
    state = _resolve(old)
    assert state.presence == PRESENT
    assert state.agent_status == "INSTALLED"
    assert state.basis["running"] is False


def test_current_running_claim_wins():
    claims = [_claim("installed"), _claim("configured"), _claim("running"),
              _claim("entity_presence")]
    state = _resolve(claims)
    assert state.agent_status == "RUNNING"
    assert state.verification == VERIFIED
    assert state.lifecycle == ACTIVE
    assert state.reason_code == "running_verified"


def test_previous_durable_status_survives_an_unverified_run():
    state = _resolve([_claim("entity_presence")], checks=[_check(FAILED)],
                     previous="CONFIGURED")
    assert state.agent_status == "CONFIGURED"
    assert state.verification == FAILED
    assert state.lifecycle == WATCH


def test_confirmed_absence_archives_and_keeps_no_status():
    state = _resolve([_claim("entity_presence", polarity="refute")],
                     checks=[_check(COMPLETE)])
    assert state.presence == ABSENT
    assert state.verification == VERIFIED
    assert state.lifecycle == ARCHIVED
    assert state.agent_status == "UNKNOWN"


def test_unconfirmed_absence_is_watch_not_archived():
    state = _resolve([_claim("entity_presence", polarity="refute")],
                     checks=[_check(NOT_CHECKED)])
    assert state.presence == ABSENT
    assert state.verification == NOT_CHECKED
    assert state.lifecycle == WATCH


def test_removal_candidate_is_watch():
    state = _resolve([_claim("entity_presence")], removal="CANDIDATE")
    assert state.lifecycle == WATCH


def test_unknown_presence_without_prior_durable_is_watch():
    state = _resolve([], checks=[_check(NOT_CHECKED)])
    assert state.presence == "UNKNOWN"
    assert state.lifecycle == WATCH
