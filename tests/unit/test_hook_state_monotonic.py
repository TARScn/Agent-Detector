"""Monotonic hook-state projection bound to the hooks-section digest."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from agent_detector.application.workflows.scan.evidence import _snapshot_hook_state
from agent_detector.infra.db.repositories.behavior_event_repository import (
    BehaviorEventRepository)
from agent_detector.infra.db.repositories.evidence_ledger import EvidenceLedger
from agent_detector.infra.db.tables import utc_now_iso


def _event(session, entity_id: str, observed_at: str, *, decision="allow",
           status="allowed") -> None:
    BehaviorEventRepository(session).record_tool_call(
        observed_at=observed_at, agent_label="Claude Code", tool="Bash",
        operation="shell.exec", target="ls -la", entity_id=entity_id,
        decision=decision, execution_status=status, risk_level="low")
    session.flush()


def _previous(session, entity_id: str, digest: str, since: str) -> None:
    EvidenceLedger(session).upsert_snapshot(
        entity_id=entity_id, generation_id=1, agent_status="CONFIGURED",
        status_basis={}, capability_tags=[], hook_state="CONFIGURED",
        hook_config_digest=digest, hook_config_since=since)
    session.flush()


def _iso(minutes_ago: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)).isoformat(
        timespec="seconds")


def test_deny_survives_later_allows(engine):
    with engine.begin() as connection:
        connection.exec_driver_sql("DELETE FROM behavior_events")
    from sqlalchemy.orm import Session
    with Session(engine) as session:
        entity = "ent-monotonic"
        since = _iso(60)
        _previous(session, entity, "digest-a", since)
        _event(session, entity, _iso(30), decision="deny",
               status="blocked_by_hook")
        for _ in range(3):
            _event(session, entity, _iso(20))
        state, digest, used_since = _snapshot_hook_state(
            session, {entity: {"states": {"INSTALLED"},
                               "digests": {"digest-a"}}},
            EvidenceLedger(session), entity)
        assert state == "ENFORCEMENT_VERIFIED"
        assert digest == "digest-a"
        assert used_since == since


def test_changed_hooks_digest_starts_a_new_window(engine):
    from sqlalchemy.orm import Session
    with Session(engine) as session:
        entity = "ent-versioned"
        since = _iso(60)
        _previous(session, entity, "digest-a", since)
        _event(session, entity, _iso(30), decision="deny",
               status="blocked_by_hook")
        _event(session, entity, _iso(20))
        state, digest, used_since = _snapshot_hook_state(
            session, {entity: {"states": {"INSTALLED"},
                               "digests": {"digest-b"}}},
            EvidenceLedger(session), entity)
        assert state == "CONFIGURED"
        assert digest == "digest-b"
        assert used_since is not None and used_since > _iso(1)


def test_later_allow_without_block_is_hook_observed(engine):
    from sqlalchemy.orm import Session
    with Session(engine) as session:
        entity = "ent-observed"
        since = _iso(60)
        _previous(session, entity, "digest-a", since)
        _event(session, entity, _iso(30))
        state, _, _ = _snapshot_hook_state(
            session, {entity: {"states": {"INSTALLED"},
                               "digests": {"digest-a"}}},
            EvidenceLedger(session), entity)
        assert state == "HOOK_OBSERVED"


def test_partial_and_uninstall_are_legitimate_downgrades(engine):
    from sqlalchemy.orm import Session
    with Session(engine) as session:
        entity = "ent-degraded"
        since = _iso(60)
        _previous(session, entity, "digest-a", since)
        _event(session, entity, _iso(30), decision="deny",
               status="blocked_by_hook")
        partial, _, _ = _snapshot_hook_state(
            session, {entity: {"states": {"PARTIAL"},
                               "digests": {"digest-a"}}},
            EvidenceLedger(session), entity)
        assert partial == "PARTIAL"
        removed, _, _ = _snapshot_hook_state(
            session, {entity: {"states": {"NOT_INSTALLED"}, "digests": set()}},
            EvidenceLedger(session), entity)
        assert removed == "NOT_CONFIGURED"