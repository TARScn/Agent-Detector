"""PROTECTED is reachable only from a real blocked native_hook event."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from agent_detector.application.workflows.scan.evidence import (_observed_hook_state,
                                                      _snapshot_hook_state)
from agent_detector.infra.db.repositories.evidence_ledger import EvidenceLedger
from agent_detector.infra.db.engine import make_engine
from agent_detector.infra.db.tables import BehaviorEventRow


def _event(session, *, entity_id="ent-1", decision="deny",
           execution="blocked_by_hook", hours_ago=0):
    observed = (datetime.now(timezone.utc)
                - timedelta(hours=hours_ago)).isoformat(timespec="seconds")
    session.add(BehaviorEventRow(
        observed_at=observed, source="native_hook", agent_label="claude",
        asset_id=entity_id, actor_asset_id=entity_id, actor_entity_id=entity_id,
        flow_id=f"hook-{hours_ago}", upstream_host="", protocol="HOOK",
        event_type="tool_call", operation="shell.exec", confidence="high",
        endpoint="", decision=decision, execution_status=execution,
        evidence_json="[]"))
    session.flush()


def test_blocked_hook_event_verifies_enforcement(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    with Session(engine) as session:
        _event(session)
        assert _observed_hook_state(session, "ent-1") == "ENFORCEMENT_VERIFIED"
        ledger = EvidenceLedger(session)
        state, digest, _since = _snapshot_hook_state(session, {}, ledger, "ent-1")
        assert state == "ENFORCEMENT_VERIFIED"
        assert digest == ""


def test_observed_but_allowed_hook_event_is_hook_observed(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    with Session(engine) as session:
        _event(session, decision="allow", execution="allowed")
        assert _observed_hook_state(session, "ent-1") == "HOOK_OBSERVED"


def test_stale_block_does_not_claim_current_protection(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    with Session(engine) as session:
        # The verification window is 30 days; older evidence must not count.
        _event(session, hours_ago=24 * 31)
        assert _observed_hook_state(session, "ent-1") is None


def test_observed_allow_promotes_configured_to_hook_observed(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    with Session(engine) as session:
        _event(session, decision="allow", execution="allowed")
        ledger = EvidenceLedger(session)
        state, _, _ = _snapshot_hook_state(
            session, {"ent-1": {"states": {"INSTALLED"}, "digests": set()}},
            ledger, "ent-1")
        assert state == "HOOK_OBSERVED"
