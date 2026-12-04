"""Policy baseline vs operator override semantics and legacy migration."""
from __future__ import annotations

import sqlite3

from sqlalchemy.orm import Session

from agent_detector.contracts.enums import Decision, RiskLevel
from agent_detector.domains.interception.policy.schema import (MatchSpec,
                                                               PolicyRule,
                                                               PolicySet)
from agent_detector.infra.db.engine import make_engine
from agent_detector.infra.db.repositories.policy_repository import PolicyRepository


def _ruleset(decision: Decision = Decision.ASK, enabled: bool = True) -> PolicySet:
    return PolicySet(kind="policy_set", rules=[PolicyRule(
        id="r1", name="Rule one", decision=decision, risk=RiskLevel.LOW,
        priority=10, enabled=enabled, match=MatchSpec(command_patterns=["x"]))])


def test_yaml_reload_updates_base_without_touching_overrides(engine):
    with Session(engine) as session:
        repository = PolicyRepository(session)
        repository.sync_from_ruleset(_ruleset(Decision.ASK))
        session.commit()
        first = repository.get_policy("r1")
        assert first["base_decision"] == "ask"
        assert first["decision"] == "ask" and first["overridden"] is False

        updated = repository.update_policy("r1", decision="deny")
        session.commit()
        assert updated["decision"] == "deny"
        assert updated["override_decision"] == "deny"
        assert updated["overridden"] is True
        assert set(repository.overrides()) == {"r1"}

        # A YAML reload refreshes the baseline; the explicit override survives.
        repository.sync_from_ruleset(_ruleset(Decision.AUDIT))
        session.commit()
        kept = repository.get_policy("r1")
        assert kept["base_decision"] == "audit"
        assert kept["decision"] == "deny"
        assert kept["overridden"] is True

        reset = repository.reset_policy("r1")
        session.commit()
        assert reset["decision"] == "audit"
        assert reset["overridden"] is False
        assert repository.overrides() == {}


def test_override_equal_to_baseline_is_cleared(engine):
    with Session(engine) as session:
        repository = PolicyRepository(session)
        repository.sync_from_ruleset(_ruleset(Decision.ASK))
        repository.update_policy("r1", decision="audit")
        session.commit()
        row = repository.get_policy("r1")
        assert row["override_decision"] == "audit"
        repository.update_policy("r1", decision="ask")
        session.commit()
        row = repository.get_policy("r1")
        assert row["decision"] == "ask" and row["overridden"] is False


def test_reset_endpoint_returns_to_yaml_baseline(client):
    updated = client.put("/api/v1/policies/ask-package-install",
                         json={"decision": "deny"})
    assert updated.status_code == 200
    assert updated.json()["overridden"] is True
    assert updated.json()["decision"] == "deny"

    reset = client.post("/api/v1/policies/ask-package-install/reset")
    assert reset.status_code == 200
    assert reset.json()["decision"] == "ask"
    assert reset.json()["overridden"] is False


def test_legacy_rows_migrate_to_baseline_without_overrides(tmp_path):
    path = tmp_path / "legacy.sqlite3"
    connection = sqlite3.connect(path)
    connection.execute(
        "CREATE TABLE security_policies ("
        "policy_id VARCHAR(64) PRIMARY KEY, name VARCHAR(160), "
        "scope VARCHAR(24), decision VARCHAR(16), risk_level VARCHAR(16), "
        "enabled INTEGER, priority INTEGER, conditions_json TEXT, "
        "reason TEXT, updated_at VARCHAR(48))")
    connection.execute(
        "INSERT INTO security_policies VALUES "
        "('r1', 'Legacy', 'tool_call', 'deny', 'high', 1, 10, '{}', '', 'now')")
    connection.commit()
    connection.close()

    engine = make_engine(path)
    with engine.connect() as db:
        row = db.exec_driver_sql(
            "SELECT base_decision, base_enabled, override_decision, "
            "override_enabled, decision, enabled FROM security_policies").first()
    assert row == ("deny", 1, None, None, "deny", 1)