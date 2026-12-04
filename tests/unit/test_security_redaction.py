"""Credential redaction at the storage write boundary."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from agent_detector.contracts.security import redact, redact_json
from agent_detector.infra.db.repositories.alert_repository import AlertRepository
from agent_detector.infra.db.repositories.evidence_ledger import EvidenceLedger
from agent_detector.infra.db.tables import ClaimRow, ObservationRow, utc_now_iso


@pytest.mark.parametrize("text,leaked", [
    ("curl -d key=sk-ant-canary12345678", "canary12345678"),
    ("Authorization: Bearer abc.def.ghi", "abc.def.ghi"),
    ("https://user:supersecret@example.com/x", "supersecret"),
    ("token=supersecret", "supersecret"),
    ("--token supersecret", "supersecret"),
    ("AKIAABCDEFGHIJKLMNOP", "AKIAABCDEFGHIJKLMNOP"),
    ("ghp_abcdefghijklmnopqrstuvwxyz0123456789", "ghp_abcdefghijklmnopqrstuvwxyz0123456789"),
    ("github_pat_abcdefghijklmnopqrstuvwxyz", "github_pat_abcdefghijklmnopqrstuvwxyz"),
    ("xoxb-1234567890-abcdefghij", "xoxb-1234567890-abcdefghij"),
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----",
     "MIIE"),
])
def test_redact_masks_common_credential_shapes(text, leaked):
    masked = redact(text)
    assert leaked not in masked
    assert "***" in masked or "REDACTED" in masked


def test_redact_json_is_recursive():
    payload = {"cmd": "curl -d key=sk-ant-canary12345678",
               "nested": [{"token": "supersecret"}],
               "count": 2}
    masked = redact_json(payload)
    rendered = json.dumps(masked)
    assert "canary12345678" not in rendered
    assert "supersecret" not in rendered
    assert masked["count"] == 2


def test_evidence_ledger_redacts_payload_and_object_ref(engine):
    with Session(engine) as session:
        ledger = EvidenceLedger(session)
        observation_id = ledger.record_observation(
            source="test", source_event_uid="uid-1", scope_key="",
            fact_type="test", payload={"cmd": "--token supersecret"},
            observed_at=utc_now_iso(), collection_run_id=1)
        claim_id = ledger.add_claim(
            subject_ref="ent-1", predicate="test",
            object_ref="sk-ant-canary12345678", evidence_class="E2",
            verification_method="test", rule_id="r", collection_run_id=1)
        session.commit()
        observation = session.get(ObservationRow, observation_id)
        claim = session.get(ClaimRow, claim_id)
        assert "supersecret" not in observation.normalized_payload_json
        assert "canary12345678" not in claim.object_ref


def test_alert_repository_redacts_title_reason_and_detail(engine):
    with Session(engine) as session:
        AlertRepository(session).raise_alert(
            title="sk-ant-canary12345678", reason="token=supersecret",
            risk_level="high", decision="deny",
            detail={"excerpt": "github_pat_abcdefghijklmnopqrstuvwxyz"})
        session.commit()
        row = session.execute(
            __import__("sqlalchemy").text(
                "select title, reason, detail_json from security_alerts")).first()
        assert "canary12345678" not in row[0]
        assert "supersecret" not in row[1]
        assert "github_pat_" not in row[2]