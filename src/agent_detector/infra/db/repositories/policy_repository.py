"""Read/write access to ``security_policies`` (design section 8).

The YAML rule set is the source of truth for *what a rule looks like* and for
the baseline enabled/decision values. This table stores the operator's
overrides separately, so a reload can refresh every baseline without erasing a
deliberate change. The legacy ``decision``/``enabled`` columns remain the
effective values for existing readers and are recomputed as ``override ?? base``.
"""
import json

from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from agent_detector.infra.db.tables import SecurityPolicyRow, utc_now_iso


def _json_dict(text: str | None) -> dict:
    try:
        value = json.loads(text or "{}")
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


class PolicyRepository:
    def __init__(self, session: Session):
        self._session = session

    def sync_from_ruleset(self, ruleset) -> int:
        """Refresh baseline columns; keep operator overrides.

        Console and collector may open the same fresh database at boot. Use a
        savepoint per insert so losing that race is benign: the loser reads the
        winner's row and refreshes its baseline instead of aborting startup.
        """
        added = 0
        for rule in ruleset.rules:
            row = self._session.get(SecurityPolicyRow, rule.id)
            if row is None:
                row = SecurityPolicyRow(
                    policy_id=rule.id, name=rule.name,
                    scope=rule.scope.value,
                    base_decision=rule.decision.value,
                    base_enabled=1 if rule.enabled else 0,
                    override_decision=None, override_enabled=None,
                    risk_level=rule.risk.value,
                    priority=rule.priority,
                    conditions_json=json.dumps(rule.conditions(),
                                               ensure_ascii=False),
                    base_conditions_json=json.dumps(rule.conditions(),
                                                    ensure_ascii=False),
                    override_conditions_json=None,
                    reason=rule.reason or rule.description)
                self._recompute(row)
                try:
                    with self._session.begin_nested():
                        self._session.add(row)
                        self._session.flush()
                except IntegrityError:
                    row = self._session.get(SecurityPolicyRow, rule.id)
                    if row is None:
                        raise
                else:
                    added += 1
                    continue
            row.name = rule.name
            row.scope = rule.scope.value
            row.risk_level = rule.risk.value
            row.priority = rule.priority
            row.base_conditions_json = json.dumps(rule.conditions(),
                                                  ensure_ascii=False)
            row.reason = rule.reason or rule.description
            row.base_decision = rule.decision.value
            row.base_enabled = 1 if rule.enabled else 0
            self._recompute(row)
        return added

    def overrides(self) -> dict[str, dict]:
        """Only rules the operator actually changed (base values do not shadow YAML)."""
        rows = self._session.scalars(
            select(SecurityPolicyRow).where(or_(
                SecurityPolicyRow.override_decision.is_not(None),
                SecurityPolicyRow.override_enabled.is_not(None),
                SecurityPolicyRow.override_conditions_json.is_not(None),
            )))
        overrides: dict[str, dict] = {}
        for row in rows:
            entry = {"enabled": bool(row.enabled), "decision": row.decision}
            if row.override_conditions_json is not None:
                entry["conditions"] = _json_dict(row.override_conditions_json)
            overrides[row.policy_id] = entry
        return overrides

    def list_policies(self) -> list[dict]:
        rows = self._session.scalars(select(SecurityPolicyRow).order_by(
            SecurityPolicyRow.priority, SecurityPolicyRow.policy_id))
        return [self._to_dict(row) for row in rows]

    def get_policy(self, policy_id: str) -> dict | None:
        row = self._session.get(SecurityPolicyRow, policy_id)
        return self._to_dict(row) if row else None

    def update_policy(self, policy_id: str, *, enabled: bool | None = None,
                      decision: str | None = None,
                      conditions: dict | None = None) -> dict | None:
        row = self._session.get(SecurityPolicyRow, policy_id)
        if row is None:
            return None
        if enabled is not None:
            # A value equal to the baseline is not an override; clearing it
            # keeps the policy page honest and lets YAML edits take effect.
            row.override_enabled = (
                None if bool(enabled) == bool(row.base_enabled)
                else (1 if enabled else 0))
        if decision is not None:
            row.override_decision = (
                None if decision == row.base_decision else decision)
        if conditions is not None:
            base_conditions = _json_dict(
                row.base_conditions_json or row.conditions_json)
            row.override_conditions_json = (
                None if conditions == base_conditions
                else json.dumps(conditions, ensure_ascii=False))
        row.updated_at = utc_now_iso()
        self._recompute(row)
        return self._to_dict(row)

    def reset_policy(self, policy_id: str) -> dict | None:
        """Drop operator overrides and return to the YAML baseline."""
        row = self._session.get(SecurityPolicyRow, policy_id)
        if row is None:
            return None
        row.override_decision = None
        row.override_enabled = None
        row.override_conditions_json = None
        row.updated_at = utc_now_iso()
        self._recompute(row)
        return self._to_dict(row)

    @staticmethod
    def _recompute(row: SecurityPolicyRow) -> None:
        if row.base_decision is None:
            row.base_decision = row.decision or "audit"
        if row.base_enabled is None:
            row.base_enabled = row.enabled if row.enabled is not None else 1
        # Redundant overrides collapse back to the baseline automatically.
        if row.override_decision == row.base_decision:
            row.override_decision = None
        if (row.override_enabled is not None
                and bool(row.override_enabled) == bool(row.base_enabled)):
            row.override_enabled = None
        row.decision = row.override_decision or row.base_decision or "audit"
        if row.override_enabled is not None:
            row.enabled = row.override_enabled
        else:
            row.enabled = row.base_enabled
        if not row.base_conditions_json:
            row.base_conditions_json = row.conditions_json or "{}"
        if (row.override_conditions_json is not None
                and _json_dict(row.override_conditions_json)
                == _json_dict(row.base_conditions_json)):
            row.override_conditions_json = None
        row.conditions_json = (row.override_conditions_json
                               or row.base_conditions_json or "{}")

    @staticmethod
    def _to_dict(row: SecurityPolicyRow) -> dict:
        return {"policy_id": row.policy_id, "name": row.name,
                "scope": row.scope,
                "decision": row.decision, "risk_level": row.risk_level,
                "enabled": bool(row.enabled), "priority": row.priority,
                "base_decision": row.base_decision,
                "base_enabled": bool(row.base_enabled),
                "override_decision": row.override_decision,
                "override_enabled": (None if row.override_enabled is None
                                     else bool(row.override_enabled)),
                "overridden": (row.override_decision is not None
                               or row.override_enabled is not None
                               or row.override_conditions_json is not None),
                "conditions": _json_dict(row.conditions_json),
                "base_conditions": _json_dict(
                    row.base_conditions_json or row.conditions_json),
                "override_conditions": (
                    _json_dict(row.override_conditions_json)
                    if row.override_conditions_json is not None else None),
                "reason": row.reason, "updated_at": row.updated_at}