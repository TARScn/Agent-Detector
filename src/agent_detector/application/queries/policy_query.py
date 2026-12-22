"""Policy read/write helpers (no FastAPI imports)."""
from __future__ import annotations

from pydantic import ValidationError

from agent_detector.application.queries.errors import (InvalidQueryError,
                                                       NotFoundError)
from agent_detector.domains.interception.policy.schema import MatchSpec
from agent_detector.infra.db.repositories.policy_repository import PolicyRepository


def _normalize_conditions(conditions: dict | None) -> dict | None:
    """Validate an edited match block against the same schema as the YAML."""
    if conditions is None:
        return None
    try:
        spec = MatchSpec.model_validate(conditions)
    except ValidationError as exc:
        raise InvalidQueryError(f"匹配条件无效：{exc}") from exc
    if spec.is_empty():
        raise InvalidQueryError("匹配条件不能为空")
    return spec.to_conditions()


def list_policies(services) -> dict:
    with services.session() as session:
        repository = PolicyRepository(session)
        repository.sync_from_ruleset(services.hooks.policy.ruleset)
        items = repository.list_policies()
        session.commit()
    return {"items": items, "total": len(items),
            "decision_engine": "deterministic",
            "failure_mode": services.hooks.failure_mode,
            "status": services.hooks.policy_status()}


def update_policy(services, policy_id: str, *, enabled=None,
                  decision=None, conditions=None) -> dict:
    conditions = _normalize_conditions(conditions)
    with services.session() as session:
        repository = PolicyRepository(session)
        updated = repository.update_policy(policy_id, enabled=enabled,
                                           decision=decision,
                                           conditions=conditions)
        session.commit()
    if updated is None:
        raise NotFoundError("未找到该策略")
    services.hooks.reload()
    return updated


def reload_policies(services) -> dict:
    services.hooks.reload()
    return {"status": services.hooks.policy_status()}


def reset_policy(services, policy_id: str) -> dict:
    with services.session() as session:
        repository = PolicyRepository(session)
        updated = repository.reset_policy(policy_id)
        session.commit()
    if updated is None:
        raise NotFoundError("未找到该策略")
    services.hooks.reload()
    return updated


__all__ = ["list_policies", "update_policy", "reload_policies",
           "reset_policy"]
