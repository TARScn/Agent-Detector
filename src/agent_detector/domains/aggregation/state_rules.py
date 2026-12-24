"""Pure state rules: no SQLAlchemy, no Session, no database.

The resolver used to query rows directly. The SQL port now supplies
``EntityContext``/``ClaimDTO`` and this module decides the four axes.
"""
from __future__ import annotations

from agent_detector.contracts.predicates import policy
from agent_detector.contracts.enums import AgentStatus
from agent_detector.contracts.state import (ClaimDTO, EntityContext,
                                            ResolvedState, ScopeCheck,
                                            ScopeRef)

PRESENCE_PREDICATE = "entity_presence"

PRESENT = "PRESENT"
ABSENT = "ABSENT"
UNKNOWN_PRESENCE = "UNKNOWN"

VERIFIED = "VERIFIED"
PARTIAL = "PARTIAL"
FAILED = "FAILED"
NOT_CHECKED = "NOT_CHECKED"
STALE = "STALE"

ACTIVE = "ACTIVE"
WATCH = "WATCH"
ARCHIVED = "ARCHIVED"

COMPLETE = "COMPLETE"

_RUNNING_PREDICATES = ("running", "service_running", "component_running")
_INSTALLED_PREDICATES = ("installed", "component_installed")
_CONFIGURED_PREDICATES = ("configured", "component_configured")

_KIND_COMPOSE = "COMPOSE_DEPLOYMENT"
_KIND_CONTAINER = "CONTAINER_DEPLOYMENT"
_KIND_APPLICATION = "SELF_BUILT_APPLICATION"
_KIND_PRODUCT = "PRODUCT_INSTALL"


def product_scope_refs(coverage, agent_type: str) -> tuple[ScopeRef, ...]:
    """The product-rule scope that owns ``agent_type``."""
    host = ScopeRef("host_process_enumeration", "host", "process_inventory")
    if coverage is None:
        return (ScopeRef("product_rule", agent_type, "product_presence"), host)
    scopes = [scope for scope in coverage.scopes()
              if scope.scope_type == "product_rule"]
    by_key = {scope.scope_key.replace("-", "_"): scope for scope in scopes}
    for key in (agent_type, agent_type.replace("-", "_")):
        scope = by_key.get(key.replace("-", "_"))
        if scope is not None:
            return (ScopeRef(scope.scope_type, scope.scope_key,
                             "product_presence"), host)
    return (ScopeRef("product_rule", agent_type, "product_presence"), host)


def default_scopes(coverage, context: EntityContext, *,
                   docker_scope_key: str = "local") -> tuple[ScopeRef, ...]:
    """Scopes whose completeness makes this entity's state verifiable."""
    if context.entity_kind == _KIND_COMPOSE:
        return (ScopeRef("docker_engine_enumeration", docker_scope_key,
                         "container_presence"),)
    if context.entity_kind == _KIND_CONTAINER or context.container_id:
        refs = [ScopeRef("docker_engine_enumeration", docker_scope_key,
                         "container_presence")]
        if context.container_id:
            refs.append(ScopeRef("container_deep_scan", context.container_id,
                                 "component_presence"))
        return tuple(refs)
    if context.entity_kind == _KIND_APPLICATION or context.has_location:
        return (ScopeRef("project_candidate_universe", "scan",
                         "application_presence"),
                ScopeRef("host_process_enumeration", "host", "process_inventory"))
    return product_scope_refs(coverage, context.agent_type)


def evaluate_scopes(coverage,
                    refs: tuple[ScopeRef, ...]) -> tuple[ScopeCheck, ...]:
    checks: list[ScopeCheck] = []
    for ref in refs:
        status = "NOT_RUN"
        if coverage is not None:
            status = coverage.predicate_status(
                ref.scope_type, ref.scope_key, ref.predicate).value
        checks.append(ScopeCheck(ref.scope_type, ref.scope_key, ref.predicate,
                                 status))
    return tuple(checks)


def evaluate_verification(checks: tuple[ScopeCheck, ...], presence: str, *,
                          marker: dict | None) -> tuple[str, str, str]:
    """(verification, reason_code, reason) for a presence verdict."""
    failed = [check for check in checks if check.status == FAILED]
    not_run = [check for check in checks
               if check.status not in (COMPLETE, PARTIAL) and check.status != FAILED]
    partial = [check for check in checks if check.status == PARTIAL]
    if presence == ABSENT:
        if checks and all(check.complete for check in checks):
            return VERIFIED, "absent_confirmed", "本轮完整枚举确认对象已不存在"
        return NOT_CHECKED, "absent_unconfirmed", "部分范围未覆盖，缺席尚未确认"
    if marker is not None:
        return (marker.get("verification") or FAILED,
                marker.get("reason_code") or "scope_failed",
                marker.get("reason") or "本轮无法复核")
    if checks and all(check.complete for check in checks):
        return VERIFIED, "", ""
    if failed:
        return FAILED, "scope_failed", "关键范围失败，本轮结论不可信"
    if partial and presence == PRESENT:
        return PARTIAL, "scope_partial", "对象存在，但部分范围未完整覆盖"
    if not_run:
        return NOT_CHECKED, "scope_not_run", "关键范围本轮未运行"
    return STALE, "no_new_evidence", "本轮没有产生新的证据"


def resolve_state(*, entity_id: str, generation_id: int,
                  context: EntityContext, run_claims: list[ClaimDTO],
                  current_claims: list[ClaimDTO],
                  checks: tuple[ScopeCheck, ...],
                  previous_durable: str = "UNKNOWN",
                  presence_verdict: str | None = None,
                  marker: dict | None = None,
                  now: str | None = None,
                  removal_verdict: str = "NONE",
                  hook_state: str = "UNKNOWN",
                  coverage_summary: dict | None = None) -> ResolvedState:
    """Resolve one entity from claims + coverage (pure in-memory)."""
    presence = presence_verdict or presence_from_claims(run_claims)
    verification, reason_code, reason = evaluate_verification(
        checks, presence, marker=marker)

    conflicts: list[str] = []
    states = claim_states(current_claims, conflicts)
    running_this_run = _running_this_run(current_claims, generation_id,
                                          now=now)

    installed = any(states.get(p) is True for p in _INSTALLED_PREDICATES)
    configured = any(states.get(p) is True for p in _CONFIGURED_PREDICATES)
    last_known = (AgentStatus.CONFIGURED.value if configured
                  else AgentStatus.INSTALLED.value if installed
                  else previous_durable)

    if presence == ABSENT:
        agent_status = AgentStatus.UNKNOWN.value
        last_known = AgentStatus.UNKNOWN.value
        running_state: bool | None = False
    elif running_this_run:
        agent_status = AgentStatus.RUNNING.value
        running_state = True
    elif last_known == AgentStatus.CONFIGURED.value:
        agent_status = AgentStatus.CONFIGURED.value
        running_state = False if presence == PRESENT else None
    elif last_known == AgentStatus.INSTALLED.value:
        agent_status = AgentStatus.INSTALLED.value
        running_state = False if presence == PRESENT else None
    else:
        agent_status = AgentStatus.UNKNOWN.value
        running_state = None

    lifecycle = evaluate_inventory_bucket(presence, verification, removal_verdict,
                                          last_known)
    if not reason:
        reason_code, reason = _reason(agent_status, presence, verification)

    owner = checks[0] if checks else None
    basis = {
        "basis_version": 3,
        "presence": presence,
        "verification": verification,
        "lifecycle": lifecycle,
        "reason_code": reason_code,
        "reason": reason,
        "last_known_status": last_known,
        "installed": True if installed else (False if presence == ABSENT else None),
        "configured": True if configured else (False if presence == ABSENT else None),
        "running": running_state,
        "claim_ids": claim_ids(current_claims),
        "conflicts": conflicts,
        "verified": verification == VERIFIED,
        "scope_checks": [check.as_dict() for check in checks],
    }
    if marker is not None:
        basis["verified"] = False
        basis["unverified_reason"] = marker.get("reason") or reason
        basis["unverified_code"] = marker.get("reason_code") or "scope_failed"
    return ResolvedState(
        entity_id=entity_id, presence=presence, agent_status=agent_status,
        verification=verification, lifecycle=lifecycle,
        reason_code=reason_code, reason=reason, last_known_status=last_known,
        hook_state=hook_state, basis=basis,
        coverage_summary=coverage_summary or {}, scope_checks=checks,
        owner_scope_type=(owner.scope_type if owner else None),
        owner_scope_key=(owner.scope_key if owner else None))


def normalize_marker(unverified: dict | str | None) -> dict | None:
    if not unverified:
        return None
    if isinstance(unverified, str):
        lowered = unverified.lower()
        verification = NOT_CHECKED if ("禁用" in unverified or "未启用" in unverified) \
            else FAILED
        return {"reason": unverified, "verification": verification,
                "reason_code": ("scope_not_run" if verification == NOT_CHECKED
                                else "scope_failed")}
    return dict(unverified)


def presence_from_claims(claims: list[ClaimDTO]) -> str:
    support = [claim for claim in claims if claim.polarity == "support"]
    refute = [claim for claim in claims if claim.polarity == "refute"]
    if support:
        return PRESENT
    if refute:
        return ABSENT
    return UNKNOWN_PRESENCE


def claim_states(claims: list[ClaimDTO], conflicts: list[str]
                 ) -> dict[str, bool | None]:
    by_predicate: dict[str, list[ClaimDTO]] = {}
    for claim in claims:
        by_predicate.setdefault(claim.predicate, []).append(claim)
    states: dict[str, bool | None] = {}
    for predicate, items in by_predicate.items():
        support = any(claim.polarity == "support" for claim in items)
        refute = any(claim.polarity == "refute" for claim in items)
        if support and refute:
            conflicts.append(predicate)
            preference = policy(predicate).conflict
            if preference == "prefer_positive":
                states[predicate] = True
            elif preference == "prefer_negative":
                states[predicate] = False
            else:
                states[predicate] = None
        else:
            states[predicate] = True if support else False if refute else None
    return states


def _running_this_run(claims: list[ClaimDTO], generation_id: int, *,
                      now: str | None = None) -> bool:
    """RUNNING needs a running observation from this very generation."""
    for claim in claims:
        if claim.predicate not in _RUNNING_PREDICATES:
            continue
        if claim.polarity != "support":
            continue
        if claim.collection_run_id != generation_id:
            continue
        if now and claim.valid_to is not None and claim.valid_to <= now:
            continue
        return True
    return False


def evaluate_inventory_bucket(presence: str, verification: str,
                       removal_verdict: str, last_known: str) -> str:
    if presence == ABSENT:
        return ARCHIVED if verification != NOT_CHECKED else WATCH
    if removal_verdict == "CONFIRMED":
        return ARCHIVED
    if removal_verdict == "CANDIDATE":
        return WATCH
    if presence == PRESENT and verification == FAILED:
        return WATCH
    if (presence == UNKNOWN_PRESENCE and verification == NOT_CHECKED
            and last_known == AgentStatus.UNKNOWN.value):
        return WATCH
    return ACTIVE


def _reason(agent_status: str, presence: str, verification: str
            ) -> tuple[str, str]:
    if agent_status == AgentStatus.RUNNING.value:
        return "running_verified", "本轮观察到运行证据"
    if agent_status == AgentStatus.CONFIGURED.value:
        return "configured_evidence", "静态证据显示已配置"
    if agent_status == AgentStatus.INSTALLED.value:
        return "installed_evidence", "静态证据显示已安装"
    if presence == ABSENT:
        return "absent_confirmed", "本轮完整枚举确认对象已不存在"
    if verification in (FAILED, NOT_CHECKED, STALE):
        return "no_current_evidence", "本轮没有取得可用证据"
    return "no_evidence", "没有可判定的证据"


def claim_ids(claims: list[ClaimDTO]) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    for claim in claims:
        if claim.polarity == "support":
            result.setdefault(claim.predicate, []).append(claim.claim_id)
    return result


def durable_from_snapshot(snapshot) -> str:
    """Old snapshots predate ``last_known_status``; recover what we can."""
    basis = getattr(snapshot, "status_basis", None)
    if basis is None:
        import json
        try:
            basis = json.loads(getattr(snapshot, "status_basis_json", "") or "{}")
        except (TypeError, ValueError):
            basis = {}
    if not isinstance(basis, dict):
        basis = {}
    if basis.get("configured") is True or getattr(snapshot, "agent_status", "") == "CONFIGURED":
        return AgentStatus.CONFIGURED.value
    if basis.get("installed") is True or getattr(snapshot, "agent_status", "") == "INSTALLED":
        return AgentStatus.INSTALLED.value
    return AgentStatus.UNKNOWN.value


__all__ = [
    "PRESENCE_PREDICATE", "PRESENT", "ABSENT", "UNKNOWN_PRESENCE", "VERIFIED",
    "PARTIAL", "FAILED", "NOT_CHECKED", "STALE", "ACTIVE", "WATCH",
    "ARCHIVED", "COMPLETE", "ScopeRef", "ScopeCheck", "EntityContext",
    "ClaimDTO", "ResolvedState", "product_scope_refs", "default_scopes",
    "evaluate_scopes", "evaluate_verification", "resolve_state",
    "normalize_marker", "presence_from_claims", "claim_states",
    "evaluate_inventory_bucket", "claim_ids", "durable_from_snapshot",
]
