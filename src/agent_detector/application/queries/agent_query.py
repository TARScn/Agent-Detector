"""Agent inventory read model keyed by canonical entity_id."""
from __future__ import annotations

import json

from sqlalchemy.orm import Session

from agent_detector.application.queries.errors import NotFoundError
from agent_detector.application.queries.evidence_query import (
    claims_for_entity, coverage_for_entity, entity_or_404, relations_for_entity)
from agent_detector.application.queries.protection import attach_protection
from agent_detector.infra.db.repositories.behavior_event_repository import BehaviorEventRepository
from agent_detector.infra.db.repositories.claim_repository import ClaimRepository
from agent_detector.infra.db.repositories.component_repository import ComponentRepository
from agent_detector.infra.db.repositories.entity_repository import EntityRepository
from agent_detector.infra.db.repositories.mcp_repository import McpConfigRefRepository
from agent_detector.infra.db.tables import EntityAttributeRow


def list_agents(session: Session, services, *, q: str | None = None,
                agent_type: str | None = None, agent_status: str | None = None,
                protection: str | None = None, alias_status: str | None = None,
                origin: str | None = None, lifecycle: str | None = None,
                verification: str | None = None,
                needs_verification: bool = False,
                include_stopped: bool = False, include_removed: bool = False,
                limit: int = 100, offset: int = 0) -> dict:
    items = EntityRepository(session).list_agents(include_hidden=include_removed)
    telemetry_running, telemetry_scope = services.telemetry_context()
    attach_protection(items, telemetry_running=telemetry_running,
                      telemetry_scope=telemetry_scope)
    items = [item for item in items if _matches(
        item, q=q, agent_type=agent_type, agent_status=agent_status,
        protection=protection, alias_status=alias_status, origin=origin,
        lifecycle=lifecycle, verification=verification,
        needs_verification=needs_verification)]
    items.sort(key=lambda item: (item.get("name") or "").casefold())
    total = len(items)
    return {"items": items[offset:offset + limit], "total": total,
            "limit": limit, "offset": offset,
            "matrix_errors": services.matrix.errors}


def agent_detail(session: Session, services, entity_id: str) -> dict:
    repository = EntityRepository(session)
    asset = repository.get_agent(entity_id)
    if asset is None:
        raise NotFoundError("未找到该 Agent 实体")
    asset["instances"] = repository.list_instances(entity_id,
                                                   include_stopped=True)
    asset["instance_count"] = sum(
        1 for instance in asset["instances"]
        if instance.get("status") == "running")
    asset["session_count"] = repository.count_sessions(entity_id)
    asset["sessions"] = repository.list_sessions(entity_id=entity_id, limit=20)
    asset["events"] = BehaviorEventRepository(session).list_events(
        limit=20, entity_id=entity_id)
    asset["components"] = ComponentRepository(session).list_for_entity(entity_id)
    asset["relations"] = relations_for_entity(session, entity_id)["items"]
    asset["claims_summary"] = _claims_summary(session, entity_id)
    asset["evidence"] = []
    asset["coverage"] = coverage_for_entity(session, entity_id)
    telemetry_running, telemetry_scope = services.telemetry_context()
    attach_protection([asset], telemetry_running=telemetry_running,
                      telemetry_scope=telemetry_scope)
    return asset


def instances_for_entity(session: Session, entity_id: str,
                         include_stopped: bool = True) -> dict:
    return {"items": EntityRepository(session).list_instances(
        entity_id, include_stopped=include_stopped)}


def sessions_for_entity(session: Session, entity_id: str,
                        limit: int = 100) -> dict:
    return {"items": EntityRepository(session).list_sessions(
        entity_id, limit=limit)}


def events_for_entity(session: Session, entity_id: str,
                      limit: int = 100) -> dict:
    return {"items": BehaviorEventRepository(session).list_events(
        limit=limit, entity_id=entity_id)}


def evidence_for_entity(session: Session, entity_id: str) -> dict:
    # Legacy scan evidence is migrated to observations; the evidence tab uses
    # claims/coverage instead. Keep the endpoint stable but empty.
    if session.get(EntityAttributeRow, entity_id) is None:
        raise NotFoundError("未找到该 Agent 实体")
    return {"items": []}


def mcp_for_entity(session: Session, entity_id: str) -> dict:
    """MCP config references; sanitized fields only (contract C10)."""
    attr = session.get(EntityAttributeRow, entity_id)
    if attr is None:
        raise NotFoundError("未找到该 Agent 实体")
    repository = McpConfigRefRepository(session)
    refs = repository.list_for_entity(entity_id)
    if refs:
        items = []
        for row in refs:
            tools = []
            if row.probe_status == "verified":
                for tool in repository.list_tools(row.ref_id):
                    indicators = _parse_json(tool.injection_json, {})
                    tools.append({
                        "name": tool.tool_name,
                        "desc_hash": tool.desc_hash,
                        "schema_hash": tool.schema_hash,
                        "hidden_chars": tool.hidden_chars,
                        "injection_indicators": indicators,
                        "poisoned": bool(tool.hidden_chars or indicators),
                        "last_changed_at": tool.last_changed_at,
                    })
            items.append({
                "name": row.server_name, "transport": row.transport,
                "agent_type": row.client, "source": row.config_path,
                "scope": row.scope, "enabled": row.enabled,
                "run_status": row.run_status or "unknown",
                "probe_status": row.probe_status or "unknown",
                "probe_verification": row.probe_verification or "UNVERIFIED",
                "protocol_version": (row.protocol_version
                                     or row.last_verified_protocol_version
                                     or ""),
                "server_info": (row.server_info
                                or row.last_verified_server_info or ""),
                "last_verified_protocol_version":
                    row.last_verified_protocol_version or "",
                "last_verified_server_info":
                    row.last_verified_server_info or "",
                "last_verified_at": row.last_verified_at,
                "probe_detail": row.probe_detail or "",
                "tools": tools,
            })
    else:
        names = _parse_json(attr.mcp_servers_json, [])
        items = [{"name": name, "transport": "UNKNOWN",
                  "agent_type": attr.agent_type, "source": "config",
                  "scope": "user", "enabled": "unknown",
                  "run_status": "unknown", "probe_status": "unknown",
                  "protocol_version": "", "server_info": "",
                  "probe_detail": "", "tools": []}
                 for name in names]
    return {"items": items, "notes": []}


def mcp_claims(session: Session, entity_id: str, **kwargs) -> dict:
    return claims_for_entity(session, entity_id, **kwargs)


def _parse_json(value: str | None, default):
    try:
        return json.loads(value or "")
    except (TypeError, ValueError):
        return default


def _matches(item: dict, *, q: str | None, agent_type: str | None,
             agent_status: str | None, protection: str | None,
             alias_status: str | None, origin: str | None,
             lifecycle: str | None = None,
             verification: str | None = None,
             needs_verification: bool = False) -> bool:
    if q:
        needle = q.casefold()
        haystack = " ".join(str(item.get(key) or "") for key in
                            ("name", "agent_type", "vendor")).casefold()
        if needle not in haystack:
            return False
    if agent_type and item.get("agent_type") != agent_type:
        return False
    if agent_status and item.get("agent_status") != agent_status:
        return False
    if protection and (item.get("protection") or {}).get("summary") != protection:
        return False
    if alias_status and alias_status != "OK":
        return False  # canonical rows are always resolved
    if origin and item.get("origin") != origin:
        return False
    if lifecycle and item.get("lifecycle") != lifecycle:
        return False
    if verification and item.get("verification") != verification:
        return False
    if needs_verification and item.get("verification") not in (
            "FAILED", "NOT_CHECKED", "STALE"):
        return False
    return True


def _claims_summary(session: Session, entity_id: str) -> dict:
    summary = ClaimRepository(session).summary(entity_id)
    return {"available": True, "completeness": "support_only",
            "claim_count": summary["claim_count"],
            "conflicts": [], "by_predicate": summary["by_predicate"]}


__all__ = ["list_agents", "agent_detail", "instances_for_entity",
           "sessions_for_entity", "events_for_entity", "evidence_for_entity",
           "mcp_for_entity", "mcp_claims"]
