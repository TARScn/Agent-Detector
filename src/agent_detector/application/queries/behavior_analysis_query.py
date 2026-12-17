"""Transport-neutral behavior profile, chain and overview queries."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from agent_detector.application.queries.errors import (InvalidQueryError,
                                                       NotFoundError)
from agent_detector.application.runtime.behavior_analysis import (
    ensure_entity_chains,
)
from agent_detector.application.runtime.classification import evidence_list
from agent_detector.contracts.behavior_analysis import (
    ActionVerb,
    Mechanism,
    ResourceDomain,
    ResourceKind,
)
from agent_detector.domains.monitoring.analysis.profiler import (
    ProfileChain,
    build_overview,
    build_profile,
    coverage_summary,
)
from agent_detector.infra.db.repositories.behavior_analysis_repository import (
    BehaviorAnalysisRepository,
)
from agent_detector.infra.db.tables import BehaviorEventRow

_WINDOWS = {"24h": timedelta(hours=24), "7d": timedelta(days=7)}


def _window_bounds(window: str) -> tuple[str, str]:
    delta = _WINDOWS.get(window)
    if delta is None:
        raise InvalidQueryError("window 仅支持 24h 或 7d")
    now = datetime.now(timezone.utc)
    since = (now - delta).isoformat(timespec="seconds")
    until = (now + timedelta(seconds=1)).isoformat(timespec="seconds")
    return since, until


def _validate_enum(value: str | None, enum: type, name: str) -> str | None:
    if value is None or value == "":
        return None
    try:
        return enum(value).value
    except ValueError as exc:
        raise InvalidQueryError(f"无效的 {name}: {value}") from exc


def _profile_chain(row) -> ProfileChain:
    effects = []
    for item in BehaviorAnalysisRepository.effects(row):
        try:
            mechanism = Mechanism(item["mechanism"]).value
            domain = ResourceDomain(item["domain"]).value
            kind = ResourceKind(item["kind"]).value
        except (KeyError, TypeError, ValueError):
            continue
        targets = item.get("targets") or []
        effects.append((mechanism, domain, kind,
                        tuple(str(t) for t in targets) if isinstance(targets, list)
                        else ()))
    domains = []
    for item in BehaviorAnalysisRepository.resource_domains(row):
        try:
            domains.append(ResourceDomain(item).value)
        except ValueError:
            continue
    return ProfileChain(
        chain_id=row.chain_id, entity_id=row.entity_id,
        started_at=row.started_at, entry_mechanism=row.entry_mechanism,
        primary_mechanism=row.primary_mechanism, carrier=row.carrier or "",
        resource_domains=tuple(domains), effects=tuple(effects),
        has_blocked=bool(row.has_blocked), coverage=row.coverage,
        link_confidence=row.link_confidence, summary=row.summary or "",
        event_count=int(row.event_count or 0))


def _chain_summary(row) -> dict:
    return {
        "chain_id": row.chain_id,
        "summary": row.summary or "",
        "started_at": row.started_at,
        "ended_at": row.ended_at,
        "mechanism": row.primary_mechanism,
        "entry_mechanism": row.entry_mechanism,
        "carrier": row.carrier or "",
        "resource_domains": BehaviorAnalysisRepository.resource_domains(row),
        "effects": BehaviorAnalysisRepository.effects(row),
        "event_count": int(row.event_count or 0),
        "has_blocked": bool(row.has_blocked),
        "risk_level": row.risk_level,
        "coverage": row.coverage,
        "link_confidence": row.link_confidence,
    }


def _event_step(link, row: BehaviorEventRow) -> dict:
    return {
        "role": link.role,
        "observed_at": row.observed_at,
        "source": row.source,
        "event_type": row.event_type,
        "operation": row.operation,
        "target": row.target,
        "endpoint": row.endpoint,
        "process_name": row.process_name,
        "tool": row.tool,
        "mcp_server": row.mcp_server,
        "mechanism": row.mechanism,
        "resource_domain": row.resource_domain,
        "resource_kind": row.resource_kind,
        "action": row.action_verb,
        "decision": row.decision,
        "execution_status": row.execution_status,
        "risk_level": row.risk_level,
        "evidence": list(evidence_list(row.evidence_json)),
    }


def behavior_profile(services, entity_id: str, *,
                     window: str = "7d") -> dict:
    since, until = _window_bounds(window)
    ensure_entity_chains(services.engine, entity_id)
    with services.session() as session:
        rows = BehaviorAnalysisRepository(session).chain_rows(
            entity_id, since=since, until=until)
        chains = [_profile_chain(row) for row in rows]
    profile = build_profile(chains)
    profile.update({
        "entity_id": entity_id,
        "window": window,
        "since": since,
        "until": until,
        "coverage": coverage_summary(chains),
    })
    return profile


def behavior_chains(services, entity_id: str, *,
                    window: str = "7d", mechanism: str | None = None,
                    domain: str | None = None, kind: str | None = None,
                    limit: int = 30, cursor: str | None = None) -> dict:
    since, until = _window_bounds(window)
    mechanism = _validate_enum(mechanism, Mechanism, "mechanism")
    domain = _validate_enum(domain, ResourceDomain, "domain")
    kind = _validate_enum(kind, ResourceKind, "kind")
    if not 1 <= int(limit) <= 100:
        raise InvalidQueryError("limit 必须在 1 到 100 之间")
    offset = 0
    if cursor:
        try:
            offset = int(cursor)
        except (TypeError, ValueError) as exc:
            raise InvalidQueryError("无效的 cursor") from exc
        if offset < 0:
            raise InvalidQueryError("无效的 cursor")
    ensure_entity_chains(services.engine, entity_id)
    with services.session() as session:
        rows = BehaviorAnalysisRepository(session).chain_rows(
            entity_id, since=since, until=until, mechanism=mechanism,
            domain=domain, kind=kind)
    total = len(rows)
    page = rows[offset:offset + limit]
    next_cursor = str(offset + limit) if offset + limit < total else None
    return {
        "items": [_chain_summary(row) for row in page],
        "total": total,
        "limit": limit,
        "next_cursor": next_cursor,
        "window": window,
    }


def behavior_chain_detail(services, chain_id: str) -> dict:
    with services.session() as session:
        repository = BehaviorAnalysisRepository(session)
        row = repository.get_chain_row(chain_id)
        if row is None:
            raise NotFoundError("行为链不存在")
        steps = [_event_step(link, event)
                 for link, event in repository.chain_event_rows(chain_id)]
    detail = _chain_summary(row)
    detail["steps"] = steps
    return detail


def behavior_overview(services, *, window: str = "7d") -> dict:
    since, until = _window_bounds(window)
    with services.session() as session:
        entity_ids = BehaviorAnalysisRepository(session).entity_ids()
    for entity_id in entity_ids:
        ensure_entity_chains(services.engine, entity_id)
    with services.session() as session:
        rows = BehaviorAnalysisRepository(session).chain_rows_all(
            since=since, until=until)
        chains = [_profile_chain(row) for row in rows]
    overview = build_overview(chains)
    overview.update({
        "window": window,
        "since": since,
        "until": until,
        "coverage": coverage_summary(chains),
    })
    return overview
