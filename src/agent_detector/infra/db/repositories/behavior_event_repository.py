import json
import uuid

from sqlalchemy import and_, case, func, or_, select
from sqlalchemy.orm import Session, aliased

from agent_detector.contracts.enums import AttributionState
from agent_detector.contracts.security import redact, redact_json
from agent_detector.infra.db.tables import (AppSettingRow, BehaviorEventRow,
                                           BehaviorRollupRow, EntityAliasRow)


class BehaviorEventRepository:
    """Read side of behavior_events; the stream collectors (netmon monitor,
    auditd/poll/sysmon ingest) insert rows directly, so the only write API here
    is :meth:`record_tool_call`, used by the hook decision endpoint.
    """

    def __init__(self, session: Session):
        self._session = session

    def list_events(self, limit: int = 100, protocol: str | None = None,
                    source: str | None = None, agent_label: str | None = None,
                    asset_id: str | None = None, event_type: str | None = None,
                    session_id: str | None = None, risk_level: str | None = None,
                    decision: str | None = None, since: str | None = None,
                    until: str | None = None, before_id: int | None = None,
                    after_id: int | None = None,
                    entity_id: str | None = None,
                    execution_status: str | None = None,
                    offset: int = 0) -> list[dict]:
        """Newest first by default. ``before_id`` walks back; ``after_id``
        walks forward (oldest first) and is the reliable SSE catch-up path.
        ``offset`` pages by position (offset mode only, no cursors)."""
        statement = self._filtered_events(
            protocol=protocol, source=source, agent_label=agent_label,
            asset_id=asset_id, event_type=event_type, session_id=session_id,
            risk_level=risk_level, decision=decision, since=since, until=until,
            before_id=before_id, after_id=after_id, entity_id=entity_id,
            execution_status=execution_status)
        statement = statement.order_by(
            BehaviorEventRow.id.asc() if after_id else BehaviorEventRow.id.desc()
        ).limit(min(max(int(limit), 1), 500))
        if offset and not (before_id or after_id):
            statement = statement.offset(max(int(offset), 0))
        return [self._to_dict(row, actor_entity, actor_status,
                              target_entity, target_status)
                for row, actor_entity, actor_status, target_entity, target_status
                in self._session.execute(statement)]

    def count_events(self, protocol: str | None = None,
                     source: str | None = None, agent_label: str | None = None,
                     asset_id: str | None = None, event_type: str | None = None,
                     session_id: str | None = None, risk_level: str | None = None,
                     decision: str | None = None, since: str | None = None,
                     until: str | None = None, entity_id: str | None = None,
                     execution_status: str | None = None) -> int:
        """Total rows matching the same filters as :meth:`list_events`."""
        statement = self._filtered_events(
            protocol=protocol, source=source, agent_label=agent_label,
            asset_id=asset_id, event_type=event_type, session_id=session_id,
            risk_level=risk_level, decision=decision, since=since, until=until,
            entity_id=entity_id, execution_status=execution_status)
        return int(self._session.scalar(
            select(func.count()).select_from(statement.subquery())) or 0)

    def _filtered_events(self, *, protocol: str | None, source: str | None,
                         agent_label: str | None, asset_id: str | None,
                         event_type: str | None, session_id: str | None,
                         risk_level: str | None, decision: str | None,
                         since: str | None, until: str | None,
                         before_id: int | None = None,
                         after_id: int | None = None,
                         entity_id: str | None = None,
                         execution_status: str | None = None):
        actor_alias = aliased(EntityAliasRow)
        target_alias = aliased(EntityAliasRow)
        statement = (select(BehaviorEventRow, actor_alias.entity_id,
                            actor_alias.status, target_alias.entity_id,
                            target_alias.status)
                     .outerjoin(actor_alias,
                                BehaviorEventRow.asset_id == actor_alias.old_id)
                     .outerjoin(target_alias,
                                BehaviorEventRow.target_asset_id == target_alias.old_id))
        if protocol:
            statement = statement.where(BehaviorEventRow.protocol == protocol)
        if source:
            statement = statement.where(BehaviorEventRow.source == source)
        if agent_label:
            # Substring, case-insensitive: the console search box matches
            # partial names ("zcode" hits "ZCode.exe"). autoescape keeps
            # user-supplied %/_ literal instead of acting as wildcards.
            statement = statement.where(BehaviorEventRow.agent_label.contains(
                agent_label, autoescape=True))
        if asset_id:
            statement = statement.where(BehaviorEventRow.asset_id == asset_id)
        if event_type:
            statement = statement.where(BehaviorEventRow.event_type == event_type)
        if session_id:
            statement = statement.where(BehaviorEventRow.session_id == session_id)
        if risk_level:
            statement = statement.where(BehaviorEventRow.risk_level == risk_level)
        if decision:
            statement = statement.where(BehaviorEventRow.decision == decision)
        if since:
            statement = statement.where(BehaviorEventRow.observed_at >= since)
        if until:
            statement = statement.where(BehaviorEventRow.observed_at <= until)
        if before_id:
            statement = statement.where(BehaviorEventRow.id < int(before_id))
        if after_id:
            statement = statement.where(BehaviorEventRow.id > int(after_id))
        if entity_id:
            statement = statement.where(or_(
                BehaviorEventRow.actor_entity_id == entity_id,
                and_(actor_alias.entity_id == entity_id,
                     actor_alias.status == "OK")))
        if execution_status:
            statement = statement.where(
                BehaviorEventRow.execution_status == execution_status)
        return statement

    def get_event(self, event_id: int) -> dict | None:
        actor_alias = aliased(EntityAliasRow)
        target_alias = aliased(EntityAliasRow)
        statement = (select(BehaviorEventRow, actor_alias.entity_id,
                            actor_alias.status, target_alias.entity_id,
                            target_alias.status)
                     .outerjoin(actor_alias,
                                BehaviorEventRow.asset_id == actor_alias.old_id)
                     .outerjoin(target_alias,
                                BehaviorEventRow.target_asset_id == target_alias.old_id)
                     .where(BehaviorEventRow.id == int(event_id)))
        row = self._session.execute(statement).first()
        if row is None:
            return None
        return self._to_dict(*row)

    def record_tool_call(self, *, observed_at: str, agent_label: str, tool: str,
                         operation: str, target: str | None = None,
                         asset_id: str | None = None,
                         entity_id: str | None = None,
                         session_id: str | None = None,
                         instance_id: str | None = None,
                         decision: str | None = None,
                         execution_status: str | None = None,
                         risk_level: str | None = None,
                         policy_id: str | None = None,
                         confidence: str = "high",
                         event_type: str = "tool_call",
                         protocol: str = "HOOK",
                         mcp_server: str | None = None,
                         pid: int | None = None,
                         scope_key: str | None = None,
                         actor_process_key: str | None = None,
                         mechanism: str | None = None,
                         resource_domain: str | None = None,
                         resource_kind: str | None = None,
                         action_verb: str | None = None,
                         classification_revision: int = 0,
                         evidence: list[str] | None = None) -> int:
        """Append one Agent tool-call event (source="native_hook").

        Hook events are the highest-confidence feed: the Agent itself told us
        what it was about to do, so ``confidence`` defaults to *high*.
        """
        source_event_uid = f"hook-{uuid.uuid4().hex}"
        row = BehaviorEventRow(
            observed_at=observed_at, source="native_hook", agent_label=agent_label,
            asset_id=asset_id or entity_id,
            actor_asset_id=asset_id or entity_id,
            actor_entity_id=entity_id,
            actor_instance_id=instance_id,
            actor_process_key=actor_process_key,
            scope_key=scope_key,
            attribution_method="verified_session",
            attribution_state=AttributionState.VERIFIED.value,
            source_event_uid=source_event_uid,
            flow_id=f"hook-{session_id or 'nosession'}",
            upstream_host="", protocol=protocol, event_type=event_type,
            mcp_server=mcp_server,
            operation=operation, confidence=confidence,
            endpoint="", tool=tool, target=redact(target), pid=pid,
            session_id=session_id, instance_id=instance_id,
            decision=decision, execution_status=execution_status,
            risk_level=risk_level, policy_id=policy_id,
            mechanism=mechanism, resource_domain=resource_domain,
            resource_kind=resource_kind, action_verb=action_verb,
            classification_revision=classification_revision,
            evidence_json=json.dumps(redact_json(evidence or []),
                                     ensure_ascii=False))
        self._session.add(row)
        self._session.flush()
        return row.id

    def stats(self, source: str | None = None, since: str | None = None) -> dict:
        def filtered(statement):
            if source:
                statement = statement.where(BehaviorEventRow.source == source)
            if since:
                statement = statement.where(BehaviorEventRow.observed_at >= since)
            return statement

        count = self._session.scalar(
            select(func.count()).select_from(
                filtered(select(BehaviorEventRow)).subquery())) or 0
        by_protocol = {protocol: n for protocol, n in self._session.execute(filtered(
            select(BehaviorEventRow.protocol, func.count()).group_by(BehaviorEventRow.protocol)))}
        by_agent = {label: n for label, n in self._session.execute(filtered(
            select(BehaviorEventRow.agent_label, func.count()).group_by(BehaviorEventRow.agent_label)))}
        by_operation = {operation: n for operation, n in self._session.execute(filtered(
            select(BehaviorEventRow.operation, func.count()).group_by(BehaviorEventRow.operation)))}
        by_source = {name: n for name, n in self._session.execute(filtered(
            select(BehaviorEventRow.source, func.count()).group_by(BehaviorEventRow.source)))}
        by_risk = {risk or "unrated": n for risk, n in self._session.execute(filtered(
            select(BehaviorEventRow.risk_level, func.count()).group_by(
                BehaviorEventRow.risk_level)))}
        by_decision = {decision or "none": n for decision, n in self._session.execute(
            filtered(select(BehaviorEventRow.decision, func.count()).group_by(
                BehaviorEventRow.decision)))}
        by_execution = {
            status or "unknown": n for status, n in self._session.execute(
                filtered(select(BehaviorEventRow.execution_status, func.count())
                         .group_by(BehaviorEventRow.execution_status)))}
        return {"event_count": count, "by_protocol": by_protocol, "by_agent": by_agent,
                "by_operation": by_operation, "by_source": by_source,
                "by_risk": by_risk, "by_decision": by_decision,
                "by_execution_status": by_execution}

    def timeseries_counts(self, *, since: str, until: str,
                          bucket: str = "hour", source: str | None = None,
                          risk_level: str | None = None,
                          entity_id: str | None = None) -> dict[str, dict]:
        """Counts keyed by UTC bucket start.

        Complete buckets below the rollup watermark come from
        ``behavior_rollups``; newer buckets still come from raw events. The
        two ranges are disjoint, so merging their sums never double counts,
        and the console sees a complete series even while raw rows expire.
        """
        from agent_detector.contracts.monitoring import (
            DAY_WATERMARK_KEY, HOUR_WATERMARK_KEY)

        length = 13 if bucket == "hour" else 10
        watermark_key = (HOUR_WATERMARK_KEY if bucket == "hour"
                         else DAY_WATERMARK_KEY)
        watermark_row = self._session.get(AppSettingRow, watermark_key)
        watermark = (watermark_row.value or None) if watermark_row else None
        counts: dict[str, dict] = {}

        rollup_until = min(until, watermark) if watermark else since
        if watermark and since < rollup_until:
            rollup_bucket = func.substr(
                BehaviorRollupRow.bucket_start, 1, length)
            statement = (
                select(rollup_bucket,
                       func.sum(BehaviorRollupRow.event_count),
                       func.sum(BehaviorRollupRow.blocked_count))
                .where(BehaviorRollupRow.bucket_unit == bucket,
                       BehaviorRollupRow.bucket_start >= since,
                       BehaviorRollupRow.bucket_start < rollup_until))
            if source:
                statement = statement.where(
                    BehaviorRollupRow.source == source)
            if risk_level:
                statement = statement.where(
                    BehaviorRollupRow.risk_level == risk_level)
            if entity_id:
                statement = statement.where(
                    BehaviorRollupRow.entity_id == entity_id)
            statement = statement.group_by(rollup_bucket)
            for key, events, blocked in self._session.execute(statement):
                counts[key] = {"events": int(events or 0),
                               "blocked": int(blocked or 0)}

        raw_since = max(since, rollup_until) if watermark else since
        if raw_since < until:
            bucket_expr = func.substr(BehaviorEventRow.observed_at, 1, length)
            actor_alias = aliased(EntityAliasRow)
            statement = (select(
                bucket_expr,
                func.count(),
                func.sum(case((BehaviorEventRow.decision == "deny", 1),
                              else_=0)),
            ).select_from(BehaviorEventRow)
                .outerjoin(actor_alias,
                           BehaviorEventRow.asset_id == actor_alias.old_id)
                .where(BehaviorEventRow.observed_at >= raw_since,
                       BehaviorEventRow.observed_at < until))
            if source:
                statement = statement.where(BehaviorEventRow.source == source)
            if risk_level:
                statement = statement.where(
                    BehaviorEventRow.risk_level == risk_level)
            if entity_id:
                statement = statement.where(or_(
                    BehaviorEventRow.actor_entity_id == entity_id,
                    and_(actor_alias.entity_id == entity_id,
                         actor_alias.status == "OK")))
            statement = statement.group_by(bucket_expr)
            for key, events, blocked in self._session.execute(statement):
                item = counts.setdefault(
                    key, {"events": 0, "blocked": 0})
                item["events"] += int(events or 0)
                item["blocked"] += int(blocked or 0)
        return counts

    def count_after(self, after_id: int, source: str | None = None) -> int:
        statement = select(func.count()).select_from(BehaviorEventRow).where(
            BehaviorEventRow.id > int(after_id))
        if source:
            statement = statement.where(BehaviorEventRow.source == source)
        return int(self._session.scalar(statement) or 0)

    def summary(self, since: str) -> dict:
        """Counters for the dashboard: events since ``since`` plus blocked calls."""
        total = self._session.scalar(
            select(func.count()).select_from(BehaviorEventRow).where(
                BehaviorEventRow.observed_at >= since)) or 0
        blocked = self._session.scalar(
            select(func.count()).select_from(BehaviorEventRow).where(
                BehaviorEventRow.observed_at >= since,
                BehaviorEventRow.decision == "deny")) or 0
        by_source = {name: n for name, n in self._session.execute(
            select(BehaviorEventRow.source, func.count()).where(
                BehaviorEventRow.observed_at >= since).group_by(BehaviorEventRow.source))}
        agents = self._session.scalar(
            select(func.count(func.distinct(BehaviorEventRow.agent_label))).where(
                BehaviorEventRow.observed_at >= since)) or 0
        last_event_at = self._session.scalar(select(func.max(BehaviorEventRow.observed_at)))
        return {"events_since": total, "blocked_since": blocked,
                "by_source": by_source, "agents_since": agents,
                "last_event_at": last_event_at}

    @staticmethod
    def _to_dict(row: BehaviorEventRow, actor_entity_id: str | None = None,
                 actor_alias_status: str | None = None,
                 target_entity_id: str | None = None,
                 target_alias_status: str | None = None) -> dict:
        actor_entity = actor_entity_id or row.actor_entity_id
        target_entity = target_entity_id or row.target_entity_id
        return {"id": row.id, "observed_at": row.observed_at, "source": row.source,
                "entity_id": actor_entity,
                "entity_alias_status": "OK" if actor_entity else "MISSING",
                "target_entity_id": target_entity,
                "target_alias_status": "OK" if target_entity else "MISSING",
                "agent_label": row.agent_label,
                "scope_key": row.scope_key,
                "actor_instance_id": row.actor_instance_id,
                "actor_process_key": row.actor_process_key,
                "target_endpoint_id": row.target_endpoint_id,
                "target_instance_id": row.target_instance_id,
                "attribution_method": row.attribution_method,
                "attribution_state": row.attribution_state,
                "source_event_uid": row.source_event_uid,
                "mcp_server": row.mcp_server,
                "flow_id": row.flow_id, "upstream_host": row.upstream_host,
                "protocol": row.protocol, "event_type": row.event_type,
                "operation": row.operation, "confidence": row.confidence,
                "endpoint": row.endpoint, "protocol_version": row.protocol_version,
                "component_version": row.component_version, "model": row.model,
                "tool": row.tool, "http_status": row.http_status,
                "pid": row.pid, "ppid": row.ppid, "process_name": row.process_name,
                "target": row.target, "result": row.result,
                "session_id": row.session_id, "instance_id": row.instance_id,
                "process_guid": row.process_guid, "risk_level": row.risk_level,
                "decision": row.decision, "execution_status": row.execution_status,
                "policy_id": row.policy_id, "container_id": row.container_id,
                "actor": {
                    "entity_id": actor_entity,
                    "instance_id": row.actor_instance_id or row.instance_id,
                    "label": row.agent_label or "未归属",
                    "alias_status": "OK" if actor_entity else "MISSING",
                    "attribution_state": row.attribution_state or "unattributed",
                },
                "target_ref": {
                    "entity_id": target_entity,
                    "endpoint_id": row.target_endpoint_id,
                    "instance_id": row.target_instance_id,
                    "label": None,
                    "alias_status": "OK" if target_entity else "MISSING",
                },
                "evidence": json.loads(row.evidence_json or "[]")}