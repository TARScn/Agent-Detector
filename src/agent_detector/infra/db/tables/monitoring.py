"""SQLAlchemy table group: monitoring."""
from sqlalchemy import (Float, ForeignKey, Index, Integer, String, Text,
                        UniqueConstraint, text)
from sqlalchemy.orm import Mapped, mapped_column

from agent_detector.infra.db.tables.base import Base, utc_now_iso

class BehaviorEventRow(Base):
    """Unified behavior/telemetry event feed (design section 7).

    One table, many channels: ``source`` says which observer wrote the row
    (``netmon`` outbound LLM connections, ``auditd``/``poll`` Linux system
    behavior, ``sysmon`` Windows process/file/network events, ``native_hook``
    Agent tool calls). A row carries *evidence*, never conversation content or
    file bodies; ``asset_id`` stays empty when nothing could be proven.
    """

    __tablename__ = "behavior_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    observed_at: Mapped[str] = mapped_column(String(48), index=True)
    source: Mapped[str] = mapped_column(String(32), default="netmon")
    agent_label: Mapped[str] = mapped_column(String(80), index=True)
    asset_id: Mapped[str | None] = mapped_column(String(96))
    flow_id: Mapped[str] = mapped_column(String(64))
    upstream_host: Mapped[str] = mapped_column(String(255))
    protocol: Mapped[str] = mapped_column(String(16), index=True)
    event_type: Mapped[str] = mapped_column(String(48))
    operation: Mapped[str] = mapped_column(String(100))
    confidence: Mapped[str] = mapped_column(String(16))
    endpoint: Mapped[str] = mapped_column(String(150))
    protocol_version: Mapped[str | None] = mapped_column(String(30))
    component_version: Mapped[str | None] = mapped_column(String(30))
    model: Mapped[str | None] = mapped_column(String(90))
    tool: Mapped[str | None] = mapped_column(String(90))
    http_status: Mapped[int | None] = mapped_column(Integer)
    # System behavior columns (added after V0.1 shipped; see database.ensure_schema):
    pid: Mapped[int | None] = mapped_column(Integer)
    ppid: Mapped[int | None] = mapped_column(Integer)
    process_name: Mapped[str | None] = mapped_column(String(80))
    target: Mapped[str | None] = mapped_column(String(512))
    result: Mapped[str | None] = mapped_column(String(24))
    evidence_json: Mapped[str] = mapped_column(Text, default="[]")
    # V0.2 columns: correlation identity and pre-execution decision.
    instance_id: Mapped[str | None] = mapped_column(String(96))
    session_id: Mapped[str | None] = mapped_column(String(96), index=True)
    process_guid: Mapped[str | None] = mapped_column(String(96))
    risk_level: Mapped[str | None] = mapped_column(String(16), index=True)
    decision: Mapped[str | None] = mapped_column(String(16))
    execution_status: Mapped[str | None] = mapped_column(String(24))
    policy_id: Mapped[str | None] = mapped_column(String(64))
    # eBPF (Tetragon) channel: container hex-ID prefix when the process ran in
    # a container; empty for host processes.
    container_id: Mapped[str | None] = mapped_column(String(96))
    # P0-C: actor and target are independent roles. ``asset_id`` stays as the
    # legacy actor column for existing readers; actor_asset_id is the new
    # explicit field. A model-service port belongs in target_asset_id and
    # must never be written to asset_id.
    scope_key: Mapped[str | None] = mapped_column(String(96), index=True)
    actor_asset_id: Mapped[str | None] = mapped_column(String(96), index=True)
    actor_entity_id: Mapped[str | None] = mapped_column(String(96), index=True)
    actor_instance_id: Mapped[str | None] = mapped_column(String(96))
    actor_process_key: Mapped[str | None] = mapped_column(String(96), index=True)
    parent_process_key: Mapped[str | None] = mapped_column(String(96), index=True)
    target_asset_id: Mapped[str | None] = mapped_column(String(96), index=True)
    target_entity_id: Mapped[str | None] = mapped_column(String(96), index=True)
    target_endpoint_id: Mapped[str | None] = mapped_column(String(96), index=True)
    target_instance_id: Mapped[str | None] = mapped_column(String(96))
    attribution_method: Mapped[str | None] = mapped_column(String(64))
    attribution_state: Mapped[str | None] = mapped_column(String(24))
    source_event_uid: Mapped[str | None] = mapped_column(String(96))
    # P2.3: MCP server name parsed from mcp__<server>__<tool>.
    mcp_server: Mapped[str | None] = mapped_column(String(96), index=True)
    # Three-dimensional behavior semantics (derived from the fields above).
    mechanism: Mapped[str | None] = mapped_column(String(24))
    resource_domain: Mapped[str | None] = mapped_column(String(24))
    resource_kind: Mapped[str | None] = mapped_column(String(32))
    action_verb: Mapped[str | None] = mapped_column(String(24))
    classification_revision: Mapped[int] = mapped_column(Integer, default=0)
    # An event is unique per source event; replaying the same source row is
    # idempotent, while two real connections remain two events.
    __table_args__ = (
        Index("uq_behavior_source_event", "source", "source_event_uid",
              unique=True),
    )

class BehaviorRollupRow(Base):
    """Pre-aggregated behavior counts, absolute per complete bucket.

    The rollout job recomputes a bucket and overwrites it, so re-running after
    a crash or correcting late events is idempotent (no incremental double
    counting). Dimension columns use '' instead of NULL because SQLite unique
    indexes treat NULLs as distinct, which would break ON CONFLICT upserts.
    """

    __tablename__ = "behavior_rollups"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    bucket_unit: Mapped[str] = mapped_column(String(8))  # "hour" | "day"
    bucket_start: Mapped[str] = mapped_column(String(32))
    source: Mapped[str] = mapped_column(String(32), default="")
    agent_label: Mapped[str] = mapped_column(String(80), default="")
    operation: Mapped[str] = mapped_column(String(100), default="")
    event_type: Mapped[str] = mapped_column(String(48), default="")
    protocol: Mapped[str] = mapped_column(String(16), default="")
    risk_level: Mapped[str] = mapped_column(String(16), default="")
    decision: Mapped[str] = mapped_column(String(16), default="")
    execution_status: Mapped[str] = mapped_column(String(24), default="")
    entity_id: Mapped[str] = mapped_column(String(96), default="")
    event_count: Mapped[int] = mapped_column(Integer, default=0)
    blocked_count: Mapped[int] = mapped_column(Integer, default=0)
    first_seen_at: Mapped[str] = mapped_column(String(48), default="")
    last_seen_at: Mapped[str] = mapped_column(String(48), default="")

    __table_args__ = (
        UniqueConstraint("bucket_unit", "bucket_start", "source", "agent_label",
                         "operation", "event_type", "protocol", "risk_level",
                         "decision", "execution_status", "entity_id",
                         name="uq_behavior_rollup"),
        Index("ix_behavior_rollup_bucket", "bucket_unit", "bucket_start"),
        Index("ix_behavior_rollup_entity", "bucket_unit", "bucket_start",
              "entity_id"),
    )

class AgentInstanceRow(Base):
    """One running Agent process. Windows reuses PIDs, so identity is
    ``instance_id`` = hash(asset_id, pid, process start time)."""

    __tablename__ = "agent_instances"

    instance_id: Mapped[str] = mapped_column(String(96), primary_key=True)
    asset_id: Mapped[str] = mapped_column(String(96), index=True)
    entity_id: Mapped[str | None] = mapped_column(String(96), index=True)
    agent_type: Mapped[str] = mapped_column(String(48), index=True)
    pid: Mapped[int] = mapped_column(Integer, index=True)
    ppid: Mapped[int | None] = mapped_column(Integer)
    process_guid: Mapped[str | None] = mapped_column(String(96))
    process_name: Mapped[str] = mapped_column(String(120), default="")
    executable: Mapped[str | None] = mapped_column(String(512))
    cmdline: Mapped[str] = mapped_column(Text, default="")
    cwd: Mapped[str | None] = mapped_column(String(512))
    parent_chain_json: Mapped[str] = mapped_column(Text, default="[]")
    # Docker channel: container-internal process of a container-origin asset.
    origin: Mapped[str] = mapped_column(String(16), default="host")
    container_id: Mapped[str | None] = mapped_column(String(96))
    status: Mapped[str] = mapped_column(String(24), default="running")
    evidence_json: Mapped[str] = mapped_column(Text, default="[]")
    started_at: Mapped[str | None] = mapped_column(String(48))
    last_seen_at: Mapped[str | None] = mapped_column(String(48))

class AgentSessionRow(Base):
    """Native Agent session (hook session_id); links tool calls to one run."""

    __tablename__ = "agent_sessions"

    session_id: Mapped[str] = mapped_column(String(96), primary_key=True)
    asset_id: Mapped[str | None] = mapped_column(String(96), index=True)
    entity_id: Mapped[str | None] = mapped_column(String(96), index=True)
    agent_type: Mapped[str] = mapped_column(String(48), index=True)
    instance_id: Mapped[str | None] = mapped_column(String(96))
    source: Mapped[str] = mapped_column(String(32), default="native_hook")
    cwd: Mapped[str | None] = mapped_column(String(512))
    last_tool: Mapped[str | None] = mapped_column(String(90))
    event_count: Mapped[int] = mapped_column(Integer, default=0)
    started_at: Mapped[str | None] = mapped_column(String(48))
    last_event_at: Mapped[str | None] = mapped_column(String(48))
    ended_at: Mapped[str | None] = mapped_column(String(48))
