"""SQLAlchemy table group: policy."""
from sqlalchemy import (Float, ForeignKey, Index, Integer, String, Text,
                        UniqueConstraint, text)
from sqlalchemy.orm import Mapped, mapped_column

from agent_detector.infra.db.tables.base import Base, utc_now_iso

class SecurityPolicyRow(Base):
    """Declarative policy as stored (mirror of the packaged policies.yaml)."""

    __tablename__ = "security_policies"

    policy_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(160))
    scope: Mapped[str] = mapped_column(String(24), default="tool_call")
    decision: Mapped[str] = mapped_column(String(16), default="audit")
    risk_level: Mapped[str] = mapped_column(String(16), default="medium")
    enabled: Mapped[int] = mapped_column(Integer, default=1)
    # YAML baseline vs operator override. The effective columns above stay in
    # place for existing readers; writers recompute them as override ?? base.
    base_decision: Mapped[str] = mapped_column(String(16), default="audit")
    base_enabled: Mapped[int] = mapped_column(Integer, default=1)
    override_decision: Mapped[str | None] = mapped_column(String(16))
    override_enabled: Mapped[int | None] = mapped_column(Integer)
    priority: Mapped[int] = mapped_column(Integer, default=100)
    conditions_json: Mapped[str] = mapped_column(Text, default="{}")
    base_conditions_json: Mapped[str] = mapped_column(Text, default="{}")
    override_conditions_json: Mapped[str | None] = mapped_column(Text)
    reason: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[str] = mapped_column(String(48), default=utc_now_iso)

class SecurityAlertRow(Base):
    """Raised when a behavior event or a hook verdict crosses the risk bar."""

    __tablename__ = "security_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    created_at: Mapped[str] = mapped_column(String(48), index=True, default=utc_now_iso)
    asset_id: Mapped[str | None] = mapped_column(String(96), index=True)
    entity_id: Mapped[str | None] = mapped_column(String(96), index=True)
    agent_type: Mapped[str | None] = mapped_column(String(48))
    agent_label: Mapped[str] = mapped_column(String(80), default="")
    session_id: Mapped[str | None] = mapped_column(String(96))
    event_id: Mapped[int | None] = mapped_column(Integer, index=True)
    policy_id: Mapped[str | None] = mapped_column(String(64))
    risk_level: Mapped[str] = mapped_column(String(16), default="medium")
    decision: Mapped[str] = mapped_column(String(16), default="audit")
    status: Mapped[str] = mapped_column(String(24), default="open")
    title: Mapped[str] = mapped_column(String(200), default="")
    reason: Mapped[str] = mapped_column(Text, default="")
    detail_json: Mapped[str] = mapped_column(Text, default="{}")
    resolved_at: Mapped[str | None] = mapped_column(String(48))
    # Stable finding identity for scan-produced alerts: the same open finding
    # must not create a new row on every periodic scan.
    dedupe_key: Mapped[str | None] = mapped_column(String(160))

    __table_args__ = (
        Index("uq_alert_dedupe", "dedupe_key", unique=True,
              sqlite_where=text("dedupe_key IS NOT NULL")),
    )
