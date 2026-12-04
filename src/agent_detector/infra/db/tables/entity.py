"""SQLAlchemy table group: entity."""
from sqlalchemy import (Float, ForeignKey, Index, Integer, String, Text,
                        UniqueConstraint, text)
from sqlalchemy.orm import Mapped, mapped_column

from agent_detector.infra.db.tables.base import Base, utc_now_iso

class EntityAttributeRow(Base):
    """Canonical inventory attributes (one row per entity).

    Replaces the display/operational columns of the former ``agent_assets``
    table: several detector sightings can fold into one entity.
    """

    __tablename__ = "entity_attributes"

    entity_id: Mapped[str] = mapped_column(String(96), primary_key=True)
    agent_type: Mapped[str] = mapped_column(String(64), default="")
    name: Mapped[str] = mapped_column(String(200), default="")
    vendor: Mapped[str] = mapped_column(String(120), default="")
    version: Mapped[str] = mapped_column(String(64), default="UNKNOWN")
    version_source: Mapped[str] = mapped_column(String(32), default="unknown")
    origin: Mapped[str] = mapped_column(String(16), default="host")
    container_id: Mapped[str | None] = mapped_column(String(96))
    executable: Mapped[str | None] = mapped_column(String(512))
    config_paths_json: Mapped[str] = mapped_column(Text, default="[]")
    mcp_servers_json: Mapped[str] = mapped_column(Text, default="[]")
    llm_endpoints_json: Mapped[str] = mapped_column(Text, default="[]")
    listening_ports_json: Mapped[str] = mapped_column(Text, default="[]")
    notes_json: Mapped[str] = mapped_column(Text, default="[]")
    capabilities_json: Mapped[str] = mapped_column(Text, default="{}")
    inventory_kind: Mapped[str] = mapped_column(String(16), default="agent")
    status: Mapped[str] = mapped_column(String(24), default="active")
    # Operator override that survives later scans: ARCHIVED hides the entity
    # from the default inventory until it is explicitly deleted.
    manual_lifecycle: Mapped[str | None] = mapped_column(String(16))
    first_seen_at: Mapped[str] = mapped_column(String(48), default=utc_now_iso)
    last_seen_at: Mapped[str] = mapped_column(String(48), default=utc_now_iso)

class EntityLocationRow(Base):
    """Application/container location used for static re-verification."""

    __tablename__ = "entity_locations"

    entity_id: Mapped[str] = mapped_column(String(96), primary_key=True)
    root_path: Mapped[str] = mapped_column(String(512), default="")
    environment_path: Mapped[str | None] = mapped_column(String(512))
    runtime: Mapped[str] = mapped_column(String(32), default="unknown")
    entrypoint: Mapped[str | None] = mapped_column(String(512))
    entry_kind: Mapped[str] = mapped_column(String(32), default="cwd")
    container_id: Mapped[str | None] = mapped_column(String(96))
    status: Mapped[str] = mapped_column(String(24), default="active")
    first_seen_at: Mapped[str] = mapped_column(String(48), default=utc_now_iso)
    last_seen_at: Mapped[str] = mapped_column(String(48), default=utc_now_iso)
