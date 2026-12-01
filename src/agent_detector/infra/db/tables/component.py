"""SQLAlchemy table group: component."""
from sqlalchemy import (Float, ForeignKey, Index, Integer, String, Text,
                        UniqueConstraint, text)
from sqlalchemy.orm import Mapped, mapped_column

from agent_detector.infra.db.tables.base import Base, utc_now_iso

class ComponentRow(Base):
    """A framework / SDK / MCP component (not a top-level Agent entity)."""

    __tablename__ = "components"

    component_key: Mapped[str] = mapped_column(String(96), primary_key=True)
    name: Mapped[str] = mapped_column(String(160), index=True)
    kind: Mapped[str] = mapped_column(String(32), default="FRAMEWORK")
    version: Mapped[str] = mapped_column(String(64), default="UNKNOWN")
    version_source: Mapped[str] = mapped_column(String(32), default="unknown")
    first_seen: Mapped[str] = mapped_column(String(48), default=utc_now_iso)
    last_seen: Mapped[str] = mapped_column(String(48), default=utc_now_iso)

    __table_args__ = (
        UniqueConstraint("name", "kind", name="uq_component_name_kind"),
    )

class ComponentRelationRow(Base):
    """Entity -> component dependency edge with its evidence claim."""

    __tablename__ = "component_relations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    entity_id: Mapped[str] = mapped_column(String(96), index=True)
    component_key: Mapped[str] = mapped_column(ForeignKey("components.component_key"),
                                               index=True)
    relation_type: Mapped[str] = mapped_column(String(24), default="DEPENDS_ON")
    version: Mapped[str] = mapped_column(String(64), default="UNKNOWN")
    version_source: Mapped[str] = mapped_column(String(32), default="unknown")
    status: Mapped[str] = mapped_column(String(16), default="confirmed")
    evidence_claim_id: Mapped[str | None] = mapped_column(String(96))
    valid_from: Mapped[str] = mapped_column(String(48), default=utc_now_iso)
    valid_to: Mapped[str | None] = mapped_column(String(48))

    __table_args__ = (
        Index("uq_component_relation_open", "entity_id", "component_key",
              "relation_type", unique=True,
              sqlite_where=text("valid_to IS NULL")),
    )

class RelationRow(Base):
    """Generic typed relation (entity/endpoint/component refs)."""

    __tablename__ = "relations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    from_ref: Mapped[str] = mapped_column(String(160), index=True)
    to_ref: Mapped[str] = mapped_column(String(160), index=True)
    relation_type: Mapped[str] = mapped_column(String(24))
    status: Mapped[str] = mapped_column(String(16), default="confirmed")
    evidence_claim_id: Mapped[str | None] = mapped_column(String(96))
    valid_from: Mapped[str] = mapped_column(String(48), default=utc_now_iso)
    valid_to: Mapped[str | None] = mapped_column(String(48))

    __table_args__ = (
        Index("uq_relation_open", "from_ref", "to_ref", "relation_type",
              unique=True, sqlite_where=text("valid_to IS NULL")),
    )
