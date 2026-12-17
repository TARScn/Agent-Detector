"""Materialized behavior chains.

Chains are derived views over retained raw events: they can always be rebuilt
for an entity, so no causal edge is stored on ``behavior_events`` itself.
"""
from __future__ import annotations

from sqlalchemy import Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from agent_detector.infra.db.tables.base import Base


class BehaviorChainRow(Base):
    __tablename__ = "behavior_chains"

    chain_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    entity_id: Mapped[str | None] = mapped_column(String(96), index=True)
    scope_key: Mapped[str | None] = mapped_column(String(96))
    root_event_id: Mapped[int] = mapped_column(Integer, default=0)
    started_at: Mapped[str] = mapped_column(String(48))
    ended_at: Mapped[str] = mapped_column(String(48))
    entry_mechanism: Mapped[str] = mapped_column(String(24), default="unknown")
    primary_mechanism: Mapped[str] = mapped_column(String(24), default="unknown")
    carrier: Mapped[str] = mapped_column(String(255), default="")
    resource_domains_json: Mapped[str] = mapped_column(Text, default="[]")
    effects_json: Mapped[str] = mapped_column(Text, default="[]")
    summary: Mapped[str] = mapped_column(Text, default="")
    event_count: Mapped[int] = mapped_column(Integer, default=0)
    has_blocked: Mapped[int] = mapped_column(Integer, default=0)
    risk_level: Mapped[str | None] = mapped_column(String(16))
    coverage: Mapped[str] = mapped_column(String(24), default="unknown")
    link_confidence: Mapped[str] = mapped_column(String(24), default="single")
    builder_revision: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[str] = mapped_column(String(48), default="")
    updated_at: Mapped[str] = mapped_column(String(48), default="")

    __table_args__ = (
        Index("ix_behavior_chain_entity_started", "entity_id", "started_at"),
        Index("ix_behavior_chain_scope_started", "scope_key", "started_at"),
    )


class BehaviorChainEventRow(Base):
    __tablename__ = "behavior_chain_events"

    chain_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    event_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    role: Mapped[str] = mapped_column(String(16), default="effect")
    ordinal: Mapped[int] = mapped_column(Integer, default=0)

    __table_args__ = (
        # Every raw event belongs to at most one chain.
        Index("uq_behavior_chain_event", "event_id", unique=True),
        Index("ix_behavior_chain_event_chain", "chain_id", "ordinal"),
    )
