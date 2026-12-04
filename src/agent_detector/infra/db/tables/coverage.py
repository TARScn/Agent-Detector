"""SQLAlchemy table group: coverage."""
from sqlalchemy import (Float, ForeignKey, Index, Integer, String, Text,
                        UniqueConstraint, text)
from sqlalchemy.orm import Mapped, mapped_column

from agent_detector.infra.db.tables.base import Base, utc_now_iso

class CoverageScopeRow(Base):
    """One completeness claim for one scan scope (P0-B)."""

    __tablename__ = "coverage_scopes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[int] = mapped_column(Integer, index=True)
    scope_type: Mapped[str] = mapped_column(String(48))
    scope_key: Mapped[str] = mapped_column(String(256))
    source: Mapped[str] = mapped_column(String(32), default="")
    own_status: Mapped[str] = mapped_column(String(16))
    budget: Mapped[int] = mapped_column(Integer, default=0)
    scanned_count: Mapped[int] = mapped_column(Integer, default=0)
    truncated: Mapped[int] = mapped_column(Integer, default=0)
    error_codes_json: Mapped[str] = mapped_column(Text, default="[]")
    started_at: Mapped[str] = mapped_column(String(48), default=utc_now_iso)
    finished_at: Mapped[str] = mapped_column(String(48), default=utc_now_iso)

    __table_args__ = (
        UniqueConstraint("run_id", "scope_type", "scope_key",
                         name="uq_coverage_scope_run"),
    )

class CoverageScopeEdgeRow(Base):
    __tablename__ = "coverage_scope_edges"

    parent_id: Mapped[int] = mapped_column(
        ForeignKey("coverage_scopes.id"), primary_key=True)
    child_id: Mapped[int] = mapped_column(
        ForeignKey("coverage_scopes.id"), primary_key=True, index=True)

class CoveragePredicateStatusRow(Base):
    __tablename__ = "coverage_scope_predicates"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scope_id: Mapped[int] = mapped_column(ForeignKey("coverage_scopes.id"),
                                          index=True)
    predicate: Mapped[str] = mapped_column(String(64))
    own_status: Mapped[str] = mapped_column(String(16))
    error_code: Mapped[str | None] = mapped_column(String(160))

    __table_args__ = (
        UniqueConstraint("scope_id", "predicate",
                         name="uq_coverage_scope_predicate"),
    )

class RemovalCandidateRow(Base):
    """Absence candidate; never a deletion. CONFIRMED_ABSENT still archives."""

    __tablename__ = "removal_candidates"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[int] = mapped_column(Integer, index=True)
    asset_id: Mapped[str] = mapped_column(String(96), index=True)
    entity_id: Mapped[str | None] = mapped_column(String(96), index=True)
    entity_kind: Mapped[str] = mapped_column(String(48), default="UNKNOWN")
    predicate: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(24), default="UNVERIFIED")
    reason: Mapped[str] = mapped_column(Text, default="")
    coverage_refs_json: Mapped[str] = mapped_column(Text, default="[]")
    created_at: Mapped[str] = mapped_column(String(48), default=utc_now_iso)
    updated_at: Mapped[str] = mapped_column(String(48), default=utc_now_iso)

    __table_args__ = (
        UniqueConstraint("run_id", "asset_id", "predicate",
                         name="uq_removal_candidate_run"),
    )
