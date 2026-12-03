"""SQLAlchemy table group: evidence."""
from sqlalchemy import (Float, ForeignKey, Index, Integer, String, Text,
                        UniqueConstraint, text)
from sqlalchemy.orm import Mapped, mapped_column

from agent_detector.infra.db.tables.base import Base, utc_now_iso

class ObservationRow(Base):
    """Immutable normalized observation (P1 evidence ledger)."""

    __tablename__ = "observations"

    observation_id: Mapped[str] = mapped_column(String(96), primary_key=True)
    source: Mapped[str] = mapped_column(String(32), index=True)
    source_event_uid: Mapped[str] = mapped_column(String(160))
    scope_key: Mapped[str] = mapped_column(String(96), index=True, default="")
    fact_type: Mapped[str] = mapped_column(String(48))
    normalized_payload_json: Mapped[str] = mapped_column(Text, default="{}")
    payload_digest: Mapped[str] = mapped_column(String(96), default="")
    observed_at: Mapped[str] = mapped_column(String(48), index=True)
    collection_run_id: Mapped[int] = mapped_column(Integer, index=True)
    normalizer_version: Mapped[int] = mapped_column(Integer, default=1)
    retention_class: Mapped[str] = mapped_column(String(24),
                                                 default="raw_short")

    __table_args__ = (
        UniqueConstraint("source", "source_event_uid",
                         name="uq_observation_source_event"),
    )

class ClaimRow(Base):
    """A revisable interpretation backed by observations."""

    __tablename__ = "claims"

    claim_id: Mapped[str] = mapped_column(String(96), primary_key=True)
    subject_ref: Mapped[str] = mapped_column(String(96), index=True)
    predicate: Mapped[str] = mapped_column(String(48))
    object_ref: Mapped[str] = mapped_column(String(160), default="")
    polarity: Mapped[str] = mapped_column(String(16), default="support")
    evidence_class: Mapped[str] = mapped_column(String(8), default="E2")
    verification_method: Mapped[str] = mapped_column(String(48), default="")
    rule_id: Mapped[str] = mapped_column(String(64), default="")
    rule_digest: Mapped[str] = mapped_column(String(96), default="")
    rule_generation: Mapped[int] = mapped_column(Integer, default=0)
    collection_run_id: Mapped[int] = mapped_column(Integer, index=True)
    coverage_scope_id: Mapped[int | None] = mapped_column(Integer, index=True)
    observed_at: Mapped[str] = mapped_column(String(48))
    valid_from: Mapped[str] = mapped_column(String(48))
    valid_to: Mapped[str | None] = mapped_column(String(48))
    status: Mapped[str] = mapped_column(String(16), default="supported",
                                        index=True)
    supersedes_claim_id: Mapped[str | None] = mapped_column(String(96))

    __table_args__ = (
        UniqueConstraint("subject_ref", "predicate", "object_ref", "rule_id",
                         "rule_digest", "collection_run_id",
                         name="uq_claim_key"),
        Index("ix_claim_current", "subject_ref", "predicate", "status"),
    )

class ClaimEvidenceRow(Base):
    __tablename__ = "claim_evidence"

    claim_id: Mapped[str] = mapped_column(ForeignKey("claims.claim_id"),
                                          primary_key=True)
    observation_id: Mapped[str] = mapped_column(
        ForeignKey("observations.observation_id"), primary_key=True)
    role: Mapped[str] = mapped_column(String(16), default="supports")

class RuleRevisionRow(Base):
    __tablename__ = "rule_revisions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    rule_id: Mapped[str] = mapped_column(String(64), index=True)
    digest: Mapped[str] = mapped_column(String(96))
    source_path: Mapped[str] = mapped_column(String(512), default="")
    loaded_at: Mapped[str] = mapped_column(String(48), default=utc_now_iso)

    __table_args__ = (
        UniqueConstraint("rule_id", "digest", name="uq_rule_revision"),
    )

class EntitySnapshotRow(Base):
    """Per-generation user-facing status projection (P1)."""

    __tablename__ = "entity_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    entity_id: Mapped[str] = mapped_column(String(96), index=True)
    generation_id: Mapped[int] = mapped_column(Integer, index=True)
    agent_status: Mapped[str] = mapped_column(String(16), default="UNKNOWN")
    status_basis_json: Mapped[str] = mapped_column(Text, default="{}")
    capability_tags_json: Mapped[str] = mapped_column(Text, default="[]")
    hook_state: Mapped[str] = mapped_column(String(24), default="UNKNOWN")
    # Version binding for runtime enforcement evidence: the hook-config digest
    # the state refers to, and when that exact digest was first observed.
    hook_config_digest: Mapped[str] = mapped_column(String(96), default="")
    hook_config_since: Mapped[str | None] = mapped_column(String(48))
    removal_verdict: Mapped[str] = mapped_column(String(16), default="NONE")
    coverage_summary_json: Mapped[str] = mapped_column(Text, default="{}")
    # V1.3 orthogonal dimensions: what the run proved, how well, and whether
    # the entity is still part of the inventory. Old rows keep the defaults
    # until the next scan rewrites them; the reader treats them as stale.
    presence: Mapped[str] = mapped_column(String(16), default="UNKNOWN")
    verification: Mapped[str] = mapped_column(String(16), default="STALE")
    lifecycle: Mapped[str] = mapped_column(String(16), default="ACTIVE")
    reason_code: Mapped[str] = mapped_column(String(48), default="")
    last_known_status: Mapped[str] = mapped_column(String(16),
                                                   default="UNKNOWN")
    # Freshness is judged per owning scope, not by a global generation counter.
    owner_scope_type: Mapped[str | None] = mapped_column(String(48))
    owner_scope_key: Mapped[str | None] = mapped_column(String(256))
    verified_scopes_json: Mapped[str] = mapped_column(Text, default="[]")
    projected_at: Mapped[str] = mapped_column(String(48), default=utc_now_iso)

    __table_args__ = (
        UniqueConstraint("entity_id", "generation_id",
                         name="uq_entity_snapshot_generation"),
        Index("ix_entity_snapshot_projected", "entity_id", "projected_at"),
    )
