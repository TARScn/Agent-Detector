"""SQLAlchemy table group: identity."""
from sqlalchemy import (Float, ForeignKey, Index, Integer, String, Text,
                        UniqueConstraint, text)
from sqlalchemy.orm import Mapped, mapped_column

from agent_detector.infra.db.tables.base import Base, utc_now_iso

class EntityRow(Base):
    """Canonical logical asset. The id is opaque and never recomputed."""

    __tablename__ = "entities"

    entity_id: Mapped[str] = mapped_column(String(96), primary_key=True)
    entity_kind: Mapped[str] = mapped_column(String(48), index=True)
    # host_key or engine_key; the key itself also encodes this, but the column
    # makes grouping/filtering possible without parsing canonical JSON.
    scope_key: Mapped[str] = mapped_column(String(96), index=True, default="")
    created_at: Mapped[str] = mapped_column(String(48), default=utc_now_iso)

class EntityKeyRow(Base):
    """Versioned strong key -> entity mapping.

    Only one open key per (identity_version, key_type, canonical_key) is
    allowed; a canonicalization change closes the old key first and writes the
    new one beside it, so lookups by either version keep working.
    """

    __tablename__ = "entity_keys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    key_type: Mapped[str] = mapped_column(String(32), index=True)
    canonical_key: Mapped[str] = mapped_column(String(96))
    identity_version: Mapped[int] = mapped_column(Integer, default=1)
    entity_id: Mapped[str] = mapped_column(ForeignKey("entities.entity_id"),
                                           index=True)
    valid_from: Mapped[str] = mapped_column(String(48), default=utc_now_iso)
    valid_to: Mapped[str | None] = mapped_column(String(48))
    confidence_basis: Mapped[str] = mapped_column(String(96), default="")

    __table_args__ = (
        Index("uq_entity_key_open", "identity_version", "key_type",
              "canonical_key", unique=True,
              sqlite_where=text("valid_to IS NULL")),
    )

class EntityAliasRow(Base):
    """Legacy id -> canonical entity, so P0-D can switch readers safely."""

    __tablename__ = "entity_aliases"

    old_id: Mapped[str] = mapped_column(String(96), primary_key=True)
    entity_id: Mapped[str] = mapped_column(ForeignKey("entities.entity_id"),
                                           index=True)
    reason: Mapped[str] = mapped_column(String(96), default="")
    # OK = safe alias; AMBIGUOUS = the old id was seen pointing at different
    # entities and must not be silently merged.
    status: Mapped[str] = mapped_column(String(16), default="OK")
    created_at: Mapped[str] = mapped_column(String(48), default=utc_now_iso)

class HostIdentityRow(Base):
    __tablename__ = "host_identities"

    host_key: Mapped[str] = mapped_column(String(96), primary_key=True)
    identity_version: Mapped[int] = mapped_column(Integer, default=1)
    identity_basis: Mapped[str] = mapped_column(String(48), default="unresolved")
    installation_id: Mapped[str] = mapped_column(String(96), default="")
    trust_state: Mapped[str] = mapped_column(String(24), default="UNVERIFIED")
    detector_local: Mapped[int] = mapped_column(Integer, default=0)
    first_seen: Mapped[str] = mapped_column(String(48), default=utc_now_iso)
    last_seen: Mapped[str] = mapped_column(String(48), default=utc_now_iso)
    identity_verified_at: Mapped[str | None] = mapped_column(String(48))

class HostIdentityClaimRow(Base):
    """Hashed platform anchor supporting a host identity (never raw ids)."""

    __tablename__ = "host_identity_claims"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    host_key: Mapped[str] = mapped_column(ForeignKey("host_identities.host_key"),
                                          index=True)
    claim_type: Mapped[str] = mapped_column(String(48))
    value_hash: Mapped[str] = mapped_column(String(96))
    source: Mapped[str] = mapped_column(String(160), default="")
    observed_at: Mapped[str] = mapped_column(String(48), default=utc_now_iso)

    __table_args__ = (
        UniqueConstraint("host_key", "claim_type", "value_hash",
                         name="uq_host_identity_claim"),
    )

class DockerEngineRow(Base):
    __tablename__ = "docker_engines"

    engine_key: Mapped[str] = mapped_column(String(96), primary_key=True)
    engine_id_claim: Mapped[str | None] = mapped_column(String(128))
    endpoint_aliases_json: Mapped[str] = mapped_column(Text, default="[]")
    engine_host_key: Mapped[str | None] = mapped_column(String(96), index=True)
    binding_state: Mapped[str] = mapped_column(String(24), default="UNVERIFIED")
    first_seen: Mapped[str] = mapped_column(String(48), default=utc_now_iso)
    last_seen: Mapped[str] = mapped_column(String(48), default=utc_now_iso)

class EngineHostBindingRow(Base):
    """Verified engine -> host mapping; absence means the host is unknown."""

    __tablename__ = "engine_host_bindings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    engine_key: Mapped[str] = mapped_column(ForeignKey("docker_engines.engine_key"),
                                            index=True)
    host_key: Mapped[str] = mapped_column(ForeignKey("host_identities.host_key"),
                                          index=True)
    binding_state: Mapped[str] = mapped_column(String(24), default="UNVERIFIED")
    evidence: Mapped[str] = mapped_column(String(160), default="")
    created_at: Mapped[str] = mapped_column(String(48), default=utc_now_iso)

    __table_args__ = (
        UniqueConstraint("engine_key", "host_key", name="uq_engine_host_binding"),
    )

class DockerProbeCacheRow(Base):
    """Deep-probe result cache keyed by (engine, image digest, op, spec).

    Same image config digest => same image layers => identical file content,
    so archive reads, existence probes and site-packages enumeration can be
    reused across scans until their TTL lapses. Identity anchors (container
    ids, pids, StartedAt) are never cached — they are re-minted per round.
    """

    __tablename__ = "docker_probe_cache"

    cache_key: Mapped[str] = mapped_column(String(96), primary_key=True)
    engine_key: Mapped[str] = mapped_column(String(96), index=True)
    image_id: Mapped[str] = mapped_column(String(96), index=True)
    kind: Mapped[str] = mapped_column(String(24))
    spec: Mapped[str] = mapped_column(Text, default="")
    payload_json: Mapped[str] = mapped_column(Text, default="{}")
    probed_at: Mapped[str] = mapped_column(String(48), default=utc_now_iso)
    last_hit_at: Mapped[str] = mapped_column(String(48), default=utc_now_iso)

class EndpointRow(Base):
    """Stable network endpoint identity (P0-C). ``observed_at`` is not part
    of the key; observation windows belong to the event/binding."""

    __tablename__ = "endpoints"

    endpoint_id: Mapped[str] = mapped_column(String(96), primary_key=True)
    scope_key: Mapped[str] = mapped_column(String(96), index=True)
    protocol: Mapped[str] = mapped_column(String(8), default="tcp")
    address: Mapped[str] = mapped_column(String(64), default="")
    port: Mapped[int] = mapped_column(Integer)
    namespace: Mapped[str] = mapped_column(String(96), default="host")
    owner_entity_id: Mapped[str | None] = mapped_column(String(96), index=True)
    valid_from: Mapped[str] = mapped_column(String(48), default=utc_now_iso)
    valid_to: Mapped[str | None] = mapped_column(String(48))

    __table_args__ = (
        Index("uq_endpoint_open", "scope_key", "protocol", "address", "port",
              "namespace", unique=True,
              sqlite_where=text("valid_to IS NULL")),
    )

class EndpointBindingRow(Base):
    """Host endpoint -> container endpoint mapping with a validity window."""

    __tablename__ = "endpoint_bindings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    host_endpoint_id: Mapped[str] = mapped_column(ForeignKey("endpoints.endpoint_id"),
                                                  index=True)
    container_endpoint_id: Mapped[str] = mapped_column(
        ForeignKey("endpoints.endpoint_id"), index=True)
    container_id: Mapped[str] = mapped_column(String(96), index=True)
    binding_source: Mapped[str] = mapped_column(String(48),
                                                default="docker_published_port")
    valid_from: Mapped[str] = mapped_column(String(48), default=utc_now_iso)
    valid_to: Mapped[str | None] = mapped_column(String(48))

    __table_args__ = (
        Index("uq_endpoint_binding_open", "host_endpoint_id", unique=True,
              sqlite_where=text("valid_to IS NULL")),
    )

class ProcessBirthRow(Base):
    __tablename__ = "process_births"

    instance_key: Mapped[str] = mapped_column(String(96), primary_key=True)
    scope_key: Mapped[str] = mapped_column(String(96), index=True)
    platform: Mapped[str] = mapped_column(String(24))
    boot_identity: Mapped[str] = mapped_column(String(96), default="")
    pid_namespace_key: Mapped[str] = mapped_column(String(96), default="host")
    pid: Mapped[int] = mapped_column(Integer, index=True)
    native_birth_value: Mapped[str] = mapped_column(String(128))
    clock_domain: Mapped[str] = mapped_column(String(32))
    resolution: Mapped[str] = mapped_column(String(48), default="")
    canonical_start_ticks: Mapped[int | None] = mapped_column(Integer)
    source: Mapped[str] = mapped_column(String(32), default="psutil")
    verification_state: Mapped[str] = mapped_column(String(24), default="candidate")
    process_guid: Mapped[str | None] = mapped_column(String(96))
    first_seen: Mapped[str] = mapped_column(String(48), default=utc_now_iso)
    last_seen: Mapped[str] = mapped_column(String(48), default=utc_now_iso)

class IdentityReviewCaseRow(Base):
    """Preserves unresolved legacy identities before old tables are dropped."""

    __tablename__ = "identity_review_cases"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    legacy_id: Mapped[str] = mapped_column(String(96), unique=True, index=True)
    entity_id: Mapped[str | None] = mapped_column(String(96), index=True)
    status: Mapped[str] = mapped_column(String(16), default="MISSING")
    reason: Mapped[str] = mapped_column(Text, default="")
    candidates_json: Mapped[str] = mapped_column(Text, default="[]")
    payload_json: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String(48), default=utc_now_iso)
    resolved_at: Mapped[str | None] = mapped_column(String(48))
