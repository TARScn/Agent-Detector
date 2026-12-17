"""Typed response models for the console API.

Every model allows extra fields: the read models are built from dicts and new
evidence fields must not break old clients. The models exist so the OpenAPI
schema (and ``frontend/src/api/types.ts``) describe the stable contract.
"""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class Loose(BaseModel):
    model_config = ConfigDict(extra="allow")


class HealthResponse(Loose):
    status: str
    version: str


class CapabilitiesResponse(Loose):
    version: str
    modes: dict[str, Any]


class AgentRow(Loose):
    entity_id: str
    entity_kind: str = "UNKNOWN"
    agent_type: str = ""
    name: str = ""
    agent_status: str | None = None
    presence: str = "UNKNOWN"
    verification: str = "STALE"
    lifecycle: str = "ACTIVE"
    run_state: str = "STOPPED"
    residual_config: bool = False
    protection_display: str = "MONITOR_ONLY"
    protection_substate: str = "UNSUPPORTED"
    freshness_notice: dict[str, Any] | None = None
    attention_reasons: list[str] = Field(default_factory=list)
    bucket: str = "current"
    instance_count: int = 0
    session_count: int = 0
    protection: dict[str, Any] = Field(default_factory=dict)


class AgentListResponse(Loose):
    items: list[AgentRow]
    total: int
    limit: int
    offset: int
    run_counts: dict[str, int] = Field(default_factory=dict)
    matrix_errors: list[str] = Field(default_factory=list)


class AgentMutationResponse(Loose):
    entity_id: str
    lifecycle: str | None = None
    deleted: bool = False


class AgentDetailResponse(AgentRow):
    pass


class ItemsResponse(Loose):
    items: list[Any] = Field(default_factory=list)
    total: int | None = None


class ClaimsResponse(Loose):
    available: bool
    entity_id: str
    items: list[Any] = Field(default_factory=list)
    claim_count: int = 0
    by_predicate: dict[str, Any] = Field(default_factory=dict)


class CoverageResponse(Loose):
    available: bool
    entity_id: str
    scan_id: int | None = None
    summary: dict[str, int] = Field(default_factory=dict)
    scopes: list[Any] = Field(default_factory=list)


class RelationsResponse(Loose):
    items: list[Any] = Field(default_factory=list)
    groups: dict[str, Any] = Field(default_factory=dict)


class McpResponse(Loose):
    items: list[Any] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class OverviewResponse(Loose):
    agents: dict[str, Any]
    behavior: dict[str, Any]
    components: dict[str, Any]
    alerts: dict[str, Any]
    recent_events: list[Any] = Field(default_factory=list)
    recent_alerts: list[Any] = Field(default_factory=list)
    channels: list[Any] = Field(default_factory=list)
    latest_scan_id: int | None = None


class EventListResponse(Loose):
    items: list[Any] = Field(default_factory=list)
    total: int = 0
    total_matches: int | None = None
    offset: int = 0
    next_before_id: int | None = None
    next_after_id: int | None = None


class TimeseriesResponse(Loose):
    bucket: str
    timezone: str = "UTC"
    points: list[Any] = Field(default_factory=list)


class AlertListResponse(Loose):
    items: list[Any] = Field(default_factory=list)
    total: int = 0
    stats: dict[str, Any] = Field(default_factory=dict)
    limit: int = 100
    offset: int = 0


class PolicyListResponse(Loose):
    items: list[Any] = Field(default_factory=list)
    total: int = 0
    decision_engine: str = "deterministic"
    failure_mode: str = "block"
    status: dict[str, Any] = Field(default_factory=dict)


class TelemetryResponse(Loose):
    host_platform: str
    monitor: dict[str, Any]
    behavior: dict[str, Any]
    channels: list[Any] = Field(default_factory=list)
    health: dict[str, Any]


class HookListResponse(Loose):
    items: list[Any] = Field(default_factory=list)
    failure_mode: str = "block"
    notes: list[str] = Field(default_factory=list)


class SystemInfoResponse(Loose):
    version: str
    platform: dict[str, Any]
    server: dict[str, Any]
    database: dict[str, Any]
    maintenance: dict[str, Any]
    policy: dict[str, Any]
    hooks: dict[str, Any]
    channels: dict[str, Any]
    behavior: dict[str, Any]
    detection_rules: dict[str, Any]
    agent_matrix: dict[str, Any]


class AttentionResponse(Loose):
    items: list[Any] = Field(default_factory=list)
    generated_at: str


class ScanResultResponse(Loose):
    scan_id: int
    mode: str
    status: str
    entities: int
    components: int
    errors: list[dict[str, Any]] = Field(default_factory=list)


class ScanStatusResponse(Loose):
    running: bool
    started_at: str | None = None
    mode: str | None = None


class DiscoverySummaryResponse(Loose):
    entities: int
    components: int
    applications: int
    latest_scan_id: int | None = None


class SettingsResponse(Loose):
    items: list[Any] = Field(default_factory=list)
    maintenance: dict[str, Any] | None = None


class BehaviorProfileResponse(Loose):
    entity_id: str
    window: str
    matrix: list[dict[str, Any]] = Field(default_factory=list)
    top_carriers: list[dict[str, Any]] = Field(default_factory=list)
    top_resources: list[dict[str, Any]] = Field(default_factory=list)
    insights: list[dict[str, Any]] = Field(default_factory=list)
    coverage: dict[str, Any] = Field(default_factory=dict)
    chain_count: int = 0


class BehaviorChainListResponse(Loose):
    items: list[dict[str, Any]] = Field(default_factory=list)
    total: int = 0
    limit: int = 30
    next_cursor: str | None = None
    window: str = "7d"


class BehaviorChainDetailResponse(Loose):
    chain_id: str
    summary: str = ""
    started_at: str = ""
    ended_at: str = ""
    mechanism: str = "unknown"
    entry_mechanism: str = "unknown"
    carrier: str = ""
    resource_domains: list[str] = Field(default_factory=list)
    effects: list[dict[str, Any]] = Field(default_factory=list)
    event_count: int = 0
    has_blocked: bool = False
    risk_level: str | None = None
    coverage: str = "unknown"
    link_confidence: str = "single"
    steps: list[dict[str, Any]] = Field(default_factory=list)


class BehaviorOverviewResponse(Loose):
    window: str = "7d"
    chain_count: int = 0
    mechanisms: list[dict[str, Any]] = Field(default_factory=list)
    matrix: list[dict[str, Any]] = Field(default_factory=list)
    top_resources: list[dict[str, Any]] = Field(default_factory=list)
    insights: list[dict[str, Any]] = Field(default_factory=list)
    coverage: dict[str, Any] = Field(default_factory=dict)


__all__ = [
    "HealthResponse", "CapabilitiesResponse", "AgentRow", "AgentListResponse",
    "AgentDetailResponse", "ItemsResponse", "ClaimsResponse", "CoverageResponse",
    "RelationsResponse", "McpResponse", "OverviewResponse", "EventListResponse",
    "TimeseriesResponse", "AlertListResponse", "PolicyListResponse",
    "TelemetryResponse", "HookListResponse", "SystemInfoResponse",
    "AttentionResponse", "ScanResultResponse", "ScanStatusResponse",
    "DiscoverySummaryResponse", "SettingsResponse",
    "BehaviorProfileResponse", "BehaviorChainListResponse",
    "BehaviorChainDetailResponse", "BehaviorOverviewResponse",
]
