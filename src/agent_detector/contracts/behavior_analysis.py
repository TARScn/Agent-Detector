"""Behavior-analysis vocabulary and pure-value DTOs.

The taxonomy is deliberately orthogonal: *how* an Agent acted (mechanism),
*what* it touched (resource domain/kind), and *what happened* (action).  It is
derived from the evidence already stored on ``behavior_events`` and never reads
file contents, script bodies or SQL text.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

BEHAVIOR_ANALYSIS_REVISION = 2


class Mechanism(str, Enum):
    NATIVE_TOOL = "native_tool"
    TERMINAL_CMD = "terminal_cmd"
    SCRIPT_EXEC = "script_exec"
    MCP_TOOL = "mcp_tool"
    DIRECT_PROC = "direct_proc"
    UNKNOWN = "unknown"


class ResourceDomain(str, Enum):
    FILE = "file"
    DATABASE = "database"
    SYSTEM = "system"
    NETWORK = "network"
    OTHER = "other"


class ResourceKind(str, Enum):
    # file
    SOURCE_CODE = "source_code"
    CONFIG = "config"
    CREDENTIAL = "credential"
    TEMP = "temp"
    GENERAL_FILE = "general_file"
    # database
    DB_FILE = "db_file"
    DB_CLI = "db_cli"
    DB_NETWORK = "db_network"
    DB_MCP = "db_mcp"
    # system
    PACKAGE_MGR = "package_mgr"
    SERVICE_CTL = "service_ctl"
    PRIVILEGE = "privilege"
    PERSISTENCE = "persistence"
    PROCESS_CTL = "process_ctl"
    ENV_CONFIG = "env_config"
    # network
    LLM_API = "llm_api"
    EXTERNAL_UPLOAD = "external_upload"
    EXTERNAL_DOWNLOAD = "external_download"
    GENERAL_NET = "general_net"
    # fallback
    OTHER = "other"


class ActionVerb(str, Enum):
    READ = "read"
    WRITE = "write"
    DELETE = "delete"
    EXEC = "exec"
    CONNECT = "connect"
    INSTALL = "install"
    CONTROL = "control"
    ACCESS = "access"
    UNKNOWN = "unknown"


class ChainEventRole(str, Enum):
    TRIGGER = "trigger"
    CARRIER = "carrier"
    EFFECT = "effect"


class CoverageState(str, Enum):
    """What the chain can honestly claim to have observed."""

    HOOK_ONLY = "hook_only"
    KERNEL_OBSERVED = "kernel_observed"
    MIXED = "mixed"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class EventSemanticsInput:
    """The evidence fields needed to classify one stored event."""

    source: str
    event_type: str = ""
    operation: str = ""
    target: str | None = None
    endpoint: str = ""
    process_name: str | None = None
    tool: str | None = None
    mcp_server: str | None = None
    upstream_host: str = ""
    evidence: tuple[str, ...] = ()


@dataclass(frozen=True)
class EventClassification:
    mechanism: Mechanism
    resource_domain: ResourceDomain
    resource_kind: ResourceKind
    action: ActionVerb
    revision: int = BEHAVIOR_ANALYSIS_REVISION


@dataclass(frozen=True)
class ChainEvent:
    """Read model passed to the pure chain builder (no ORM dependency)."""

    event_id: int
    observed_at: str
    source: str
    event_type: str
    operation: str
    target: str | None
    endpoint: str
    process_name: str | None
    tool: str | None
    mcp_server: str | None
    upstream_host: str
    actor_entity_id: str | None
    scope_key: str | None
    actor_process_key: str | None
    parent_process_key: str | None
    pid: int | None
    ppid: int | None
    container_id: str | None
    session_id: str | None
    decision: str | None
    execution_status: str | None
    evidence: tuple[str, ...]
    mechanism: Mechanism
    resource_domain: ResourceDomain
    resource_kind: ResourceKind
    action: ActionVerb
    risk_level: str | None = None


@dataclass(frozen=True)
class ChainMember:
    event: ChainEvent
    role: ChainEventRole
    ordinal: int


@dataclass(frozen=True)
class ChainEffect:
    mechanism: Mechanism
    resource_domain: ResourceDomain
    resource_kind: ResourceKind
    targets: tuple[str, ...] = ()


@dataclass(frozen=True)
class BehaviorChain:
    chain_id: str
    entity_id: str | None
    scope_key: str | None
    started_at: str
    ended_at: str
    entry_mechanism: Mechanism
    primary_mechanism: Mechanism
    carrier: str
    resource_domains: tuple[ResourceDomain, ...]
    effects: tuple[ChainEffect, ...]
    summary: str
    event_count: int
    has_blocked: bool
    coverage: CoverageState
    link_confidence: str
    builder_revision: int
    members: tuple[ChainMember, ...]
    risk_level: str | None = None
