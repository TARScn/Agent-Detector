"""Stable asset identity, independent of recyclable PIDs (plan section 5.3)."""
import hashlib
import re
from pathlib import Path


def slugify(text: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9]+", "-", text).strip("-").lower()
    return cleaned or "unknown"


def normalize_path(path) -> str:
    """Canonical form for identity purposes: resolved, forward slashes, lowercase drive."""
    try:
        resolved = Path(path).expanduser().resolve()
    except OSError:
        resolved = Path(path).expanduser()
    text = str(resolved).replace("\\", "/")
    if len(text) >= 2 and text[1] == ":":
        text = text[0].lower() + text[2:]
    return text.rstrip("/") or "/"


def build_asset_id(hostname: str, agent_key: str, scope: str) -> str:
    digest = hashlib.sha256(
        f"{hostname.strip().lower()}|{agent_key}|{scope}".encode("utf-8")).hexdigest()[:12]
    return f"{agent_key}--{digest}"


__all__ = [
    "slugify", "normalize_path", "build_asset_id", "IDENTITY_VERSION",
    "canonical_json", "digest", "now_iso", "EntityKind", "KeyType",
    "HostAnchor", "HostIdentity", "EngineIdentity", "ProcessBirth",
]


# --- canonical serialization / hashing (moved from identity/canonical.py) ---
import hashlib as _hashlib
import json as _json
from datetime import datetime as _datetime, timezone as _timezone
from typing import Any as _Any

IDENTITY_VERSION = 1


def canonical_json(payload: dict[str, _Any]) -> str:
    return _json.dumps(payload, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False)


def digest(text: str, *, length: int = 24) -> str:
    return _hashlib.sha256(text.encode("utf-8")).hexdigest()[:length]


def now_iso() -> str:
    return _datetime.now(_timezone.utc).isoformat(timespec="seconds")


# --- identity DTOs shared with infra repositories ---------------------------
from dataclasses import dataclass as _dataclass
from enum import Enum as _Enum


class EntityKind(str, _Enum):
    PRODUCT_INSTALL = "PRODUCT_INSTALL"
    SELF_BUILT_APPLICATION = "SELF_BUILT_APPLICATION"
    COMPOSE_DEPLOYMENT = "COMPOSE_DEPLOYMENT"
    CONTAINER_DEPLOYMENT = "CONTAINER_DEPLOYMENT"
    SERVICE = "SERVICE"
    ENVIRONMENT = "ENVIRONMENT"
    UNKNOWN = "UNKNOWN"


class KeyType(str, _Enum):
    LEGACY_ASSET = "legacy_asset"
    PRODUCT_INSTALL = "product_install"
    APPLICATION = "application"
    COMPOSE = "compose"
    CONTAINER = "container"
    SERVICE = "service"
    ENVIRONMENT = "environment"


@_dataclass(frozen=True)
class HostAnchor:
    claim_type: str
    value_hash: str
    source: str


@_dataclass(frozen=True)
class HostIdentity:
    host_key: str
    identity_version: int
    identity_basis: str
    installation_id: str
    trust_state: str
    detector_local: bool
    first_seen: str
    last_seen: str
    identity_verified_at: str | None
    anchors: tuple[HostAnchor, ...] = ()

    @property
    def scope_key(self) -> str:
        return self.host_key


@_dataclass(frozen=True)
class EngineIdentity:
    engine_key: str
    engine_id_claim: str | None
    endpoint_aliases: tuple[str, ...]
    engine_host_key: str | None
    binding_state: str

    @property
    def scope_key(self) -> str:
        return self.engine_key


@_dataclass(frozen=True)
class ProcessBirth:
    platform: str
    scope_key: str
    boot_identity: str
    pid_namespace_key: str
    pid: int
    native_birth_value: str
    clock_domain: str
    resolution: str
    canonical_start_ticks: int | None
    source: str
    verification_state: str
    process_guid: str | None = None

    @property
    def instance_key(self) -> str:
        payload = {
            "v": 1,
            "platform": self.platform,
            "scope": self.scope_key,
            "boot": self.boot_identity,
            "pidns": self.pid_namespace_key,
            "pid": self.pid,
            "birth": self.native_birth_value,
            "clock": self.clock_domain,
            "process_guid": self.process_guid or "",
        }
        return "inst-" + digest(canonical_json(payload), length=24)
