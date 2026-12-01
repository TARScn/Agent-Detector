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


__all__ = ["slugify", "normalize_path", "build_asset_id",
           "IDENTITY_VERSION", "canonical_json", "digest", "now_iso"]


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
