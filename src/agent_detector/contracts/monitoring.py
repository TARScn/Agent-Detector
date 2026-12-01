"""Shared monitoring constants (no I/O)."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CollectorHealth:
    available: bool
    running: bool = False
    reason: str = ""
    last_event_at: float | None = None
    status_age_seconds: float | None = None


HOUR_WATERMARK_KEY = "behavior.rollup_hour_watermark"
DAY_WATERMARK_KEY = "behavior.rollup_day_watermark"

__all__ = ["CollectorHealth", "HOUR_WATERMARK_KEY", "DAY_WATERMARK_KEY"]
