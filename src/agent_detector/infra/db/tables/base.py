"""Declarative base and the shared timestamp helper."""
from datetime import datetime, timezone

from sqlalchemy.orm import DeclarativeBase


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Base(DeclarativeBase):
    pass


__all__ = ["Base", "utc_now_iso"]
