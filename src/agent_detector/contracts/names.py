"""Package-name normalization shared by discovery, Docker and metadata reads."""
from __future__ import annotations

import re

__all__ = ["normalize_name"]


def normalize_name(name: str) -> str:
    """PEP 503 package-name normalization so rule names and metadata agree."""
    return re.sub(r"[-_.]+", "-", name).strip().lower()
