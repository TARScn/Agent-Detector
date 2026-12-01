"""Compatibility shim: canonical helpers moved to :mod:`agent_detector.contracts.identity`."""
from agent_detector.contracts.identity import (IDENTITY_VERSION, canonical_json,
                                               digest, now_iso)

__all__ = ["IDENTITY_VERSION", "canonical_json", "digest", "now_iso"]
