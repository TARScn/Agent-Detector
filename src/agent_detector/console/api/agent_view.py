"""Compatibility shim: protection projection moved to ``application.queries.protection``."""
from agent_detector.application.queries.protection import (attach_protection,
                                                           protection_view)

__all__ = ["attach_protection", "protection_view"]
