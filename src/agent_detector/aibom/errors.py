"""Errors raised by the isolated AI-BOM module."""
from __future__ import annotations


class AibomError(RuntimeError):
    """Base error with a user-facing message."""


class AibomInputError(AibomError):
    """Invalid user input (directory, settings value, ...)."""


class AibomBusyError(AibomError):
    """Another AI-BOM operation is already running."""
