"""Readers for the Tetragon JSON export file.

The export is a plain growing JSON-lines file with size-based rotation, so the
shared tail/replay mechanics apply unchanged. Import them from ``infra.fs`` so
the collector layer does not depend on the audit package.
"""
from agent_detector.infra.fs.log_reader import ReplayReader, TailReader

__all__ = ["ReplayReader", "TailReader"]
