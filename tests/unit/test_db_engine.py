"""SQLite connection setup must survive a database held by a long writer."""
from __future__ import annotations

import logging
import sqlite3

from agent_detector.infra.db.engine import _apply_connection_pragmas, make_engine


class _LockedCursor:
    """Cursor whose auto_vacuum pragma hits SQLite's busy timeout."""

    def __init__(self):
        self.statements: list[str] = []

    def execute(self, sql: str):
        self.statements.append(sql)
        if "auto_vacuum" in sql:
            raise sqlite3.OperationalError("database is locked")


def test_auto_vacuum_lock_does_not_kill_the_connection(caplog):
    cursor = _LockedCursor()
    with caplog.at_level(logging.WARNING):
        _apply_connection_pragmas(cursor)  # must not raise

    assert any("PRAGMA busy_timeout" in sql for sql in cursor.statements)
    assert any("PRAGMA journal_mode=WAL" in sql for sql in cursor.statements)
    assert "auto_vacuum pragma skipped" in caplog.text


def test_new_database_gets_incremental_auto_vacuum(tmp_path):
    engine = make_engine(tmp_path / "db.sqlite3")
    with engine.connect() as conn:
        assert int(conn.exec_driver_sql("PRAGMA auto_vacuum").scalar()) == 2
    engine.dispose()
