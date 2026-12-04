"""Transaction boundaries for application workflows.

Repositories take a ``Session``; callers own the transaction. These helpers
make that ownership explicit without changing the repository API.
"""
from __future__ import annotations

from contextlib import contextmanager

from sqlalchemy.orm import Session


@contextmanager
def session_scope(engine):
    """Read/write scope: commit on success, roll back on any exception."""
    session = Session(engine)
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


class UnitOfWork:
    """Minimal UnitOfWork for workflows that need an explicit commit point."""

    def __init__(self, engine):
        self._engine = engine
        self.session: Session | None = None

    def __enter__(self) -> "UnitOfWork":
        self.session = Session(self._engine)
        return self

    def commit(self) -> None:
        if self.session is not None:
            self.session.commit()

    def rollback(self) -> None:
        if self.session is not None:
            self.session.rollback()

    def __exit__(self, exc_type, exc, tb) -> None:
        if self.session is not None:
            if exc_type is not None:
                self.session.rollback()
            self.session.close()
            self.session = None


__all__ = ["UnitOfWork", "session_scope"]
