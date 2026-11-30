"""Bounded batched deletes for retention and rollup pruning.

A single unbounded DELETE holds the SQLite writer lock for the whole scan and
makes concurrent console reads queue behind it. Both cleanup paths delete by
primary key in small transactions instead, so a large backlog is spread over
several short writes and can resume on the next maintenance pass.
"""
from __future__ import annotations

import time

from sqlalchemy import delete
from sqlalchemy.orm import Session


def delete_in_batches(session: Session, model, key_column, select_stmt, *,
                      batch_size: int = 5_000,
                      max_rows: int = 200_000) -> int:
    """Delete rows selected by ``select_stmt`` in primary-key batches.

    ``select_stmt`` must select exactly ``key_column``. Commits after every
    batch; stops when the selection is empty, ``max_rows`` is reached, or a
    concurrent deletion emptied the batch.
    """
    removed = 0
    while removed < max_rows:
        limit = min(batch_size, max_rows - removed)
        keys = list(session.scalars(select_stmt.limit(limit)))
        if not keys:
            break
        result = session.execute(
            delete(model).where(key_column.in_(keys)))
        session.commit()
        batch = result.rowcount or 0
        removed += batch
        if batch == 0:
            break  # another writer removed the rows first
        if removed < max_rows:
            time.sleep(0.02)
    return removed