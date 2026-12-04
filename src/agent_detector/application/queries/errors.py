"""Transport-neutral errors; the HTTP layer maps them to status codes."""
from __future__ import annotations


class QueryError(Exception):
    status_code = 400

    def __init__(self, detail: str):
        super().__init__(detail)
        self.detail = detail


class NotFoundError(QueryError):
    status_code = 404


class InvalidQueryError(QueryError):
    status_code = 422


class ConflictError(QueryError):
    status_code = 409


__all__ = ["QueryError", "NotFoundError", "InvalidQueryError", "ConflictError"]
