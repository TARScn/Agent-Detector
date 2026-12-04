"""FastAPI dependency: the composition root lives on ``app.state``.

``create_app(container=...)`` is the only way tests and scripts inject a
container; production builds one in the lifespan. There is no process-global
singleton anymore.
"""
from __future__ import annotations

from fastapi import Request

from agent_detector.application.container import AppContainer, ScanRun

Services = AppContainer


def get_container(request: Request) -> AppContainer:
    container = getattr(request.app.state, "container", None)
    if container is None:
        raise RuntimeError("application container is not initialized")
    return container


__all__ = ["AppContainer", "ScanRun", "Services", "get_container"]
