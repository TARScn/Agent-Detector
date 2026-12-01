"""Compatibility shim: the application container moved to ``application.container``.

Routes still import ``Services``/``get_services`` here during the migration;
Phase 3 switches them to ``app.state.container`` and removes this module.
"""
from agent_detector.application.container import (AppContainer, ScanRun,
                                                  get_services, set_services)

Services = AppContainer

__all__ = ["AppContainer", "ScanRun", "Services", "get_services", "set_services"]
