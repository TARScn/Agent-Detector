"""Single-pid live process lookups (psutil), shared by collectors/detection."""
from __future__ import annotations

import psutil

from agent_detector.contracts.models import ProcessInfo

__all__ = ["live_process"]


def live_process(pid: int) -> ProcessInfo | None:
    """Best-effort single-pid lookup through psutil (cross-platform)."""
    try:
        proc = psutil.Process(pid)
        with proc.oneshot():
            name = proc.name()
            cmdline = tuple(proc.cmdline())
            create_time = proc.create_time()
            ppid = proc.ppid()
    except (psutil.Error, OSError):
        return None
    return ProcessInfo(pid=pid, name=name, cmdline=cmdline,
                       create_time=create_time, ppid=ppid)
