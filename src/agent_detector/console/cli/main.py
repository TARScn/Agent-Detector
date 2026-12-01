"""CLI entry point: the implementation lives in ``application.cli``."""
from __future__ import annotations

from agent_detector.console.api.app import create_app


def main(argv=None) -> int:
    from agent_detector.application.cli.main import main as _main
    return _main(argv, app_factory=create_app)


__all__ = ["main"]


if __name__ == "__main__":  # pragma: no cover
    import sys

    sys.exit(main())
