"""Small shared primitives for the atomic tools.

Kept in one place so the manifest tools and the remaining legacy detector
agree on version parsing and npm root discovery while the migration is in
flight.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

_SEMVER_RE = re.compile(r"(?<![\d.])(\d+)\.(\d+)\.(\d+)(?![\d])")


def leading_semver(name: str) -> str | None:
    """Clean semver from names like 'claude-2.1.301-win32-x64.exe' or '2.1.301'."""
    match = _SEMVER_RE.search(name)
    if not match:
        return None
    return f"{match.group(1)}.{match.group(2)}.{match.group(3)}"


def npm_global_roots(home: Path, run_lookup: bool = True) -> list[Path]:
    """Well-known npm global roots; `npm root -g` is consulted as a live fallback."""
    roots = [
        home / "AppData" / "Roaming" / "npm" / "node_modules",
        Path("/usr/lib/node_modules"),
        Path("/usr/local/lib/node_modules"),
        home / ".npm-global" / "lib" / "node_modules",
        home / ".local" / "lib" / "node_modules",
    ]
    if run_lookup:
        npm = shutil.which("npm")
        if npm:
            try:
                proc = subprocess.run([npm, "root", "-g"], capture_output=True,
                                      text=True, timeout=5)
                output = proc.stdout.strip()
                if proc.returncode == 0 and output:
                    roots.append(Path(output.splitlines()[0].strip()))
            except (OSError, subprocess.SubprocessError, IndexError):
                pass
    return roots


def resolve_rule_path(rule_path: str, home: Path) -> Path:
    """'~' in rules means the scanned user's home, which tests can redirect."""
    if rule_path.startswith("~"):
        return home / rule_path[1:].lstrip("/\\")
    return Path(rule_path)


__all__ = ["leading_semver", "npm_global_roots", "resolve_rule_path"]