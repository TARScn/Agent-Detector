"""One shared, read-only runtime per scan.

Every tool reads through this object, so 12 manifests probing the same
process table, ``~/.claude.json`` or npm package never cause a second read.
The cache lives for exactly one scan; nothing here is persisted.
"""
from __future__ import annotations

import json
from pathlib import Path
from stat import S_ISDIR

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - 3.10 fallback
    tomllib = None  # type: ignore[assignment]

from agent_detector.contracts.models import FileFact, HostFacts
from agent_detector.contracts.security import host_path_denied
from agent_detector.infra.fs.config_reader import (remove_trailing_commas,
                                                   strip_jsonc)
from agent_detector.infra.fs.metadata import (MAX_JSON_PEEK_BYTES, inspect_path,
                                              read_package_version)

from agent_detector.domains.discovery.tools.primitives import (
    npm_global_roots, resolve_rule_path)

MAX_STRUCTURED_READ_BYTES = 262144


class ToolRuntime:
    """Concrete ToolRuntimePort implementation (domains layer, no writes)."""

    def __init__(self, *, hostname: str, facts: HostFacts,
                 home: Path | None = None, active: bool = False,
                 docker_session=None, hook_inspector=None,
                 npm_global_root: Path | None = None,
                 run_npm_lookup: bool = True):
        self.hostname = hostname
        self.facts = facts
        self.home = Path(home) if home else Path.home()
        self.active = active
        self._docker_session = docker_session
        self._hook_inspector = hook_inspector
        self._npm_global_root = npm_global_root
        self._run_npm_lookup = run_npm_lookup
        self._npm_roots: list[Path] | None = None
        self._stat_cache: dict[str, FileFact] = {}
        self._doc_cache: dict[tuple[str, str], dict | None] = {}
        self._npm_cache: dict[str, tuple[Path, str] | None] = {}

    # -- shared snapshots ---------------------------------------------------

    @property
    def processes(self) -> tuple:
        return self.facts.processes

    @property
    def sockets(self) -> tuple:
        return self.facts.sockets

    def resolve_path(self, path: str) -> Path:
        return resolve_rule_path(str(path), self.home)

    # -- cached filesystem facts -------------------------------------------

    def stat_path(self, path: str) -> FileFact:
        resolved = self.resolve_path(path)
        key = str(resolved)
        cached = self._stat_cache.get(key)
        if cached is not None:
            return cached
        if host_path_denied(key):
            fact = FileFact(path=key, exists=False)
        else:
            try:
                stat = resolved.stat()
            except OSError:
                fact = FileFact(path=key, exists=False)
            else:
                if (not S_ISDIR(stat.st_mode)
                        and resolved.suffix.lower() == ".json"
                        and stat.st_size <= MAX_JSON_PEEK_BYTES):
                    # Route the key peek through the document cache: a JSON
                    # config inspected here and parsed later by a structured
                    # tool is read from disk exactly once per scan.
                    doc = self.read_structured_file(path, "json")
                    fact = FileFact(
                        path=key, exists=True, is_dir=False, size=stat.st_size,
                        mtime=stat.st_mtime,
                        json_top_keys=(tuple(sorted(doc.keys()))
                                       if doc else ()))
                else:
                    fact = inspect_path(resolved)
        self._stat_cache[key] = fact
        return fact

    def read_structured_file(self, path: str, fmt: str = "json") -> dict | None:
        resolved = self.resolve_path(path)
        key = (str(resolved), fmt)
        if key in self._doc_cache:
            return self._doc_cache[key]
        parsed = self._parse_document(resolved, fmt)
        self._doc_cache[key] = parsed
        return parsed

    def read_text_capped(self, path: Path, max_bytes: int) -> str | None:
        """Read one already-authorized file, bounded; shared with MCP parsing."""
        try:
            if path.stat().st_size > max_bytes:
                return None
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    def _parse_document(self, path: Path, fmt: str) -> dict | None:
        if host_path_denied(str(path)):
            return None
        text = self.read_text_capped(path, MAX_STRUCTURED_READ_BYTES)
        if text is None:
            return None
        try:
            if fmt == "toml":
                if tomllib is None:
                    return None
                data = tomllib.loads(text)
            elif fmt == "jsonc":
                data = json.loads(remove_trailing_commas(strip_jsonc(text)))
            else:
                data = json.loads(text)
        except (ValueError, json.JSONDecodeError):
            return None
        return data if isinstance(data, dict) else None

    # -- shared process / docker / hook seams ------------------------------

    def docker_session(self):
        return self._docker_session

    def hook_inspector(self):
        return self._hook_inspector

    # -- npm ----------------------------------------------------------------

    def npm_roots(self) -> list[Path]:
        if self._npm_global_root is not None:
            return [self._npm_global_root]
        if self._npm_roots is None:
            self._npm_roots = npm_global_roots(self.home,
                                               self._run_npm_lookup)
        return self._npm_roots

    def find_npm_package(self, package: str) -> tuple[Path, str] | None:
        """Locate an installed npm package and its version (cached per run)."""
        if package in self._npm_cache:
            return self._npm_cache[package]
        parts = package.split("/")
        found: tuple[Path, str] | None = None
        for root in self.npm_roots():
            package_json = root.joinpath(*parts) / "package.json"
            if package_json.is_file():
                found = (package_json, read_package_version(package_json) or "")
                break
        self._npm_cache[package] = found
        return found


__all__ = ["ToolRuntime", "MAX_STRUCTURED_READ_BYTES"]