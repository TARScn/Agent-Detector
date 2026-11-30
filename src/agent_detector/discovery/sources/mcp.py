"""MCP configuration discovery (design section 1.3: Agent 详情页 shows MCP 配置).

Two layers live here:

* :class:`McpConfigReference` — one server entry in one config file, with its
  scope (user/project), transport and a sanitized endpoint. This is the
  persisted identity (``mcp_config_refs``): the same server name declared by
  two different clients stays two references, never one merged row.
* :func:`scan_mcp_servers` / :func:`for_agent` — the legacy name-only view the
  inventory builder consumes, derived from the references.

Privacy (contract C10): only server names, transport and sanitized endpoints
are read — never commands, arguments, environment blocks or tokens, which is
where MCP credentials live. ``config_digest`` is a one-way hash over the raw
spec dict, safe to persist and stable across scans.
"""
from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from agent_detector.identity.canonical import canonical_json, digest

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - 3.10 fallback
    tomllib = None  # type: ignore[assignment]

from urllib.parse import urlsplit, urlunsplit


@dataclass(frozen=True)
class McpConfigReference:
    """One MCP server entry as declared in one client config file."""

    client: str          # claude_code / cursor / codex_cli / vscode / ...
    name: str
    scope: str           # "user" | "project"
    config_path: str
    transport: str       # stdio / http / sse / streamable_http / unknown
    endpoint: str        # sanitized URL (query/fragment stripped); "" for stdio
    enabled: str         # "true" / "false" / "unknown"
    config_digest: str   # sha256 over the raw spec dict (one-way)

    def to_dict(self) -> dict:
        return {"client": self.client, "name": self.name, "scope": self.scope,
                "config_path": self.config_path, "transport": self.transport,
                "endpoint": self.endpoint, "enabled": self.enabled,
                "config_digest": self.config_digest}


@dataclass(frozen=True)
class McpServer:
    """Legacy name-only view (inventory ``mcp_servers`` lists)."""

    name: str
    transport: str
    agent_type: str
    source: str

    def to_dict(self) -> dict:
        return {"name": self.name, "transport": self.transport,
                "agent_type": self.agent_type, "source": self.source}


@dataclass(frozen=True)
class StdioLaunchSpec:
    """In-memory stdio launch command plus non-sensitive disambiguation tokens.

    C10 boundary: this object is built from the config for immediate process
    matching and is never persisted, logged or returned by an API.
    """

    command: str
    args: tuple[str, ...] = ()
    tokens: tuple[str, ...] = ()


@dataclass(frozen=True)
class _ConfigSource:
    """One config file family: path layout + the key chain to the mapping."""

    client: str
    segments: tuple[str, ...]   # path relative to the home / project root
    keys: tuple[str, ...]       # key chain from document root to server mapping
    scope: str                  # "user" | "project"
    fmt: str                    # "json" | "jsonc" | "toml"


# User-scope sources. Platform-specific layouts (VS Code, Claude Desktop)
# register all OS candidates; missing files are skipped silently, so the same
# registry serves the Windows host and the Linux VM.
_USER_SOURCES: tuple[_ConfigSource, ...] = (
    _ConfigSource("claude_code", (".claude.json",), ("mcpServers",), "user", "json"),
    _ConfigSource("claude_code", (".claude", "settings.json"),
                  ("mcpServers",), "user", "json"),
    _ConfigSource("cursor", (".cursor", "mcp.json"), ("mcpServers",), "user", "json"),
    _ConfigSource("codex_cli", (".codex", "config.toml"),
                  ("mcp_servers",), "user", "toml"),
    _ConfigSource("windsurf", (".codeium", "windsurf", "mcp_config.json"),
                  ("mcpServers",), "user", "json"),
    # OpenCode V2 nests servers under ``mcp.servers``; the legacy direct
    # ``mcp`` mapping is kept as a second source (non-server helpers such as
    # ``mcp.timeout`` are filtered out by the spec-shape check).
    _ConfigSource("opencode", (".config", "opencode", "opencode.json"),
                  ("mcp", "servers"), "user", "json"),
    _ConfigSource("opencode", (".config", "opencode", "opencode.jsonc"),
                  ("mcp", "servers"), "user", "jsonc"),
    _ConfigSource("opencode", (".config", "opencode", "opencode.json"),
                  ("mcp",), "user", "json"),
    _ConfigSource("opencode", (".config", "opencode", "opencode.jsonc"),
                  ("mcp",), "user", "jsonc"),
    # TODO(mcp): verify the ZCode settings path against a real install.
    _ConfigSource("zcode", (".zcode", "settings.json"), ("mcpServers",), "user", "json"),
    # ZCode builds observed in the field nest servers under ``mcp`` (V2 also
    # uses ``mcp.servers``); missing/empty files simply contribute no refs.
    _ConfigSource("zcode", (".zcode", "settings.json"),
                  ("mcp", "servers"), "user", "json"),
    _ConfigSource("zcode", (".zcode", "settings.json"), ("mcp",), "user", "json"),
    _ConfigSource("zcode", (".zcode", "v2", "setting.json"),
                  ("mcp", "servers"), "user", "json"),
    _ConfigSource("zcode", (".zcode", "v2", "setting.json"),
                  ("mcp",), "user", "json"),
    _ConfigSource("vscode", ("AppData", "Roaming", "Code", "User", "settings.json"),
                  ("mcp", "servers"), "user", "jsonc"),
    _ConfigSource("vscode", (".config", "Code", "User", "settings.json"),
                  ("mcp", "servers"), "user", "jsonc"),
    _ConfigSource("vscode", ("Library", "Application Support", "Code", "User",
                             "settings.json"), ("mcp", "servers"), "user", "jsonc"),
    _ConfigSource("claude_desktop", ("AppData", "Roaming", "Claude",
                                     "claude_desktop_config.json"),
                  ("mcpServers",), "user", "json"),
    _ConfigSource("claude_desktop", (".config", "Claude",
                                     "claude_desktop_config.json"),
                  ("mcpServers",), "user", "json"),
    _ConfigSource("claude_desktop", ("Library", "Application Support", "Claude",
                                     "claude_desktop_config.json"),
                  ("mcpServers",), "user", "json"),
)

# Project-scope sources, resolved under every project root the scan saw.
_PROJECT_SOURCES: tuple[_ConfigSource, ...] = (
    _ConfigSource("claude_code", (".mcp.json",), ("mcpServers",), "project", "json"),
    _ConfigSource("cursor", (".cursor", "mcp.json"), ("mcpServers",), "project", "json"),
    _ConfigSource("vscode", (".vscode", "mcp.json"), ("servers",), "project", "jsonc"),
    _ConfigSource("opencode", ("opencode.json",), ("mcp", "servers"), "project", "json"),
    _ConfigSource("opencode", ("opencode.jsonc",), ("mcp", "servers"), "project", "jsonc"),
    _ConfigSource("opencode", ("opencode.json",), ("mcp",), "project", "json"),
    _ConfigSource("opencode", ("opencode.jsonc",), ("mcp",), "project", "jsonc"),
)

# Clients the legacy inventory knows as Agent types; the rest keep their own
# client name (their servers surface via mcp_config_refs, not legacy lists).
_AGENT_TYPE_BY_CLIENT = {"claude_code": "claude_code", "cursor": "cursor",
                         "codex_cli": "codex_cli"}


def scan_mcp_configs(home: Path | None = None,
                     project_roots: Iterable[Path | str] = (),
                     diagnostics: dict[str, str] | None = None,
                     ) -> list[McpConfigReference]:
    """Every MCP server entry visible under ``home`` and the given roots.

    A broken config file degrades to an empty mapping for that file only —
    one unreadable file must not hide the other clients' servers. When
    ``diagnostics`` is passed, it receives ``ok`` / ``unreadable`` /
    ``missing`` per attempted config path, so coverage can keep the failed
    reads apart from the absent ones.
    """
    base = Path(home) if home else Path.home()
    found: dict[tuple[str, str, str], McpConfigReference] = {}

    def _record(source: _ConfigSource, path: Path) -> None:
        mapping = _server_mapping(path, source, diagnostics)
        _refs_from_mapping(source, str(path), mapping, found)

    for source in _USER_SOURCES:
        _record(source, base.joinpath(*source.segments))
    # Claude Code also stores local-scope MCP servers per project under
    # ``projects.<root>.mcpServers`` in ~/.claude.json (what `claude mcp add`
    # writes by default) — distinct from the shareable project-root .mcp.json.
    _record_claude_project_scopes(base.joinpath(".claude.json"), found,
                                  diagnostics)
    roots = sorted({Path(root) for root in project_roots})
    for root in roots:
        if not root.is_dir():
            continue
        for source in _PROJECT_SOURCES:
            _record(source, root.joinpath(*source.segments))
    return sorted(found.values(),
                  key=lambda ref: (ref.client, ref.config_path, ref.name))


def mcp_ref_id(host_key: str, config_path: str, server_name: str) -> str:
    """Stable persistence id: one host + config path + server entry."""
    return "mcr-" + digest(canonical_json({"host": host_key, "path": config_path,
                                           "name": server_name}), length=20)


def reload_stdio_command(ref: McpConfigReference, home: Path | None = None) -> str:
    """Re-read the declaring config and return one stdio ref's command basename.

    C10 boundary: the value exists only in memory, for process correlation —
    it is never persisted, logged or returned by any API. Returns "" for
    non-stdio refs or when the file/entry has changed since the scan.
    """
    spec = reload_stdio_launch_spec(ref, home=home)
    return _command_basename(spec.command) if spec is not None else ""


def reload_stdio_launch_spec(ref: McpConfigReference,
                             home: Path | None = None,
                             ) -> StdioLaunchSpec | None:
    """In-memory launch spec (command + args-derived tokens) for correlation.

    The raw args are never returned to callers that persist data: the tokens
    are package/module/entry-script hints only, with flags, key=value pairs and
    secret-looking values removed.
    """
    if ref.transport != "stdio":
        return None
    base = Path(home) if home else Path.home()
    spec = _reload_spec(ref, base)
    if not isinstance(spec, dict):
        return None
    command, args = _command_and_args(spec)
    if not command:
        return None
    return StdioLaunchSpec(command=command, args=args,
                           tokens=_launch_tokens(args))


def _reload_spec(ref: McpConfigReference, base: Path) -> object | None:
    if ref.scope == "project" and "::projects:" in ref.config_path:
        file_part, _, project_root = ref.config_path.rpartition("::projects:")
        doc = _read_document(Path(file_part), "json")
        entry = (doc.get("projects") or {}).get(project_root) \
            if isinstance(doc, dict) else None
        mapping = entry.get("mcpServers") if isinstance(entry, dict) else {}
        return mapping.get(ref.name) if isinstance(mapping, dict) else None
    for source in _sources_for(ref):
        path = (base.joinpath(*source.segments) if ref.scope == "user"
                else Path(ref.config_path))
        spec = _server_mapping(path, source).get(ref.name)
        if isinstance(spec, dict):
            return spec
    return None


def _sources_for(ref: McpConfigReference) -> list[_ConfigSource]:
    """Registry sources whose client/scope/path layout matches the ref."""
    layout_path = ref.config_path.replace("\\", "/")
    matches: list[_ConfigSource] = []
    for source in (*_USER_SOURCES, *_PROJECT_SOURCES):
        if source.client != ref.client or source.scope != ref.scope:
            continue
        layout = str(Path(*source.segments)).replace("\\", "/")
        if layout_path.endswith(layout):
            matches.append(source)
    return matches


def _command_basename(value: str) -> str:
    return value.replace("\\", "/").rsplit("/", 1)[-1].strip()


def _command_and_args(spec: dict) -> tuple[str, tuple[str, ...]]:
    """Normalize a stdio spec: Claude/Codex use a string command + args,
    OpenCode uses an argv array."""
    command = spec.get("command")
    if isinstance(command, list):
        if not command or not isinstance(command[0], str):
            return "", ()
        return command[0], tuple(str(item) for item in command[1:]
                                 if isinstance(item, (str, int, float)))
    if isinstance(command, str) and command:
        raw_args = spec.get("args")
        args = (tuple(str(item) for item in raw_args
                      if isinstance(item, (str, int, float)))
                if isinstance(raw_args, list) else ())
        return command, args
    return "", ()


_SECRET_KEY = re.compile(
    r"(token|secret|passw|api[-_]?key|apikey|auth|credential|bearer|cookie)",
    re.IGNORECASE)
_SECRET_VALUE = (
    re.compile(r"^(sk|pk|rk)-[A-Za-z0-9_-]{8,}$"),
    re.compile(r"^(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{8,}$"),
    re.compile(r"^github_pat_[A-Za-z0-9_]{20,}$"),
    re.compile(r"^xox[baprs]-[A-Za-z0-9-]{8,}$"),
    re.compile(r"^AKIA[0-9A-Z]{16}$"),
)
_ENTRY_SUFFIXES = (".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".sh",
                   ".bash", ".rb", ".jar", ".ps1", ".cmd", ".bat")


def _launch_tokens(args: tuple[str, ...]) -> tuple[str, ...]:
    """Package/module/entry-script hints from argv, without secrets or flags."""
    tokens: list[str] = []
    for raw in args:
        value = str(raw).strip().strip("'\"")
        if not value:
            continue
        if value.startswith("-"):
            continue
        if value.startswith("/") and len(value) <= 4:
            continue  # Windows cmd.exe switches such as /c or /k
        if "=" in value and _SECRET_KEY.search(value.split("=", 1)[0]):
            continue
        if _SECRET_KEY.fullmatch(value) or _looks_secret(value):
            continue
        if not (_looks_like_package(value) or _looks_like_entry(value)
                or _looks_like_path(value)):
            continue
        token = _normalize_token(value)
        if token and token not in tokens:
            tokens.append(token)
        if len(tokens) >= 8:
            break
    return tuple(tokens)


def _looks_secret(value: str) -> bool:
    if any(pattern.match(value) for pattern in _SECRET_VALUE):
        return True
    # Long opaque blobs are more likely credentials than package names.
    if len(value) >= 48 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", value):
        return True
    return False


def _looks_like_package(value: str) -> bool:
    lowered = value.lower()
    if lowered.startswith(("mcp-", "mcp_", "server-", "server_")):
        return True
    if value.startswith("@") and "/" in value:
        return True
    if "@" in value[1:] and not value.lower().endswith(_ENTRY_SUFFIXES):
        return True
    return "mcp" in lowered


def _looks_like_entry(value: str) -> bool:
    return value.lower().endswith(_ENTRY_SUFFIXES)


def _looks_like_path(value: str) -> bool:
    return ("/" in value or "\\" in value) and not value.lower().startswith(
        ("http://", "https://")) and len(value) <= 260


def _normalize_token(value: str) -> str:
    if value.startswith("@") and "/" in value:
        scope, _, rest = value.partition("/")
        return f"{scope}/{rest.split('@', 1)[0]}".lower()
    if "@" in value[1:]:
        return value.split("@", 1)[0].lower()
    return value.lower()


def legacy_servers(refs: Iterable[McpConfigReference]) -> list[McpServer]:
    """Derive the legacy name-only view from references."""
    found: dict[tuple[str, str], McpServer] = {}
    for ref in refs:
        agent_type = _AGENT_TYPE_BY_CLIENT.get(ref.client, ref.client)
        found.setdefault((agent_type, ref.name),
                         McpServer(name=ref.name, transport=ref.transport,
                                   agent_type=agent_type, source=ref.config_path))
    return sorted(found.values(), key=lambda item: (item.agent_type, item.name))


def scan_mcp_servers(home: Path | None = None) -> list[McpServer]:
    """Configured MCP servers for the target user's home (names only)."""
    return legacy_servers(scan_mcp_configs(home))


def for_agent(servers: list[McpServer], agent_type: str) -> list[dict]:
    return [server.to_dict() for server in servers if server.agent_type == agent_type]


# ---------------------------------------------------------------------------
# Parsing helpers. Everything below reads names/transport only; command,
# args and env values are never copied out of the spec dict.
# ---------------------------------------------------------------------------


def _refs_from_mapping(source: _ConfigSource, config_path: str, mapping: dict,
                       found: dict) -> None:
    """Materialize references for one resolved server mapping."""
    for name, spec in mapping.items():
        if not isinstance(name, str) or not name:
            continue
        if not _looks_like_server_spec(spec):
            continue
        transport, endpoint = _transport_and_endpoint(spec)
        ref = McpConfigReference(
            client=source.client, name=name, scope=source.scope,
            config_path=config_path, transport=transport, endpoint=endpoint,
            enabled=_enabled_of(spec), config_digest=_spec_digest(spec))
        found.setdefault((ref.client, ref.config_path, ref.name), ref)


def _record_claude_project_scopes(path: Path, found: dict,
                                  diagnostics: dict[str, str] | None) -> None:
    """Local-scope entries under ``projects.<root>.mcpServers`` in the Claude
    Code config. Each project gets a virtual config path
    ``<file>::projects:<root>`` so the ref identity stays stable and distinct
    from the shareable project-root .mcp.json. File-level diagnostics are the
    main loop's business — this only reads what it already classified."""
    doc = _read_document(path, "json")
    if not isinstance(doc, dict):
        return
    projects = doc.get("projects")
    if not isinstance(projects, dict):
        return
    for project_root, config in projects.items():
        servers = config.get("mcpServers") if isinstance(config, dict) else None
        if not isinstance(servers, dict) or not servers:
            continue
        source = _ConfigSource("claude_code", (".claude.json",),
                               ("projects", str(project_root), "mcpServers"),
                               "project", "json")
        _refs_from_mapping(source, f"{path}::projects:{project_root}",
                           servers, found)


def _server_mapping(path: Path, source: _ConfigSource,
                    diagnostics: dict[str, str] | None = None) -> dict:
    raw = _read_document(path, source.fmt)
    if not isinstance(raw, dict):
        if diagnostics is not None:
            diagnostics[str(path)] = "unreadable" if path.is_file() else "missing"
        return {}
    if diagnostics is not None:
        diagnostics[str(path)] = "ok"
    node: object = raw
    for key in source.keys:
        if not isinstance(node, dict):
            return {}
        node = node.get(key)
    return node if isinstance(node, dict) else {}


def _read_document(path: Path, fmt: str):
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    try:
        if fmt == "toml":
            if tomllib is None:
                return None
            return tomllib.loads(text)
        if fmt == "jsonc":
            return json.loads(_remove_trailing_commas(_strip_jsonc(text)))
        return json.loads(text)
    except (ValueError, json.JSONDecodeError):
        return None


def _strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments, honoring string literals (URLs contain //)."""
    out: list[str] = []
    in_string = False
    escaped = False
    index = 0
    length = len(text)
    while index < length:
        ch = text[index]
        if in_string:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            index += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            index += 1
            continue
        if ch == "/" and index + 1 < length and text[index + 1] == "/":
            while index < length and text[index] != "\n":
                index += 1
            continue
        if ch == "/" and index + 1 < length and text[index + 1] == "*":
            index += 2
            while index + 1 < length and not (text[index] == "*"
                                              and text[index + 1] == "/"):
                index += 1
            index += 2
            continue
        out.append(ch)
        index += 1
    return "".join(out)


def _remove_trailing_commas(text: str) -> str:
    """Drop commas directly before } / ] (JSONC tolerance), string-aware."""
    out: list[str] = []
    in_string = False
    escaped = False
    index = 0
    length = len(text)
    while index < length:
        ch = text[index]
        if in_string:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            index += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            index += 1
            continue
        if ch == ",":
            probe = index + 1
            while probe < length and text[probe] in " \t\r\n":
                probe += 1
            while probe + 1 < length and text[probe] == "/" and text[probe + 1] == "/":
                while probe < length and text[probe] != "\n":
                    probe += 1
                while probe < length and text[probe] in " \t\r\n":
                    probe += 1
            if probe < length and text[probe] in "}]":
                index += 1  # drop the comma
                continue
        out.append(ch)
        index += 1
    return "".join(out)


def _looks_like_server_spec(spec: object) -> bool:
    """Reject helper entries (e.g. OpenCode ``mcp.timeout``) before they become
    bogus server references; a real entry has a launch command or a URL."""
    if not isinstance(spec, dict):
        return False
    if spec.get("command") or spec.get("url") or spec.get("serverUrl"):
        return True
    return str(spec.get("type") or "").strip().lower() in {
        "stdio", "sse", "http", "streamable-http", "streamable_http",
        "local", "remote"}


def _transport_and_endpoint(spec: object) -> tuple[str, str]:
    """Transport from the spec's own fields; the endpoint is sanitized here so
    no query string (credential carrier) ever leaves this module."""
    if not isinstance(spec, dict):
        return "unknown", ""
    command = spec.get("command")
    if (isinstance(command, str) and command) \
            or (isinstance(command, list) and command):
        return "stdio", ""
    raw_url = spec.get("url") or spec.get("serverUrl") or ""
    if not raw_url:
        return "unknown", ""
    endpoint = _sanitize_url(str(raw_url))
    declared = str(spec.get("type") or "").strip().lower()
    if declared == "sse":
        return "sse", endpoint
    if declared in ("streamable-http", "streamable_http", "remote"):
        return "streamable_http", endpoint
    return "http", endpoint


def _sanitize_url(url: str) -> str:
    parts = urlsplit(url)
    if not parts.scheme:
        return url.split("?", 1)[0].split("#", 1)[0]
    # Strip userinfo as well as query/fragment: ``user:pass@host`` is a
    # credential carrier, not part of the endpoint identity.
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = f":{parts.port}" if parts.port else ""
    except ValueError:
        port = ""
    return urlunsplit((parts.scheme, f"{host}{port}", parts.path, "", ""))


def _enabled_of(spec: object) -> str:
    if not isinstance(spec, dict):
        return "unknown"
    if isinstance(spec.get("disabled"), bool):
        return "false" if spec["disabled"] else "true"
    if isinstance(spec.get("enabled"), bool):
        return "true" if spec["enabled"] else "false"
    return "unknown"


def _spec_digest(spec: object) -> str:
    payload = spec if isinstance(spec, dict) else {}
    return digest(canonical_json(payload), length=32)
