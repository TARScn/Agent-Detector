"""Pure parsing helpers shared by the legacy MCP scanner and the manifest tool."""
from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit

from agent_detector.contracts.identity import canonical_json, digest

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


def command_basename(value: str) -> str:
    return value.replace("\\", "/").rsplit("/", 1)[-1].strip()


def command_and_args(spec: dict) -> tuple[str, tuple[str, ...]]:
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


def launch_tokens(args: tuple[str, ...]) -> tuple[str, ...]:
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
        if _SECRET_KEY.fullmatch(value) or looks_secret(value):
            continue
        if not (looks_like_package(value) or looks_like_entry(value)
                or looks_like_path(value)):
            continue
        token = normalize_token(value)
        if token and token not in tokens:
            tokens.append(token)
        if len(tokens) >= 8:
            break
    return tuple(tokens)


def looks_secret(value: str) -> bool:
    if any(pattern.match(value) for pattern in _SECRET_VALUE):
        return True
    # Long opaque blobs are more likely credentials than package names.
    if len(value) >= 48 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", value):
        return True
    return False


def looks_like_package(value: str) -> bool:
    lowered = value.lower()
    if lowered.startswith(("mcp-", "mcp_", "server-", "server_")):
        return True
    if value.startswith("@") and "/" in value:
        return True
    if "@" in value[1:] and not value.lower().endswith(_ENTRY_SUFFIXES):
        return True
    return "mcp" in lowered


def looks_like_entry(value: str) -> bool:
    return value.lower().endswith(_ENTRY_SUFFIXES)


def looks_like_path(value: str) -> bool:
    return ("/" in value or "\\" in value) and not value.lower().startswith(
        ("http://", "https://")) and len(value) <= 260


def normalize_token(value: str) -> str:
    if value.startswith("@") and "/" in value:
        scope, _, rest = value.partition("/")
        return f"{scope}/{rest.split('@', 1)[0]}".lower()
    if "@" in value[1:]:
        return value.split("@", 1)[0].lower()
    return value.lower()


def looks_like_server_spec(spec: object) -> bool:
    """Reject helper entries (e.g. OpenCode ``mcp.timeout``) before they become
    bogus server references; a real entry has a launch command or a URL."""
    if not isinstance(spec, dict):
        return False
    if spec.get("command") or spec.get("url") or spec.get("serverUrl"):
        return True
    return str(spec.get("type") or "").strip().lower() in {
        "stdio", "sse", "http", "streamable-http", "streamable_http",
        "local", "remote"}


def transport_and_endpoint(spec: object) -> tuple[str, str]:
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
    endpoint = sanitize_url(str(raw_url))
    declared = str(spec.get("type") or "").strip().lower()
    if declared == "sse":
        return "sse", endpoint
    if declared in ("streamable-http", "streamable_http", "remote"):
        return "streamable_http", endpoint
    return "http", endpoint


def sanitize_url(url: str) -> str:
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


def enabled_of(spec: object) -> str:
    if not isinstance(spec, dict):
        return "unknown"
    if isinstance(spec.get("disabled"), bool):
        return "false" if spec["disabled"] else "true"
    if isinstance(spec.get("enabled"), bool):
        return "true" if spec["enabled"] else "false"
    return "unknown"


def spec_digest(spec: object) -> str:
    payload = spec if isinstance(spec, dict) else {}
    return digest(canonical_json(payload), length=32)


def walk_key_chain(node: object, segments: list[str] | tuple[str, ...]
                   ) -> list[tuple[dict, tuple[str, ...]]]:
    """Every mapping below a key chain; ``*`` expands across one level.

    Returns ``(mapping, instantiated_keys)`` pairs. The instantiated keys are
    used to expand virtual config paths such as
    ``{path}::projects:{key}``.
    """
    if not segments:
        return [(node, ())] if isinstance(node, dict) else []
    if not isinstance(node, dict):
        return []
    head, rest = segments[0], segments[1:]
    if head == "*":
        found: list[tuple[dict, tuple[str, ...]]] = []
        for key, child in node.items():
            for mapping, keys in walk_key_chain(child, rest):
                found.append((mapping, (str(key),) + keys))
        return found
    return walk_key_chain(node.get(head), rest)


def expand_virtual_path(template: str, path: str,
                        keys: tuple[str, ...]) -> str:
    """Expand ``{path}`` and positional ``{key}`` placeholders."""
    text = template.replace("{path}", str(path))
    for key in keys:
        text = text.replace("{key}", str(key), 1)
    return text


__all__ = ["command_basename", "command_and_args", "launch_tokens",
           "looks_like_server_spec", "transport_and_endpoint", "sanitize_url",
           "enabled_of", "spec_digest", "walk_key_chain",
           "expand_virtual_path"]