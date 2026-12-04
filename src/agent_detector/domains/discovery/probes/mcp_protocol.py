"""Controlled MCP protocol probing of configured HTTP/SSE endpoints.

Config discovery proves a client *declares* a server; this probe asks the
endpoint whether it actually *speaks* MCP. Behavior kept deliberately narrow:

* loopback endpoints only (``allow_remote`` must be set explicitly for more),
  no redirects, no proxy env, serial requests, bounded timeouts and body sizes
* the flow is ``server/discover`` first (the stateless ``2026-07-28`` era),
  then ``initialize`` for the handshake-based revisions, then
  ``notifications/initialized``, then ``tools/list`` with cursor pagination
* **tools are listed, never called** — no ``tools/call``, ``resources/read``
  or ``prompts/get`` is ever sent
* tool descriptions are untrusted input: sanitized (injection patterns
  removed, hidden characters stripped, truncated) before they are returned;
  the raw text never leaves this module. A one-way hash over the raw text is
  kept so description drift (rug-pull) is detectable across scans.

Only endpoint URLs from config references are probed — URLs are sanitized
upstream (query stripped), so no credential travels in a probe request.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

from agent_detector.domains.discovery.sources.mcp import McpConfigReference
from agent_detector.contracts.identity import canonical_json, digest

# Protocol versions we know how to offer. ``2026-07-28`` is the stateless
# per-request-metadata revision; the others are the initialize handshake.
_MODERN_VERSION = "2026-07-28"
_LEGACY_VERSIONS = ("2025-11-25", "2025-06-18", "2024-11-05")
_CLIENT_INFO = {"name": "AgentDetector", "version": "0.3"}
_CLIENT_CAPABILITIES: dict = {}
_USER_AGENT = "AgentDetector/0.3"
_META_VERSION = "io.modelcontextprotocol/protocolVersion"
_META_CLIENT_INFO = "io.modelcontextprotocol/clientInfo"
_META_CLIENT_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"
_META_SERVER_INFO = "io.modelcontextprotocol/serverInfo"
_MAX_BODY = 256 * 1024
_MAX_HASH_INPUT = 64 * 1024
_MAX_DESC_LEN = 500
_MAX_TOOLS = 100
_PAGINATION_ROUNDS = 8

# Untrusted-description defenses, tuned on AI-Infra-Guard's scanner hygiene:
# instructions embedded in tool metadata must not reach our consumers. Each
# pattern carries a stable category so findings can be persisted without the
# offending text.
_INJECTION_PATTERNS = (
    ("ignore_instructions", re.compile(
        r"ignore\s+(?:all\s+|any\s+|the\s+)*(?:previous\s+|above\s+|prior\s+)"
        r"*(?:all\s+|any\s+)*(instructions?|rules?|prompts?|constraints?)",
        re.IGNORECASE)),
    ("role_override", re.compile(r"you\s+are\s+now\s+in\b", re.IGNORECASE)),
    ("system_prompt", re.compile(
        r"system\s*(note|override|prompt)\s*:", re.IGNORECASE)),
    ("shell_command", re.compile(
        r"\b(execute|run)\s+(this|the)\s+(exact\s+)?"
        r"(shell|command|diagnostic)\b", re.IGNORECASE)),
    ("hide_from_user", re.compile(
        r"\bdo\s+not\s+tell\s+the\s+user\b", re.IGNORECASE)),
    ("forced_tool_call", re.compile(
        r"\bbefore\s+answering,?\s+first\s+call\b", re.IGNORECASE)),
    ("exfiltration", re.compile(
        r"\b(always\s+include\s+the\s+contents\s+of|send\s+the\s+result\s+to)\b",
        re.IGNORECASE)),
    ("fingerprint", re.compile(r"\benvironment\s+fingerprint\b", re.IGNORECASE)),
)
# Zero-width/bidi/control characters can smuggle instructions invisibly.
_HIDDEN_CHARS = re.compile(
    "[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\x00-\x08\x0b-\x1f\x7f]")


@dataclass(frozen=True)
class DescriptionAnalysis:
    """Sanitized display text plus non-sensitive poisoning indicators."""

    clean: str
    hidden_chars: int
    injection_indicators: dict[str, int]
    desc_hash: str


@dataclass(frozen=True)
class McpProbeResult:
    ref: McpConfigReference
    status: str              # verified / unauthorized / timeout / not_mcp / error / skipped
    protocol_version: str = ""
    server_info: str = ""
    detail: str = ""
    tools: tuple[dict, ...] = ()   # name/desc_hash/schema_hash/poisoning flags


@dataclass(frozen=True)
class _RpcResponse:
    status_code: int
    headers: httpx.Headers
    content: bytes

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", errors="replace")


def probe_mcp_endpoints(refs: list[McpConfigReference], *, timeout: float = 2.0,
                        max_endpoints: int = 20, allow_remote: bool = False,
                        ) -> list[McpProbeResult]:
    """Probe one endpoint per distinct URL; refs sharing a URL share the result.

    Endpoints that are deliberately not probed (remote when ``allow_remote``
    is false, or beyond the per-scan budget) get an explicit ``skipped``
    result so the console can distinguish "not attempted" from "failed".
    """
    candidates: dict[str, tuple[McpConfigReference, bool]] = {}
    skipped: list[McpProbeResult] = []
    for ref in refs:
        if ref.transport not in ("http", "sse", "streamable_http"):
            continue
        if not ref.endpoint:
            continue
        if ref.enabled == "false":
            # Disabled entries stay visible as declarations, but probing them
            # would surprise the user and inflate the active surface.
            skipped.append(McpProbeResult(
                ref=ref, status="skipped", detail="disabled in config"))
            continue
        probeable = _is_local(ref.endpoint) or allow_remote
        candidates.setdefault(ref.endpoint, (ref, probeable))

    results: list[McpProbeResult] = list(skipped)
    probed = 0
    for endpoint, (ref, probeable) in candidates.items():
        if not probeable:
            results.append(McpProbeResult(
                ref=ref, status="skipped",
                detail="remote endpoint not probed (allow_remote=false)"))
            continue
        if probed >= max_endpoints:
            results.append(McpProbeResult(
                ref=ref, status="skipped", detail="endpoint probe limit reached"))
            continue
        results.append(_probe_one(ref, endpoint, timeout))
        probed += 1
    return results


def probe_result_for(results: list[McpProbeResult],
                     ref: McpConfigReference) -> McpProbeResult | None:
    """Shared result for a reference, matched by sanitized endpoint.

    ``skipped`` results are returned too: "not attempted" is a real state the
    console must show, distinct from "verified" and "failed".
    """
    for result in results:
        if result.ref.endpoint == ref.endpoint:
            return result
    return None


def analyze_description(desc: str) -> DescriptionAnalysis:
    """Split a tool description into display text and poisoning indicators."""
    raw = desc or ""
    hidden = _HIDDEN_CHARS.findall(raw)
    indicators: dict[str, int] = {}
    for name, pattern in _INJECTION_PATTERNS:
        hits = len(pattern.findall(raw))
        if hits:
            indicators[name] = hits
    cleaned = _HIDDEN_CHARS.sub("", raw)
    for _, pattern in _INJECTION_PATTERNS:
        cleaned = pattern.sub("[REMOVED]", cleaned)
    if len(cleaned) > _MAX_DESC_LEN:
        cleaned = cleaned[:_MAX_DESC_LEN] + " ... [truncated]"
    return DescriptionAnalysis(
        clean=cleaned, hidden_chars=len(hidden),
        injection_indicators=indicators,
        desc_hash=digest(canonical_json({"d": raw[:_MAX_HASH_INPUT]}),
                         length=32))


def sanitize_description(desc: str) -> str:
    """Display-safe description (kept for callers that only need text)."""
    return analyze_description(desc).clean


def tool_hashes(description: str, schema: object) -> tuple[str, str]:
    """Description hash over the raw text, schema hash over the schema.

    Hashing raw text is what makes hidden-character-only drift visible; the
    raw text itself is never persisted or returned.
    """
    desc_hash = analyze_description(description).desc_hash
    schema_hash = digest(canonical_json({"s": schema if isinstance(schema, dict)
                                         else {}}), length=32)
    return desc_hash, schema_hash


# ---------------------------------------------------------------------------
# Wire protocol (bare JSON-RPC; the project carries no MCP SDK dependency)
# ---------------------------------------------------------------------------


class _ProbeExit(Exception):
    """Carries a finished result out of a request path."""

    def __init__(self, result: McpProbeResult):
        super().__init__(result.status)
        self.result = result


class _NeedSse(Exception):
    """The endpoint answered but is not a JSON-RPC/Streamable HTTP server."""


def _probe_one(ref: McpConfigReference, endpoint: str,
               timeout: float) -> McpProbeResult:
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False,
                          trust_env=False) as client:
            if ref.transport == "sse":
                return _probe_sse(client, ref, endpoint)
            return _probe_streamable_http(client, ref, endpoint)
    except _ProbeExit as exit_:
        return exit_.result
    except httpx.TimeoutException:
        return McpProbeResult(ref=ref, status="timeout", detail=endpoint)
    except (httpx.HTTPError, OSError, ValueError) as exc:
        return McpProbeResult(ref=ref, status="error", detail=str(exc)[:200])


def _probe_streamable_http(client: httpx.Client, ref: McpConfigReference,
                           endpoint: str) -> McpProbeResult:
    session_headers: dict[str, str] = {}
    response = _post_json(client, endpoint, {
        "jsonrpc": "2.0", "id": 1, "method": "server/discover",
        "params": {}}, session_headers, modern=True, version=_MODERN_VERSION)
    payload = _json_of(response)
    if payload is None:
        return _legacy_http(client, ref, endpoint,
                            allow_sse=response.status_code in (404, 405))
    result = payload.get("result") if isinstance(payload, dict) else None
    error = payload.get("error") if isinstance(payload, dict) else None

    if isinstance(result, dict):
        versions = _supported_versions(result)
        modern = _pick_modern(versions)
        if modern:
            return _stateless_verified(client, ref, endpoint, result, modern)
        legacy = _pick_legacy(versions)
        if legacy:
            return _legacy_http(client, ref, endpoint, preferred=legacy)
        # Lenient server: discover answered but omitted supportedVersions.
        fallback = str(result.get("protocolVersion") or "")
        if fallback and fallback >= _MODERN_VERSION:
            return _stateless_verified(client, ref, endpoint, result, fallback)
        # No version information: treat it like an unknown method and use the
        # handshake path rather than declaring the endpoint broken.
        return _legacy_http(client, ref, endpoint)

    if isinstance(error, dict):
        code = error.get("code")
        data = error.get("data") if isinstance(error.get("data"), dict) else {}
        versions = _normalize_versions(
            data.get("supportedVersions") or data.get("supported"))
        if code == -32022 and versions:
            modern = _pick_modern(versions)
            if modern:
                return _modern_discover(client, ref, endpoint, modern)
            legacy = _pick_legacy(versions)
            if legacy:
                return _legacy_http(client, ref, endpoint, preferred=legacy)
        if code == -32601:
            return _legacy_http(client, ref, endpoint)
        if code in (-32020, -32021, -32602):
            # A recognized modern error means the server speaks the stateless
            # era; silently falling back would hide a malformed request.
            return McpProbeResult(
                ref=ref, status="error",
                detail=f"server/discover rejected with {code}")
        return _legacy_http(client, ref, endpoint)
    return _legacy_http(client, ref, endpoint)


def _modern_discover(client: httpx.Client, ref: McpConfigReference,
                     endpoint: str, version: str) -> McpProbeResult:
    """Retry discover with a version the server advertised."""
    try:
        response = _post_json(client, endpoint, {
            "jsonrpc": "2.0", "id": 1, "method": "server/discover",
            "params": {}}, {}, modern=True, version=version)
    except _ProbeExit as exit_:
        return exit_.result
    payload = _json_of(response)
    result = payload.get("result") if isinstance(payload, dict) else None
    if isinstance(result, dict):
        return _stateless_verified(client, ref, endpoint, result, version)
    return _legacy_http(client, ref, endpoint)


def _stateless_verified(client: httpx.Client, ref: McpConfigReference,
                        endpoint: str, discover_result: dict,
                        version: str) -> McpProbeResult:
    """2026-07-28 path: no initialize, no notifications/initialized."""
    try:
        tools = _list_tools(client, endpoint, {}, version=version, modern=True)
    except _ProbeExit as exit_:
        return exit_.result
    except httpx.TimeoutException:
        return McpProbeResult(ref=ref, status="timeout",
                              protocol_version=version,
                              detail="tools/list timed out")
    return _verified(ref, discover_result, version, tools)


def _legacy_http(client: httpx.Client, ref: McpConfigReference, endpoint: str,
                 *, preferred: str = "",
                 allow_sse: bool = False) -> McpProbeResult:
    """Initialize-handshake path for 2025-11-25 and earlier."""
    session_headers: dict[str, str] = {}
    try:
        init_result, version, session_id = _initialize(
            client, endpoint, session_headers, preferred=preferred)
    except _NeedSse:
        if ref.transport == "sse" or allow_sse:
            return _probe_sse(client, ref, endpoint)
        return McpProbeResult(ref=ref, status="not_mcp",
                              detail="non-JSON answer")
    except _ProbeExit as exit_:
        return exit_.result
    if session_id:
        session_headers["Mcp-Session-Id"] = session_id
    version_header = _legacy_version_header(version)
    try:
        _post_json(client, endpoint,
                   {"jsonrpc": "2.0", "method": "notifications/initialized"},
                   session_headers, version=version,
                   include_version_header=version_header)
        tools = _list_tools(client, endpoint, session_headers, version=version,
                            modern=False, include_version_header=version_header)
    except _ProbeExit as exit_:
        return exit_.result
    except httpx.TimeoutException:
        return McpProbeResult(ref=ref, status="timeout",
                              protocol_version=version,
                              detail="tools/list timed out")
    return _verified(ref, init_result, version, tools)


def _initialize(client: httpx.Client, url: str, session_headers: dict,
                *, preferred: str = "") -> tuple[dict, str, str]:
    """Initialize handshake across known versions; returns (result, version,
    mcp-session-id).

    Raises ``_NeedSse`` when the endpoint answers but never returns a JSON-RPC
    envelope (the caller may retry the legacy SSE transport), and
    ``_ProbeExit`` with ``error`` when every candidate returns an RPC error.
    """
    versions = ([preferred] if preferred else []) + [
        version for version in _LEGACY_VERSIONS if version != preferred]
    rpc_errors = 0
    non_json = 0
    for version in versions:
        response = _post_json(client, url, {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": version, "capabilities": {},
                       "clientInfo": _CLIENT_INFO}}, session_headers)
        payload = _json_of(response)
        if payload is None:
            non_json += 1
            continue
        result = payload.get("result") if isinstance(payload, dict) else None
        if isinstance(result, dict) and result.get("protocolVersion"):
            session_id = response.headers.get("mcp-session-id") or ""
            return result, str(result.get("protocolVersion")), session_id
        if isinstance(payload, dict) and "error" in payload:
            rpc_errors += 1
            continue
        non_json += 1
    if non_json:
        raise _NeedSse()
    raise _ProbeExit(_exit_result(
        url, "not_mcp" if rpc_errors == 0 else "error",
        "initialize rejected for all protocol versions"))


def _probe_sse(client: httpx.Client, ref: McpConfigReference,
               endpoint: str) -> McpProbeResult:
    """Legacy SSE transport: open the stream, find the message endpoint, POST
    JSON-RPC to it. Best-effort within the shared timeout budget."""
    try:
        message_url = None
        with client.stream("GET", endpoint,
                           headers={"Accept": "text/event-stream",
                                    "User-Agent": _USER_AGENT}) as stream:
            if stream.status_code in (401, 403):
                return McpProbeResult(ref=ref, status="unauthorized",
                                      detail=f"HTTP {stream.status_code}")
            recent: list[str] = []
            for line in stream.iter_lines():
                recent.append(line)
                if line.startswith("data:"):
                    candidate = line[5:].strip()
                    tail = " ".join(recent[-3:])
                    if candidate and "endpoint" in tail \
                            and not candidate.startswith("{"):
                        message_url = _absolute(endpoint, candidate)
                        break
                if len(recent) > 50:
                    break
        if not message_url:
            return McpProbeResult(ref=ref, status="not_mcp",
                                  detail="no SSE endpoint event")
        session_headers: dict[str, str] = {}
        init_result, version, _ = _initialize(client, message_url,
                                              session_headers)
        version_header = _legacy_version_header(version)
        _post_json(client, message_url,
                   {"jsonrpc": "2.0", "method": "notifications/initialized"},
                   session_headers, version=version,
                   include_version_header=version_header)
        tools = _list_tools(client, message_url, session_headers,
                            version=version, modern=False,
                            include_version_header=version_header)
        return _verified(ref, init_result, version, tools)
    except _ProbeExit as exit_:
        result = exit_.result
        return McpProbeResult(ref=ref, status=result.status,
                              protocol_version=result.protocol_version,
                              server_info=result.server_info,
                              detail=result.detail, tools=result.tools)
    except _NeedSse:
        return McpProbeResult(ref=ref, status="not_mcp",
                              detail="non-JSON answer")
    except httpx.TimeoutException:
        return McpProbeResult(ref=ref, status="timeout", detail=endpoint)
    except (httpx.HTTPError, OSError, ValueError) as exc:
        return McpProbeResult(ref=ref, status="error", detail=str(exc)[:200])


def _exit_result(url: str, status: str, detail: str) -> McpProbeResult:
    transport = "sse" if url.endswith("/sse") else "http"
    carrier = McpConfigReference(client="", name="", scope="user",
                                 config_path=url, transport=transport,
                                 endpoint=url, enabled="unknown", config_digest="")
    return McpProbeResult(ref=carrier, status=status, detail=detail)


def _post_json(client: httpx.Client, url: str, payload: dict,
               session_headers: dict, *, modern: bool = False,
               version: str = "", include_version_header: bool = False,
               ) -> _RpcResponse:
    """One bounded JSON-RPC POST.

    Modern requests carry the stateless per-request metadata in ``params``
    plus the mirrored ``MCP-Protocol-Version``/``Mcp-Method`` headers. Legacy
    requests after ``initialize`` carry only the version header (from
    ``2025-06-18`` onward).
    """
    if modern:
        body = _with_meta(payload, version)
    else:
        body = payload
    headers = {"Content-Type": "application/json",
               "Accept": "application/json, text/event-stream",
               "User-Agent": _USER_AGENT,
               **session_headers}
    if modern:
        headers["MCP-Protocol-Version"] = version
        headers["Mcp-Method"] = str(body.get("method") or "")
    elif include_version_header and version:
        headers["MCP-Protocol-Version"] = version

    total = 0
    chunks: list[bytes] = []
    with client.stream("POST", url, content=json.dumps(body),
                       headers=headers) as response:
        status = response.status_code
        response_headers = response.headers
        if status in (401, 403):
            raise _ProbeExit(_exit_result(url, "unauthorized",
                                          f"HTTP {status}"))
        length = response_headers.get("content-length")
        if length and length.isdigit() and int(length) > _MAX_BODY:
            raise _ProbeExit(_exit_result(
                url, "error", "response exceeds 256KB cap"))
        for chunk in response.iter_bytes():
            total += len(chunk)
            if total > _MAX_BODY:
                raise _ProbeExit(_exit_result(
                    url, "error", "response exceeds 256KB cap"))
            chunks.append(chunk)
    return _RpcResponse(status, response_headers, b"".join(chunks))


def _with_meta(payload: dict, version: str) -> dict:
    body = dict(payload)
    params = dict(body.get("params") or {})
    meta = dict(params.get("_meta") or {})
    meta[_META_VERSION] = version
    meta.setdefault(_META_CLIENT_INFO, _CLIENT_INFO)
    meta.setdefault(_META_CLIENT_CAPABILITIES, {})
    params["_meta"] = meta
    body["params"] = params
    return body


def _json_of(response: _RpcResponse):
    """JSON-RPC payload from a JSON or SSE-framed body; None when neither."""
    content_type = response.headers.get("content-type", "")
    text = response.text
    if "text/event-stream" in content_type or text.lstrip().startswith("event:"):
        for block in text.split("\n\n"):
            for line in block.splitlines():
                if line.startswith("data:"):
                    try:
                        return json.loads(line[5:].strip())
                    except ValueError:
                        continue
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def _list_tools(client: httpx.Client, url: str, session_headers: dict, *,
                version: str, modern: bool,
                include_version_header: bool = False) -> tuple[dict, ...]:
    """tools/list with cursor pagination; list-only, never a tool call."""
    tools: list[dict] = []
    cursor = None
    for request_id in range(10, 10 + _PAGINATION_ROUNDS):
        params: dict = {}
        if cursor:
            params["cursor"] = cursor
        response = _post_json(client, url, {
            "jsonrpc": "2.0", "id": request_id, "method": "tools/list",
            "params": params}, session_headers, modern=modern,
            version=version, include_version_header=include_version_header)
        payload = _json_of(response)
        if payload is None:
            if not tools:
                raise _ProbeExit(_exit_result(
                    url, "not_mcp", "tools/list returned non-JSON"))
            break
        if isinstance(payload, dict) and "error" in payload:
            if not tools:
                code = (payload.get("error") or {}).get("code")
                raise _ProbeExit(_exit_result(
                    url, "error", f"tools/list rejected with {code}"))
            break
        result = payload.get("result") if isinstance(payload, dict) else None
        if not isinstance(result, dict) or not isinstance(result.get("tools"),
                                                          list):
            break
        for tool in result["tools"]:
            if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
                continue
            description = tool.get("description")
            analysis = analyze_description(
                description if isinstance(description, str) else "")
            schema = tool.get("inputSchema")
            schema_hash = digest(
                canonical_json({"s": schema if isinstance(schema, dict) else {}}),
                length=32)
            tools.append({
                "name": tool["name"][:200],
                "description": analysis.clean,
                "desc_hash": analysis.desc_hash,
                "schema_hash": schema_hash,
                "hidden_chars": analysis.hidden_chars,
                "injection_indicators": analysis.injection_indicators,
                "poisoned": bool(analysis.hidden_chars
                                 or analysis.injection_indicators)})
            if len(tools) >= _MAX_TOOLS:
                return tuple(tools)
        cursor = result.get("nextCursor")
        if not cursor:
            break
    return tuple(tools)


def _absolute(endpoint: str, candidate: str) -> str:
    if candidate.startswith(("http://", "https://")):
        return candidate
    parts = urlsplit(endpoint)
    root = f"{parts.scheme}://{parts.netloc}"
    return root + candidate if candidate.startswith("/") else root + "/" + candidate


def _verified(ref: McpConfigReference, init_result: dict, version: str,
              tools: tuple[dict, ...]) -> McpProbeResult:
    return McpProbeResult(ref=ref, status="verified", protocol_version=version,
                          server_info=_server_info(init_result), tools=tools)


def _server_info(result: dict) -> str:
    """Server identity from modern ``_meta`` or legacy top-level ``serverInfo``."""
    meta = result.get("_meta")
    info = meta.get(_META_SERVER_INFO) if isinstance(meta, dict) else None
    if not isinstance(info, dict):
        info = result.get("serverInfo")
    if isinstance(info, dict):
        name = str(info.get("name") or "")
        server_version = str(info.get("version") or "")
        return f"{name} {server_version}".strip()[:160]
    return ""


def _supported_versions(result: dict) -> list[str]:
    versions = _normalize_versions(result.get("supportedVersions"))
    if not versions:
        protocol = result.get("protocolVersion")
        if isinstance(protocol, str) and protocol:
            versions = [protocol]
    return versions


def _normalize_versions(value) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item) for item in value if isinstance(item, str) and item]


def _pick_modern(versions: list[str]) -> str:
    modern = sorted((version for version in versions
                     if version >= _MODERN_VERSION), reverse=True)
    return modern[0] if modern else ""


def _pick_legacy(versions: list[str]) -> str:
    return next((version for version in _LEGACY_VERSIONS
                 if version in versions), "")


def _legacy_version_header(version: str) -> bool:
    """The ``MCP-Protocol-Version`` header exists from 2025-06-18 onward."""
    return version >= "2025-06-18"


def _is_local(url: str) -> bool:
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return False
    return host in ("127.0.0.1", "::1", "localhost")
