"""Local MCP verification targets for the Windows sandbox harness.

Each target is a real loopback HTTP(S) server. Behaviors cover:
modern 2026-07-28 (clean/poisoned), legacy 2025-11-25 with session+pagination,
legacy SSE, 401, plain non-MCP HTTP, and a forwarding proxy. Every request is
recorded (method/UA) so the harness can prove the scanner never calls tools.
"""
from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

META_VERSION = "io.modelcontextprotocol/protocolVersion"
META_CLIENT_INFO = "io.modelcontextprotocol/clientInfo"
META_CLIENT_CAPS = "io.modelcontextprotocol/clientCapabilities"
META_SERVER_INFO = "io.modelcontextprotocol/serverInfo"


@dataclass
class ToolSpec:
    name: str
    description: str
    schema: dict | None = field(default_factory=lambda: {"type": "object"})


@dataclass
class TargetState:
    methods: list[str] = field(default_factory=list)
    requests: list[dict] = field(default_factory=list)
    tools_call: int = 0
    bad_requests: int = 0
    tools: list[ToolSpec] = field(default_factory=list)
    server_name: str = "target"
    protocol: str = "2026-07-28"
    session_id: str = "sess-verify"


class Target:
    def __init__(self, name: str, behavior: str, *, tools: list[ToolSpec] | None = None,
                 upstream: str = "", server_name: str = "", protocol: str = "2026-07-28",
                 host: str = "127.0.0.1", port: int = 0, verbose: bool = False):
        self.name = name
        self.behavior = behavior
        self.upstream = upstream
        self.verbose = verbose
        self.state = TargetState(
            tools=tools or [], server_name=server_name or name,
            protocol=protocol)
        handler = type(f"_Handler_{name}", (_Handler,), {"target": self})
        self.server = ThreadingHTTPServer((host, port), handler)
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)

    @property
    def port(self) -> int:
        return int(self.server.server_address[1])

    @property
    def url(self) -> str:
        path = "/sse" if self.behavior == "sse" else "/mcp"
        return f"http://127.0.0.1:{self.port}{path}"

    def start(self) -> "Target":
        self.thread.start()
        return self

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def set_description(self, description: str) -> None:
        for tool in self.state.tools:
            tool.description = description

    def set_tool_description(self, name: str, description: str) -> None:
        for tool in self.state.tools:
            if tool.name == name:
                tool.description = description

    def record(self, method: str, headers: dict, path: str) -> None:
        self.state.methods.append(method)
        self.state.requests.append({
            "method": method, "path": path,
            "user_agent": headers.get("user-agent", ""),
            "protocol_version": headers.get("mcp-protocol-version", ""),
        })
        if method == "tools/call":
            self.state.tools_call += 1
        if self.verbose:
            print(f"REQ {method}", flush=True)


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    target: Target

    def log_message(self, *args):
        return

    def log_error(self, format, *args):
        print("ERR " + (format % args), flush=True)

    def handle(self):
        try:
            super().handle()
        except (ConnectionResetError, ConnectionAbortedError):
            return

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            value = json.loads(raw)
            return value if isinstance(value, dict) else {}
        except ValueError:
            return {}

    def _send(self, status: int, payload=None, headers=()) -> None:
        data = b"" if payload is None else json.dumps(
            payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        if payload is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        for key, value in headers:
            self.send_header(key, value)
        self.end_headers()
        if data:
            self.wfile.write(data)
        self.close_connection = True

    def do_GET(self):
        target = self.target
        target.record("GET", {key.lower(): value
                              for key, value in self.headers.items()}, self.path)
        if target.behavior != "sse":
            self._send(404, {"error": "not found"})
            return
        body = b"event: endpoint\ndata: /messages\n\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_POST(self):
        try:
            self._do_post()
        except Exception:
            import traceback
            traceback.print_exc()
            raise

    def _do_post(self):
        target = self.target
        path = self.path.split("?", 1)[0]
        payload = self._read_json()
        headers = {key.lower(): value for key, value in self.headers.items()}
        if path == "/__control":
            if "description" in payload:
                target.set_description(str(payload["description"]))
            self._send(200, {"ok": True})
            return
        method = str(payload.get("method") or "")
        target.record(method, headers, path)
        if target.behavior == "plain":
            body = b"<html>not mcp</html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if target.behavior == "auth":
            self._send(401, {"error": "unauthorized"})
            return
        if target.behavior == "proxy":
            self._forward(payload, headers)
            return
        if target.behavior == "sse" and path != "/messages":
            self._send(404, {"error": "not found"})
            return
        if target.behavior == "sse":
            self._legacy(payload, headers, modern=False)
            return
        if target.state.protocol >= "2026-07-28":
            if not self._modern_ok(payload, headers):
                target.state.bad_requests += 1
                self._send(400, {
                    "jsonrpc": "2.0", "id": payload.get("id"),
                    "error": {"code": -32602,
                              "message": "missing/invalid per-request metadata"}})
                return
        self._rpc(payload, headers)

    def _forward(self, payload: dict, headers: dict) -> None:
        import httpx

        upstream = self.target.upstream
        try:
            with httpx.Client(timeout=5.0, trust_env=False) as client:
                response = client.post(
                    upstream, content=json.dumps(payload), headers={
                        key: value for key, value in headers.items()
                        if key not in ("host", "content-length")})
            self._send(response.status_code, response.json()
                       if "json" in response.headers.get("content-type", "")
                       else None)
        except (httpx.HTTPError, ValueError) as exc:
            self._send(502, {"error": str(exc)[:120]})

    def _modern_ok(self, payload: dict, headers: dict) -> bool:
        params = payload.get("params") or {}
        meta = params.get("_meta") or {}
        return (
            headers.get("mcp-protocol-version") == meta.get(META_VERSION)
            and headers.get("mcp-method") == str(payload.get("method") or "")
            and META_CLIENT_INFO in meta and META_CLIENT_CAPS in meta)

    def _rpc(self, payload: dict, headers: dict) -> None:
        target = self.target
        method = str(payload.get("method") or "")
        request_id = payload.get("id")
        if method == "server/discover":
            self._send(200, {
                "jsonrpc": "2.0", "id": request_id, "result": {
                    "resultType": "complete",
                    "supportedVersions": [target.state.protocol],
                    "capabilities": {"tools": {}},
                    "_meta": {META_SERVER_INFO: {
                        "name": target.state.server_name, "version": "1.0"}}}})
            return
        if method == "initialize":
            self._send(200, {
                "jsonrpc": "2.0", "id": request_id, "result": {
                    "protocolVersion": target.state.protocol,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": target.state.server_name,
                                   "version": "1.0"}}},
                headers=(("Mcp-Session-Id", target.state.session_id),))
            return
        if method == "notifications/initialized":
            self._send(202)
            return
        if method == "tools/list":
            tools = [{"name": tool.name, "description": tool.description,
                      "inputSchema": tool.schema} for tool in target.state.tools]
            cursor = (payload.get("params") or {}).get("cursor")
            next_cursor = None
            if target.behavior == "legacy" and len(tools) > 1 and not cursor:
                tools = tools[:1]
                next_cursor = "page2"
            elif target.behavior == "legacy" and cursor == "page2":
                tools = tools[1:]
            self._send(200, {
                "jsonrpc": "2.0", "id": request_id, "result": {
                    "tools": tools, "nextCursor": next_cursor}})
            return
        if method == "tools/call":
            self._send(200, {
                "jsonrpc": "2.0", "id": request_id,
                "error": {"code": -32601,
                          "message": "verification target never executes tools"}})
            return
        if method in ("resources/list", "prompts/list"):
            self._send(200, {"jsonrpc": "2.0", "id": request_id, "result": {}})
            return
        self._send(404, {
            "jsonrpc": "2.0", "id": request_id,
            "error": {"code": -32601, "message": "method not found"}})

    def _legacy(self, payload: dict, headers: dict, *, modern: bool) -> None:
        # Legacy SSE path: no strict headers, but initialize/tools/list are
        # still JSON-RPC.
        target = self.target
        method = str(payload.get("method") or "")
        request_id = payload.get("id")
        if method == "initialize":
            self._send(200, {
                "jsonrpc": "2.0", "id": request_id, "result": {
                    "protocolVersion": target.state.protocol,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": target.state.server_name,
                                   "version": "1.0"}}})
            return
        if method == "notifications/initialized":
            self._send(202)
            return
        if method == "tools/list":
            self._send(200, {
                "jsonrpc": "2.0", "id": request_id, "result": {
                    "tools": [{"name": tool.name,
                               "description": tool.description,
                               "inputSchema": tool.schema}
                              for tool in target.state.tools]}})
            return
        self._send(404, {
            "jsonrpc": "2.0", "id": request_id,
            "error": {"code": -32601, "message": "method not found"}})
