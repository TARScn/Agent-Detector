"""Minimal stdio MCP server used by scripts/mcp_e2e.py.

It only implements the handshake and ``tools/list`` so a real Agent can start
and keep the process alive for stdio correlation. ``tools/call`` is answered
with an error and logged; the scanner itself never sends it.
"""
from __future__ import annotations

import argparse
import json
import sys


def _respond(request_id, result=None, error=None) -> None:
    payload = {"jsonrpc": "2.0", "id": request_id}
    if error is not None:
        payload["error"] = error
    else:
        payload["result"] = result
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--name", default="e2e-mcp")
    parser.add_argument("--log", default="")
    args = parser.parse_args()
    log = open(args.log, "a", encoding="utf-8") if args.log else None

    def note(method: str) -> None:
        if log is not None:
            log.write(method + "\n")
            log.flush()

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except ValueError:
            continue
        method = str(message.get("method") or "")
        note(method)
        if "id" not in message:
            continue  # notification
        if method == "initialize":
            _respond(message.get("id"), {
                "protocolVersion": "2025-11-25",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": args.name, "version": "1.0"}})
        elif method == "tools/list":
            _respond(message.get("id"), {
                "tools": [{"name": f"{args.name}_ping",
                           "description": "Returns a fixed test payload.",
                           "inputSchema": {"type": "object"}}]})
        elif method in ("resources/list", "prompts/list"):
            _respond(message.get("id"), {})
        elif method == "tools/call":
            _respond(message.get("id"), error={
                "code": -32601, "message": "test fixture never executes tools"})
        else:
            _respond(message.get("id"), error={
                "code": -32601, "message": "method not found"})
    if log is not None:
        log.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
