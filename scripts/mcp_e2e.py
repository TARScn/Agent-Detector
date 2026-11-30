"""Opt-in real-Agent MCP E2E harness.

Dry-run by default: it prints the config files it would touch and exits. With
``--apply`` it backs up each file, installs three local stdio MCP entries plus
one loopback 401 target, waits for the Agents to pick them up, triggers an
active scan, collects before/after metrics, and restores every file in a
``finally`` block.

Nothing is sent to a remote service. The 401 target is a local HTTPServer; the
stdio servers are ``scripts/mcp_stdio_fixture.py`` (handshake + tools/list only,
never executes a tool).

Usage:
    python scripts/mcp_e2e.py --dry-run
    python scripts/mcp_e2e.py --apply --agents claude_code,codex_cli,opencode \
        --wait 20 --report mcp-e2e-report.json
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from agent_detector.discovery.sources.mcp import (  # noqa: E402
    _remove_trailing_commas, _strip_jsonc)

FIXTURE = ROOT / "scripts" / "mcp_stdio_fixture.py"
HOME = Path.home()
_SECRET_PATTERNS = (
    re.compile(r"sk-[A-Za-z0-9_-]{8,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{8,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{8,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
)


class _Backup:
    def __init__(self) -> None:
        self._dir = Path(tempfile.mkdtemp(prefix="agent-detector-mcp-e2e-"))
        self._files: list[tuple[Path, Path | None]] = []

    def save(self, path: Path) -> None:
        if any(existing == path for existing, _ in self._files):
            return
        if path.exists():
            target = self._dir / f"{len(self._files)}-{path.name}"
            shutil.copy2(path, target)
            self._files.append((path, target))
        else:
            self._files.append((path, None))

    def restore(self) -> None:
        for path, target in reversed(self._files):
            if target is None:
                path.unlink(missing_ok=True)
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(target, path)
        shutil.rmtree(self._dir, ignore_errors=True)


def _load_jsonc(path: Path) -> dict:
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".jsonc":
        text = _remove_trailing_commas(_strip_jsonc(text))
    return json.loads(text or "{}")


def _write_json(path: Path, document: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8")


def _stdio_entries(log: Path) -> dict:
    return {
        f"e2e-{name}": {
            "command": sys.executable,
            "args": [str(FIXTURE), "--name", f"e2e-{name}",
                     "--log", str(log)]}
        for name in ("fs", "git", "mem")
    }


def _install_claude(backup: _Backup, auth_url: str, log: Path) -> Path:
    path = HOME / ".claude.json"
    backup.save(path)
    document = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    servers = document.setdefault("mcpServers", {})
    servers.update(_stdio_entries(log))
    servers["e2e-auth"] = {"type": "http", "url": auth_url}
    _write_json(path, document)
    return path


def _install_codex(backup: _Backup, auth_url: str, log: Path) -> Path:
    path = HOME / ".codex" / "config.toml"
    backup.save(path)
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    if "e2e_fs" in text:
        return path
    lines = ["", "# agent-detector MCP E2E (temporary)"]
    for name, spec in _stdio_entries(log).items():
        section = name.replace("-", "_")
        args = ", ".join(json.dumps(item) for item in spec["args"])
        lines.extend([
            f"[mcp_servers.{section}]",
            f"command = {json.dumps(spec['command'])}",
            f"args = [{args}]",
            "",
        ])
    lines.append("[mcp_servers.e2e_auth]")
    lines.append(f"url = {json.dumps(auth_url)}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text.rstrip() + "\n" + "\n".join(lines) + "\n",
                    encoding="utf-8")
    return path


def _install_opencode(backup: _Backup, auth_url: str, log: Path) -> Path | None:
    candidates = [HOME / ".config" / "opencode" / "opencode.jsonc",
                  HOME / ".config" / "opencode" / "opencode.json"]
    path = next((item for item in candidates if item.exists()), candidates[1])
    backup.save(path)
    document = _load_jsonc(path) if path.exists() else {}
    mcp = document.setdefault("mcp", {})
    servers = mcp.setdefault("servers", {})
    for name, spec in _stdio_entries(log).items():
        servers[name] = {"type": "local",
                         "command": [spec["command"], *spec["args"]]}
    servers["e2e-auth"] = {"type": "remote", "url": auth_url}
    _write_json(path, document)
    return path


def _install_zcode(backup: _Backup, auth_url: str, log: Path) -> Path | None:
    candidates = [HOME / ".zcode" / "settings.json",
                  HOME / ".zcode" / "v2" / "setting.json"]
    path = next((item for item in candidates if item.exists()), None)
    if path is None:
        return None  # do not invent an unverified ZCode config path
    backup.save(path)
    document = _load_jsonc(path)
    mcp = document.setdefault("mcp", {})
    servers = mcp.setdefault("servers", {})
    for name, spec in _stdio_entries(log).items():
        servers[name] = spec
    servers["e2e-auth"] = {"type": "remote", "url": auth_url}
    _write_json(path, document)
    return path


class _AuthStub(BaseHTTPRequestHandler):
    methods: list[str] = []

    def log_message(self, *args):
        return

    def _reject(self):
        data = json.dumps({"error": "unauthorized"}).encode()
        self.send_response(401)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._reject()

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            payload = {}
        type(self).methods.append(str(payload.get("method") or ""))
        self._reject()


@contextmanager
def _auth_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _AuthStub)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/mcp"
    finally:
        server.shutdown()
        server.server_close()


def _trigger_scan(base: str) -> dict:
    with httpx.Client(timeout=180.0, trust_env=False) as client:
        response = client.post(f"{base}/api/v1/discovery/scan",
                               json={"active": True, "docker": False})
        response.raise_for_status()
        return response.json()


def _collect(base: str) -> tuple[list[dict], list[dict]]:
    with httpx.Client(timeout=30.0, trust_env=False) as client:
        listing = client.get(f"{base}/api/v1/agents",
                             params={"limit": 500}).json()
        refs: list[dict] = []
        for agent in listing.get("items", []):
            entity_id = agent.get("entity_id")
            if not entity_id:
                continue
            data = client.get(
                f"{base}/api/v1/agents/{entity_id}/mcp").json()
            for item in data.get("items", []):
                refs.append({"entity_id": entity_id, **item})
        alerts = client.get(f"{base}/api/v1/alerts",
                            params={"limit": 500}).json()
        return refs, alerts.get("items", [])


def _secret_hits(text: str) -> list[str]:
    hits: list[str] = []
    for pattern in _SECRET_PATTERNS:
        hits.extend(match.group(0) for match in pattern.finditer(text))
    return hits


def _db_secret_hits(path: Path) -> list[str]:
    if not path.exists():
        return []
    texts: list[str] = []
    try:
        connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        for table, columns in (
                ("mcp_config_refs", "server_name, endpoint, config_path"),
                ("mcp_tool_snapshots", "tool_name, desc_hash, schema_hash"),
                ("security_alerts", "title, reason, detail_json")):
            try:
                for row in connection.execute(
                        f"SELECT {columns} FROM {table}"):
                    texts.append(" ".join(str(value) for value in row))
            except sqlite3.Error:
                continue
        connection.close()
    except sqlite3.Error:
        return []
    return _secret_hits("\n".join(texts))


def _fixture_tool_calls(logs: list[Path]) -> int:
    count = 0
    for path in logs:
        if path.exists():
            count += sum(1 for line in path.read_text(
                encoding="utf-8", errors="replace").splitlines()
                if line.strip() == "tools/call")
    return count


def _summary(refs: list[dict], alerts: list[dict], logs: list[Path],
             db: Path) -> dict:
    sniffed = {
        "refs": len(refs),
        "verified": sum(1 for item in refs
                        if item.get("probe_status") == "verified"),
        "unauthorized": sum(1 for item in refs
                            if item.get("probe_status") == "unauthorized"),
        "skipped": sum(1 for item in refs
                       if item.get("probe_status") == "skipped"),
        "error": sum(1 for item in refs
                     if item.get("probe_status") in ("error", "timeout")),
        "correlated": sum(1 for item in refs
                          if item.get("run_status") == "correlated"),
        "ambiguous": sum(1 for item in refs
                         if item.get("run_status") == "ambiguous"),
        "poisoned_tools": sum(
            1 for item in refs for tool in item.get("tools", [])
            if tool.get("poisoned")),
        "mcp_alerts": sum(
            1 for alert in alerts
            if str((alert.get("detail") or {}).get("kind", "")).startswith(
                "mcp_")),
        "fixture_tools_call": _fixture_tool_calls(logs),
        "secret_hits": len(_secret_hits(json.dumps(
            {"refs": refs, "alerts": alerts}, ensure_ascii=False))),
    }
    sniffed["secret_hits"] += len(_db_secret_hits(db))
    return sniffed


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true",
                        help="actually modify Agent configs (default: dry-run)")
    parser.add_argument("--dry-run", action="store_true",
                        help="explicit dry-run (the default)")
    parser.add_argument("--agents", default="claude_code,codex_cli,opencode")
    parser.add_argument("--scan-url", default="http://127.0.0.1:8000")
    parser.add_argument("--wait", type=float, default=20.0,
                        help="seconds to let Agents pick up the temp configs")
    parser.add_argument("--report", default="")
    parser.add_argument("--db", default=str(ROOT / "data" /
                                            "agent_detector.sqlite3"))
    args = parser.parse_args()
    if args.dry_run:
        args.apply = False
    agents = {item.strip() for item in args.agents.split(",") if item.strip()}
    logs = [Path(tempfile.gettempdir()) / f"agent-detector-{name}-mcp.log"
            for name in ("fs", "git", "mem")]

    print("MCP E2E plan")
    print(f"  agents: {sorted(agents)}")
    print(f"  stdio fixture: {FIXTURE}")
    print(f"  scan: POST {args.scan_url}/api/v1/discovery/scan "
          '{"active": true, "docker": false}')
    if not args.apply:
        print("  dry-run: no config or scan was changed (pass --apply)")
        return 0

    backup = _Backup()
    try:
        with _auth_server() as auth_url:
            print(f"  auth target: {auth_url}")
            touched: list[str] = []
            if "claude_code" in agents:
                touched.append(str(_install_claude(backup, auth_url, logs[0])))
            if "codex_cli" in agents:
                touched.append(str(_install_codex(backup, auth_url, logs[1])))
            if "opencode" in agents:
                path = _install_opencode(backup, auth_url, logs[2])
                if path:
                    touched.append(str(path))
            if "zcode" in agents:
                path = _install_zcode(backup, auth_url, logs[2])
                if path:
                    touched.append(str(path))
                else:
                    print("  zcode: no verified MCP config file found; skipped")
            for path in touched:
                print(f"  installed: {path}")
            if args.wait > 0:
                print(f"  waiting {args.wait:.0f}s for Agents to start "
                      "the temporary MCP servers...")
                time.sleep(args.wait)
            scan = _trigger_scan(args.scan_url.rstrip("/"))
            print(f"  scan: {json.dumps(scan, ensure_ascii=False)}")
            refs, alerts = _collect(args.scan_url.rstrip("/"))
            summary = _summary(refs, alerts, logs, Path(args.db))
            summary["scan"] = scan
            print(json.dumps(summary, ensure_ascii=False, indent=2))
            if args.report:
                Path(args.report).write_text(
                    json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8")
                print(f"  report: {args.report}")
    finally:
        backup.restore()
        print("  restored temporary Agent configs; restart Agents to drop "
              "the test stdio processes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
