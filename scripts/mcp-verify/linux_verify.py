"""Linux supplement: container-published MCP endpoint + Docker port resolver.

Runs on the validation VM. It starts a real container hosting the strict
2026-07-28 target, points a temporary Claude config at the published loopback
port, runs the scan pipeline with empty host facts (so no Dify deep scan is
triggered), and verifies:

* probe status/protocol/tools/poisoning via the mapped port
* DockerPortResolver maps the published port to the container
* the MCP ref is not attributed to the container entity (known gap)
* scanner logs contain no tools/call
* Tetragon is active (MCP semantics still come from Hook, not Tetragon)
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts" / "mcp-verify"))

from sqlalchemy import select  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from agent_detector.contracts.models import HostFacts  # noqa: E402
from agent_detector.domains.correlation.docker_ports import DockerPortResolver  # noqa: E402
from agent_detector.domains.discovery import stages as scan_service  # noqa: E402
from agent_detector.application.workflows.scan.runner import run_scan  # noqa: E402
from agent_detector.infra.db.repositories.alert_repository import AlertRepository  # noqa: E402
from agent_detector.infra.db.engine import make_engine  # noqa: E402
from agent_detector.infra.db.repositories.mcp_repository import McpConfigRefRepository  # noqa: E402
from agent_detector.infra.db.tables import (McpConfigRefRow,  # noqa: E402
                                           McpToolSnapshotRow)

CANARY = "canary-linux-9999"
CONTAINER = "mcp-verify-target"
PORT = 18124


def _run(cmd: list[str], timeout: float = 60.0) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def _wait_port(port: int, timeout: float = 30.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return True
        except OSError:
            time.sleep(0.5)
    return False


def _start_container(name: str, port: int, *, host_network: bool = False,
                     publish_port: int = 0, image: str) -> dict:
    _run(["docker", "rm", "-f", name])
    targets = ROOT / "scripts" / "mcp-verify" / "targets.py"
    driver = ROOT / "scripts" / "mcp-verify" / "container_target.py"
    command = ["docker", "run", "-d", "--rm", "--name", name]
    if host_network:
        command += ["--network", "host"]
    elif publish_port:
        command += ["-p", f"127.0.0.1:{publish_port}:8000"]
    command += [
        "-v", f"{targets}:/app/targets.py:ro",
        "-v", f"{driver}:/app/container_target.py:ro",
        "--entrypoint", "python", image,
        "/app/container_target.py", "--port", str(port),
        "--name", name,
    ]
    result = _run(command, timeout=120)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "docker run failed")
    wait_port = publish_port or port
    if not _wait_port(wait_port):
        logs = _run(["docker", "logs", name]).stdout
        raise RuntimeError(f"container did not listen: {logs[-800:]}")
    return json.loads(_run(["docker", "inspect", name]).stdout)[0]


def _write_home(home: Path, port: int) -> None:
    home.mkdir(parents=True, exist_ok=True)
    (home / ".claude.json").write_text(json.dumps({"mcpServers": {
        "container-mcp": {
            "type": "http",
            "url": f"http://127.0.0.1:{port}/mcp?api_key={CANARY}",
        }}}), encoding="utf-8")


def _canary_hits(db: Path, texts: list[str]) -> int:
    hits = sum(text.count(CANARY) for text in texts)
    try:
        connection = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        dump = "\n".join(connection.iterdump())
        connection.close()
        hits += dump.count(CANARY)
    except sqlite3.Error:
        pass
    return hits


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", default="langgenius/dify-api:1.18.0")
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--report", default="mcp-verify-linux.md")
    parser.add_argument("--keep-container", action="store_true")
    args = parser.parse_args()
    work = Path(tempfile.mkdtemp(prefix="mcp-verify-linux-"))
    home = work / "home"
    _write_home(home, args.port)
    started = time.perf_counter()
    # The target publishes a loopback port, exactly like a real container MCP.
    container = _start_container(
        CONTAINER, 8000, publish_port=args.port, image=args.image)
    container_id = container.get("Id", "")
    published_ports = (container.get("NetworkSettings", {}).get("Ports", {})
                       .get("8000/tcp") or [{}])[0]
    try:
        engine = make_engine(work / "verify.sqlite3")
        scan = run_scan(
            engine, active=True, home=home, docker_enabled=False,
            detectors=[],
            facts_provider=lambda: HostFacts(hostname="linux-verify",
                                            processes=(), sockets=()))
        elapsed = time.perf_counter() - started
        with Session(engine) as session:
            ref = session.scalars(select(McpConfigRefRow).where(
                McpConfigRefRow.server_name == "container-mcp")).one()
            tools = McpConfigRefRepository(session).list_tools(ref.ref_id)
            alerts = AlertRepository(session).list_alerts()
            report = {
                "probe_status": ref.probe_status,
                "protocol_version": ref.protocol_version,
                "server_info": ref.server_info,
                "probe_detail": ref.probe_detail,
                "tools": [tool.tool_name for tool in tools],
                "poisoned": sum(1 for tool in tools
                                if tool.hidden_chars
                                or tool.injection_json != "{}"),
                "ref_entity_id": ref.entity_id,
                "mcp_alerts": [
                    (alert.get("detail") or {}).get("kind")
                    for alert in alerts
                    if str((alert.get("detail") or {}).get("kind", ""))
                    .startswith("mcp_")],
                "scan_id": scan.get("scan_id"),
                "scan_seconds": round(elapsed, 2),
            }
            api_text = json.dumps(report, ensure_ascii=False)
            report["canary_hits"] = _canary_hits(
                work / "verify.sqlite3", [api_text])

        resolver = DockerPortResolver()
        binding = resolver.resolve("127.0.0.1", args.port) if resolver else None
        logs = _run(["docker", "logs", CONTAINER]).stdout
        tetra_status = _run(["timeout", "5", "tetra", "status"])
        tetra_text = (tetra_status.stdout + tetra_status.stderr).strip()
        tetra_ok = (tetra_status.returncode == 0
                    and "permission denied" not in tetra_text.lower()
                    and "status error" not in tetra_text.lower())
        report.update({
            "target_container_id": container_id[:12],
            "published_port": published_ports.get("HostPort", ""),
            "docker_port_resolver": (
                binding.container_id[:12] if binding else None),
            "resolver_matches_published": bool(
                binding and binding.container_id == container_id),
            "container_attribution": bool(
                ref.entity_id and binding
                and ref.entity_id == binding.container_id),
            "scanner_tools_call": sum(
                1 for line in logs.splitlines()
                if line.strip() == "REQ tools/call"),
            "tetragon_active": _run(
                ["systemctl", "is-active", "tetragon"]).stdout.strip(),
            "tetragon_version": _run(
                ["tetra", "version"]).stdout.splitlines()[0]
            if _run(["tetra", "version"]).returncode == 0 else "unavailable",
            "tetragon_events_visible": tetra_ok,
            "tetragon_status_error": "" if tetra_ok else tetra_text[:240],
            "docker_image": args.image,
            "workdir": str(work),
        })
    finally:
        if not args.keep_container:
            _run(["docker", "rm", "-f", CONTAINER])
    failures = []
    if report["probe_status"] != "verified":
        failures.append(f"probe_status={report['probe_status']}")
    if report["protocol_version"] != "2026-07-28":
        failures.append(f"protocol={report['protocol_version']}")
    if report["poisoned"] != 1:
        failures.append(f"poisoned={report['poisoned']}")
    if report["canary_hits"]:
        failures.append(f"canary_hits={report['canary_hits']}")
    if report["scanner_tools_call"]:
        failures.append(f"scanner_tools_call={report['scanner_tools_call']}")
    if not report["resolver_matches_published"]:
        failures.append("docker port resolver mismatch")
    report["failures"] = failures
    text = json.dumps(report, ensure_ascii=False, indent=2)
    print(text)
    Path(args.report).write_text(text + "\n", encoding="utf-8")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
