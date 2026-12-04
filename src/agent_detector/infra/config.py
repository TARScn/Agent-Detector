import json
import os
import secrets
import tempfile
from datetime import datetime, timezone
from pathlib import Path


def _env_flag(name: str, default: str = "0") -> bool:
    return os.getenv(name, default).strip().lower() in ("1", "true", "yes", "on")


def _env_choice(name: str, choices: tuple[str, ...], default: str) -> str:
    value = os.getenv(name, default).strip().lower()
    return value if value in choices else default


def _env_days(name: str, default: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError:
        value = default
    return min(max(value, 0), 3650)


DB_PATH = Path(os.getenv("AGENT_DETECTOR_DB", "./data/agent_detector.sqlite3"))
# P0-A identity shadow: write canonical host/engine/entity/process-birth rows
# beside the legacy inventory. Read paths stay on the old tables until P0-D.
# AGENT_DETECTOR_HOST_ID is read directly by HostIdentityStore (operator
# override); AGENT_DETECTOR_HOST_STATE_DIR relocates the identity state file.
IDENTITY_SHADOW_ENABLED = _env_flag("AGENT_DETECTOR_IDENTITY_SHADOW", "1")


def legacy_delete_enabled() -> bool:
    """P0-B: old hard-delete path is off unless an operator opts back in."""
    return _env_flag("AGENT_DETECTOR_LEGACY_DELETE", "0")
MAX_PROBES = max(0, min(int(os.getenv("AGENT_DETECTOR_MAX_PROBES", "20")), 100))
# Self-built agent discovery budget: python/node processes resolved to projects
# per scan (AGENT_DETECTOR_MAX_PROJECTS). Guards the project resolver against
# pathological process tables, like MAX_PROBES does for the HTTP prober.
MAX_PROJECT_PROBES = max(0, min(int(os.getenv("AGENT_DETECTOR_MAX_PROJECTS", "40")), 500))

# MCP protocol probe budget (active scans only): loopback HTTP/SSE endpoints
# get initialize + tools/list — never tools/call. Knobs clamp so a hostile or
# wedged endpoint cannot run away with the scan the way MAX_PROBES does.
MCP_PROBE_TIMEOUT = max(0.5, min(float(os.getenv("AGENT_DETECTOR_MCP_PROBE_TIMEOUT", "2.0")), 10.0))
MCP_PROBE_MAX_ENDPOINTS = max(0, min(int(os.getenv("AGENT_DETECTOR_MCP_PROBE_MAX_ENDPOINTS", "20")), 100))
MCP_PROBE_MAX_TOOLS = max(1, min(int(os.getenv("AGENT_DETECTOR_MCP_PROBE_MAX_TOOLS", "100")), 500))
# Remote MCP probing is opt-in: loopback is the default boundary, and a
# declared remote endpoint is reported as skipped unless an operator
# explicitly widens the probe scope.
MCP_PROBE_ALLOW_REMOTE = _env_flag("AGENT_DETECTOR_MCP_PROBE_ALLOW_REMOTE", "0")

# Docker channel (Docker Core): container discovery over the read-only Docker
# API (list/inspect/top/get_archive) — docker exec is never used. Knobs clamp
# like MAX_PROBES so a pathological daemon or a huge site-packages archive
# cannot run away with a scan.
DOCKER_ENABLED = _env_flag("AGENT_DETECTOR_DOCKER_ENABLED", "1")
DOCKER_TIMEOUT_S = min(max(float(os.getenv("AGENT_DETECTOR_DOCKER_TIMEOUT", "20")),
                           1.0), 300.0)
DOCKER_MAX_CONTAINERS = max(0, min(int(os.getenv("AGENT_DETECTOR_DOCKER_MAX_CONTAINERS",
                                                 "200")), 5000))
DOCKER_READ_MAX_BYTES = max(1024, min(int(os.getenv("AGENT_DETECTOR_DOCKER_READ_MAX_BYTES",
                                                    str(262144))), 16 * 1024 * 1024))
# Parse budget for a directory archive (site-packages enumeration). On npipe
# the whole tar flows either way — parse cap vs drain is a zero-sum split —
# so a generous budget costs nothing extra and keeps metadata complete for
# big trees (a dify venv measures ~2GB). The watchdog bounds the total.
DOCKER_ARCHIVE_BYTE_CAP = max(DOCKER_READ_MAX_BYTES,
                              min(int(os.getenv("AGENT_DETECTOR_DOCKER_ARCHIVE_BYTE_CAP",
                                                str(2 * 1024 * 1024 * 1024))),
                                  4 * 1024 * 1024 * 1024))
DOCKER_ARCHIVE_TIME_CAP_S = min(max(float(os.getenv("AGENT_DETECTOR_DOCKER_ARCHIVE_TIME_CAP",
                                                    "60")), 1.0), 600.0)
# Deep-probe cache (T1): archive reads / existence probes / site-packages
# enumeration are content-addressed by the container image's config digest —
# same digest, same image layers, same file contents — so results are reused
# across scans until this TTL lapses. 0 disables the cache and every scan
# re-reads the daemon (the pre-cache behaviour, which on a starved 2-core
# daemon meant stall-prone multi-minute scans).
DOCKER_PROBE_CACHE_TTL_S = min(max(float(os.getenv(
    "AGENT_DETECTOR_DOCKER_PROBE_CACHE_TTL", "86400")), 0.0), 7 * 86400.0)

MONITOR_INTERVAL = min(max(float(os.getenv("AGENT_DETECTOR_MONITOR_INTERVAL", "2.0")),
                           0.5), 60.0)
MONITOR_SUPPRESS_SECONDS = min(max(int(os.getenv("AGENT_DETECTOR_MONITOR_SUPPRESS", "300")),
                                   0), 86400)

# System behavior channel (behavior/audit + poll). See docs/syscall-monitoring.md.
BEHAVIOR_AUDIT_LOG = os.getenv("AGENT_DETECTOR_AUDIT_LOG", "/var/log/audit/audit.log")
BEHAVIOR_AUDIT_KEYS = tuple(key.strip() for key in os.getenv(
    "AGENT_DETECTOR_AUDIT_KEYS",
    "agent_detector_exec,agent_detector_file,agent_detector_read,"
    "agent_detector_net,agent_detector_kill").split(",") if key.strip())
BEHAVIOR_SUPPRESS_SECONDS = min(max(int(os.getenv("AGENT_DETECTOR_BEHAVIOR_SUPPRESS",
                                                  "300")), 0), 86400)
BEHAVIOR_INCLUDE_UNATTRIBUTED = _env_flag("AGENT_DETECTOR_BEHAVIOR_INCLUDE_UNATTRIBUTED")
BEHAVIOR_RETENTION_DAYS = min(max(int(os.getenv("AGENT_DETECTOR_BEHAVIOR_RETENTION_DAYS",
                                                "30")), 0), 3650)
# Factory defaults per behavior source: noisy observers expire quickly, the
# native hook keeps decisions for audit. Sources absent here fall back to
# BEHAVIOR_RETENTION_DAYS; operator overrides live in
# app_settings["behavior.retention_by_source"].
BEHAVIOR_RETENTION_BY_SOURCE = {
    "sysmon": 7,
    "auditd": 7,
    "tetragon": 7,
    "poll": 30,
    "netmon": 30,
    "native_hook": 90,
}
# Observation ledger retention per class (days); 0 disables cleanup for that
# class. Runtime overrides live in app_settings["observations.*_days"].
OBSERVATION_RETENTION_DAYS = {
    "raw_short": _env_days("AGENT_DETECTOR_OBSERVATION_RETENTION_RAW_SHORT", 30),
    "summary_long": _env_days("AGENT_DETECTOR_OBSERVATION_RETENTION_SUMMARY_LONG",
                              180),
    "evidence_audit": _env_days(
        "AGENT_DETECTOR_OBSERVATION_RETENTION_EVIDENCE_AUDIT", 365),
}
BEHAVIOR_MAX_EVENTS_PER_MINUTE = min(max(int(os.getenv(
        "AGENT_DETECTOR_BEHAVIOR_MAX_EVENTS_PER_MINUTE", "600")), 0), 100000)
BEHAVIOR_PATH_POLICY = _env_choice("AGENT_DETECTOR_BEHAVIOR_PATH_POLICY",
                                   ("full", "basename"), "full")
BEHAVIOR_STORE_ARGV = _env_flag("AGENT_DETECTOR_BEHAVIOR_STORE_ARGV")
# Operator-scoped ignore list: comma-separated process names (case-insensitive)
# whose facts are out of scope — counted and dropped before rules/attribution.
# Motivated by container healthcheck probes (pg_isready, redis-cli, ...): they
# re-exec every few seconds with a fresh pid, so the suppression window (which
# keys on pid by design) would otherwise store an exec+connect pair per run.
BEHAVIOR_IGNORE_PROCS = tuple(name.strip().lower() for name in os.getenv(
    "AGENT_DETECTOR_BEHAVIOR_IGNORE_PROC", "").split(",") if name.strip())
BEHAVIOR_POLL_INTERVAL = min(max(float(os.getenv("AGENT_DETECTOR_BEHAVIOR_POLL_INTERVAL",
                                                 "2.0")), 0.5), 60.0)
# P2 controlled trace: an operator-supplied JSONL file with runtime/protocol
# metadata. Empty = disabled; the detector never discovers or tails it on its own.
CONTROLLED_TRACE_PATH = os.getenv("AGENT_DETECTOR_CONTROLLED_TRACE", "").strip()
CONTROLLED_TRACE_MAX_RECORDS = min(max(int(os.getenv(
    "AGENT_DETECTOR_CONTROLLED_TRACE_MAX_RECORDS", "2000")), 0), 20000)
# eBPF channel (Tetragon): the JSON export file the tetragon service writes
# (--export-filename / /etc/tetragon/tetragon.conf.d/export-filename). The
# collector only ever tails this file; it never talks to the kernel itself.
TETRA_LOG = os.getenv("AGENT_DETECTOR_TETRA_LOG", "/var/log/tetragon/events.json")
# Event-loss heuristic: when a tail channel (tetragon/auditd) has produced no
# raw lines for this many seconds, the source is presumed down or dropping —
# the process registry is recalibrated from one live snapshot (merge
# semantics, event-fed exec_ids survive). 0 disables. A genuinely idle host
# triggers a recalibration too, which costs one snapshot and changes nothing.
PROCESS_RESEED_SECONDS = min(max(int(os.getenv(
    "AGENT_DETECTOR_PROCESS_RESEED_SECONDS", "900")), 0), 86400)
# Cross-process registry snapshot: the running collector atomically rewrites
# this file with its process registry; a standalone scan prefers it (when
# fresh) over a psutil one-shot so discovery sees the event-fed state. Same
# shared-file contract as HOOK_TOKEN/SYSMON_BOOKMARK below.
PROC_SNAPSHOT_PATH = Path(os.getenv("AGENT_DETECTOR_PROC_SNAPSHOT",
                                    str(DB_PATH.parent / "process-snapshot.json")))
PROC_SNAPSHOT_MAX_AGE = min(max(int(os.getenv(
    "AGENT_DETECTOR_PROC_SNAPSHOT_MAX_AGE", "120")), 1), 3600)
# Cross-process collector health: the running ingest service rewrites this
# file with its live counters (records, last event time, recalibrations) so
# the console — a separate process whose own ingest instance stays idle under
# the systemd deployment — can show the real collector state. Same
# shared-file contract as the snapshot above; the gate is a multiple of the
# one-minute write cadence.
COLLECTOR_STATUS_PATH = Path(os.getenv("AGENT_DETECTOR_COLLECTOR_STATUS",
                                       str(DB_PATH.parent / "collector-status.json")))
COLLECTOR_STATUS_MAX_AGE = min(max(int(os.getenv(
    "AGENT_DETECTOR_COLLECTOR_STATUS_MAX_AGE", "180")), 30), 3600)

# ---------------------------------------------------------------------------
# V0.2: control plane, hook bridge and policy (design sections 5, 6, 8)
# ---------------------------------------------------------------------------

# Where the console and the hook decision endpoint listen. The service binds
# to loopback by default: the decision endpoint is an internal API and must
# not be reachable from the network without an explicit decision.
WEB_HOST = os.getenv("AGENT_DETECTOR_HOST", "127.0.0.1")
WEB_PORT = max(1, min(int(os.getenv("AGENT_DETECTOR_PORT", "8787")), 65535))

# Hook bridge transport. ``serve`` writes the effective token and a runtime
# descriptor (URL + token-file path) into one owner-only state directory, so a
# bridge started from an arbitrary Agent cwd can find them without inheriting
# the service's environment. A Named Pipe with a user SID ACL is the planned
# desktop replacement (design section 8), not implemented yet.
STATE_DIR = Path(os.getenv("AGENT_DETECTOR_STATE_DIR",
                           str(DB_PATH.parent))).expanduser()
HOOK_URL = os.getenv("AGENT_DETECTOR_HOOK_URL",
                     f"http://127.0.0.1:{WEB_PORT}/internal/v1/hooks/decide")
HOOK_TOKEN_PATH = Path(os.getenv("AGENT_DETECTOR_HOOK_TOKEN_FILE",
                                 str(STATE_DIR / "hook.token"))).expanduser()
HOOK_RUNTIME_PATH = Path(os.getenv("AGENT_DETECTOR_HOOK_RUNTIME_FILE",
                                   str(STATE_DIR / "hook-runtime.json"))).expanduser()
# Outer budget written into the Agent's hook config (Claude Code kills the
# process after this). The bridge's own HTTP timeout is deliberately shorter
# so it can render a structured fail-closed answer before the Agent kills it.
HOOK_TIMEOUT_SECONDS = min(max(float(os.getenv("AGENT_DETECTOR_HOOK_TIMEOUT", "15")), 0.5), 30.0)
HOOK_HTTP_TIMEOUT_SECONDS = min(max(float(os.getenv("AGENT_DETECTOR_HOOK_HTTP_TIMEOUT", "8")), 0.5), 30.0)
# What the bridge does when the decision service cannot answer. "block" is the
# fail-closed default; "allow" is the audit-mode behaviour and is logged.
HOOK_FAILURE_MODE = _env_choice("AGENT_DETECTOR_HOOK_FAILURE_MODE",
                                ("block", "allow"), "block")

# Policy rules (packaged default + optional override directory) and the
# capability matrix that tells the UI what each Agent is supposed to support.
POLICY_DIR = os.getenv("AGENT_DETECTOR_POLICY_DIR", "")
AGENTS_FILE = os.getenv("AGENT_DETECTOR_AGENTS_FILE", "")
# Telemetry events at or above this risk raise a security alert.
ALERT_RISK_LEVEL = _env_choice("AGENT_DETECTOR_ALERT_RISK_LEVEL",
                               ("medium", "high", "critical"), "high")

# Windows Sysmon channel and connection event capture (design section 4.1).
SYSMON_CHANNEL = os.getenv("AGENT_DETECTOR_SYSMON_CHANNEL",
                           "Microsoft-Windows-Sysmon/Operational")
SYSMON_BOOKMARK = Path(os.getenv("AGENT_DETECTOR_SYSMON_BOOKMARK",
                                 str(DB_PATH.parent / "sysmon.bookmark.xml")))


def _atomic_private_write(path: Path, text: str) -> None:
    """Write a 0600 file atomically (temp file in the same directory)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    handle_fd, temp_name = tempfile.mkstemp(prefix=path.name + ".", dir=str(path.parent))
    try:
        with os.fdopen(handle_fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        try:
            os.chmod(temp_name, 0o600)
        except OSError:  # best effort: Windows ACLs ignore POSIX mode bits
            pass
        os.replace(temp_name, path)
    except BaseException:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _loopback_host(host: str) -> str:
    """Normalize the bind address to the address an Agent can actually dial."""
    host = (host or "").strip()
    if host in ("", "0.0.0.0"):
        return "127.0.0.1"
    if host in ("::", "::0", "0:0:0:0:0:0:0:0"):
        return "::1"
    return host


def _url_host(host: str) -> str:
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


def hook_token(*, create: bool = True) -> str:
    """Return the effective internal-API token; persist it when ``create``.

    The token only guards the loopback decision endpoint against other local
    processes; it is not a substitute for OS-level access control. When an
    operator supplies ``AGENT_DETECTOR_HOOK_TOKEN``, that value is the
    effective token and is written to the token file too — the bridge and the
    endpoint must agree on one value.
    """
    token = os.getenv("AGENT_DETECTOR_HOOK_TOKEN", "").strip()
    if token:
        if create:
            _atomic_private_write(HOOK_TOKEN_PATH, token)
        return token
    try:
        token = HOOK_TOKEN_PATH.read_text(encoding="utf-8").strip()
    except OSError:
        token = ""
    if token or not create:
        return token
    token = secrets.token_urlsafe(32)
    _atomic_private_write(HOOK_TOKEN_PATH, token)
    return token


def ensure_runtime_state(*, host: str, port: int) -> dict:
    """Publish the token and a bridge runtime descriptor for this service.

    The descriptor contains no secret: it points at the 0600 token file and
    carries the loopback URL. ``serve`` calls this once at startup, so hooks
    installed earlier keep working after a port change without rewriting each
    Agent's config.
    """
    token = hook_token(create=True)
    if not token:
        raise RuntimeError("无法生成 Hook 决策服务 Token")
    bind_host = _loopback_host(host)
    url = f"http://{_url_host(bind_host)}:{int(port)}/internal/v1/hooks/decide"
    runtime = {
        "url": url,
        "token_file": str(HOOK_TOKEN_PATH.resolve()),
        "pid": os.getpid(),
        "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "host": bind_host,
        "port": int(port),
    }
    _atomic_private_write(
        HOOK_RUNTIME_PATH,
        json.dumps(runtime, ensure_ascii=False, sort_keys=True) + "\n")
    return runtime
