"""Stateful AI-BOM service: jobs, settings, storage and auto-update scheduling."""
from __future__ import annotations

import copy
import os
import secrets
import shutil
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from agent_detector.aibom import offline_db, pipeline
from agent_detector.aibom.config import (
    AUTO_UPDATE_INTERVAL_HOURS,
    AUTO_UPDATE_KEY,
    DEFAULT_OSV_ECOSYSTEMS,
    KEEP_RUNS,
    SYNC_RETRY_BASE_SECONDS,
    SYNC_RETRY_MAX_SECONDS,
    AibomLayout,
    canonical_osv_ecosystem,
)
from agent_detector.aibom.errors import AibomBusyError, AibomError, AibomInputError
from agent_detector.aibom.toolchain import Toolchain
from agent_detector.aibom.util import (
    iso_time,
    parse_iso,
    read_json,
    read_json_safe,
    utc_now,
    write_json_atomic,
)

ProgressFn = Callable[[str], None]
ScanRunner = Callable[[Path, Path, ProgressFn], dict]
SetupRunner = Callable[[ProgressFn], dict]
SyncRunner = Callable[..., dict]

HIDDEN_DIR_NAMES = {
    ".git",
    ".venv",
    ".pytest_cache",
    ".mypy_cache",
    "__pycache__",
    "node_modules",
    "$RECYCLE.BIN",
    "System Volume Information",
}


class AibomService:
    def __init__(
        self,
        data_dir: Path | str,
        *,
        ecosystems: tuple[str, ...] | list[str] | None = None,
        clock: Callable[[], datetime] | None = None,
        toolchain: Toolchain | None = None,
        scan_runner: ScanRunner | None = None,
        setup_runner: SetupRunner | None = None,
        sync_runner: SyncRunner | None = None,
        keep_runs: int = KEEP_RUNS,
    ):
        self.layout = AibomLayout(Path(data_dir))
        self.clock = clock or utc_now
        self.toolchain = toolchain or Toolchain(self.layout)
        selected = [canonical_osv_ecosystem(item) for item in (ecosystems or DEFAULT_OSV_ECOSYSTEMS)]
        self.ecosystems = tuple(item for item in selected if item)
        self._scan_runner = scan_runner
        self._setup_runner = setup_runner
        self._sync_runner = sync_runner
        self.keep_runs = max(1, int(keep_runs))

        self._state_lock = threading.RLock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._started = False
        self._scheduler_thread: threading.Thread | None = None
        self._op_thread: threading.Thread | None = None
        self._operation: dict[str, Any] = self._idle_operation()
        self._config = self._load_config()
        self._latest = self._load_latest()
        loaded_state = read_json_safe(self.layout.sync_state, {})
        self._sync_state: dict[str, Any] = loaded_state if isinstance(loaded_state, dict) else {}

    # ------------------------------------------------------------------
    # lifecycle
    # ------------------------------------------------------------------
    def start(self) -> None:
        with self._state_lock:
            if self._started:
                return
            self._started = True
            self._stop.clear()
            thread = threading.Thread(
                target=self._auto_loop,
                name="aibom-auto-update",
                daemon=True,
            )
            self._scheduler_thread = thread
        thread.start()
        self._wake.set()

    def close(self) -> None:
        self._stop.set()
        self._wake.set()
        thread = self._scheduler_thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=3)
        with self._state_lock:
            self._started = False

    # ------------------------------------------------------------------
    # persistence
    # ------------------------------------------------------------------
    def _load_config(self) -> dict[str, Any]:
        data = read_json_safe(self.layout.config, {})
        if not isinstance(data, dict):
            data = {}
        return {AUTO_UPDATE_KEY: bool(data.get(AUTO_UPDATE_KEY, False))}

    def _load_latest(self) -> dict[str, Any] | None:
        data = read_json_safe(self.layout.latest, None)
        if isinstance(data, dict) and data.get("topology"):
            return data
        return None

    def _auto_enabled(self) -> bool:
        with self._state_lock:
            return bool(self._config.get(AUTO_UPDATE_KEY))

    def _now(self) -> datetime:
        current = self.clock()
        if current.tzinfo is None:
            current = current.replace(tzinfo=timezone.utc)
        return current.astimezone(timezone.utc)

    def _now_iso(self) -> str:
        return iso_time(self._now())

    def get_settings(self) -> dict[str, Any]:
        with self._state_lock:
            return {AUTO_UPDATE_KEY: bool(self._config.get(AUTO_UPDATE_KEY))}

    def set_auto_update(self, enabled: bool) -> dict[str, Any]:
        if not isinstance(enabled, bool):
            raise AibomInputError("自动更新开关必须是布尔值")
        with self._state_lock:
            self._config = {**self._config, AUTO_UPDATE_KEY: enabled}
            write_json_atomic(self.layout.config, self._config)
        self._wake.set()
        return self.get_settings()

    # ------------------------------------------------------------------
    # snapshots
    # ------------------------------------------------------------------
    def _idle_operation(self) -> dict[str, Any]:
        return {
            "kind": None,
            "running": False,
            "step": "就绪",
            "error": None,
            "started_at": None,
            "finished_at": None,
            "target_dir": None,
            "summary": {},
            "logs": [],
            "reason": None,
        }

    def _snapshot_operation_locked(self) -> dict[str, Any]:
        op = copy.deepcopy(self._operation)
        logs = op.get("logs") or []
        op["logs"] = logs[-8:]
        return op

    def _default_dir(self) -> str:
        with self._state_lock:
            latest = dict(self._latest) if self._latest else {}
        target = latest.get("target_dir")
        if isinstance(target, str) and target and Path(target).is_dir():
            return target
        return str(Path.home())

    def _latest_view(self) -> dict[str, Any] | None:
        with self._state_lock:
            latest = dict(self._latest) if self._latest else None
        if not latest:
            return None
        return {
            "run_id": latest.get("run_id"),
            "target_dir": latest.get("target_dir"),
            "finished_at": latest.get("finished_at"),
            "summary": latest.get("summary") or {},
        }

    def _offline_status(self, operation: dict[str, Any] | None = None) -> dict[str, Any]:
        meta = offline_db.read_sync_meta(self.layout.offline_db)
        cached = offline_db.cached_ecosystems(self.layout.offline_db)
        with self._state_lock:
            sync_state = dict(self._sync_state)
            current = operation if operation is not None else self._operation
        ready = (
            all(ecosystem in cached for ecosystem in self.ecosystems)
            and self.layout.kev_file.is_file()
        )
        running = bool(
            current.get("running")
            and (
                current.get("kind") == "sync"
                or (current.get("kind") == "setup" and "离线库" in str(current.get("step") or ""))
            )
        )
        kev_count = meta.get("kev_count")
        return {
            "ready": ready,
            "synced_at": meta.get("synced_at"),
            "ecosystems": cached,
            "kev_count": int(kev_count) if isinstance(kev_count, (int, float)) else 0,
            "running": running,
            "error": sync_state.get("last_error"),
            "retry_after": sync_state.get("retry_after"),
        }

    def state(self) -> dict[str, Any]:
        with self._state_lock:
            operation = self._snapshot_operation_locked()
            settings = {AUTO_UPDATE_KEY: bool(self._config.get(AUTO_UPDATE_KEY))}
        toolchain_status = self.toolchain.status()
        return {
            "toolchain": toolchain_status,
            "offline_db": self._offline_status(operation),
            "operation": operation,
            "latest": self._latest_view(),
            "settings": settings,
            "default_dir": self._default_dir(),
        }

    def get_topology(self) -> dict[str, Any] | None:
        with self._state_lock:
            latest = dict(self._latest) if self._latest else {}
        relative = latest.get("topology")
        if not relative:
            return None
        path = (self.layout.root / str(relative)).resolve()
        try:
            path.relative_to(self.layout.root.resolve())
        except ValueError as exc:
            raise AibomError("风险拓扑路径无效") from exc
        if not path.is_file():
            return None
        try:
            topology = read_json(path)
        except (OSError, ValueError) as exc:
            raise AibomError(f"读取风险拓扑失败: {exc}") from exc
        return topology if isinstance(topology, dict) else None

    def get_dossier(self) -> dict[str, Any] | None:
        with self._state_lock:
            latest = dict(self._latest) if self._latest else {}
        relative = latest.get("dossier")
        if not relative:
            return None
        path = (self.layout.root / str(relative)).resolve()
        try:
            path.relative_to(self.layout.root.resolve())
        except ValueError as exc:
            raise AibomError("评估报告路径无效") from exc
        if not path.is_file():
            return None
        try:
            dossier = read_json(path)
        except (OSError, ValueError) as exc:
            raise AibomError(f"读取评估报告失败: {exc}") from exc
        return dossier if isinstance(dossier, dict) else None

    # ------------------------------------------------------------------
    # operations
    # ------------------------------------------------------------------
    def _begin_operation(
        self,
        kind: str,
        *,
        target: str | None = None,
        reason: str | None = None,
    ) -> None:
        with self._state_lock:
            if self._operation.get("running"):
                raise AibomBusyError("已有 AI-BOM 任务正在进行，请稍后再试")
            operation = {
                "kind": kind,
                "running": True,
                "step": "准备中",
                "error": None,
                "started_at": self._now_iso(),
                "finished_at": None,
                "target_dir": target,
                "summary": {},
                "logs": [],
                "reason": reason,
            }
            self._operation = operation
            thread = threading.Thread(
                target=self._run_operation,
                args=(operation, kind, target, reason),
                name=f"aibom-{kind}",
                daemon=True,
            )
            self._op_thread = thread
        thread.start()

    def _set_step(self, operation: dict[str, Any], step: str) -> None:
        with self._state_lock:
            if self._operation is not operation:
                return
            operation["step"] = step
            logs = operation.setdefault("logs", [])
            logs.append(step)
            if len(logs) > 120:
                del logs[:-120]

    def _append_log(self, operation: dict[str, Any], line: str) -> None:
        with self._state_lock:
            if self._operation is not operation:
                return
            logs = operation.setdefault("logs", [])
            logs.append(line[-600:])
            if len(logs) > 120:
                del logs[:-120]

    def _run_operation(
        self,
        operation: dict[str, Any],
        kind: str,
        target: str | None,
        reason: str | None,
    ) -> None:
        summary: dict[str, Any] = {}
        error: str | None = None
        try:
            if kind == "scan":
                summary = self._execute_scan(operation, Path(str(target)))
            elif kind == "setup":
                summary = self._execute_setup(operation)
            elif kind == "sync":
                summary = self._execute_sync(operation, auto=reason == "auto")
            else:
                raise AibomError(f"未知任务类型: {kind}")
        except Exception as exc:  # noqa: BLE001 - surfaced through operation state
            error = str(exc).strip() or exc.__class__.__name__
            self._append_log(operation, error)
        with self._state_lock:
            if self._operation is operation:
                operation["running"] = False
                operation["finished_at"] = self._now_iso()
                operation["error"] = error
                operation["step"] = "失败" if error else "完成"
                if not error:
                    operation["summary"] = summary if isinstance(summary, dict) else {}
            if self._op_thread is threading.current_thread():
                self._op_thread = None
        self._wake.set()

    def _execute_scan(self, operation: dict[str, Any], target: Path) -> dict[str, Any]:
        if not target.exists():
            raise AibomInputError(f"工作目录不存在: {target}")
        if not target.is_dir():
            raise AibomInputError(f"路径不是目录: {target}")

        run_id = self._new_run_id()
        run_dir = self.layout.runs / run_id
        progress: ProgressFn = lambda step: self._set_step(operation, step)
        if self._scan_runner is not None:
            result = self._scan_runner(target, run_dir, progress)
        else:
            result = pipeline.run_pipeline(
                target,
                run_dir,
                toolchain=self.toolchain,
                layout=self.layout,
                progress=progress,
                clock=self.clock,
            )
        if not isinstance(result, dict):
            result = {}
        summary = result.get("summary") or {}
        if not isinstance(summary, dict):
            summary = {}
        scan_meta = result.get("scan_meta") or {}
        if not isinstance(scan_meta, dict):
            scan_meta = read_json_safe(run_dir / "scan_meta.json", {}) or {}
        finished_at = str(scan_meta.get("finished_at") or self._now_iso())
        latest = {
            "run_id": run_id,
            "target_dir": str(target),
            "finished_at": finished_at,
            "summary": summary,
            "topology": f"runs/{run_id}/risk_topology.json",
        }
        if (run_dir / "redteam_dossier.json").is_file():
            latest["dossier"] = f"runs/{run_id}/redteam_dossier.json"
        with self._state_lock:
            write_json_atomic(self.layout.latest, latest)
            self._latest = latest
        self._cleanup_runs(run_id)
        return summary

    def _execute_setup(self, operation: dict[str, Any]) -> dict[str, Any]:
        progress: ProgressFn = lambda step: self._set_step(operation, step)
        if self._setup_runner is not None:
            result = self._setup_runner(progress)
        else:
            self.toolchain.setup(progress)
            meta = self._do_sync(force=False, progress=progress)
            result = {
                "ecosystems": len(meta.get("osv_ecosystems") or []),
                "kev_count": int(meta.get("kev_count") or 0),
            }
        self.toolchain.invalidate()
        return result if isinstance(result, dict) else {}

    def _execute_sync(self, operation: dict[str, Any], *, auto: bool) -> dict[str, Any]:
        progress: ProgressFn = lambda step: self._set_step(operation, step)
        attempt_at = self._now()
        try:
            meta = self._do_sync(force=True, progress=progress)
        except Exception as exc:
            if auto:
                self._record_sync_failure(attempt_at, str(exc))
            raise
        self._clear_sync_failure(attempt_at, auto=auto)
        return {
            "ecosystems": len(meta.get("osv_ecosystems") or []),
            "kev_count": int(meta.get("kev_count") or 0),
        }

    def _do_sync(self, *, force: bool, progress: ProgressFn) -> dict[str, Any]:
        if self._sync_runner is not None:
            return self._sync_runner(
                self.layout.offline_db,
                self.ecosystems,
                force=force,
                progress=progress,
                now=self.clock,
            )
        return offline_db.sync_databases(
            self.layout.offline_db,
            self.ecosystems,
            force=force,
            progress=progress,
            now=self.clock,
        )

    def _record_sync_failure(self, attempt_at: datetime, error: str) -> None:
        with self._state_lock:
            previous = dict(self._sync_state)
            try:
                failure_count = int(previous.get("failure_count") or 0) + 1
            except (TypeError, ValueError):
                failure_count = 1
            delay = min(
                SYNC_RETRY_MAX_SECONDS,
                SYNC_RETRY_BASE_SECONDS * (2 ** max(0, failure_count - 1)),
            )
            state = {
                "last_attempt_at": iso_time(attempt_at),
                "last_error": error,
                "failure_count": failure_count,
                "retry_after": iso_time(attempt_at + timedelta(seconds=delay)),
            }
            write_json_atomic(self.layout.sync_state, state)
            self._sync_state = state

    def _clear_sync_failure(self, attempt_at: datetime, *, auto: bool) -> None:
        if not auto:
            return
        with self._state_lock:
            state = {
                "last_attempt_at": iso_time(attempt_at),
                "last_error": None,
                "failure_count": 0,
                "retry_after": None,
            }
            write_json_atomic(self.layout.sync_state, state)
            self._sync_state = state

    def _new_run_id(self) -> str:
        return self._now().strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(2)

    def _cleanup_runs(self, current_run_id: str) -> None:
        root = self.layout.runs
        if not root.is_dir():
            return
        try:
            directories = [path for path in root.iterdir() if path.is_dir()]
            directories.sort(key=lambda path: path.stat().st_mtime, reverse=True)
        except OSError:
            return
        keep = set(path.name for path in directories[: self.keep_runs])
        keep.add(current_run_id)
        for path in directories:
            if path.name in keep:
                continue
            shutil.rmtree(path, ignore_errors=True)

    def start_scan(self, directory: str) -> dict[str, Any]:
        text = str(directory or "").strip().strip('"').strip("'")
        if not text:
            raise AibomInputError("请选择或输入工作目录")
        if text.startswith("~"):
            text = os.path.expanduser(text)
        try:
            target = Path(text).expanduser().resolve()
        except OSError as exc:
            raise AibomInputError(f"无法解析路径: {exc}") from exc
        if not target.exists():
            raise AibomInputError(f"工作目录不存在: {target}")
        if not target.is_dir():
            raise AibomInputError(f"路径不是目录: {target}")
        if not self.toolchain.status().get("ready"):
            raise AibomInputError("运行环境尚未准备完成，请先准备运行环境")
        if not self._offline_status().get("ready"):
            raise AibomInputError("离线漏洞库尚未准备完成，请先准备运行环境")
        self._begin_operation("scan", target=str(target))
        return self.state()

    def start_setup(self) -> dict[str, Any]:
        self._begin_operation("setup")
        return self.state()

    # ------------------------------------------------------------------
    # auto update
    # ------------------------------------------------------------------
    def _next_auto_wait(self) -> float | None:
        if not self._auto_enabled():
            return None
        now = self._now()
        with self._state_lock:
            if self._operation.get("running"):
                return None
            sync_state = dict(self._sync_state)
        retry_after = parse_iso(sync_state.get("retry_after"))
        if retry_after is not None and retry_after > now:
            return (retry_after - now).total_seconds()
        meta = offline_db.read_sync_meta(self.layout.offline_db)
        last_synced = parse_iso(meta.get("synced_at"))
        if last_synced is not None:
            due_at = last_synced + timedelta(hours=AUTO_UPDATE_INTERVAL_HOURS)
            if due_at > now:
                return (due_at - now).total_seconds()
        return 0.0

    def maybe_run_auto_sync(self) -> bool:
        if not self._auto_enabled():
            return False
        now = self._now()
        with self._state_lock:
            if self._operation.get("running"):
                return False
            sync_state = dict(self._sync_state)
        retry_after = parse_iso(sync_state.get("retry_after"))
        if retry_after is not None and retry_after > now:
            return False
        meta = offline_db.read_sync_meta(self.layout.offline_db)
        last_synced = parse_iso(meta.get("synced_at"))
        if last_synced is not None:
            if now - last_synced < timedelta(hours=AUTO_UPDATE_INTERVAL_HOURS):
                return False
        try:
            self._begin_operation("sync", reason="auto")
        except AibomBusyError:
            return False
        return True

    def _auto_loop(self) -> None:
        while not self._stop.is_set():
            self._wake.clear()
            wait = self._next_auto_wait()
            if wait is None:
                self._wake.wait()
                continue
            if wait > 0:
                self._wake.wait(timeout=wait)
                continue
            if not self.maybe_run_auto_sync():
                self._wake.wait(timeout=60)

    # ------------------------------------------------------------------
    # directory browsing / tests
    # ------------------------------------------------------------------
    def list_directory(self, raw_path: str | None = None) -> dict[str, Any]:
        text = str(raw_path or "").strip().strip('"').strip("'")
        if text.startswith("~"):
            text = os.path.expanduser(text)
        if not text:
            text = self._default_dir()
        try:
            target = Path(text).expanduser().resolve()
        except OSError as exc:
            raise AibomInputError(f"无法解析路径: {exc}") from exc
        if not target.exists():
            raise AibomInputError("目录不存在")
        if not target.is_dir():
            raise AibomInputError("路径不是目录")
        try:
            entries = sorted(target.iterdir(), key=lambda entry: entry.name.lower())
        except PermissionError as exc:
            raise AibomInputError("没有权限读取该目录") from exc
        except OSError as exc:
            raise AibomInputError(f"读取目录失败: {exc}") from exc

        directories: list[dict[str, str]] = []
        for entry in entries:
            name = entry.name
            if name.startswith(".") or name.startswith("$") or name in HIDDEN_DIR_NAMES:
                continue
            try:
                if entry.is_dir():
                    directories.append({"name": name, "path": str(entry)})
            except OSError:
                continue
        parent = target.parent
        result: dict[str, Any] = {
            "path": str(target),
            "parent": str(parent) if parent != target else None,
            "directories": directories,
        }
        if os.name == "nt":
            roots: list[str] = []
            try:
                if hasattr(os, "listdrives"):
                    roots = list(os.listdrives())
            except OSError:
                roots = []
            result["roots"] = roots
        return result

    def wait_for_idle(self, timeout: float = 5.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._state_lock:
                running = bool(self._operation.get("running"))
                thread = self._op_thread
            if not running and (thread is None or not thread.is_alive()):
                return True
            time.sleep(0.01)
        return False
