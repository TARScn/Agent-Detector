"""Local toolchain management for the AI-BOM pipeline."""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Callable, Mapping

from agent_detector.aibom.config import (
    AGENTIC_RADAR_VERSION,
    CDXGEN_MIN_NODE_MAJOR,
    CDXGEN_PACKAGE,
    CDXGEN_VERSION,
    OSV_VERSION,
    AibomLayout,
)
from agent_detector.aibom.errors import AibomError
from agent_detector.aibom.net import download_file, network_env

ProgressFn = Callable[[str], None]
STATUS_TTL_SECONDS = 10.0


def _output_tail(proc: subprocess.CompletedProcess[str], limit: int = 700) -> str:
    text = "\n".join(part.strip() for part in (proc.stdout, proc.stderr) if part and part.strip())
    return text[-limit:]


def run_command(
    cmd: list[str | Path],
    *,
    cwd: Path | None = None,
    env: Mapping[str, str] | None = None,
    timeout: int = 300,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    parts = [str(part) for part in cmd]
    try:
        proc = subprocess.run(
            parts,
            cwd=str(cwd) if cwd else None,
            env=dict(env) if env is not None else None,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except FileNotFoundError as exc:
        raise AibomError(f"找不到命令: {parts[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise AibomError(f"命令执行超时（{timeout}s）: {Path(parts[0]).name}") from exc
    except OSError as exc:
        raise AibomError(f"无法执行命令 {Path(parts[0]).name}: {exc}") from exc
    if check and proc.returncode != 0:
        detail = _output_tail(proc)
        message = f"命令执行失败（exit {proc.returncode}）: {Path(parts[0]).name}"
        if detail:
            message += f" — {detail}"
        raise AibomError(message)
    return proc


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _temp_file(target: Path) -> Path:
    target.parent.mkdir(parents=True, exist_ok=True)
    handle = tempfile.NamedTemporaryFile(
        dir=str(target.parent),
        prefix="." + target.name + ".",
        suffix=".part",
        delete=False,
    )
    handle.close()
    return Path(handle.name)


class Toolchain:
    def __init__(self, layout: AibomLayout, *, environ: Mapping[str, str] | None = None):
        self.layout = layout
        self.environ = dict(os.environ if environ is None else environ)
        self._status_lock = threading.Lock()
        self._status_cache: tuple[float, dict] | None = None

    def invalidate(self) -> None:
        with self._status_lock:
            self._status_cache = None

    def _which(self, name: str) -> str | None:
        return shutil.which(name, path=self.environ.get("PATH"))

    @property
    def node(self) -> str | None:
        explicit = self.environ.get("AIBOM_NODE", "").strip()
        return explicit or self._which("node")

    @property
    def cdxgen_dir(self) -> Path:
        explicit = self.environ.get("AIBOM_CDXGEN_DIR", "").strip()
        return Path(explicit).expanduser() if explicit else self.layout.cdxgen_dir

    @property
    def osv_exe(self) -> Path:
        explicit = self.environ.get("AIBOM_OSV_EXE", "").strip()
        return Path(explicit).expanduser() if explicit else self.layout.osv_exe

    @property
    def venv_python(self) -> Path:
        explicit = self.environ.get("AIBOM_VENV_PY", "").strip()
        return Path(explicit).expanduser() if explicit else self.layout.venv_python

    def node_version(self) -> str | None:
        node = self.node
        if not node:
            return None
        try:
            proc = run_command(
                [node, "--version"],
                timeout=10,
                check=False,
                env=self.environ,
            )
        except AibomError:
            return None
        if proc.returncode != 0:
            return None
        line = next((item.strip() for item in (proc.stdout or "").splitlines() if item.strip()), "")
        match = re.match(r"^v?(\d+)(?:\.\d+){0,2}", line)
        return line if match else None

    def node_major(self) -> int | None:
        version = self.node_version()
        if not version:
            return None
        match = re.match(r"^v?(\d+)", version)
        return int(match.group(1)) if match else None

    def node_ready(self) -> bool:
        major = self.node_major()
        return major is not None and major >= CDXGEN_MIN_NODE_MAJOR

    def _require_node(self) -> str:
        node = self.node
        if not node:
            raise AibomError(
                f"未检测到 Node.js，请先安装 Node.js {CDXGEN_MIN_NODE_MAJOR} 或更高版本"
            )
        version = self.node_version()
        if not version:
            raise AibomError("无法读取 Node.js 版本，请确认 Node.js 可正常执行")
        major = self.node_major()
        if major is None or major < CDXGEN_MIN_NODE_MAJOR:
            raise AibomError(
                f"Node.js 版本过低（当前 {version}，需要 >= {CDXGEN_MIN_NODE_MAJOR}）"
            )
        return node

    @property
    def cdxgen_package_dir(self) -> Path:
        return self.cdxgen_dir.joinpath("node_modules", *CDXGEN_PACKAGE.split("/"))

    def cdxgen_meta(self) -> dict | None:
        meta_path = self.cdxgen_package_dir / "package.json"
        if not meta_path.is_file():
            return None
        try:
            data = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def cdxgen_command(self) -> tuple[list[str], str]:
        node = self._require_node()
        meta = self.cdxgen_meta()
        if meta is None:
            raise AibomError("cdxgen 尚未安装，请先准备运行环境")
        bin_field = meta.get("bin")
        if isinstance(bin_field, dict):
            relative = (
                bin_field.get("cdxgen")
                or bin_field.get("aibom")
                or next(iter(bin_field.values()), None)
            )
        else:
            relative = bin_field
        if not relative:
            raise AibomError("cdxgen 安装不完整（缺少 bin 入口）")
        package_dir = self.cdxgen_package_dir
        return [node, str(package_dir / str(relative))], str(meta.get("version") or "")

    def osv_version(self) -> str | None:
        path = self.osv_exe
        if not path.is_file():
            return None
        try:
            proc = run_command([str(path), "--version"], timeout=20, check=False, env=self.environ)
        except AibomError:
            return None
        if proc.returncode != 0:
            return None
        lines = [line.strip() for line in (proc.stdout or "").splitlines() if line.strip()]
        return lines[0] if lines else "installed"

    def _radar_version(self) -> str | None:
        python = self.venv_python
        if not python.is_file():
            return None
        try:
            proc = run_command(
                [
                    str(python),
                    "-c",
                    "import importlib.metadata as m; print(m.version('agentic-radar'))",
                ],
                timeout=20,
                check=False,
                env=self.environ,
            )
        except AibomError:
            return None
        if proc.returncode != 0:
            return None
        version = (proc.stdout or "").strip()
        return version or None

    def _component_statuses(self) -> list[dict]:
        node = self.node
        node_version = self.node_version()
        node_major = None
        if node_version:
            match = re.match(r"^v?(\d+)", node_version)
            node_major = int(match.group(1)) if match else None
        meta = self.cdxgen_meta()
        if not node:
            cdxgen_ready, cdxgen_detail = False, "缺少 Node.js"
        elif node_version is None:
            cdxgen_ready, cdxgen_detail = False, "无法读取 Node.js 版本"
        elif node_major is None or node_major < CDXGEN_MIN_NODE_MAJOR:
            cdxgen_ready = False
            cdxgen_detail = (
                f"Node.js 版本过低（当前 {node_version}，需要 >= {CDXGEN_MIN_NODE_MAJOR}）"
            )
        elif meta is None:
            cdxgen_ready, cdxgen_detail = False, "未安装"
        elif str(meta.get("version") or "") != CDXGEN_VERSION:
            cdxgen_ready = False
            cdxgen_detail = f"版本不匹配（当前 {meta.get('version')}，需要 {CDXGEN_VERSION}）"
        else:
            cdxgen_ready, cdxgen_detail = True, str(meta.get("version"))

        osv_detail = self.osv_version()
        osv_ready = bool(osv_detail)
        if not osv_ready:
            osv_detail = "未安装" if not self.osv_exe.is_file() else "无法执行"

        radar_detail = self._radar_version()
        radar_ready = radar_detail == AGENTIC_RADAR_VERSION
        if not radar_ready:
            if radar_detail:
                radar_detail = f"版本不匹配（当前 {radar_detail}，需要 {AGENTIC_RADAR_VERSION}）"
            else:
                radar_detail = "未安装"

        return [
            {
                "key": "cdxgen",
                "label": "cdxgen",
                "ready": cdxgen_ready,
                "detail": cdxgen_detail,
            },
            {
                "key": "osv-scanner",
                "label": "osv-scanner",
                "ready": osv_ready,
                "detail": osv_detail,
            },
            {
                "key": "agentic-radar",
                "label": "agentic-radar",
                "ready": radar_ready,
                "detail": radar_detail,
            },
        ]

    def status(self, *, force: bool = False) -> dict:
        now = time.monotonic()
        with self._status_lock:
            cached = self._status_cache
            if not force and cached is not None and now - cached[0] < STATUS_TTL_SECONDS:
                return dict(cached[1])
        components = self._component_statuses()
        missing = [item["label"] for item in components if not item["ready"]]
        result = {"ready": not missing, "components": components, "missing": missing}
        with self._status_lock:
            self._status_cache = (now, result)
        return dict(result)

    def _require_npm(self) -> str:
        npm = self._which("npm")
        if not npm:
            raise AibomError("未检测到 npm，请先安装 Node.js/npm")
        return npm

    def _install_cdxgen(self, progress: ProgressFn | None) -> None:
        self._require_node()
        current = self.cdxgen_meta()
        if current is not None and str(current.get("version") or "") == CDXGEN_VERSION:
            return
        npm = self._require_npm()
        if progress:
            progress("安装 cdxgen")
        env = network_env(self.environ)
        target = self.cdxgen_dir
        run_command(
            [
                npm,
                "install",
                "--prefix",
                str(target),
                "--no-audit",
                "--no-fund",
                "--save-exact",
                "--ignore-scripts",
                f"{CDXGEN_PACKAGE}@{CDXGEN_VERSION}",
            ],
            env=env,
            timeout=900,
        )
        meta = self.cdxgen_meta()
        installed = str((meta or {}).get("version") or "")
        if installed != CDXGEN_VERSION:
            raise AibomError(
                f"cdxgen 安装版本不正确（期望 {CDXGEN_VERSION}，实际 {installed or '无'}）"
            )
        command, _ = self.cdxgen_command()
        proc = run_command([*command, "--version"], timeout=60, check=False, env=self.environ)
        if proc.returncode != 0:
            detail = _output_tail(proc)
            raise AibomError(
                "cdxgen 安装后无法执行"
                + (f": {detail}" if detail else "")
            )

    def _osv_platform_asset(self) -> tuple[str, str]:
        system = platform.system().lower()
        machine = platform.machine().lower()
        if system == "windows":
            return "osv-scanner_windows_amd64.exe", "windows"
        if system == "linux" and machine in {"x86_64", "amd64"}:
            return "osv-scanner_linux_amd64", "linux"
        raise AibomError(f"osv-scanner 暂不支持当前平台: {system}/{machine}")

    def _install_osv_scanner(self, progress: ProgressFn | None) -> None:
        if self.osv_version():
            return
        if progress:
            progress("安装 osv-scanner")
        asset, _ = self._osv_platform_asset()
        target = self.osv_exe
        target.parent.mkdir(parents=True, exist_ok=True)
        base = f"https://github.com/google/osv-scanner/releases/download/{OSV_VERSION}"
        env = network_env(self.environ)
        downloaded = False
        download_error: Exception | None = None
        try:
            sums_temp = _temp_file(target.parent / "osv-scanner_SHA256SUMS")
            try:
                download_file(
                    f"{base}/osv-scanner_SHA256SUMS",
                    sums_temp,
                    timeout=120,
                    env=self.environ,
                )
                expected = None
                for line in sums_temp.read_text(encoding="utf-8").splitlines():
                    parts = line.split()
                    if len(parts) >= 2 and parts[-1].lstrip("*") == asset:
                        expected = parts[0].strip()
                        break
                if not expected:
                    raise AibomError(f"{asset} 不在发布校验文件中")
            finally:
                sums_temp.unlink(missing_ok=True)

            archive = _temp_file(target.parent / asset)
            try:
                download_file(f"{base}/{asset}", archive, timeout=900, env=self.environ)
                actual = _sha256_file(archive)
                if actual.lower() != expected.lower():
                    raise AibomError(f"{asset} SHA256 校验失败")
                if os.name != "nt":
                    archive.chmod(0o755)
                archive.replace(target)
            finally:
                archive.unlink(missing_ok=True)
            downloaded = True
        except Exception as exc:  # noqa: BLE001 - fall back to go install
            download_error = exc
            downloaded = False

        if not downloaded:
            go = self._which("go")
            if not go:
                raise AibomError(
                    f"osv-scanner 下载失败且未找到 Go: {download_error}"
                )
            go_env = network_env(self.environ)
            go_env["GOBIN"] = str(target.parent)
            run_command(
                [
                    go,
                    "install",
                    "github.com/google/osv-scanner/v2/cmd/osv-scanner@v2.8.0",
                ],
                env=go_env,
                timeout=900,
            )
            sibling = target.parent / ("osv-scanner.exe" if os.name == "nt" else "osv-scanner")
            if not target.is_file() and sibling.is_file():
                sibling.replace(target)
            if not target.is_file():
                raise AibomError(
                    f"osv-scanner 安装失败: {download_error or '未生成可执行文件'}"
                )

        if not self.osv_version():
            raise AibomError("osv-scanner 安装后无法执行")

    def _install_radar(self, progress: ProgressFn | None) -> None:
        if self._radar_version() == AGENTIC_RADAR_VERSION:
            return
        if progress:
            progress("安装 agentic-radar")
        python = self.venv_python
        venv_root = python.parent.parent
        env = network_env(self.environ)
        if not python.is_file():
            run_command([sys.executable, "-m", "venv", str(venv_root)], timeout=180, env=env)
        proc = run_command(
            [
                str(python),
                "-m",
                "pip",
                "install",
                "--disable-pip-version-check",
                "--no-input",
                f"agentic-radar=={AGENTIC_RADAR_VERSION}",
            ],
            timeout=900,
            check=False,
            env=env,
        )
        if proc.returncode != 0 or self._radar_version() != AGENTIC_RADAR_VERSION:
            uv = self._which("uv")
            if not uv:
                detail = _output_tail(proc)
                raise AibomError(
                    "agentic-radar 安装失败"
                    + (f": {detail}" if detail else "")
                )
            run_command(
                [
                    uv,
                    "pip",
                    "install",
                    "--python",
                    str(python),
                    f"agentic-radar=={AGENTIC_RADAR_VERSION}",
                ],
                timeout=900,
                env=env,
            )
        version = self._radar_version()
        if version != AGENTIC_RADAR_VERSION:
            raise AibomError(
                f"agentic-radar 安装版本不正确（期望 {AGENTIC_RADAR_VERSION}，实际 {version or '无'}）"
            )

    def setup(self, progress: ProgressFn | None = None) -> dict:
        if progress:
            progress("检查运行环境")
        self._require_node()
        self._install_cdxgen(progress)
        self._install_osv_scanner(progress)
        self._install_radar(progress)
        self.invalidate()
        status = self.status(force=True)
        if not status["ready"]:
            missing = ", ".join(status.get("missing") or [])
            raise AibomError(f"运行环境尚未就绪: {missing}")
        return status
