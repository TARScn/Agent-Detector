"""Runtime descriptor for the hook bridge (stdlib only).

``agent-detector serve`` writes ``hook-runtime.json`` next to the token file.
The bridge reads it from an arbitrary Agent cwd instead of relying on the
service's environment or a cwd-relative token path. Both files are verified
before use: an attacker who can replace them could redirect every tool call to
a fake decision service or steal the token.
"""
from __future__ import annotations

import ipaddress
import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit


class RuntimeFileError(RuntimeError):
    """The runtime descriptor or its token file is missing or untrustworthy."""


@dataclass(frozen=True)
class HookRuntime:
    url: str
    token_file: str


def _check_private_file(path: Path, label: str) -> None:
    try:
        info = path.stat()
    except OSError as exc:
        raise RuntimeFileError(f"{label} 文件不可用：{path}（{exc}）") from exc
    if not stat.S_ISREG(info.st_mode):
        raise RuntimeFileError(f"{label} 不是普通文件：{path}")
    if os.name == "nt":  # stdlib cannot inspect Windows ACLs; path selection
        return          # is the protection there (user state directory).
    if info.st_uid != os.getuid():
        raise RuntimeFileError(f"{label} 文件属主不是当前用户：{path}")
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise RuntimeFileError(f"{label} 文件权限过宽（需要 0600）：{path}")


def check_loopback_url(url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise RuntimeFileError(f"runtime URL 协议不合法：{url}")
    host = (parts.hostname or "").strip().lower()
    if not host:
        raise RuntimeFileError(f"runtime URL 缺少主机：{url}")
    if host == "localhost":
        return
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise RuntimeFileError(f"runtime URL 不是回环地址：{url}") from exc
    if not address.is_loopback:
        raise RuntimeFileError(f"runtime URL 不是回环地址：{url}")


def load_runtime(path: str | os.PathLike[str]) -> HookRuntime:
    """Load and validate a runtime descriptor written by ``serve``."""
    runtime_path = Path(path).expanduser()
    _check_private_file(runtime_path, "runtime")
    try:
        raw = runtime_path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeFileError(f"runtime 文件无法解析：{exc}") from exc
    if not isinstance(data, dict):
        raise RuntimeFileError("runtime 文件根节点不是对象")
    url = str(data.get("url") or "").strip()
    token_file = str(data.get("token_file") or "").strip()
    if not url or not token_file:
        raise RuntimeFileError("runtime 文件缺少 url / token_file")
    check_loopback_url(url)
    token_path = Path(token_file).expanduser()
    if not token_path.is_absolute():
        raise RuntimeFileError(f"token_file 必须是绝对路径：{token_file}")
    _check_private_file(token_path, "token")
    return HookRuntime(url=url, token_file=str(token_path))


__all__ = ["HookRuntime", "RuntimeFileError", "check_loopback_url",
           "load_runtime"]