"""Network helpers for tool and offline-database downloads."""
from __future__ import annotations

import os
import shutil
import subprocess
import urllib.request
from pathlib import Path

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"
)


def proxy_value(env: dict[str, str]) -> str | None:
    for key in (
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "HTTP_PROXY",
        "http_proxy",
    ):
        value = env.get(key)
        if value:
            return value
    return None


def network_env(env: dict[str, str] | None = None) -> dict[str, str]:
    result = dict(os.environ if env is None else env)
    proxy = proxy_value(result)
    if proxy:
        result.setdefault("npm_config_proxy", proxy)
        result.setdefault("npm_config_https_proxy", proxy)
        result.setdefault("PIP_PROXY", proxy)
    return result


def download_file(
    url: str,
    destination: Path,
    *,
    timeout: int = 600,
    env: dict[str, str] | None = None,
    user_agent: str = USER_AGENT,
) -> None:
    """Download ``url`` to ``destination`` using curl when available.

    The caller is responsible for using a temporary destination and only
    replacing the live file after validation.
    """
    destination.parent.mkdir(parents=True, exist_ok=True)
    curl = shutil.which("curl")
    if curl:
        process = subprocess.run(
            [
                curl,
                "-fsSL",
                "--retry",
                "5",
                "--retry-all-errors",
                "--retry-delay",
                "3",
                "--connect-timeout",
                "30",
                "--max-time",
                str(timeout),
                "-o",
                str(destination),
                url,
            ],
            env=network_env(env),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout + 60,
        )
        if process.returncode != 0:
            detail = (process.stderr or process.stdout or "").strip()[-500:]
            raise RuntimeError(f"下载失败 ({process.returncode}): {detail or url}")
        return

    request = urllib.request.Request(url, headers={"User-Agent": user_agent})
    try:
        with urllib.request.urlopen(request, timeout=min(timeout, 120)) as response:
            with destination.open("wb") as handle:
                shutil.copyfileobj(response, handle, length=1024 * 1024)
    except Exception as exc:  # noqa: BLE001 - surface a compact message
        raise RuntimeError(f"下载失败: {exc}") from exc
