"""Offline vulnerability database and CISA KEV synchronization."""
from __future__ import annotations

import json
import tempfile
import urllib.parse
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Callable

from agent_detector.aibom.config import canonical_osv_ecosystem
from agent_detector.aibom.errors import AibomError
from agent_detector.aibom.net import download_file
from agent_detector.aibom.util import (
    iso_time,
    read_json_safe,
    utc_now,
    write_json_atomic,
)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OSV_DB_BASE = "https://osv-vulnerabilities.storage.googleapis.com"

DownloadFn = Callable[..., None]
ProgressFn = Callable[[str], None]


def osv_cache_root(offline_db: Path) -> Path:
    return offline_db / "osv-cache"


def osv_cache_file(offline_db: Path, ecosystem: str) -> Path:
    name = canonical_osv_ecosystem(ecosystem)
    return osv_cache_root(offline_db) / "osv-scalibr" / name / "all.zip"


def kev_file(offline_db: Path) -> Path:
    return offline_db / "raw" / "known_exploited_vulnerabilities.json"


def sync_meta_file(offline_db: Path) -> Path:
    return offline_db / "sync_meta.json"


def _clean_ecosystems(ecosystems: list[str] | tuple[str, ...]) -> list[str]:
    result: list[str] = []
    for value in ecosystems:
        canonical = canonical_osv_ecosystem(value)
        if canonical and canonical not in result:
            result.append(canonical)
    return result


def cached_ecosystems(offline_db: Path) -> list[str]:
    root = osv_cache_root(offline_db) / "osv-scalibr"
    if not root.is_dir():
        return []
    return sorted(
        path.name
        for path in root.iterdir()
        if path.is_dir() and (path / "all.zip").is_file()
    )


def read_sync_meta(offline_db: Path) -> dict:
    data = read_json_safe(sync_meta_file(offline_db), {})
    return data if isinstance(data, dict) else {}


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


def _valid_zip(path: Path) -> bool:
    return path.is_file() and zipfile.is_zipfile(path)


def _kev_count(path: Path) -> int:
    data = read_json_safe(path, {})
    if not isinstance(data, dict):
        return 0
    entries = data.get("vulnerabilities")
    return len(entries) if isinstance(entries, list) else 0


def download_kev(
    offline_db: Path,
    *,
    force: bool,
    download: DownloadFn = download_file,
) -> dict:
    target = kev_file(offline_db)
    if not force and target.is_file():
        data = read_json_safe(target, None)
        if isinstance(data, dict) and isinstance(data.get("vulnerabilities"), list):
            return {"count": len(data["vulnerabilities"]), "downloaded": False}

    temp = _temp_file(target)
    try:
        download(KEV_URL, temp, timeout=120)
        data = json.loads(temp.read_text(encoding="utf-8"))
        entries = data.get("vulnerabilities")
        if not isinstance(entries, list):
            raise ValueError("KEV JSON 缺少 vulnerabilities 列表")
        temp.replace(target)
        return {"count": len(entries), "downloaded": True}
    except Exception as exc:  # noqa: BLE001 - annotate the sync failure
        temp.unlink(missing_ok=True)
        raise AibomError(f"CISA KEV 下载失败: {exc}") from exc


def download_osv_database(
    offline_db: Path,
    ecosystem: str,
    *,
    force: bool,
    download: DownloadFn = download_file,
) -> dict:
    canonical = canonical_osv_ecosystem(ecosystem)
    target = osv_cache_file(offline_db, canonical)
    if not force and _valid_zip(target):
        return {
            "ecosystem": canonical,
            "downloaded": False,
            "bytes": target.stat().st_size,
        }

    url = f"{OSV_DB_BASE}/{urllib.parse.quote(canonical)}/all.zip"
    temp = _temp_file(target)
    try:
        download(url, temp, timeout=1800)
        with zipfile.ZipFile(temp) as archive:
            bad_member = archive.testzip()
            if bad_member:
                raise ValueError(f"zip 校验失败: {bad_member}")
        temp.replace(target)
        return {
            "ecosystem": canonical,
            "downloaded": True,
            "bytes": target.stat().st_size,
        }
    except Exception as exc:  # noqa: BLE001 - annotate the sync failure
        temp.unlink(missing_ok=True)
        # Keep any previous valid archive when a refresh fails.
        raise AibomError(f"OSV {canonical} 离线库下载失败: {exc}") from exc


def sync_databases(
    offline_db: Path,
    ecosystems: list[str] | tuple[str, ...],
    *,
    force: bool,
    download: DownloadFn = download_file,
    progress: ProgressFn | None = None,
    max_workers: int = 4,
    now: Callable[[], object] = utc_now,
) -> dict:
    """Download/refresh the configured OSV ecosystems and CISA KEV.

    Files are written to temporary paths and atomically replaced after
    validation. A failed refresh never destroys a previously valid archive.
    """
    offline_db.mkdir(parents=True, exist_ok=True)
    if progress:
        progress("下载离线漏洞库")

    failures: list[str] = []
    try:
        kev_result = download_kev(offline_db, force=force, download=download)
    except Exception as exc:  # noqa: BLE001 - continue with OSV and report together
        failures.append(str(exc))
        kev_result = {"count": _kev_count(kev_file(offline_db)), "downloaded": False}

    selected = _clean_ecosystems(ecosystems)

    def one(ecosystem: str) -> dict:
        try:
            return download_osv_database(
                offline_db,
                ecosystem,
                force=force,
                download=download,
            )
        except Exception as exc:  # noqa: BLE001
            return {"ecosystem": ecosystem, "error": str(exc)}

    if max_workers <= 1:
        osv_results = [one(ecosystem) for ecosystem in selected]
    else:
        with ThreadPoolExecutor(max_workers=min(max_workers, max(1, len(selected)))) as pool:
            osv_results = list(pool.map(one, selected))

    for result in osv_results:
        if result.get("error"):
            failures.append(str(result["error"]))

    if failures:
        raise AibomError("离线漏洞库更新失败: " + "；".join(failures))

    meta = {
        "synced_at": iso_time(now()),
        "osv_ecosystems": cached_ecosystems(offline_db),
        "kev_count": kev_result.get("count", _kev_count(kev_file(offline_db))),
        "osv_cache_dir": "osv-cache",
    }
    write_json_atomic(sync_meta_file(offline_db), meta)
    return meta
