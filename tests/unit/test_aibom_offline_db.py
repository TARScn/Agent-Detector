"""Offline database sync tests (no network)."""
from __future__ import annotations

import io
import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import pytest

from agent_detector.aibom import offline_db
from agent_detector.aibom.errors import AibomError


def _zip_bytes(label: str) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("entry.json", json.dumps({"label": label}))
    return buffer.getvalue()


def _kev_bytes() -> bytes:
    return json.dumps(
        {"vulnerabilities": [{"cveID": "CVE-2020-11023"}]}
    ).encode("utf-8")


def test_sync_downloads_validates_and_skips_existing(tmp_path):
    calls: list[str] = []

    def fake_download(url: str, destination: Path, *, timeout: int = 0, **kwargs) -> None:
        calls.append(url)
        if "known_exploited" in url:
            destination.write_bytes(_kev_bytes())
        elif "/npm/" in url:
            destination.write_bytes(_zip_bytes("npm"))
        elif "/PyPI/" in url:
            destination.write_bytes(_zip_bytes("PyPI"))
        else:
            raise AssertionError(url)

    fixed_now = lambda: datetime(2026, 12, 21, 8, 0, tzinfo=timezone.utc)
    db = tmp_path / "offline-db"
    meta = offline_db.sync_databases(
        db,
        ["npm", "PyPI"],
        force=False,
        download=fake_download,
        max_workers=1,
        now=fixed_now,
    )
    assert meta["synced_at"] == "2026-12-21T08:00:00+00:00"
    assert meta["osv_ecosystems"] == ["PyPI", "npm"]
    assert meta["kev_count"] == 1
    assert offline_db.cached_ecosystems(db) == ["PyPI", "npm"]
    assert len(calls) == 3

    calls.clear()
    offline_db.sync_databases(
        db,
        ["npm", "PyPI"],
        force=False,
        download=fake_download,
        max_workers=1,
        now=fixed_now,
    )
    assert calls == []


def test_failed_refresh_preserves_existing_archives(tmp_path):
    db = tmp_path / "offline-db"
    original_npm = _zip_bytes("npm-old")
    original_kev = _kev_bytes()

    def seed(url: str, destination: Path, **kwargs) -> None:
        if "known_exploited" in url:
            destination.write_bytes(original_kev)
        elif "/npm/" in url:
            destination.write_bytes(original_npm)
        elif "/PyPI/" in url:
            destination.write_bytes(_zip_bytes("PyPI-old"))

    offline_db.sync_databases(
        db, ["npm", "PyPI"], force=False, download=seed, max_workers=1
    )
    npm_path = offline_db.osv_cache_file(db, "npm")
    kev_path = offline_db.kev_file(db)
    before_meta = offline_db.read_sync_meta(db)

    def failing(url: str, destination: Path, **kwargs) -> None:
        destination.write_bytes(b"partial")
        raise RuntimeError("network down")

    with pytest.raises(AibomError) as exc_info:
        offline_db.sync_databases(
            db, ["npm", "PyPI"], force=True, download=failing, max_workers=1
        )
    assert "network down" in str(exc_info.value)
    assert npm_path.read_bytes() == original_npm
    assert kev_path.read_bytes() == original_kev
    assert offline_db.read_sync_meta(db) == before_meta
    assert not list(db.rglob("*.part"))


def test_corrupt_zip_is_rejected_and_old_cache_kept(tmp_path):
    db = tmp_path / "offline-db"

    def good(url: str, destination: Path, **kwargs) -> None:
        if "known_exploited" in url:
            destination.write_bytes(_kev_bytes())
        else:
            destination.write_bytes(_zip_bytes("npm"))

    offline_db.sync_databases(
        db, ["npm"], force=False, download=good, max_workers=1
    )
    npm_path = offline_db.osv_cache_file(db, "npm")
    original = npm_path.read_bytes()

    def corrupt(url: str, destination: Path, **kwargs) -> None:
        if "known_exploited" in url:
            destination.write_bytes(_kev_bytes())
        else:
            destination.write_bytes(b"not a zip")

    with pytest.raises(AibomError) as exc_info:
        offline_db.sync_databases(
            db, ["npm"], force=True, download=corrupt, max_workers=1
        )
    assert "zip" in str(exc_info.value)
    assert npm_path.read_bytes() == original
    assert not list(db.rglob("*.part"))
