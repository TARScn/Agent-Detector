"""Offline AI-BOM pipeline orchestration.

Stages: cdxgen BOM (plus best-effort AI asset scan) -> OSV offline match ->
multi-framework radar + generic static analysis -> evidence-aware fusion ->
ranked attack paths and redteam dossier.
"""
from __future__ import annotations

import os
from datetime import datetime
from pathlib import Path
from typing import Callable

from agent_detector.aibom import attack_paths, fusion, generic_analyzer, offline_db
from agent_detector.aibom.config import (
    DEFAULT_OSV_ECOSYSTEMS,
    AibomLayout,
    canonical_osv_ecosystem,
)
from agent_detector.aibom.errors import AibomError
from agent_detector.aibom.toolchain import Toolchain, run_command
from agent_detector.aibom.util import (
    iso_time,
    read_json,
    read_json_safe,
    utc_now,
    write_json_atomic,
)

ProgressFn = Callable[[str], None]


def _cdxgen_env() -> dict[str, str]:
    env = os.environ.copy()
    env["FETCH_LICENSE"] = "false"
    return env


SUPPORTED_OSV_ECOSYSTEMS = {
    canonical_osv_ecosystem(item) for item in DEFAULT_OSV_ECOSYSTEMS
}


def bom_ecosystems(bom: dict) -> set[str]:
    ecosystems: set[str] = set()
    for component in bom.get("components") or []:
        purl = str(component.get("purl") or "")
        if not purl.startswith("pkg:"):
            continue
        package_type = purl[4:].split("/", 1)[0].split("@", 1)[0]
        if package_type:
            ecosystem = canonical_osv_ecosystem(package_type)
            if ecosystem in SUPPORTED_OSV_ECOSYSTEMS:
                ecosystems.add(ecosystem)
    return ecosystems


def missing_ecosystem_caches(bom: dict, layout: AibomLayout) -> list[str]:
    return sorted(
        ecosystem
        for ecosystem in bom_ecosystems(bom)
        if ecosystem and not layout.osv_cache_file(ecosystem).is_file()
    )


def build_bom(
    target: Path,
    output: Path,
    toolchain: Toolchain,
    *,
    warnings: list[str] | None = None,
) -> dict:
    target = target.resolve()
    if not target.exists():
        raise AibomError(f"工作目录不存在: {target}")
    if not target.is_dir():
        raise AibomError(f"路径不是目录: {target}")
    output.parent.mkdir(parents=True, exist_ok=True)
    command, _version = toolchain.cdxgen_command()
    # Never pass --profile appsec / --bom-audit / --include-formulation:
    # bom-audit can enable formulation and pull sensitive metadata into output.
    try:
        run_command(
            [
                *command,
                "-r",
                "--no-install-deps",
                "--evidence",
                "-o",
                str(output.resolve()),
                str(target),
            ],
            env=_cdxgen_env(),
            timeout=300,
        )
    except AibomError as exc:
        # Evidence/deep parsing can be very slow on large repositories. Fall
        # back to a fast manifest scan so the vulnerability flow still works.
        if output.exists():
            output.unlink()
        if warnings is not None:
            warnings.append(f"代码证据扫描未完成，已降级为快速清单扫描: {exc}")
        run_command(
            [
                *command,
                "-r",
                "--no-install-deps",
                "--no-babel",
                "-o",
                str(output.resolve()),
                str(target),
            ],
            env=_cdxgen_env(),
            timeout=300,
        )
    try:
        bom = read_json(output)
    except (OSError, ValueError) as exc:
        raise AibomError(f"无法解析 cdxgen 输出的 AI-BOM: {exc}") from exc
    if not bom.get("components"):
        raise AibomError("未在目标目录识别到依赖组件，请确认存在 package-lock.json、requirements.txt 等依赖清单")
    return bom


def build_ai_bom(target: Path, output: Path, toolchain: Toolchain) -> dict | None:
    """Best-effort AI asset scan; failures never block the main pipeline."""
    output.parent.mkdir(parents=True, exist_ok=True)
    try:
        command, _version = toolchain.cdxgen_command()
        proc = run_command(
            [
                *command,
                "-t",
                "ai",
                "-r",
                "--no-install-deps",
                "-o",
                str(output.resolve()),
                str(target.resolve()),
            ],
            env=_cdxgen_env(),
            timeout=300,
            check=False,
        )
    except AibomError:
        return None
    if proc.returncode != 0 or not output.is_file():
        return None
    try:
        data = read_json(output)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _merge_properties(left: list | None, right: list | None) -> list:
    merged: list = []
    seen: set[tuple[str, str]] = set()
    for item in [*(left or []), *(right or [])]:
        if not isinstance(item, dict):
            continue
        key = (str(item.get("name") or ""), str(item.get("value") or ""))
        if key in seen:
            continue
        seen.add(key)
        merged.append(dict(item))
    return merged


def _merge_evidence(left: dict | None, right: dict | None) -> dict | None:
    if not isinstance(left, dict):
        return right if isinstance(right, dict) else None
    if not isinstance(right, dict):
        return left
    merged = dict(left)
    for key, value in right.items():
        if key == "occurrences" and isinstance(value, list):
            existing = list(merged.get(key) or [])
            seen = {
                (str(item.get("location") or ""), item.get("line"), item.get("symbol"))
                for item in existing
                if isinstance(item, dict)
            }
            for item in value:
                if not isinstance(item, dict):
                    continue
                marker = (str(item.get("location") or ""), item.get("line"), item.get("symbol"))
                if marker not in seen:
                    existing.append(item)
                    seen.add(marker)
            merged[key] = existing[:100]
        elif key not in merged or not merged[key]:
            merged[key] = value
    return merged


def merge_ai_bom(bom: dict, ai_bom: dict | None) -> dict:
    if not isinstance(ai_bom, dict):
        return bom
    merged = {
        **bom,
        "components": [dict(item) for item in (bom.get("components") or []) if isinstance(item, dict)],
        "services": [dict(item) for item in (bom.get("services") or []) if isinstance(item, dict)],
    }
    index: dict[str, dict] = {}
    for item in merged["components"]:
        key = str(item.get("purl") or item.get("bom-ref") or "")
        if key:
            index[key] = item
    for raw in ai_bom.get("components") or []:
        if not isinstance(raw, dict):
            continue
        key = str(raw.get("purl") or raw.get("bom-ref") or "")
        if not key:
            continue
        existing = index.get(key)
        if existing is None:
            copied = dict(raw)
            merged["components"].append(copied)
            index[key] = copied
            continue
        existing["properties"] = _merge_properties(existing.get("properties"), raw.get("properties"))
        existing["evidence"] = _merge_evidence(existing.get("evidence"), raw.get("evidence"))
        if not existing.get("type") and raw.get("type"):
            existing["type"] = raw["type"]
        tags = list(existing.get("tags") or [])
        for tag in raw.get("tags") or []:
            if tag not in tags:
                tags.append(tag)
        if tags:
            existing["tags"] = tags

    service_index = {
        str(item.get("bom-ref") or item.get("name") or ""): item
        for item in merged["services"]
    }
    for raw in ai_bom.get("services") or []:
        if not isinstance(raw, dict):
            continue
        key = str(raw.get("bom-ref") or raw.get("name") or "")
        if not key:
            continue
        existing = service_index.get(key)
        if existing is None:
            copied = dict(raw)
            merged["services"].append(copied)
            service_index[key] = copied
            continue
        existing["properties"] = _merge_properties(existing.get("properties"), raw.get("properties"))
        if not existing.get("description") and raw.get("description"):
            existing["description"] = raw["description"]
    return merged


def run_osv(bom_path: Path, output: Path, toolchain: Toolchain, layout: AibomLayout) -> dict:
    env = os.environ.copy()
    env["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] = str(layout.osv_cache.resolve())
    command = [
        str(toolchain.osv_exe),
        "scan",
        "source",
        "--offline",
        "-L",
        str(bom_path.resolve()),
        "--all-packages",
        "--format=json",
        "--output-file",
        str(output.resolve()),
    ]
    proc = run_command(command, env=env, timeout=300, check=False)
    if proc.returncode not in (0, 1):
        detail = "\n".join(part.strip() for part in (proc.stderr, proc.stdout) if part and part.strip())
        suffix = f" — {detail[-700:]}" if detail else ""
        raise AibomError(f"osv-scanner 执行失败（exit {proc.returncode}）{suffix}")
    if not output.is_file():
        raise AibomError("osv-scanner 未生成结果文件")
    try:
        return read_json(output)
    except (OSError, ValueError) as exc:
        raise AibomError(f"无法解析 osv-scanner 输出: {exc}") from exc


def run_radar(
    target: Path,
    output: Path,
    toolchain: Toolchain,
    *,
    bom_path: Path | None = None,
) -> dict:
    worker = Path(__file__).resolve().with_name("radar_worker.py")
    python = toolchain.venv_python
    if not python.is_file():
        raise AibomError("agentic-radar 运行环境尚未准备，请先准备运行环境")
    command = [
        str(python),
        str(worker),
        "--repo",
        str(target.resolve()),
        "--out",
        str(output.resolve()),
    ]
    if bom_path is not None:
        command.extend(["--bom", str(bom_path.resolve())])
    run_command(command, timeout=300)
    try:
        return read_json(output)
    except (OSError, ValueError) as exc:
        raise AibomError(f"无法解析 agentic-radar 输出: {exc}") from exc


def run_fusion(
    bom: dict,
    osv_data: dict,
    radar: dict,
    *,
    layout: AibomLayout,
    output: Path,
    clock: Callable[[], datetime] = utc_now,
    target_root: Path | None = None,
) -> dict:
    kev_data = read_json_safe(layout.kev_file, {})
    if not isinstance(kev_data, dict):
        kev_data = {}
    sync_meta = offline_db.read_sync_meta(layout.offline_db)
    synced_at = str(sync_meta.get("synced_at") or "")
    offline_date = synced_at[:10] if len(synced_at) >= 10 else iso_time(clock())[:10]
    topology = fusion.build_topology(
        bom,
        fusion.load_osv(osv_data),
        radar,
        fusion.load_kev(kev_data),
        offline_db_date=offline_date,
        target_root=target_root,
    )
    write_json_atomic(output, topology)
    return topology


def run_pipeline(
    target: Path,
    run_dir: Path,
    *,
    toolchain: Toolchain,
    layout: AibomLayout,
    progress: ProgressFn | None = None,
    clock: Callable[[], datetime] = utc_now,
) -> dict:
    target = target.resolve()
    run_dir.mkdir(parents=True, exist_ok=True)
    warnings: list[str] = []

    if progress:
        progress("生成 AI-BOM")
    bom_path = run_dir / "aibom.cdx.json"
    bom = build_bom(target, bom_path, toolchain, warnings=warnings)
    ai_bom = build_ai_bom(target, run_dir / "aibom.ai.json", toolchain)
    if ai_bom is None:
        warnings.append("AI 资产补充扫描未生成结果，已使用主 BOM")
    merged_bom = merge_ai_bom(bom, ai_bom)

    missing = missing_ecosystem_caches(merged_bom, layout)
    if missing:
        raise AibomError(
            "离线漏洞库缺少以下生态缓存: "
            + ", ".join(missing)
            + "；请更新离线库后重试"
        )

    if progress:
        progress("匹配离线漏洞库")
    osv_path = run_dir / "osv.json"
    osv_data = run_osv(bom_path, osv_path, toolchain, layout)

    if progress:
        progress("分析 Agent 工具与 MCP")
    radar_path = run_dir / "radar_graph.json"
    radar = run_radar(target, radar_path, toolchain, bom_path=bom_path)
    generic = generic_analyzer.analyze_repo(target)
    analysis = generic_analyzer.merge_analysis(radar, generic)
    write_json_atomic(radar_path, analysis)
    warnings.extend(str(item) for item in analysis.get("warnings") or [])

    if progress:
        progress("融合风险拓扑")
    kev_data = read_json_safe(layout.kev_file, {})
    if not isinstance(kev_data, dict):
        kev_data = {}
    sync_meta = offline_db.read_sync_meta(layout.offline_db)
    synced_at = str(sync_meta.get("synced_at") or "")
    offline_date = synced_at[:10] if len(synced_at) >= 10 else iso_time(clock())[:10]
    graph = fusion.build_graph(
        merged_bom,
        fusion.load_osv(osv_data),
        analysis,
        fusion.load_kev(kev_data),
        offline_db_date=offline_date,
        target_root=target,
    )

    if progress:
        progress("生成危险路径")
    dossier = attack_paths.build_dossier(
        graph,
        analysis,
        generated_at=iso_time(clock()),
    )
    protected = {
        node_id
        for path in dossier.get("risk_paths") or []
        for node_id in path.get("chain") or []
    }
    topology = fusion.finalize_topology(graph, protected_nodes=protected)
    write_json_atomic(run_dir / "risk_topology.json", topology)
    write_json_atomic(run_dir / "redteam_dossier.json", dossier)

    summary = topology.get("meta", {}).get("summary") or {}
    scan_meta = {
        "target_dir": str(target),
        "finished_at": iso_time(clock()),
        "summary": summary,
        "warnings": warnings[:30],
    }
    write_json_atomic(run_dir / "scan_meta.json", scan_meta)
    if progress:
        progress("完成")
    return {
        "topology": topology,
        "dossier": dossier,
        "summary": summary,
        "scan_meta": scan_meta,
    }
