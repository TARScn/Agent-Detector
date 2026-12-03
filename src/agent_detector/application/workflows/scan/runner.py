"""Compatibility scan entry point and the inventory persistence step."""
from __future__ import annotations

import logging
from pathlib import Path

from sqlalchemy.orm import Session

from agent_detector.application.workflows.scan.inventory import InventoryBuilder
from agent_detector.contracts.models import DetectedAsset, HostFacts
from agent_detector.domains.discovery.scanner.registry import Detector
from agent_detector.domains.discovery.sources.agents import LoadedMatrix

logger = logging.getLogger(__name__)


def run_scan(engine, active: bool = False,
             detectors: list[Detector] | None = None,
             home: Path | None = None,
             matrix: LoadedMatrix | None = None,
             framework_rules: list | None = None,
             manifests: list | None = None,
             docker_enabled: bool = True,
             facts_provider=None) -> dict:
    """Compatibility entry point: the provider workflow owns the pipeline."""
    from agent_detector.application.workflows.scan_workflow import ScanWorkflow
    from agent_detector.domains.discovery import stages

    if manifests is None and detectors is None:
        from agent_detector.domains.discovery.manifest.loader import load_manifests
        manifests = load_manifests().manifests

    return ScanWorkflow(
        engine, detectors=detectors, home=home, matrix=matrix,
        framework_rules=framework_rules, manifests=manifests,
        docker_enabled=docker_enabled,
        facts_provider=facts_provider or stages.collect_host_facts,
        trace_path=stages.CONTROLLED_TRACE_PATH,
        trace_max_records=stages.CONTROLLED_TRACE_MAX_RECORDS).run(active=active)


def _build_inventory(session: Session, merged: list[DetectedAsset],
                     facts: HostFacts, *, home: Path | None,
                     matrix: LoadedMatrix | None,
                     app_links: dict[str, dict] | None = None,
                     failed_detectors: set[str] | None = None,
                     docker_context: dict | None = None,
                     coverage=None, mcp_refs: list | None = None,
                     enrichments: list | None = None,
                     manifests: list | None = None
                     ) -> tuple[list[dict], list[str], list[dict]]:
    """Agent-level view of the same scan; a failure here never voids the scan."""
    try:
        builder = InventoryBuilder(home=home, matrix=matrix,
                                   manifests=manifests)
        items = builder.apply_scan(session, merged, facts, app_links=app_links,
                                   failed_detectors=failed_detectors or set(),
                                   docker_context=docker_context,
                                   coverage=coverage,
                                   mcp_refs=mcp_refs,
                                   enrichments=enrichments)
        return items, builder.warnings, builder.observations
    except Exception as exc:
        logger.exception("agent inventory build failed")
        return [], [str(exc)], []


__all__ = ["run_scan", "_build_inventory"]