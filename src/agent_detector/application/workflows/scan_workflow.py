"""Scan workflow: providers collect, this workflow persists one generation."""
from __future__ import annotations

import logging
import os
from dataclasses import replace

from sqlalchemy.orm import Session, sessionmaker

from agent_detector.contracts.discovery import ScanContext
from agent_detector.domains.discovery.providers import default_providers
from agent_detector.infra.config import (CONTROLLED_TRACE_MAX_RECORDS,
                                         CONTROLLED_TRACE_PATH,
                                         DOCKER_ENABLED,
                                         DOCKER_MAX_CONTAINERS,
                                         DOCKER_PROBE_CACHE_TTL_S,
                                         MAX_PROJECT_PROBES,
                                         MCP_PROBE_MAX_ENDPOINTS)
from agent_detector.infra.db.repositories.coverage_repository import CoverageRepository
from agent_detector.infra.db.repositories.identity_repository import IdentityRepository
from agent_detector.infra.db.repositories.scan_repository import ScanRepository
from agent_detector.infra.db.tables import utc_now_iso

logger = logging.getLogger(__name__)


class ScanWorkflow:
    def __init__(self, engine, *, detectors=None, home=None, matrix=None,
                 framework_rules=None, manifests=None,
                 docker_enabled: bool = True, providers=None,
                 facts_provider=None, trace_path=None, trace_max_records=None,
                 tool_runtime=None, hook_inspector=None):
        if framework_rules is None:
            from agent_detector.domains.discovery.fingerprints.loader import load_rules
            framework_rules = load_rules().framework_rules
        self.engine = engine
        self.detectors = None if detectors is None else list(detectors)
        self.home = home
        self.matrix = matrix
        self.framework_rules = list(framework_rules)
        self.manifests = list(manifests or ())
        self.docker_enabled = docker_enabled
        self._providers = providers
        self._facts_provider = facts_provider
        self._trace_path = trace_path
        self._trace_max_records = trace_max_records
        self._tool_runtime = tool_runtime
        self._hook_inspector = hook_inspector

    def run(self, *, active: bool = False) -> dict:
        from agent_detector.application.workflows.scan.runner import _build_inventory
        from agent_detector.domains.discovery.stages import (
            _entity_summary, _inventory_entry, _rule_digests,
            correlate_assets, merge_assets)
        from agent_detector.application.workflows.scan.evidence import write_scan_evidence
        from agent_detector.application.workflows.scan.trace import write_controlled_trace
        from agent_detector.domains.coverage import build_scan_coverage
        from agent_detector.application.workflows.scan.identity_shadow import write_identity_shadow
        from agent_detector.infra.docker.probe_cache import RepositoryStore

        if self.detectors is None:
            self.detectors = []
        registry = self._providers or default_providers(
            detectors=self.detectors, manifests=self.manifests, active=active,
            docker_enabled=self.docker_enabled)

        with Session(self.engine) as session:
            scan_repo = ScanRepository(session)
            mode = "agent+traffic" if active else "agent"
            if self._facts_provider is None:
                from agent_detector.infra.process.inspector import collect_host_facts
                self._facts_provider = collect_host_facts
            facts = self._facts_provider()
            docker_scope_key = os.getenv("DOCKER_HOST", "").strip() or "local"
            cache_store = None
            if (self.docker_enabled and DOCKER_ENABLED
                    and DOCKER_PROBE_CACHE_TTL_S > 0):
                cache_store = RepositoryStore(sessionmaker(bind=self.engine))

            tool_runtime = self._tool_runtime
            resolved_hook_inspector = self._hook_inspector
            if tool_runtime is None:
                from agent_detector.domains.discovery.tools.runtime import ToolRuntime
                docker_session = None
                if self.docker_enabled and DOCKER_ENABLED:
                    from agent_detector.infra.docker.session import DockerScanSession
                    docker_session = DockerScanSession(cache_store=cache_store)
                if resolved_hook_inspector is None:
                    from agent_detector.application.workflows.scan.hook_inspector import (
                        HookInspectorAdapter)
                    resolved_hook_inspector = HookInspectorAdapter()
                tool_runtime = ToolRuntime(
                    hostname=facts.hostname, facts=facts, home=self.home,
                    active=active, docker_session=docker_session,
                    hook_inspector=resolved_hook_inspector)
            elif resolved_hook_inspector is None and hasattr(tool_runtime,
                                                             "hook_inspector"):
                resolved_hook_inspector = tool_runtime.hook_inspector()

            ctx = ScanContext(
                hostname=facts.hostname, home=self.home, active=active,
                docker_enabled=self.docker_enabled, facts=facts,
                matrix=self.matrix,
                framework_rules=tuple(self.framework_rules),
                manifests=tuple(self.manifests),
                docker_scope_key=docker_scope_key, session=session,
                cache_store=cache_store, tool_runtime=tool_runtime,
                hook_inspector=resolved_hook_inspector)
            contributions = []
            assets = []
            bundles = []
            mcp_refs: list = []
            stdio_hints: list = []
            enrichments: list = []
            docker_links: dict = {}
            containers_seen: set = set()
            candidates_seen: set = set()
            projects_seen: set = set()
            detector_statuses: dict[str, str] = {}
            for provider in registry.providers():
                ctx = replace(ctx, assets=tuple(assets), bundles=tuple(bundles),
                              mcp_refs=tuple(mcp_refs),
                              stdio_hints=tuple(stdio_hints),
                              enrichments=tuple(enrichments),
                              docker_links=dict(docker_links))
                contribution = provider.collect(ctx)
                contributions.append(contribution)
                assets.extend(contribution.assets)
                bundles.extend(contribution.bundles)
                mcp_refs.extend(contribution.mcp_refs)
                stdio_hints.extend(contribution.stdio_hints)
                enrichments.extend(contribution.enrichments)
                docker_links.update(contribution.docker_links)
                containers_seen |= set(contribution.containers_seen)
                candidates_seen |= set(contribution.candidates_seen)
                projects_seen |= set(contribution.projects_seen)
                detector_statuses.update(contribution.detector_statuses)

            errors = [error for contribution in contributions
                      for error in contribution.errors]
            for bundle in bundles:
                assets.append(bundle.asset)
                assets.extend(bundle.frameworks)
            merged = correlate_assets(merge_assets(assets))
            mcp_runs = [run for contribution in contributions
                        for run in contribution.mcp_runs]
            mcp_probes = [probe for contribution in contributions
                          for probe in contribution.mcp_probes]
            project_stats = _stats(contributions, "frameworks")
            docker_stats = _stats(contributions, "docker")
            docker_ctx = _docker_context(contributions)
            docker_ctx["links"] = {**(docker_ctx.get("links") or {}),
                                   **docker_links}
            docker_ctx["containers_seen"] = (
                set(docker_ctx.get("containers_seen") or ()) | containers_seen)
            docker_ctx["candidates_seen"] = (
                set(docker_ctx.get("candidates_seen") or ()) | candidates_seen)
            docker_ctx["projects_seen"] = (
                set(docker_ctx.get("projects_seen") or ()) | projects_seen)
            if docker_links or containers_seen:
                # The manifest channel proved the daemon answered this round.
                docker_ctx["failed"] = False
            mcp_stats = _mcp_stats(contributions)

            failed_detectors = {error["detector"] for error in errors}
            if project_stats.get("error"):
                failed_detectors.add("frameworks")
            if docker_ctx.get("failed"):
                failed_detectors.add("docker")
            if mcp_stats.get("error"):
                failed_detectors.add("mcp-config")
            if any(error["detector"] == "mcp-probe" for error in errors):
                failed_detectors.add("mcp-probe")

            # Create the row only after the provider phase: the insert pins
            # SQLite's write lock, and Docker collection can spend minutes on
            # image reads while the collector needs the same database.
            scan_id = scan_repo.create(mode)
            session.commit()
            docker_ctx["scope_key"] = docker_scope_key
            coverage_repo = CoverageRepository(session)
            coverage_scope_ids: dict[tuple[str, str], int] = {}
            coverage = None
            try:
                with session.begin_nested():
                    coverage = build_scan_coverage(
                        processes_count=len(facts.processes),
                        process_source=facts.process_source,
                        detector_names=[detector.name
                                        for detector in self.detectors]
                        + [manifest.detection_key
                           for manifest in self.manifests],
                        detector_statuses=detector_statuses,
                        failed_detectors=failed_detectors,
                        project_stats=project_stats,
                        docker_stats=docker_stats,
                        docker_ctx=docker_ctx,
                        docker_enabled=self.docker_enabled and DOCKER_ENABLED,
                        max_projects=MAX_PROJECT_PROBES,
                        max_containers=DOCKER_MAX_CONTAINERS,
                        docker_scope_key=docker_scope_key,
                        mcp_stats=mcp_stats,
                        mcp_probe_statuses={probe.ref.endpoint: probe.status
                                            for probe in mcp_probes},
                        mcp_probe_active=active and MCP_PROBE_MAX_ENDPOINTS > 0)
                    coverage_repo.add_graph(scan_id, coverage)
                    coverage_scope_ids = {
                        (row["scope_type"], row["scope_key"]): row["id"]
                        for row in coverage_repo.list_scopes(scan_id)}
            except Exception as exc:
                logger.exception("coverage build failed")
                errors.append({"detector": "coverage", "error": str(exc)})
                coverage = None

            agent_inventory, inventory_warnings, presence_observations = (
                _build_inventory(
                    session, merged, facts, home=self.home, matrix=self.matrix,
                    app_links={framework.asset_id: {
                        "app_id": bundle.app_id,
                        "app_name": bundle.project.name}
                        for bundle in bundles
                        for framework in bundle.frameworks},
                    failed_detectors=failed_detectors,
                    docker_context=docker_ctx,
                    coverage=coverage,
                    mcp_refs=mcp_refs,
                    enrichments=enrichments,
                    manifests=self.manifests))
            identity_shadow = write_identity_shadow(session, self.engine,
                                                    merged, facts)
            if identity_shadow.get("error"):
                errors.append({"detector": "identity-shadow",
                               "error": identity_shadow["error"]})
            try:
                trace_path = (CONTROLLED_TRACE_PATH if self._trace_path is None
                              else self._trace_path)
                trace_max = (CONTROLLED_TRACE_MAX_RECORDS
                             if self._trace_max_records is None
                             else self._trace_max_records)
                controlled_trace = write_controlled_trace(
                    session, scan_id=scan_id, assets=merged,
                    host_key=identity_shadow.get("host_key") or "unknown",
                    path=trace_path, max_records=trace_max)
            except Exception as exc:
                logger.exception("controlled trace ingest failed")
                errors.append({"detector": "controlled-trace",
                               "error": str(exc)})
                controlled_trace = {"enabled": bool(trace_path),
                                    "events": 0, "runtime": 0, "protocol": 0,
                                    "claims": 0, "unattributed": 0,
                                    "error": str(exc)}
            rule_digests = _rule_digests(self.framework_rules, self.manifests)
            try:
                evidence_stats = write_scan_evidence(
                    session, scan_id=scan_id, assets=merged,
                    inventory=agent_inventory,
                    coverage_summary=(coverage.summary()
                                      if coverage is not None else {}),
                    rule_digests=rule_digests,
                    framework_ids={rule.id for rule in self.framework_rules},
                    host_key=identity_shadow.get("host_key") or "unknown",
                    engine_key=identity_shadow.get("engine_key") or "unknown",
                    docker_scope_key=docker_scope_key,
                    coverage_scope_ids=coverage_scope_ids,
                    observations=presence_observations,
                    coverage=coverage,
                    mcp_refs=mcp_refs,
                    mcp_runs=mcp_runs,
                    mcp_probes=mcp_probes,
                    docker_context=docker_ctx)
            except Exception as exc:
                logger.exception("scan evidence ledger failed")
                errors.append({"detector": "evidence-ledger",
                               "error": str(exc)})
                evidence_stats = {"observations": 0, "claims": 0, "entities": 0,
                                  "statuses": {}, "error": str(exc)}
            candidates = evidence_stats.pop("removal_candidates", [])
            coverage_repo.record_candidates(scan_id, candidates)
            identities = IdentityRepository(session)
            entity_of = {asset.asset_id: identities.resolve_alias(asset.asset_id)
                         for asset in merged}
            stats = {
                "observations": {"processes": len(facts.processes),
                                 "listening_sockets": len(facts.sockets),
                                 "process_source": facts.process_source},
                "self_built": {**project_stats,
                               "applications": len(bundles),
                               "framework_assets": sum(len(b.frameworks)
                                                       for b in bundles)},
                "docker": docker_stats,
                "mcp": {**mcp_stats, "stdio_runs": len(mcp_runs),
                        "probes": len(mcp_probes),
                        "probes_verified": sum(1 for probe in mcp_probes
                                               if probe.status == "verified")},
                "detections": len(merged),
                "coverage": (coverage.summary() if coverage is not None
                             else {"scopes": 0}),
                "removal_candidates": len(candidates),
                "evidence": evidence_stats,
                "controlled_trace": controlled_trace,
                "identity_shadow": identity_shadow,
                "entity_inventory": [_inventory_entry(item, entity_of)
                                     for item in agent_inventory],
                "agent_instances": sum(item["instance_count"]
                                       for item in agent_inventory),
                "entity_summaries": [_entity_summary(asset,
                                                     entity_of.get(asset.asset_id))
                                     for asset in merged],
                "errors": errors + [{"detector": "inventory", "error": warning}
                                    for warning in inventory_warnings],
            }
            scan_repo.finish(scan_id, "completed", stats)
            session.commit()
            return {"scan_id": scan_id, "mode": mode, "status": "completed",
                    **stats}


def _stats(contributions, provider: str) -> dict:
    for contribution in contributions:
        if contribution.provider == provider:
            return dict(contribution.stats)
    return {}


def _docker_context(contributions) -> dict:
    for contribution in contributions:
        if contribution.provider == "docker":
            if contribution.context:
                return dict(contribution.context)
            return {"failed": True, "containers_seen": set(),
                    "candidates_seen": set(), "projects_seen": set(),
                    "links": {}, "error": "disabled"}
    return {"failed": True, "containers_seen": set(), "candidates_seen": set(),
            "projects_seen": set(), "links": {}, "error": "disabled"}


def _mcp_stats(contributions) -> dict:
    """Merge MCP diagnostics/stats across manifest, workspace and legacy stages."""
    refs = 0
    stdio = 0
    network = 0
    roots = 0
    unreadable = 0
    diagnostics: dict[str, str] = {}
    error: str | None = None
    for contribution in contributions:
        if contribution.provider not in ("manifests", "mcp-workspace",
                                         "mcp-config"):
            continue
        refs += len(contribution.mcp_refs)
        stdio += sum(1 for ref in contribution.mcp_refs
                     if ref.transport == "stdio")
        network += sum(1 for ref in contribution.mcp_refs
                       if ref.transport not in ("stdio", "unknown"))
        stats = contribution.stats or {}
        roots = max(roots, int(stats.get("roots") or 0))
        unreadable += int(stats.get("files_unreadable") or 0)
        diagnostics.update(stats.get("diagnostics") or {})
        if stats.get("error"):
            error = str(stats["error"])
    return {"refs": refs, "stdio": stdio, "network": network, "roots": roots,
            "files_unreadable": unreadable, "diagnostics": diagnostics,
            **({"error": error} if error else {})}


def run_scan_now(services, *, active: bool = False, docker: bool = True) -> dict:
    """Run one scan under the process-wide lock; return the API summary."""
    from sqlalchemy import func, select

    from agent_detector.application.queries.errors import ConflictError
    from agent_detector.infra.db.repositories.entity_repository import EntityRepository
    from agent_detector.infra.db.tables import ComponentRelationRow

    if not services.scan_lock.acquire(blocking=False):
        raise ConflictError("已有扫描在进行中")
    mode = "agent+traffic" if active else "agent"
    services.scan_run.started_at = utc_now_iso()
    services.scan_run.mode = mode
    try:
        from agent_detector.domains.discovery.manifest.loader import load_manifests
        manifests = load_manifests().manifests
        result = ScanWorkflow(services.engine, matrix=services.matrix,
                              manifests=manifests,
                              docker_enabled=docker).run(active=active)
        with services.session() as session:
            entities = EntityRepository(session).list_agents()
            components = session.scalar(
                select(func.count()).select_from(ComponentRelationRow).where(
                    ComponentRelationRow.valid_to.is_(None))) or 0
        return {"scan_id": result["scan_id"], "mode": result["mode"],
                "status": result["status"], "entities": len(entities),
                "components": int(components),
                "errors": result.get("errors", [])}
    finally:
        services.scan_run.started_at = None
        services.scan_lock.release()


__all__ = ["ScanWorkflow", "run_scan_now"]
