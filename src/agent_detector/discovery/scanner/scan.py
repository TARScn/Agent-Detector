"""Discovery orchestration: collect facts, run detectors, persist the inventory.

One scan is one short SQLite transaction; a failing detector is recorded as a
scan error instead of aborting the run (design section 2). After the component
assets are stored, the Agent inventory step builds the V0.2 view of the machine
— logical Agent assets, running instances, hook state and protection status.

Self-built agent discovery runs as its own isolated stage: resolve interpreter
processes to project directories, read AI-relevant dependency metadata, match
framework rules. A failure there degrades to a scan error like any detector.
"""
import hashlib
import logging
import os
import re
from collections import defaultdict
from pathlib import Path

from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from agent_detector.aggregation.scan_evidence import write_scan_evidence
from agent_detector.aggregation.trace_evidence import write_controlled_trace
from agent_detector.coverage import build_scan_coverage
from agent_detector.monitoring.collectors.host.process import collect_host_facts
from agent_detector.core.config import (CONTROLLED_TRACE_MAX_RECORDS,
                                        CONTROLLED_TRACE_PATH,
                                        DOCKER_ENABLED,
                                        DOCKER_MAX_CONTAINERS,
                                        DOCKER_PROBE_CACHE_TTL_S,
                                        MAX_PROBES, MAX_PROJECT_PROBES,
                                        MCP_PROBE_ALLOW_REMOTE,
                                        MCP_PROBE_MAX_ENDPOINTS,
                                        MCP_PROBE_TIMEOUT)
from agent_detector.discovery.sources.agents import LoadedMatrix
from agent_detector.discovery.scanner.build import build_detectors
from agent_detector.discovery.sources.deps import interest_names, scan_project_dependencies
from agent_detector.discovery.sources.frameworks import ApplicationBundle, detect_frameworks
from agent_detector.discovery.scanner.identity_shadow import write_identity_shadow
from agent_detector.discovery.scanner.inventory import InventoryBuilder
from agent_detector.discovery.scanner.registry import Detector
from agent_detector.discovery.scanner.resolver import resolve_projects, runtime_of
from agent_detector.discovery.sources.docker_agents import scan_docker_agents
from agent_detector.discovery.sources.docker_probe_cache import RepositoryStore
from agent_detector.discovery.sources.mcp import McpConfigReference, scan_mcp_configs
from agent_detector.core.enums import AssetType
from agent_detector.core.models import DetectedAsset, HostFacts
from agent_detector.discovery.probes.http import probe_facts
from agent_detector.discovery.probes.mcp_protocol import probe_mcp_endpoints
from agent_detector.discovery.sources.mcp_process import correlate_stdio_processes
from agent_detector.storage import (CoverageRepository, IdentityRepository,
                                    ScanRepository)
from agent_detector.storage.docker_probe_cache import DockerProbeCacheRepository

logger = logging.getLogger(__name__)


def run_scan(engine: Engine, active: bool = False,
             detectors: list[Detector] | None = None,
             home: Path | None = None,
             matrix: LoadedMatrix | None = None,
             framework_rules: list | None = None,
             client_rules: list | None = None,
             docker_enabled: bool = True,
             facts_provider=None) -> dict:
    """Compatibility entry point: the provider workflow owns the pipeline."""
    from agent_detector.application.workflows.scan_workflow import ScanWorkflow

    return ScanWorkflow(
        engine, detectors=detectors, home=home, matrix=matrix,
        framework_rules=framework_rules, client_rules=client_rules,
        docker_enabled=docker_enabled,
        facts_provider=facts_provider or collect_host_facts,
        trace_path=CONTROLLED_TRACE_PATH,
        trace_max_records=CONTROLLED_TRACE_MAX_RECORDS).run(active=active)


def _discover_self_built(facts: HostFacts,
                         framework_rules: list) -> tuple[list[ApplicationBundle], dict]:
    """Resolve → dependency scan → framework match; failures degrade to stats.

    Unresolved projects stay counted in the returned stats — the design
    forbids the discovery layer from silently dropping candidates.
    """
    try:
        candidates = sum(1 for proc in facts.processes
                         if runtime_of(proc) == "python" and not proc.container_id)
        truncated = MAX_PROJECT_PROBES > 0 and candidates >= MAX_PROJECT_PROBES
        projects = resolve_projects(facts)
        stats = {"projects": len(projects),
                 "projects_resolved": sum(1 for project in projects
                                          if project.resolver_status == "resolved"),
                 "candidate_processes": candidates,
                 "truncated": truncated}
        if not projects:
            return [], stats
        interest = interest_names({name for rule in framework_rules
                                   for name in (*rule.dependencies.any,
                                                *rule.dependencies.all)})
        components_by_project = scan_project_dependencies(projects, interest)
        processes_by_pid = {proc.pid: proc for proc in facts.processes}
        ports_by_pid: dict[int, list[int]] = defaultdict(list)
        for sock in facts.sockets:
            if sock.pid:
                ports_by_pid[sock.pid].append(sock.port)
        bundles = detect_frameworks(projects, components_by_project, framework_rules,
                                    facts.hostname, processes_by_pid=processes_by_pid,
                                    ports_by_pid=dict(ports_by_pid))
        return bundles, stats
    except Exception as exc:  # isolated like a failing detector
        logger.warning("self-built agent discovery failed: %s", exc)
        return [], {"projects": 0, "projects_resolved": 0,
                    "candidate_processes": 0, "truncated": False,
                    "error": str(exc)}


def _discover_docker(framework_rules: list, client_rules: list, hostname: str, *,
                     enabled: bool = True, cache_store=None,
                     engine_key: str = "local"
                     ) -> tuple[list[ApplicationBundle], list[DetectedAsset],
                               dict, dict]:
    """Docker channel stage, isolated like ``_discover_self_built``.

    The returned context carries the inventory guards: ``failed`` (the
    channel said nothing this round — error or disabled — so the absence of
    container assets proves nothing) plus the container ids seen and deep
    scanned, which drive the container branch of stale verification, and
    ``projects_seen`` from the list-level compose labels so a degraded round
    can still re-confirm a compose project's presence.
    """
    empty_ctx = {"failed": True, "containers_seen": set(),
                 "candidates_seen": set(), "projects_seen": set(),
                 "links": {}, "error": "disabled"}
    if not enabled or not DOCKER_ENABLED:
        return [], [], dict(empty_ctx), {"containers_total": 0, "candidates": 0,
                                         "agents": 0, "error": "disabled",
                                         "degraded": 0,
                                         "probe_cache": {"hits": 0, "misses": 0,
                                                         "stores": 0}}
    try:
        outcome = scan_docker_agents(framework_rules, hostname,
                                     client_rules=client_rules,
                                     probe_cache_store=cache_store,
                                     engine_key=engine_key)
    except Exception as exc:  # isolated like a failing detector
        logger.warning("docker discovery failed: %s", exc)
        return [], [], {**empty_ctx, "error": str(exc)}, {
            "containers_total": 0, "candidates": 0, "agents": 0,
            "error": str(exc)}
    projects_seen = set(outcome.projects_seen) | {
        link.get("compose_project") for link in outcome.container_links.values()
        if (link or {}).get("compose_project")}
    context = {"failed": bool(outcome.stats.get("error")),
               "containers_seen": set(outcome.containers_seen),
               "candidates_seen": set(outcome.candidates_seen),
               "projects_seen": projects_seen,
               "links": outcome.container_links,
               "degraded": int(outcome.stats.get("degraded") or 0),
               "error": outcome.stats.get("error")}
    return outcome.bundles, outcome.assets, context, outcome.stats


def _build_inventory(session: Session, merged: list[DetectedAsset], facts: HostFacts,
                     *, home: Path | None, matrix: LoadedMatrix | None,
                     app_links: dict[str, dict] | None = None,
                     failed_detectors: set[str] | None = None,
                     docker_context: dict | None = None,
                     coverage=None,
                     mcp_refs: list[McpConfigReference] | None = None,
                     ) -> tuple[list[dict], list[str], list[dict]]:
    """Agent-level view of the same scan; a failure here never voids the scan.

    Returns the inventory items, warnings and the presence observations for
    entities the scan did not see. The builder makes no status decision.
    """
    try:
        builder = InventoryBuilder(home=home, matrix=matrix)
        items = builder.apply_scan(session, merged, facts, app_links=app_links,
                                   failed_detectors=failed_detectors or set(),
                                   docker_context=docker_context,
                                   coverage=coverage,
                                   mcp_refs=mcp_refs)
        return items, builder.warnings, builder.observations
    except Exception as exc:
        logger.exception("agent inventory build failed")
        return [], [str(exc)], []


def _discover_mcp_configs(home: Path | None, bundles: list,
                          facts: HostFacts) -> tuple[list[McpConfigReference], dict]:
    """MCP config discovery as its own isolated stage (like the docker one).

    User-scope configs come from the home directory; project-scope configs
    from every project root the self-built stage resolved plus local process
    working directories. ``scan_mcp_configs`` already degrades per file, so a
    single broken config never fails the stage; the guard only trips when the
    stage itself crashes. The returned references carry no command/args/env —
    names, transport and sanitized endpoints only (contract C10).
    """
    try:
        roots: set[str] = set()
        for bundle in bundles:
            root = getattr(getattr(bundle, "project", None), "root", "")
            if root:
                roots.add(str(root))
        for proc in facts.processes:
            if proc.cwd and not proc.container_id:
                roots.add(proc.cwd)
        diagnostics: dict[str, str] = {}
        refs = scan_mcp_configs(home, project_roots=sorted(roots),
                                diagnostics=diagnostics)
        stats = {"refs": len(refs),
                 "roots": len(roots),
                 "stdio": sum(1 for ref in refs if ref.transport == "stdio"),
                 "network": sum(1 for ref in refs
                                if ref.transport not in ("stdio", "unknown")),
                 "files_unreadable": sum(1 for state in diagnostics.values()
                                         if state == "unreadable"),
                 "diagnostics": diagnostics}
        return refs, stats
    except Exception as exc:  # isolated like a failing detector
        logger.warning("mcp config discovery failed: %s", exc)
        return [], {"refs": 0, "roots": 0, "stdio": 0, "network": 0,
                    "files_unreadable": 0, "diagnostics": {},
                    "error": str(exc)}


def merge_assets(assets: list[DetectedAsset]) -> list[DetectedAsset]:
    """Fold detector output by stable asset_id, keeping every piece of evidence."""
    by_id: dict[str, DetectedAsset] = {}
    for asset in assets:
        current = by_id.get(asset.asset_id)
        if current is None:
            by_id[asset.asset_id] = asset
            continue
        current.states |= asset.states
        current.confidence = max(current.confidence, asset.confidence)
        current.evidence.extend(asset.evidence)
        for pid in asset.running_pids:
            if pid not in current.running_pids:
                current.running_pids.append(pid)
        for port in asset.listening_ports:
            if port not in current.listening_ports:
                current.listening_ports.append(port)
        if asset.version.confidence > current.version.confidence:
            current.version = asset.version
    return list(by_id.values())


_INFRA_SCOPES = frozenset({"compose", "container"})
_PROBE_SCOPE = "listen-port"


def _name_key(name: str) -> str:
    """Loose product-name key for cross-source matching: 'Dify' / 'dify' /
    'Open WebUI' / 'openwebui' collapse to one token string."""
    return re.sub(r"[^a-z0-9]+", "", name.lower())


def correlate_assets(assets: list[DetectedAsset]) -> list[DetectedAsset]:
    """Fold port-scoped HTTP-probe sightings into their infrastructure twin.

    The active probe anchors identity on ``listen-port:{port}``; the same
    deployment that Docker discovery keys as ``compose:{project}`` or
    ``container:{id}`` would otherwise stay two assets forever, because
    merge_assets only folds identical ids. Matching is by normalized product
    name on the same host: the probe's evidence and ports join the infra
    asset and the probe row disappears. An unmatched probe keeps its own row
    — a real sighting without a known backend is still evidence.
    """
    infra: dict[str, DetectedAsset] = {}
    for asset in assets:
        if asset.scope_kind in _INFRA_SCOPES:
            infra.setdefault(_name_key(asset.name), asset)
    if not infra:
        return assets
    kept: list[DetectedAsset] = []
    for asset in assets:
        twin = (infra.get(_name_key(asset.name))
                if asset.scope_kind == _PROBE_SCOPE else None)
        if twin is not None:
            twin.evidence.extend(asset.evidence)
            for port in asset.listening_ports:
                if port not in twin.listening_ports:
                    twin.listening_ports.append(port)
            continue
        kept.append(asset)
    return kept


def _rule_digests(*rule_groups) -> dict[str, str]:
    """Content digest per rule id; provenance for every claim."""
    digests: dict[str, str] = {}
    for rules in rule_groups:
        for rule in rules or ():
            try:
                payload = rule.model_dump_json()
            except AttributeError:
                payload = str(rule)
            digests[rule.id] = hashlib.sha256(
                payload.encode("utf-8")).hexdigest()[:48]
    return digests


def _inventory_entry(item: dict, entity_of: dict[str, str | None]) -> dict:
    """Agent-level scan row on the canonical key (detector ids stay internal)."""
    return {"entity_id": entity_of.get(item["asset_id"]),
            "agent_type": item["agent_type"], "name": item["name"],
            "protection_status": item["protection_status"],
            "hook_state": item["hook_state"],
            "container_id": item.get("container_id"),
            "origin": item.get("origin"),
            "capabilities": item["capabilities"],
            "llm_endpoints": item["llm_endpoints"],
            "instance_count": item["instance_count"]}


def _entity_summary(asset: DetectedAsset, entity_id: str | None) -> dict:
    return {"entity_id": entity_id, "name": asset.name,
            "asset_type": asset.asset_type.value,
            "states": sorted(state.value for state in asset.states),
            "confidence": asset.confidence, "version": asset.version.value,
            "version_source": asset.version.source.value,
            "running_pids": asset.running_pids,
            "listening_ports": asset.listening_ports, "detector": asset.detector}
