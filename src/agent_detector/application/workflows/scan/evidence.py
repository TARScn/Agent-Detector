"""Turn one discovery scan into observations, claims and status snapshots.

P1 writes beside the legacy inventory: no legacy row changes. Claims are
positive discovery facts (installed/configured/running/product identity);
negative claims and removal verdicts remain P0-B candidates until the
reconfirmation loop is wired into the ledger.
"""
from __future__ import annotations

import json

from sqlalchemy import select

from agent_detector.infra.db.repositories.evidence_ledger import (EvidenceLedger,
                                                        running_claim_valid_to,
                                                        static_claim_valid_to)
from agent_detector.application.workflows.scan.state_resolver import (ABSENT, FAILED,
                                                       NOT_CHECKED, PRESENT,
                                                       ScopeRef,
                                                       entity_context,
                                                       invalidate_on_absence,
                                                       resolve)
from agent_detector.application.workflows.scan.projection import write_resolved
from agent_detector.contracts.enums import AssetState, AssetType, HookState
from agent_detector.contracts.models import DetectedAsset
from agent_detector.domains.discovery.sources.mcp import mcp_ref_id
from agent_detector.contracts.identity import canonical_json, digest
from agent_detector.domains.identity.entity import legacy_identity_for_asset
from agent_detector.infra.db.repositories.alert_repository import AlertRepository
from agent_detector.infra.db.repositories.component_repository import ComponentRepository
from agent_detector.infra.db.repositories.mcp_repository import McpConfigRefRepository
from agent_detector.infra.db.repositories.identity_repository import IdentityRepository
from agent_detector.infra.db.tables import (AgentInstanceRow,
                                           BehaviorEventRow,
                                           EntityAttributeRow,
                                           EntityLocationRow,
                                           McpToolSnapshotRow, utc_now_iso)

_EVIDENCE_STATE_CLASS = {
    AssetState.INSTALLED: ("E2", "package_metadata"),
    AssetState.CONFIGURED: ("E2", "config_probe"),
    AssetState.RUNNING: ("E3", "process_evidence"),
}
_HOOK_ORDER = (
    HookState.INSTALLED.value, HookState.PARTIAL.value,
    HookState.CONFLICT.value, HookState.NOT_INSTALLED.value,
    HookState.UNSUPPORTED.value, HookState.UNKNOWN.value,
)
# Snapshot vocabulary (P1): configuration presence only. HOOK_OBSERVED and
# ENFORCEMENT_VERIFIED require runtime evidence the scan does not have.
_SNAPSHOT_HOOK_STATE = {
    HookState.INSTALLED.value: "CONFIGURED",
    # PARTIAL/CONFLICT describe the configuration itself; do not collapse them
    # to UNKNOWN, otherwise the console cannot explain why protection is
    # conservative.
    HookState.PARTIAL.value: "PARTIAL",
    HookState.CONFLICT.value: "CONFLICT",
    HookState.NOT_INSTALLED.value: "NOT_CONFIGURED",
    HookState.UNSUPPORTED.value: "UNKNOWN",
    HookState.UNKNOWN.value: "UNKNOWN",
}


def _scope_for(asset: DetectedAsset, host_key: str, engine_key: str) -> str:
    if asset.scope_kind in ("compose", "container") \
            or asset.identity_scope.startswith("container:"):
        return engine_key or host_key
    return host_key


def _coverage_id(asset: DetectedAsset, docker_scope_key: str,
                 scope_ids: dict[tuple[str, str], int]) -> int | None:
    scope = asset.scope_kind
    if scope == "user-home":
        key = ("product_rule", asset.detector)
    elif scope == "project":
        key = ("project_candidate_universe", "scan")
    elif scope == "container":
        key = ("container_deep_scan", asset.identity_scope)
    elif scope == "compose":
        key = ("docker_engine_enumeration", docker_scope_key)
    else:
        return None
    return scope_ids.get(key)


def _closure_allowed(coverage, entity_id: str,
                     container_ids: dict[str, set[str]],
                     host_scoped: set[str], docker_scope_key: str) -> bool:
    """Dependency invalidation needs complete coverage for the entity's scopes."""
    if coverage is None:
        return False
    if entity_id in host_scoped:
        if not coverage.is_complete("project_candidate_universe", "scan",
                                    "application_presence"):
            return False
        if not coverage.is_complete("host_process_enumeration", "host",
                                    "process_inventory"):
            return False
    if entity_id in container_ids:
        if not coverage.is_complete("docker_engine_enumeration",
                                    docker_scope_key, "container_presence"):
            return False
        for container_id in container_ids[entity_id]:
            if container_id and not coverage.is_complete(
                    "container_deep_scan", container_id, "component_presence"):
                return False
    return True


def _write_claim(ledger: EvidenceLedger, *, scan_id: int, entity_id: str,
                 scope_key: str, predicate: str, object_ref: str,
                 evidence_class: str, method: str, asset: DetectedAsset,
                 rule_digests: dict[str, str],
                 coverage_scope_id: int | None,
                 valid_to: str | None = None) -> str:
    now = utc_now_iso()
    uid = f"scan:{scan_id}:{asset.asset_id}:{predicate}:{object_ref}"
    observation_id = ledger.record_observation(
        source="discovery", source_event_uid=uid, scope_key=scope_key,
        fact_type=predicate,
        payload={"asset_id": asset.asset_id, "name": asset.name,
                 "asset_type": asset.asset_type.value,
                 "detector": asset.detector,
                 "scope_kind": asset.scope_kind,
                 "identity_scope": asset.identity_scope,
                 "version": asset.version.value,
                 "version_source": asset.version.source.value,
                 "running_pids": list(asset.running_pids),
                 "predicate": predicate, "object": object_ref,
                 "states": sorted(state.value for state in asset.states)},
        observed_at=now, collection_run_id=scan_id,
        retention_class="summary_long")
    return ledger.add_claim(
        subject_ref=entity_id, predicate=predicate, object_ref=object_ref,
        evidence_class=evidence_class, verification_method=method,
        rule_id=asset.detector or "",
        rule_digest=rule_digests.get(asset.detector or "", ""),
        rule_generation=scan_id, collection_run_id=scan_id,
        coverage_scope_id=coverage_scope_id, observed_at=now,
        valid_from=now, valid_to=valid_to, observation_id=observation_id)


def _link_named_component(components: ComponentRepository, entity_id: str,
                          name: str, kind: str, claim_id: str, *,
                          relation_type: str, status: str,
                          version: str = "UNKNOWN",
                          version_source: str = "unknown") -> str:
    key = components.upsert_component(
        name, kind=kind, version=version, version_source=version_source)
    components.upsert_relation(
        entity_id, key, relation_type=relation_type, version=version,
        version_source=version_source, status=status,
        evidence_claim_id=claim_id)
    return key


def _link_component(components: ComponentRepository, entity_id: str,
                    asset: DetectedAsset, claim_id: str, *,
                    relation_type: str, status: str) -> str:
    name = (asset.name or "").split(" · ")[0].strip() or (asset.detector or "unknown")
    return _link_named_component(
        components, entity_id, name, asset.asset_type.value, claim_id,
        relation_type=relation_type, status=status,
        version=asset.version.value,
        version_source=asset.version.source.value)


def _write_mcp_refs(session, refs: list, host_key: str,
                    inventory_by_asset: dict, entity_by_asset: dict[str, str],
                    stats: dict, ledger: EvidenceLedger | None = None,
                    scan_id: int = 0, runs: list = (),
                    probes: list = (), docker_context: dict | None = None
                    ) -> None:
    """Upsert the scan stage's MCP config references, then fold in the
    runtime layers: stdio process correlations, protocol probe results,
    capability snapshots, and the candidate→confirmed upgrades.

    Identity is host + config path + server name, so the same server name in
    two clients never folds into one row. Entity attribution is best-effort:
    user-scope refs attach to the scanned client entity whose agent type
    matches the declaring client; project-scope refs stay unattached this
    round (their config_path keeps the project root for later matching). No
    command/args/env is persisted — the reference carries names, transport and
    sanitized endpoints only (contract C10).
    """
    if not refs:
        return
    type_entity: dict[str, str] = {}
    for asset_id, entity_id in entity_by_asset.items():
        item = inventory_by_asset.get(asset_id)
        agent_type = str((item or {}).get("agent_type") or "")
        if agent_type and entity_id:
            type_entity.setdefault(agent_type, entity_id)
    repository = McpConfigRefRepository(session)
    components = ComponentRepository(session)
    ref_ids: dict[tuple[str, str], str] = {}   # (config_path, name) -> ref_id
    entity_by_ref: dict[str, str] = {}
    for ref in refs:
        ref_id = mcp_ref_id(host_key, ref.config_path, ref.name)
        entity_id = _mcp_ref_entity(ref, type_entity)
        ref_ids[(ref.config_path, ref.name)] = ref_id
        repository.upsert_ref(
            ref_id=ref_id, entity_id=entity_id, client=ref.client,
            server_name=ref.name, scope=ref.scope, config_path=ref.config_path,
            transport=ref.transport, endpoint=ref.endpoint,
            enabled=ref.enabled, config_digest=ref.config_digest)
        if entity_id:
            entity_by_ref[ref_id] = entity_id
        if ledger is not None:
            ledger.record_observation(
                source="mcp", source_event_uid=f"mcp-ref:{scan_id}:{ref_id}",
                scope_key=host_key, fact_type="mcp.config_ref",
                payload=ref.to_dict(), observed_at=utc_now_iso(),
                collection_run_id=scan_id, retention_class="summary_long")

    confirmed_by_name = _mcp_invoked_server_names(session)
    probes_verified = 0
    probes_skipped = 0
    for ref in refs:
        ref_id = ref_ids[(ref.config_path, ref.name)]
        entity_id = entity_by_ref.get(ref_id, "")
        # stdio process correlation: statuses (+pids) are the persisted facts.
        run = next((item for item in runs
                    if item.ref.config_path == ref.config_path
                    and item.ref.name == ref.name), None)
        if run is not None:
            repository.set_run_status(ref_id, run.status, list(run.pids))
            if ledger is not None:
                ledger.record_observation(
                    source="mcp",
                    source_event_uid=f"mcp-run:{scan_id}:{ref_id}",
                    scope_key=host_key, fact_type="mcp.stdio_run",
                    payload={"ref": ref.to_dict(), "status": run.status,
                             "pids": list(run.pids)},
                    observed_at=utc_now_iso(), collection_run_id=scan_id,
                    retention_class="summary_long")
            if run.status == "correlated" and entity_id and ledger is not None:
                _write_mcp_claim(ledger, scan_id=scan_id, entity_id=entity_id,
                                 predicate="process_correlated",
                                 object_ref=f"mcp:{ref.name}",
                                 evidence_class="E3",
                                 method="process_correlation")
        # protocol probe: verified flips the DECLARES relation to confirmed.
        probe = _probe_for_ref(probes, ref)
        if probe is not None and probe.status == "verified":
            repository.set_probe_result(
                ref_id, probe_status=probe.status,
                protocol_version=probe.protocol_version,
                server_info=probe.server_info, detail=probe.detail,
                verified=True)
            _write_mcp_tool_snapshots(session, ref_id, ref, entity_id,
                                      probe.tools, probe.protocol_version)
            probes_verified += 1
            if entity_id:
                claim_id = None
                if ledger is not None:
                    claim_id = _write_mcp_claim(
                        ledger, scan_id=scan_id, entity_id=entity_id,
                        predicate="protocol_verified",
                        object_ref=f"mcp:{ref.name}", evidence_class="E3",
                        method="mcp_protocol_probe")
                _confirm_mcp_relation(components, entity_id, ref.name, claim_id)
        elif probe is not None:
            # Honest failure/skip state for this round; the last verified
            # identity stays available and is marked UNVERIFIED.
            repository.set_probe_result(ref_id, probe_status=probe.status,
                                        detail=probe.detail, verified=False)
            if probe.status == "skipped":
                probes_skipped += 1
        else:
            # Not probed this round (stdio, disabled, no endpoint): keep the
            # durable last-known identity, mark this round unverified.
            repository.set_probe_result(ref_id, probe_status="not_attempted",
                                        detail="本轮未探测", verified=False)
        if ledger is not None:
            from agent_detector.infra.db.tables import McpConfigRefRow
            row = session.get(McpConfigRefRow, ref_id)
            ledger.record_observation(
                source="mcp", source_event_uid=f"mcp-probe:{scan_id}:{ref_id}",
                scope_key=host_key, fact_type="mcp.probe",
                payload={
                    "ref": ref.to_dict(),
                    "status": (probe.status if probe is not None
                               else "not_attempted"),
                    "protocol_version": (probe.protocol_version
                                         if probe is not None else ""),
                    "server_info": (probe.server_info
                                    if probe is not None else ""),
                    "detail": (probe.detail if probe is not None else ""),
                    "tools": list(probe.tools) if probe is not None else [],
                    "last_verified_protocol_version":
                        (row.last_verified_protocol_version if row else ""),
                    "last_verified_server_info":
                        (row.last_verified_server_info if row else ""),
                    "last_verified_at": row.last_verified_at if row else None,
                },
                observed_at=utc_now_iso(), collection_run_id=scan_id,
                retention_class="summary_long")
        # Container attribution: a loopback endpoint whose published port
        # maps to a container proves the server runs there. No mapping means
        # no verdict (never guess from a name).
        if ref.transport != "stdio" and ref.endpoint:
            from agent_detector.application.workflows.scan.attribution import (
                container_entity_for_endpoint)
            container_entity = container_entity_for_endpoint(
                ref.endpoint, docker_context or {}, inventory_by_asset,
                entity_by_asset)
            if container_entity:
                _confirm_mcp_relation(components, container_entity,
                                      ref.name, None)
        # E5 join: real mcp.call events confirm the declared component even
        # without a probe (stdio servers). No new claim — the E5 event claims
        # already exist upstream (trace_evidence / hook decision).
        if entity_id and ref.name.casefold() in confirmed_by_name:
            _confirm_mcp_relation(components, entity_id, ref.name, None)
    stats["mcp_refs"] = len(refs)
    stats["mcp_probes_verified"] = probes_verified
    stats["mcp_probes_skipped"] = probes_skipped


def _probe_for_ref(probes: list, ref):
    """Shared-endpoint probe result for one reference.

    Refs sharing a URL share the network result, but a disabled ref must not
    inherit a sibling's verified status (or vice versa).
    """
    exact = next((item for item in probes
                  if item.ref.endpoint == ref.endpoint
                  and item.ref.name == ref.name), None)
    if exact is not None:
        return exact
    same = [item for item in probes if item.ref.endpoint == ref.endpoint]
    if not same:
        return None
    want_skipped = ref.enabled == "false"
    return next((item for item in same
                 if (item.status == "skipped") == want_skipped), same[0])


def _mcp_ref_entity(ref, type_entity: dict[str, str]) -> str:
    """Client entity for a user-scope ref; project-scope stays unattached."""
    if ref.scope != "user":
        return ""
    candidates = {ref.client, _LEGACY_CLIENT_TYPE.get(ref.client, "")}
    return next((type_entity[kind] for kind in sorted(candidates)
                 if kind and kind in type_entity), "")


_LEGACY_CLIENT_TYPE = {"claude_code": "claude_code", "cursor": "cursor",
                       "codex_cli": "codex_cli",
                       "copilot_cli": "copilot_cli"}


def _mcp_invoked_server_names(session) -> set[str]:
    """Server names with at least one real mcp.call event (E5), casefolded."""
    names = session.execute(
        select(BehaviorEventRow.mcp_server).distinct().where(
            BehaviorEventRow.mcp_server.is_not(None),
            BehaviorEventRow.mcp_server != "")).scalars().all()
    return {str(name).casefold() for name in names}


def _confirm_mcp_relation(components: ComponentRepository, entity_id: str,
                          server_name: str, claim_id: str | None) -> None:
    """Flip one MCP DECLARES relation from candidate to confirmed."""
    key = components.upsert_component(server_name, kind="MCP_SERVER")
    components.upsert_relation(entity_id, key, relation_type="DECLARES",
                               status="confirmed", evidence_claim_id=claim_id)


def _write_mcp_tool_snapshots(session, ref_id: str, ref, entity_id: str,
                              tools: tuple[dict, ...],
                              protocol_version: str) -> int:
    """Capability snapshot per listed tool, with poisoning/drift findings.

    Hashes and non-sensitive counters are persisted; the raw description is
    never stored. ``hash_version`` lets the first scan after the raw-hash
    semantics change refresh old rows without firing a one-time drift alert.
    """
    now = utc_now_iso()
    existing = {row.tool_name: row for row in session.scalars(
        select(McpToolSnapshotRow).where(McpToolSnapshotRow.ref_id == ref_id))}
    written = 0
    for tool in tools:
        name = tool["name"]
        hidden = int(tool.get("hidden_chars") or 0)
        indicators = tool.get("injection_indicators") or {}
        injection_json = json.dumps(indicators, ensure_ascii=False,
                                    sort_keys=True)
        poisoned = bool(tool.get("poisoned") or hidden or indicators)
        row = existing.get(name)
        if row is None:
            session.add(McpToolSnapshotRow(
                ref_id=ref_id, tool_name=name,
                desc_hash=tool["desc_hash"], schema_hash=tool["schema_hash"],
                protocol_version=protocol_version, hidden_chars=hidden,
                injection_json=injection_json, hash_version=2,
                first_seen=now, last_seen=now))
            if poisoned:
                _raise_mcp_tool_alert(
                    session, kind="mcp_tool_poisoning", ref=ref, ref_id=ref_id,
                    entity_id=entity_id, tool=tool, prev_desc_hash="")
        else:
            previous_hash = row.desc_hash
            previous_version = int(row.hash_version or 1)
            desc_changed = previous_hash != tool["desc_hash"]
            schema_changed = row.schema_hash != tool["schema_hash"]
            row.desc_hash = tool["desc_hash"]
            row.schema_hash = tool["schema_hash"]
            row.protocol_version = protocol_version
            row.hidden_chars = hidden
            row.injection_json = injection_json
            row.hash_version = 2
            row.last_seen = now
            if desc_changed or schema_changed:
                row.last_changed_at = now
            if desc_changed and previous_version >= 2:
                _raise_mcp_tool_alert(
                    session, kind="mcp_tool_drift", ref=ref, ref_id=ref_id,
                    entity_id=entity_id, tool=tool,
                    prev_desc_hash=previous_hash,
                    schema_changed=schema_changed)
            if poisoned:
                _raise_mcp_tool_alert(
                    session, kind="mcp_tool_poisoning", ref=ref, ref_id=ref_id,
                    entity_id=entity_id, tool=tool, prev_desc_hash="")
        written += 1
    return written


def _entity_label(session, entity_id: str) -> str:
    if not entity_id:
        return ""
    row = session.get(EntityAttributeRow, entity_id)
    return (row.name if row is not None else "") or ""


def _raise_mcp_tool_alert(session, *, kind: str, ref, ref_id: str,
                          entity_id: str, tool: dict, prev_desc_hash: str,
                          schema_changed: bool = False) -> None:
    """Raise one idempotent MCP tool finding alert (no raw description)."""
    label = _entity_label(session, entity_id) or ref.client or ref.name
    hidden = int(tool.get("hidden_chars") or 0)
    indicators = tool.get("injection_indicators") or {}
    categories = ", ".join(sorted(indicators)) or "无"
    detail = {
        "kind": kind,
        "ref_id": ref_id,
        "server_name": ref.name,
        "tool_name": tool["name"],
        "hidden_chars": hidden,
        "injection_indicators": indicators,
        "desc_hash": tool["desc_hash"],
        "prev_desc_hash": prev_desc_hash,
        "schema_hash": tool["schema_hash"],
        "schema_changed": schema_changed,
    }
    if kind == "mcp_tool_poisoning":
        risk = "critical" if hidden and indicators else "high"
        title = f"{label} · MCP 工具投毒"
        reason = (f"工具 {tool['name']} 的 description 含隐藏字符 {hidden} 个，"
                  f"命中注入模式 {categories}")
    else:
        risk = "medium" if schema_changed else "high"
        title = f"{label} · MCP 工具描述漂移"
        reason = (f"工具 {tool['name']} 的描述发生变化（"
                  f"schema {'同时变化' if schema_changed else '未变'}）")
    key_payload = {"kind": kind, "ref": ref_id, "server": ref.name,
                   "tool": tool["name"], "desc": tool["desc_hash"],
                   "prev": prev_desc_hash}
    dedupe_key = "mcp-finding-" + digest(canonical_json(key_payload), length=40)
    AlertRepository(session).raise_alert(
        title=title, reason=reason, risk_level=risk, decision="audit",
        entity_id=entity_id or None, agent_type=ref.client,
        agent_label=label, detail=detail, dedupe_key=dedupe_key)


def _write_mcp_claim(ledger: EvidenceLedger, *, scan_id: int, entity_id: str,
                     predicate: str, object_ref: str, evidence_class: str,
                     method: str) -> str:
    now = utc_now_iso()
    uid = f"scan:{scan_id}:mcp:{predicate}:{object_ref}"
    observation_id = ledger.record_observation(
        source="discovery", source_event_uid=uid, scope_key="",
        fact_type=predicate,
        payload={"object": object_ref, "method": method},
        observed_at=now, collection_run_id=scan_id,
        retention_class="summary_long")
    return ledger.add_claim(
        subject_ref=entity_id, predicate=predicate, object_ref=object_ref,
        evidence_class=evidence_class, verification_method=method,
        rule_id="mcp-scan", rule_generation=scan_id,
        collection_run_id=scan_id, observed_at=now, valid_from=now,
        observation_id=observation_id)


def _bind_instance_entities(session, asset: DetectedAsset, entity_id: str,
                            stats: dict) -> None:
    """Point this asset's process instances at its canonical entity."""
    for instance in session.scalars(
            select(AgentInstanceRow).where(
                AgentInstanceRow.asset_id == asset.asset_id)):
        instance.entity_id = entity_id
        stats["instance_refs"] = stats.get("instance_refs", 0) + 1


def _write_canonical_inventory(session, assets: list[DetectedAsset],
                               inventory: list[dict],
                               entity_by_asset: dict[str, str],
                               stats: dict) -> None:
    """Keep the canonical attributes/locations/instances fresh on each scan."""
    items = {item.get("asset_id"): item for item in inventory}
    now = utc_now_iso()
    for asset in assets:
        entity_id = entity_by_asset.get(asset.asset_id)
        if not entity_id:
            continue
        # Only Agent-level assets own an inventory row. Services (LLM/MCP) and
        # application bundles are evidence, not list entries; writing them
        # here would smuggle them into the Agent list as inventory_kind=agent.
        item = items.get(asset.asset_id)
        if item is None:
            # Application bundles still own process instances (the multi-
            # framework case); bind them to the shared project entity so the
            # behavior collector's pid map can attribute their descendants.
            if (asset.asset_type is AssetType.AI_APPLICATION
                    and asset.scope_kind == "project"):
                _bind_instance_entities(session, asset, entity_id, stats)
            continue
        attr = session.get(EntityAttributeRow, entity_id)
        if attr is None:
            attr = EntityAttributeRow(entity_id=entity_id)
            session.add(attr)
            attr.first_seen_at = now
        docker = (asset.scope_kind in ("compose", "container")
                  or asset.identity_scope.startswith("container:"))
        attr.agent_type = (item.get("agent_type") or asset.detector
                           or asset.asset_type.value.lower())
        attr.name = item.get("name") or asset.name
        attr.vendor = item.get("vendor") or ""
        attr.version = asset.version.value
        attr.version_source = asset.version.source.value
        attr.origin = "docker" if docker else "host"
        # A compose aggregate has no single container id of its own: keep the
        # primary container recorded earlier instead of erasing the only key
        # the container branch could later re-verify.
        container_id = item.get("container_id")
        if not container_id and asset.scope_kind == "container":
            container_id = asset.identity_scope
        if not container_id and docker:
            container_id = attr.container_id
        attr.container_id = container_id
        attr.executable = asset.executable
        attr.config_paths_json = json.dumps(asset.config_paths,
                                            ensure_ascii=False)
        attr.mcp_servers_json = json.dumps(asset.mcp_servers,
                                           ensure_ascii=False)
        attr.llm_endpoints_json = json.dumps(
            item.get("llm_endpoints") or [], ensure_ascii=False)
        attr.listening_ports_json = json.dumps(
            list(asset.listening_ports), ensure_ascii=False)
        attr.notes_json = json.dumps(item.get("notes") or [], ensure_ascii=False)
        attr.capabilities_json = json.dumps(
            item.get("capabilities") or {}, ensure_ascii=False)
        attr.inventory_kind = "agent"
        attr.status = "active"
        attr.last_seen_at = now
        stats["attributes"] = stats.get("attributes", 0) + 1

        if asset.scope_kind in ("project", "compose", "container"):
            location = session.get(EntityLocationRow, entity_id)
            if location is None:
                location = EntityLocationRow(entity_id=entity_id)
                session.add(location)
                location.first_seen_at = now
            location.root_path = asset.identity_scope
            runtime = ((asset.executable or "").lower())
            if "python" in runtime:
                location.runtime = "python"
            elif "node" in runtime:
                location.runtime = "node"
            location.container_id = attr.container_id
            location.status = "active"
            location.last_seen_at = now
            stats["locations"] = stats.get("locations", 0) + 1

        _bind_instance_entities(session, asset, entity_id, stats)


def _write_presence_claim(ledger: EvidenceLedger, *, scan_id: int,
                          entity_id: str, scope_key: str, presence: str,
                          evidence_class: str, method: str,
                          source_ref: str,
                          coverage_scope_id: int | None = None) -> str:
    """PRESENT/ABSENT are per-run observations, not durable state claims."""
    now = utc_now_iso()
    uid = f"scan:{scan_id}:{entity_id}:entity_presence:{presence}"
    observation_id = ledger.record_observation(
        source="discovery", source_event_uid=uid, scope_key=scope_key,
        fact_type="entity_presence",
        payload={"entity_id": entity_id, "presence": presence,
                 "source_ref": source_ref},
        observed_at=now, collection_run_id=scan_id,
        retention_class="summary_long")
    return ledger.add_claim(
        subject_ref=entity_id, predicate="entity_presence", object_ref="entity",
        polarity=("support" if presence == PRESENT else "refute"),
        evidence_class=evidence_class, verification_method=method,
        rule_id="", rule_digest="", rule_generation=scan_id,
        collection_run_id=scan_id, coverage_scope_id=coverage_scope_id,
        observed_at=now, valid_from=now, valid_to=static_claim_valid_to(),
        observation_id=observation_id)


def _snapshot_hook_state(session, entity_hook: dict[str, dict],
                         ledger: EvidenceLedger, entity_id: str
                         ) -> tuple[str, str, str | None]:
    """Project configuration + runtime evidence onto one monotonic state.

    ``ENFORCEMENT_VERIFIED`` means "this exact hooks-section configuration has
    been observed blocking a call". A later allow must not erase that proof;
    only a configuration change (digest), partial/conflict wiring, uninstall or
    the evidence window expiring may downgrade it.
    """
    info = entity_hook.get(entity_id) or {}
    states = set(info.get("states") or ())
    digests = set(info.get("digests") or ())
    digest = next(iter(digests)) if len(digests) == 1 else ""
    previous = ledger.latest_snapshot(entity_id)
    since: str | None = None
    if digest:
        if (previous is not None and previous.hook_config_digest == digest
                and previous.hook_config_since):
            since = previous.hook_config_since
        else:
            since = utc_now_iso()
    observed = _observed_hook_state(session, entity_id, since=since)

    configured = "UNKNOWN"
    if states:
        hook_state = next((state for state in _HOOK_ORDER if state in states),
                          HookState.UNKNOWN.value)
        configured = _SNAPSHOT_HOOK_STATE.get(hook_state, "UNKNOWN")
    # Configuration defects and uninstall are legitimate downgrades: they say
    # the current wiring is not the thing that was once verified.
    if configured in ("PARTIAL", "CONFLICT", "NOT_CONFIGURED"):
        return configured, digest, since
    if observed is not None:
        if (configured == "UNKNOWN"
                or _HOOK_STATE_RANK[observed] >= _HOOK_STATE_RANK[configured]):
            return observed, digest, since
    if configured != "UNKNOWN":
        return configured, digest, since
    if previous is not None:
        return previous.hook_state, digest, since
    return "UNKNOWN", digest, since


_HOOK_EVIDENCE_WINDOW_DAYS = 30
_HOOK_STATE_RANK = {
    "UNKNOWN": 0,
    "NOT_CONFIGURED": 1,
    "PARTIAL": 2,
    "CONFLICT": 2,
    "CONFIGURED": 3,
    "HOOK_OBSERVED": 4,
    "ENFORCEMENT_VERIFIED": 5,
}


def _observed_hook_state(session, entity_id: str,
                         *, since: str | None = None) -> str | None:
    """Aggregate runtime evidence over the verification window.

    Any effective block in the window proves enforcement; otherwise any
    native-hook event proves the hook fired. ``since`` is the first observation
    of the current hooks-section digest, so an old deny cannot bless a new
    configuration.
    """
    from datetime import datetime, timedelta, timezone

    from sqlalchemy import func, or_, select

    from agent_detector.infra.db.tables import BehaviorEventRow

    cutoff = (datetime.now(timezone.utc)
              - timedelta(days=_HOOK_EVIDENCE_WINDOW_DAYS)).isoformat(
                  timespec="seconds")
    start = max(cutoff, since) if since else cutoff
    base = select(BehaviorEventRow.id).where(
        BehaviorEventRow.source == "native_hook",
        BehaviorEventRow.observed_at >= start,
        or_(BehaviorEventRow.actor_entity_id == entity_id,
            BehaviorEventRow.asset_id == entity_id),
    )
    blocked = session.scalar(
        select(func.count()).select_from(base.where(
            BehaviorEventRow.execution_status == "blocked_by_hook",
            BehaviorEventRow.decision.in_(("deny", "error")),
        ).subquery())) or 0
    if blocked:
        return "ENFORCEMENT_VERIFIED"
    seen = session.scalar(
        select(func.count()).select_from(base.subquery())) or 0
    return "HOOK_OBSERVED" if seen else None


def write_scan_evidence(session, *, scan_id: int, assets: list[DetectedAsset],
                        inventory: list[dict], coverage_summary: dict,
                        rule_digests: dict[str, str],
                        framework_ids: set[str], host_key: str,
                        engine_key: str, docker_scope_key: str,
                        coverage_scope_ids: dict[tuple[str, str], int] | None = None,
                        observations: list[dict] | None = None,
                        coverage=None,
                        mcp_refs: list | None = None,
                        mcp_runs: list = (),
                        mcp_probes: list = (),
                        docker_context: dict | None = None,
                        mcp_host_key: str | None = None,
                        ) -> dict:
    ledger = EvidenceLedger(session)
    identities = IdentityRepository(session)
    components = ComponentRepository(session)
    inventory_by_asset = {item["asset_id"]: item for item in inventory}
    scope_ids = coverage_scope_ids or {}
    entity_hook: dict[str, dict] = {}
    entity_by_asset: dict[str, str] = {}
    seen_entities: set[str] = set()
    active_components: dict[str, set[str]] = {}
    entity_container_ids: dict[str, set[str]] = {}
    entity_host_scoped: set[str] = set()
    observations_count = 0
    claims = 0
    stats: dict = {}
    running_valid_to = running_claim_valid_to()
    static_valid_to = static_claim_valid_to()

    for asset in assets:
        scope_key = _scope_for(asset, host_key, engine_key)
        entity_id = identities.resolve_alias(asset.asset_id)
        if entity_id is None:
            legacy = legacy_identity_for_asset(asset, scope_key)
            entity_id = identities.ensure_entity(
                legacy.entity_kind, legacy.key_type, legacy.canonical_key,
                scope_key=scope_key, confidence_basis=legacy.confidence_basis)
            identities.alias_legacy(asset.asset_id, entity_id,
                                    reason="evidence:scan")
        seen_entities.add(entity_id)
        entity_by_asset[asset.asset_id] = entity_id
        if (asset.scope_kind in ("compose", "container")
                or asset.identity_scope.startswith("container:")):
            entity_container_ids.setdefault(entity_id, set()).add(
                asset.identity_scope if asset.scope_kind == "container" else "")
        else:
            entity_host_scoped.add(entity_id)
        coverage_id = _coverage_id(asset, docker_scope_key, scope_ids)
        is_component = (asset.asset_type is AssetType.AGENT_RUNTIME
                        and asset.detector in framework_ids)
        is_service = asset.asset_type in (AssetType.LLM_SERVICE,
                                          AssetType.MCP_SERVER,
                                          AssetType.AGENT_SERVICE)
        product_object = asset.detector or asset.name

        # Product identity is independent of install/running state.
        _write_claim(
            ledger, scan_id=scan_id, entity_id=entity_id, scope_key=scope_key,
            predicate="product_identity", object_ref=product_object,
            evidence_class=("E3" if asset.asset_type is AssetType.LLM_SERVICE
                            and asset.listening_ports else "E2"),
            method=("http_probe" if asset.scope_kind == "listen-port"
                    else "scan_rule"),
            asset=asset, rule_digests=rule_digests,
            coverage_scope_id=coverage_id, valid_to=static_valid_to)
        observations_count += 1
        claims += 1

        # This scan saw the entity: record presence for this generation.
        _write_presence_claim(
            ledger, scan_id=scan_id, entity_id=entity_id, scope_key=scope_key,
            presence=PRESENT,
            evidence_class=("E3" if asset.scope_kind in ("compose", "container")
                            or asset.scope_kind == "project" else "E2"),
            method="scan_rule", source_ref=asset.asset_id,
            coverage_scope_id=coverage_id)
        observations_count += 1
        claims += 1

        for state in sorted(asset.states, key=lambda item: item.value):
            if state is AssetState.INSTALLED:
                predicate = "component_installed" if is_component else "installed"
                evidence_class, method = _EVIDENCE_STATE_CLASS[state]
                object_ref = (f"component:{product_object}" if is_component
                              else product_object)
                claim_id = _write_claim(
                    ledger, scan_id=scan_id, entity_id=entity_id,
                    scope_key=scope_key, predicate=predicate,
                    object_ref=object_ref, evidence_class=evidence_class,
                    method=method, asset=asset, rule_digests=rule_digests,
                    coverage_scope_id=coverage_id, valid_to=static_valid_to)
                if is_component:
                    key = _link_component(components, entity_id, asset, claim_id,
                                          relation_type="DEPENDS_ON",
                                          status="confirmed")
                    active_components.setdefault(entity_id, set()).add(key)
                observations_count += 1
                claims += 1
            elif state is AssetState.CONFIGURED:
                predicate = ("component_configured" if is_component
                             else "configured")
                evidence_class, method = _EVIDENCE_STATE_CLASS[state]
                object_ref = (f"component:{product_object}" if is_component
                              else product_object)
                claim_id = _write_claim(
                    ledger, scan_id=scan_id, entity_id=entity_id,
                    scope_key=scope_key, predicate=predicate,
                    object_ref=object_ref, evidence_class=evidence_class,
                    method=method, asset=asset, rule_digests=rule_digests,
                    coverage_scope_id=coverage_id, valid_to=static_valid_to)
                if is_component:
                    key = _link_component(components, entity_id, asset, claim_id,
                                          relation_type="DECLARES",
                                          status="candidate")
                    active_components.setdefault(entity_id, set()).add(key)
                observations_count += 1
                claims += 1
            elif state is AssetState.RUNNING:
                if is_component:
                    predicate = "component_running"
                elif is_service:
                    predicate = "service_running"
                else:
                    predicate = "running"
                evidence_class, method = _EVIDENCE_STATE_CLASS[state]
                if asset.listening_ports and not asset.running_pids:
                    method = "service_endpoint"
                _write_claim(
                    ledger, scan_id=scan_id, entity_id=entity_id,
                    scope_key=scope_key, predicate=predicate,
                    object_ref=product_object, evidence_class=evidence_class,
                    method=method, asset=asset, rule_digests=rule_digests,
                    coverage_scope_id=coverage_id,
                    valid_to=running_valid_to)
                observations_count += 1
                claims += 1
            elif state is AssetState.EXECUTION_CONFIRMED:
                _write_claim(
                    ledger, scan_id=scan_id, entity_id=entity_id,
                    scope_key=scope_key, predicate="agent_capability",
                    object_ref="AGENT_EXECUTION_OBSERVED", evidence_class="E5",
                    method="execution_evidence", asset=asset,
                    rule_digests=rule_digests,
                    coverage_scope_id=coverage_id, valid_to=static_valid_to)
                observations_count += 1
                claims += 1

        # Capability tags: conservative minimum evidence sets.
        tags: set[str] = set()
        if is_component or asset.asset_type in (
                AssetType.AI_APPLICATION, AssetType.AGENT_RUNTIME,
                AssetType.MCP_SERVER, AssetType.LLM_SERVICE,
                AssetType.AGENT_CLIENT, AssetType.AGENT_PLATFORM,
                AssetType.AGENT_SERVICE):
            tags.add("AI_RELATED")
        if asset.asset_type in (AssetType.AGENT_CLIENT,
                                AssetType.AGENT_PLATFORM,
                                AssetType.AGENT_SERVICE):
            tags.add("AGENT_CAPABLE")
        item = inventory_by_asset.get(asset.asset_id) or {}
        hook_state = str(item.get("hook_state") or HookState.UNKNOWN.value)
        for tag in sorted(tags):
            _write_claim(
                ledger, scan_id=scan_id, entity_id=entity_id,
                scope_key=scope_key, predicate="agent_capability",
                object_ref=tag,
                evidence_class=("E5" if tag == "AGENT_EXECUTION_OBSERVED"
                                else "E2"),
                method=("hook_observed" if tag == "AGENT_EXECUTION_OBSERVED"
                        else "capability_rule"),
                asset=asset, rule_digests=rule_digests,
                coverage_scope_id=coverage_id, valid_to=static_valid_to)
            observations_count += 1
            claims += 1

        if hook_state not in ("", HookState.UNKNOWN.value,
                              HookState.UNSUPPORTED.value,
                              HookState.NOT_INSTALLED.value):
            _write_claim(
                ledger, scan_id=scan_id, entity_id=entity_id,
                scope_key=scope_key, predicate="hook_configured",
                object_ref=hook_state, evidence_class="E2",
                method="hook_config", asset=asset,
                rule_digests=rule_digests, coverage_scope_id=coverage_id,
                valid_to=static_valid_to)
            observations_count += 1
            claims += 1
        info = entity_hook.setdefault(entity_id, {"states": set(), "digests": set()})
        info["states"].add(hook_state)
        hook_digest = str(item.get("hook_config_digest") or "")
        if hook_digest:
            info["digests"].add(hook_digest)

        for server_name in item.get("mcp_servers") or ():
            server_name = str(server_name).strip()
            if not server_name:
                continue
            claim_id = _write_claim(
                ledger, scan_id=scan_id, entity_id=entity_id,
                scope_key=scope_key, predicate="component_configured",
                object_ref=f"mcp:{server_name}", evidence_class="E2",
                method="mcp_config", asset=asset, rule_digests=rule_digests,
                coverage_scope_id=coverage_id, valid_to=static_valid_to)
            key = _link_named_component(
                components, entity_id, server_name, "MCP_SERVER", claim_id,
                relation_type="DECLARES", status="candidate")
            active_components.setdefault(entity_id, set()).add(key)
            observations_count += 1
            claims += 1

    for entity_id in sorted(seen_entities):
        if _closure_allowed(coverage, entity_id, entity_container_ids,
                            entity_host_scoped, docker_scope_key):
            components.close_stale(
                entity_id, active_components.get(entity_id, set()))

    _write_mcp_refs(session, mcp_refs or [], mcp_host_key or host_key,
                    inventory_by_asset,
                    entity_by_asset, stats, ledger=ledger, scan_id=scan_id,
                    runs=mcp_runs, probes=mcp_probes,
                    docker_context=docker_context)

    _write_canonical_inventory(session, assets, inventory, entity_by_asset,
                               stats)

    # Presence observations from the re-confirmation loop: the only path that
    # may conclude ABSENT for an entity this scan did not see.
    observations_by_entity: dict[str, dict] = {}
    for observation in observations or ():
        asset_id = str(observation.get("asset_id") or "")
        entity_id = (observation.get("entity_id")
                     or (identities.resolve_alias(asset_id) if asset_id else None))
        if not entity_id:
            continue
        observations_by_entity[entity_id] = observation
        presence = str(observation.get("presence") or "").upper()
        if presence not in (PRESENT, ABSENT):
            continue
        context = entity_context(session, entity_id)
        scope_key = (engine_key if context.entity_kind in (
            "COMPOSE_DEPLOYMENT", "CONTAINER_DEPLOYMENT") else host_key)
        _write_presence_claim(
            ledger, scan_id=scan_id, entity_id=entity_id, scope_key=scope_key,
            presence=presence,
            evidence_class=("E3" if context.entity_kind in (
                "COMPOSE_DEPLOYMENT", "CONTAINER_DEPLOYMENT") else "E2"),
            method="static_reconfirm", source_ref=asset_id or entity_id)
        observations_count += 1
        claims += 1

    for entity_id, observation in observations_by_entity.items():
        if observation.get("presence") != ABSENT:
            continue
        refs = [ref for ref in observation.get("required_scopes") or ()
                if isinstance(ref, dict)]
        confirmed = (coverage is not None and bool(refs) and all(
            coverage.is_complete(ref.get("scope_type", ""),
                                 ref.get("scope_key", ""),
                                 ref.get("predicate", "")) for ref in refs))
        if confirmed:
            invalidate_on_absence(session, entity_id, generation_id=scan_id)

    for rule_id, rule_digest in rule_digests.items():
        ledger.upsert_rule_revision(rule_id, rule_digest, "packaged")

    # Resolve every entity this run has an opinion about: what was seen, what
    # was re-confirmed, and what could not be checked (kept with a marker).
    project_inputs: dict[str, dict] = {}
    for entity_id in seen_entities:
        project_inputs[entity_id] = {"marker": None, "required": None}
    for entity_id, observation in observations_by_entity.items():
        if entity_id in project_inputs:
            continue
        presence = str(observation.get("presence") or "").upper()
        marker = None
        if presence not in (PRESENT, ABSENT):
            marker = {
                "reason": observation.get("reason") or "本轮无法复核",
                "verification": observation.get("verification") or "FAILED",
                "reason_code": observation.get("reason_code") or "scope_failed",
            }
        elif observation.get("verification") in (FAILED, NOT_CHECKED):
            # Degraded re-confirm (T2): the enumeration proved the object is
            # still there, but the round could not verify its interior (e.g.
            # a docker stall). The PRESENT claim goes out as usual above; the
            # marker carries the specific Chinese reason onto the snapshot so
            # the console shows "容器仍在…深探测失联未复核" instead of the
            # generic scope failure text.
            marker = {
                "reason": observation.get("reason") or "本轮无法复核",
                "verification": observation.get("verification") or "FAILED",
                "reason_code": observation.get("reason_code") or "scope_failed",
            }
        refs = tuple(ScopeRef(ref["scope_type"], ref["scope_key"],
                              ref["predicate"])
                     for ref in observation.get("required_scopes") or ()
                     if isinstance(ref, dict))
        project_inputs[entity_id] = {"marker": marker,
                                     "required": refs or None}

    statuses: dict[str, int] = {}
    resolved: dict[str, object] = {}
    for entity_id in sorted(project_inputs):
        spec = project_inputs[entity_id]
        snapshot_hook, hook_digest, hook_since = _snapshot_hook_state(
            session, entity_hook, ledger, entity_id)
        state = resolve(
            session, entity_id=entity_id, generation_id=scan_id,
            context=entity_context(session, entity_id), coverage=coverage,
            coverage_summary=coverage_summary,
            docker_scope_key=docker_scope_key,
            required=spec["required"], unverified=spec["marker"],
            hook_state=snapshot_hook)
        write_resolved(session, state, generation_id=scan_id,
                       coverage_summary=coverage_summary,
                       hook_config_digest=hook_digest,
                       hook_config_since=hook_since)
        resolved[entity_id] = state
        statuses[state.agent_status] = statuses.get(state.agent_status, 0) + 1

    candidates = _absence_candidates(resolved, observations_by_entity)
    _apply_instance_states(session, resolved, entity_by_asset,
                           observations_by_entity)
    _apply_attribute_states(session, resolved)
    session.flush()
    return {"observations": observations_count, "claims": claims,
            "entities": len(seen_entities),
            "resolved": len(resolved),
            "unverified": sum(1 for state in resolved.values()
                              if state.verification in ("FAILED", "NOT_CHECKED",
                                                        "STALE")),
            "statuses": statuses,
            "removal_candidates": candidates,
            **stats}


def _absence_candidates(resolved: dict, observations: dict[str, dict]
                        ) -> list[dict]:
    candidates: list[dict] = []
    for entity_id, state in sorted(resolved.items()):
        if state.presence != ABSENT:
            continue
        observation = observations.get(entity_id) or {}
        refs = [ref for ref in observation.get("required_scopes") or ()
                if isinstance(ref, dict)]
        candidates.append({
            "asset_id": entity_id,
            "entity_id": entity_id,
            "entity_kind": observation.get("entity_kind") or "UNKNOWN",
            "predicate": observation.get("predicate") or "entity_presence",
            "status": ("CONFIRMED_ABSENT"
                       if state.lifecycle == "ARCHIVED" else "UNVERIFIED"),
            "reason": state.reason or observation.get("reason") or "",
            "coverage_refs": [
                f"{ref.get('scope_type')}:{ref.get('scope_key')}:"
                f"{ref.get('predicate')}" for ref in refs],
        })
    return candidates


def _apply_instance_states(session, resolved: dict, entity_by_asset: dict,
                           observations: dict[str, dict]) -> None:
    """Close instance rows in one place instead of trusting attr.status.

    A seen entity is already handled by ``upsert_instances``. Everything else
    follows the resolved presence: gone → stopped, not re-verifiable →
    unverified, present but no process observed → stopped.
    """
    seen_entities = set(entity_by_asset.values())
    for entity_id, state in resolved.items():
        if entity_id in seen_entities:
            continue
        rows = session.scalars(select(AgentInstanceRow).where(
            AgentInstanceRow.entity_id == entity_id,
            AgentInstanceRow.status.in_(("running", "unverified"))))
        for row in rows:
            if state.presence == ABSENT:
                row.status = "stopped"
            elif state.presence == PRESENT:
                row.status = ("stopped" if state.verification == "VERIFIED"
                              else "unverified")
            else:
                row.status = "unverified"


def _apply_attribute_states(session, resolved: dict) -> None:
    for entity_id, state in resolved.items():
        attr = session.get(EntityAttributeRow, entity_id)
        if attr is None:
            continue
        if state.presence == ABSENT:
            attr.status = "inactive"
        elif state.presence == PRESENT:
            attr.status = "active"
        # UNKNOWN keeps the last recorded status: the run proved nothing.
