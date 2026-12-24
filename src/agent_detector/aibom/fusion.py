"""Fuse CycloneDX AI-BOM, OSV results and the static agent graph.

The fusion layer is dependency-free (standard library only):
  * aligns SBOM components with OSV vulnerabilities
  * annotates CISA KEV matches
  * builds the four-layer DAG (Agent -> Tool/MCP/Model -> direct deps -> transitive deps)
  * bridges tools and MCP servers to dependencies with explicit confidence
  * prunes harmless dependencies and computes reverse risk paths
"""
from __future__ import annotations

import copy
import json
import logging
import posixpath
import re
from collections import defaultdict, deque
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from agent_detector.aibom.generic_analyzer import sanitize_url

logger = logging.getLogger(__name__)

SEVERITY_MAP = {
    "CRITICAL": "C",
    "HIGH": "H",
    "MODERATE": "M",
    "MEDIUM": "M",
    "LOW": "L",
}
SEVERITY_RANK = {"C": 0, "H": 1, "M": 2, "L": 3}
ZERO_COUNTS = {"C": 0, "H": 0, "M": 0, "L": 0}
CONFIDENCE_RANK = {
    "verified_code": 5,
    "mcp_runtime": 4,
    "framework_ast": 3,
    "manifest": 2,
    "heuristic": 2,
    "inferred": 1,
    "semantic": 1,
    "separate_boundary": 0,
}
AI_COMPONENT_TYPES = {"machine-learning-model", "service", "file"}

PYTHON_IMPORT_ALIASES = {
    "pyyaml": "yaml",
    "beautifulsoup4": "bs4",
    "pillow": "pil",
    "scikit-learn": "sklearn",
    "python-dotenv": "dotenv",
    "opencv-python": "cv2",
    "python-dateutil": "dateutil",
    "protobuf": "google",
    "google-generativeai": "google",
    "google-cloud-aiplatform": "google",
    "python-multipart": "multipart",
    "msgpack-python": "msgpack",
    "attrs": "attr",
    "pyjwt": "jwt",
    "pymongo": "pymongo",
    "mysqlclient": "mysqldb",
    "psycopg2-binary": "psycopg2",
    "python-pptx": "pptx",
    "python-docx": "docx",
    "pillow-simd": "pil",
}


def norm_ecosystem(value: str | None) -> str:
    text = str(value or "").strip().lower()
    return {
        "pypi": "pypi",
        "python": "pypi",
        "npm": "npm",
        "node": "npm",
        "nodejs": "npm",
        "golang": "go",
        "go": "go",
        "maven": "maven",
        "java": "maven",
        "cargo": "cargo",
        "crates.io": "cargo",
        "gem": "rubygems",
        "rubygems": "rubygems",
        "nuget": "nuget",
        "composer": "packagist",
        "packagist": "packagist",
        "github": "github actions",
        "github actions": "github actions",
        "github-actions": "github actions",
    }.get(text, text)


def norm_name(ecosystem: str, name: str | None) -> str:
    text = str(name or "").strip()
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", text).lower()
    return text.lower()


def parse_purl(purl: str | None) -> tuple[str | None, str | None, str | None]:
    if not purl or not purl.startswith("pkg:"):
        return None, None, None
    rest = purl[4:]
    if "/" not in rest:
        return None, None, None
    ecosystem_raw, remainder = rest.split("/", 1)
    remainder = remainder.split("?", 1)[0].split("#", 1)[0]
    if "@" in remainder:
        raw_name, version = remainder.rsplit("@", 1)
    else:
        raw_name, version = remainder, None
    ecosystem = norm_ecosystem(ecosystem_raw)
    name = unquote(raw_name)
    return ecosystem, norm_name(ecosystem, name), version


def version_key(value: str) -> tuple:
    tokens = re.findall(r"\d+|[A-Za-z]+", str(value).lower())
    key: list[tuple[int, int, str]] = []
    for token in tokens:
        if token.isdigit():
            key.append((1, int(token), ""))
        else:
            key.append((0, 0, token))
    return tuple(key)


def _norm_path(value: str | None) -> str:
    return str(value or "").strip().replace("\\", "/")


def _property_values(raw: dict) -> dict[str, list[str]]:
    values: dict[str, list[str]] = defaultdict(list)
    for item in raw.get("properties") or []:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "")
        if not name:
            continue
        values[name].append(str(item.get("value") or ""))
    return dict(values)


def _src_file_values(properties: dict[str, list[str]]) -> list[str]:
    values: list[str] = []
    for key in ("SrcFile", "internal:SrcFile", "srcFile", "src_file"):
        values.extend(properties.get(key) or [])
    return [_norm_path(item) for item in values if item]


def _extract_occurrences(raw: dict) -> list[dict[str, Any]]:
    evidence = raw.get("evidence") or {}
    occurrences: list[dict[str, Any]] = []
    if isinstance(evidence, dict):
        raw_occurrences = evidence.get("occurrences") or []
    else:
        raw_occurrences = []
    if not raw_occurrences:
        raw_occurrences = raw.get("occurrences") or []
    for item in raw_occurrences[:50]:
        if not isinstance(item, dict):
            continue
        location = item.get("location") or item.get("file") or item.get("path")
        occurrences.append(
            {
                "location": _norm_path(location) if location else None,
                "line": item.get("line"),
                "symbol": item.get("symbol"),
            }
        )
    return occurrences


def _extract_callstack(raw: dict) -> Any:
    evidence = raw.get("evidence") or {}
    callstack = evidence.get("callstack") if isinstance(evidence, dict) else None
    if callstack is None:
        callstack = raw.get("callstack")
    if isinstance(callstack, list):
        return callstack[:50]
    if isinstance(callstack, dict):
        try:
            if len(json.dumps(callstack)) <= 20_000:
                return callstack
        except (TypeError, ValueError):
            return None
    return None


def load_components(bom: dict) -> dict[str, dict]:
    components: dict[str, dict] = {}
    for raw in bom.get("components") or []:
        if not isinstance(raw, dict):
            continue
        purl = raw.get("purl")
        bom_ref = raw.get("bom-ref")
        comp_type = str(raw.get("type") or "")
        if not purl:
            if not bom_ref or comp_type not in AI_COMPONENT_TYPES:
                continue
            ecosystem = "ai" if comp_type != "file" else "file"
            normalized = norm_name(ecosystem, raw.get("name") or bom_ref)
            version = str(raw.get("version") or "UNKNOWN")
            node_id = str(bom_ref)
            ai_asset = True
        else:
            ecosystem, normalized, purl_version = parse_purl(purl)
            if not ecosystem or not normalized:
                continue
            version = str(raw.get("version") or purl_version or "UNKNOWN")
            node_id = purl
            ai_asset = comp_type in {"machine-learning-model", "service"}
        if node_id in components:
            existing = components[node_id]
            existing["src_files"] = sorted(
                set(existing.get("src_files") or [])
                | set(_src_file_values(_property_values(raw)))
            )
            continue
        properties = _property_values(raw)
        src_files = _src_file_values(properties)
        ai_properties = {
            name: values[0] if len(values) == 1 else values
            for name, values in properties.items()
            if name.startswith("cdx:ai:")
        }
        components[node_id] = {
            "id": node_id,
            "bom_ref": bom_ref or purl or node_id,
            "name": raw.get("name") or normalized,
            "normalized_name": normalized,
            "version": version,
            "ecosystem": ecosystem,
            "purl": purl,
            "type": comp_type,
            "ai_asset": ai_asset,
            "properties": properties,
            "src_files": src_files,
            "occurrences": _extract_occurrences(raw),
            "callstack": _extract_callstack(raw),
            "ai_properties": ai_properties,
        }
    return components


def load_services(bom: dict) -> dict[str, dict]:
    services: dict[str, dict] = {}
    for raw in bom.get("services") or []:
        if not isinstance(raw, dict):
            continue
        ref = str(raw.get("bom-ref") or raw.get("name") or "").strip()
        if not ref:
            continue
        node_id = f"service:{ref}"
        if node_id in services:
            continue
        properties = _property_values(raw)
        ai_properties = {
            name: values[0] if len(values) == 1 else values
            for name, values in properties.items()
            if name.startswith("cdx:ai:")
        }
        endpoints: list[str] = []
        for item in raw.get("endpoints") or []:
            if isinstance(item, str):
                value = item
            elif isinstance(item, dict):
                value = str(item.get("url") or item.get("uri") or item.get("name") or "")
            else:
                continue
            if value:
                endpoints.append(sanitize_url(value) or value)
        services[node_id] = {
            "id": node_id,
            "bom_ref": ref,
            "name": str(raw.get("name") or ref),
            "version": str(raw.get("version") or ""),
            "description": str(raw.get("description") or ""),
            "endpoints": endpoints[:10],
            "properties": properties,
            "ai_properties": ai_properties,
        }
    return services


def load_dependency_graph(
    bom: dict, components: dict[str, dict]
) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    refs: dict[str, str] = {cid: cid for cid in components}
    for cid, comp in components.items():
        if comp.get("bom_ref"):
            refs[str(comp["bom_ref"])] = cid
    adjacency: dict[str, set[str]] = {cid: set() for cid in components}
    for record in bom.get("dependencies") or []:
        source = refs.get(str(record.get("ref")))
        if not source:
            continue
        for target_ref in record.get("dependsOn") or []:
            target = refs.get(str(target_ref))
            if target and target != source:
                adjacency[source].add(target)
    incoming: dict[str, set[str]] = {cid: set() for cid in components}
    for source, targets in adjacency.items():
        for target in targets:
            incoming[target].add(source)
    return adjacency, incoming


def _relative_to_target(value: str | None, target_root: Path | None) -> str | None:
    text = _norm_path(value)
    if not text:
        return None
    if target_root is None:
        return text.lstrip("./") or None
    root = target_root.resolve()
    # Absolute path under the target root.
    try:
        path = Path(value)
        if path.is_absolute():
            try:
                return path.resolve().relative_to(root).as_posix()
            except (OSError, ValueError):
                pass
    except OSError:
        pass
    root_posix = root.as_posix().rstrip("/")
    if text.startswith(root_posix + "/"):
        return text[len(root_posix) + 1 :]
    parts = [part for part in text.split("/") if part not in ("", ".")]
    if root.name in parts:
        index = len(parts) - 1 - parts[::-1].index(root.name)
        remainder = "/".join(parts[index + 1 :])
        if remainder:
            return remainder
    return text.lstrip("./") or None


def compute_boundary(component: dict, target_root: Path | None) -> str:
    paths = list(component.get("src_files") or [])
    if not paths:
        paths = [
            item.get("location")
            for item in component.get("occurrences") or []
            if item.get("location")
        ]
    if not paths:
        return "unknown"
    if target_root is None:
        return "same"
    directories: set[str] = set()
    for value in paths:
        relative = _relative_to_target(value, target_root)
        if not relative:
            continue
        directory = posixpath.dirname(relative).strip("/")
        directories.add(directory)
    if not directories:
        return "unknown"
    if any(directory in {"", "."} for directory in directories):
        return "same"
    return "separate"


def file_boundary(file: str | None) -> str:
    if not file:
        return "same"
    directory = posixpath.dirname(_norm_path(file)).strip("/")
    return "separate" if directory not in {"", "."} else "same"


def load_osv(data: dict) -> dict[tuple[str, str, str], dict]:
    table: dict[tuple[str, str, str], dict] = {}
    for result in (data or {}).get("results") or []:
        for package_block in result.get("packages") or []:
            info = package_block.get("package") or {}
            ecosystem = norm_ecosystem(
                info.get("ecosystem") or parse_purl(info.get("purl") or "")[0]
            )
            name = info.get("name") or parse_purl(info.get("purl") or "")[1]
            version = str(info.get("version") or "")
            if not ecosystem or not name:
                continue
            key = (ecosystem, norm_name(ecosystem, name), version)
            entry = table.setdefault(key, {"vulnerabilities": {}, "scores": {}})
            for group in package_block.get("groups") or []:
                score = None
                try:
                    score = float(group.get("max_severity"))
                except (TypeError, ValueError):
                    pass
                for vuln_id in group.get("ids") or []:
                    entry["scores"][str(vuln_id)] = score
            for vuln in package_block.get("vulnerabilities") or []:
                vuln_id = str(vuln.get("id") or "UNKNOWN")
                entry["vulnerabilities"][vuln_id] = vuln
    return table


def load_kev(data: dict) -> dict[str, dict]:
    index: dict[str, dict] = {}
    for item in (data or {}).get("vulnerabilities") or []:
        cve = item.get("cveID")
        if cve:
            index[str(cve).upper()] = item
    return index


def extract_fixed_versions(vuln: dict, ecosystem: str, name: str) -> list[str]:
    fixes: list[str] = []
    normalized = norm_name(ecosystem, name)
    for affected in vuln.get("affected") or []:
        package = affected.get("package") or {}
        if package.get("ecosystem") and norm_ecosystem(package.get("ecosystem")) != ecosystem:
            continue
        if package.get("name") and norm_name(ecosystem, package.get("name")) != normalized:
            continue
        for range_item in affected.get("ranges") or []:
            for event in range_item.get("events") or []:
                fixed = event.get("fixed")
                if fixed and str(fixed) not in fixes:
                    fixes.append(str(fixed))
    if not fixes:
        return []
    try:
        fixes.sort(key=version_key)
    except Exception:  # noqa: BLE001 - fall back to original order
        pass
    return fixes


def vuln_severity(vuln: dict, score_hint: float | None) -> str:
    database_specific = vuln.get("database_specific") or {}
    value = str(database_specific.get("severity") or "").upper()
    if value in SEVERITY_MAP:
        return SEVERITY_MAP[value]
    for affected in vuln.get("affected") or []:
        for key in ("database_specific", "ecosystem_specific"):
            value = str((affected.get(key) or {}).get("severity") or "").upper()
            if value in SEVERITY_MAP:
                return SEVERITY_MAP[value]
    if score_hint is not None:
        if score_hint >= 9.0:
            return "C"
        if score_hint >= 7.0:
            return "H"
        if score_hint >= 4.0:
            return "M"
        if score_hint > 0:
            return "L"
    return "M"


def normalize_vuln(
    vuln: dict,
    ecosystem: str,
    name: str,
    installed_version: str,
    kev_index: dict[str, dict],
    score_hint: float | None,
) -> dict:
    vuln_id = str(vuln.get("id") or "UNKNOWN")
    aliases = [str(alias) for alias in vuln.get("aliases") or [] if alias]
    cve = next((alias for alias in aliases if alias.upper().startswith("CVE-")), None)
    if not cve and vuln_id.upper().startswith("CVE-"):
        cve = vuln_id
    fixed_versions = extract_fixed_versions(vuln, ecosystem, name)
    if fixed_versions:
        try:
            fixed_versions.sort(key=version_key)
            newer = [
                version
                for version in fixed_versions
                if version_key(version) > version_key(installed_version)
            ]
            fixed = newer[0] if newer else fixed_versions[-1]
        except Exception:  # noqa: BLE001 - keep the first fix as fallback
            fixed = fixed_versions[0]
    else:
        fixed = None
    kev_record = None
    for candidate in [cve, vuln_id, *aliases]:
        if candidate and candidate.upper() in kev_index:
            kev_record = kev_index[candidate.upper()]
            break
    return {
        "id": vuln_id,
        "cve": cve,
        "aliases": aliases,
        "severity": vuln_severity(vuln, score_hint),
        "score": score_hint,
        "is_kev": kev_record is not None,
        "kev_due_date": kev_record.get("dueDate") if kev_record else None,
        "fixed": fixed,
        "fixed_versions": fixed_versions,
        "summary": " ".join(str(vuln.get("summary") or "").split())[:300],
    }


def severity_counts(vulns: list[dict]) -> dict[str, int]:
    counts = dict(ZERO_COUNTS)
    for vuln in vulns:
        severity = vuln.get("severity")
        if severity in counts:
            counts[severity] += 1
    return counts


def _max_severity(*values: str | None) -> str | None:
    present = [value for value in values if value in SEVERITY_RANK]
    if not present:
        return None
    return sorted(present, key=lambda item: SEVERITY_RANK[item])[0]


def build_tool_node(tool: dict) -> dict:
    vulnerabilities = tool.get("vulnerabilities") or []
    category = tool.get("category")
    risk_tags = [str(item.get("name")) for item in vulnerabilities if item.get("name")]
    sink_evidence = tool.get("sink_evidence") or []
    for item in sink_evidence:
        tag = f"{item.get('kind')} · {item.get('severity')}"
        if tag not in risk_tags:
            risk_tags.append(tag)
    risks = []
    for item in vulnerabilities:
        mappings = item.get("security_framework_mapping") or {}
        owasp = [
            f"{key}: {value}"
            for key, value in mappings.items()
            if key.lower() not in {"cves"}
        ]
        risks.append(
            {
                "name": item.get("name") or "risk",
                "severity": tool.get("risk_level") or "M",
                "owasp": owasp,
                "cves": mappings.get("CVEs") if isinstance(mappings, dict) else None,
                "description": " ".join(str(item.get("description") or "").split())[:400],
            }
        )
    kind = "model" if category == "llm" or str(tool.get("name", "")).lower() == "openai" else "tool"
    risk_level = tool.get("risk_level") or _max_severity(
        *(item.get("severity") for item in sink_evidence)
    )
    return {
        "id": tool["id"],
        "layer": 1,
        "kind": kind,
        "label": tool["name"],
        "subtitle": f"{tool.get('node_type') or 'tool'} · {category or 'default'}",
        "in_scope": False,
        "severity_counts": dict(ZERO_COUNTS),
        "vulns": [],
        "risk_tags": risk_tags,
        "risk_level": risk_level,
        "risks": risks,
        "file": tool.get("file"),
        "line": tool.get("line"),
        "end_line": tool.get("end_line"),
        "args": tool.get("args") or [],
        "imports": tool.get("imports") or [],
        "capabilities": tool.get("capabilities") or [],
        "sink_evidence": sink_evidence,
        "confidence": tool.get("confidence"),
        "analysis_source": tool.get("analysis_source"),
        "boundary": file_boundary(tool.get("file")),
        "framework": tool.get("framework"),
    }


def build_mcp_node(mcp: dict) -> dict:
    subtitle = "MCP"
    if mcp.get("package_spec"):
        subtitle += f" · {mcp['package_spec']}"
    elif mcp.get("command"):
        subtitle += f" · {mcp['command']}"
    return {
        "id": mcp["id"],
        "layer": 1,
        "kind": "mcp",
        "label": mcp["name"],
        "subtitle": subtitle,
        "in_scope": False,
        "severity_counts": dict(ZERO_COUNTS),
        "vulns": [],
        "risk_tags": [],
        "risk_level": None,
        "package_name": mcp.get("package_name"),
        "package_spec": mcp.get("package_spec"),
        "package_ecosystem": mcp.get("package_ecosystem"),
        "transport": mcp.get("transport") or "unknown",
        "url": mcp.get("url"),
        "env_keys": mcp.get("env_keys") or [],
        "mount_paths": mcp.get("mount_paths") or [],
        "source": mcp.get("source"),
        "file": mcp.get("source"),
        "line": None,
        "description": mcp.get("description") or "",
        "boundary": "same",
        "framework": mcp.get("framework"),
    }


def build_agent_node(agent: dict, framework: str) -> dict:
    return {
        "id": agent["id"],
        "layer": 0,
        "kind": "agent",
        "label": agent["name"],
        "subtitle": f"agent · {framework}",
        "in_scope": True,
        "severity_counts": dict(ZERO_COUNTS),
        "vulns": [],
        "risk_tags": [],
        "risk_level": None,
        "llm": agent.get("llm") or "",
        "file": agent.get("file"),
        "line": agent.get("line"),
        "is_guardrail": bool(agent.get("is_guardrail", False)),
        "framework": framework,
        "boundary": file_boundary(agent.get("file")),
    }


def build_ai_node(component: dict) -> dict:
    kind = "model" if component.get("type") == "machine-learning-model" else "service"
    label = component.get("name") or component.get("id")
    subtitle = f"{component.get('type') or 'AI'} · AI"
    return {
        "id": component["id"],
        "layer": 1,
        "kind": kind,
        "label": label,
        "subtitle": subtitle,
        "in_scope": False,
        "severity_counts": dict(ZERO_COUNTS),
        "vulns": [],
        "risk_tags": [],
        "risk_level": None,
        "type": component.get("type"),
        "version": component.get("version"),
        "purl": component.get("purl"),
        "ai_properties": component.get("ai_properties") or {},
        "properties": component.get("properties") or {},
        "file": (component.get("src_files") or [None])[0],
        "boundary": component.get("boundary") or "unknown",
        "direct": False,
    }


def build_service_node(service: dict) -> dict:
    return {
        "id": service["id"],
        "layer": 1,
        "kind": "service",
        "label": service.get("name") or service["id"],
        "subtitle": "service · AI",
        "in_scope": False,
        "severity_counts": dict(ZERO_COUNTS),
        "vulns": [],
        "risk_tags": [],
        "risk_level": None,
        "version": service.get("version") or "",
        "description": service.get("description") or "",
        "endpoints": service.get("endpoints") or [],
        "ai_properties": service.get("ai_properties") or {},
        "boundary": "same",
        "direct": False,
    }


def build_package_node(
    component: dict,
    layer: int,
    osv_table: dict[tuple[str, str, str], dict],
    kev_index: dict[str, dict],
) -> dict:
    key = (component["ecosystem"], component["normalized_name"], component["version"])
    osv_entry = osv_table.get(key) or {"vulnerabilities": {}, "scores": {}}
    deduped: dict[str, dict] = {}
    for vuln_id, raw in osv_entry["vulnerabilities"].items():
        normalized = normalize_vuln(
            raw,
            component["ecosystem"],
            component["name"],
            component["version"],
            kev_index,
            osv_entry["scores"].get(vuln_id),
        )
        dedupe_key = normalized["cve"] or normalized["id"]
        existing = deduped.get(dedupe_key)
        if existing is None:
            deduped[dedupe_key] = normalized
            continue
        # Prefer the GHSA identifier when the same CVE appears under multiple OSV IDs.
        preferred, other = normalized, existing
        if existing["id"].startswith("GHSA-") and not normalized["id"].startswith("GHSA-"):
            preferred, other = existing, normalized
        preferred["aliases"] = sorted(set(preferred["aliases"]) | set(other["aliases"]))
        merged_fixes = sorted(
            set(preferred["fixed_versions"]) | set(other["fixed_versions"]), key=version_key
        )
        preferred["fixed_versions"] = merged_fixes
        preferred["fixed"] = preferred["fixed"] or other["fixed"]
        preferred["summary"] = preferred["summary"] or other["summary"]
        deduped[dedupe_key] = preferred
    vulns = list(deduped.values())
    vulns.sort(key=lambda item: (SEVERITY_RANK.get(item["severity"], 9), item["id"]))
    return {
        "id": component["id"],
        "layer": layer,
        "kind": "dependency",
        "label": component["name"],
        "subtitle": (
            f"{component['ecosystem']} · {component['version']} · "
            f"{'direct' if layer == 2 else 'transitive'}"
        ),
        "in_scope": False,
        "severity_counts": severity_counts(vulns),
        "vulns": vulns,
        "risk_tags": [],
        "risk_level": None,
        "ecosystem": component["ecosystem"],
        "version": component["version"],
        "purl": component["purl"],
        "direct": layer == 2,
        "type": component.get("type") or "library",
        "boundary": component.get("boundary") or "unknown",
        "file": (component.get("src_files") or [None])[0],
        "src_files": (component.get("src_files") or [])[:10],
        "occurrences": component.get("occurrences") or [],
        "callstack": component.get("callstack"),
        "ai_properties": component.get("ai_properties") or {},
    }


def python_import_names(package_name: str) -> set[str]:
    normalized = norm_name("pypi", package_name)
    names = {normalized.replace("-", "_"), str(package_name).lower().replace("-", "_")}
    alias = PYTHON_IMPORT_ALIASES.get(normalized)
    if alias:
        names.add(alias)
    return names


def _import_matches(imports: list[str], component: dict) -> list[str]:
    ecosystem = component.get("ecosystem")
    matches: list[str] = []
    for raw in imports:
        spec = str(raw or "").strip()
        if not spec:
            continue
        if ecosystem == "pypi":
            root = spec.split(".", 1)[0].lower().replace("-", "_")
            if root in python_import_names(component.get("name") or ""):
                matches.append(spec)
        elif ecosystem == "npm":
            parts = spec.split("/")
            if spec.startswith("@") and len(parts) >= 2:
                package = "/".join(parts[:2])
            else:
                package = parts[0]
            if package.lower() == str(component.get("name") or "").lower():
                matches.append(spec)
        else:
            if spec.split("/", 1)[0].lower() == str(component.get("name") or "").lower():
                matches.append(spec)
    return sorted(set(matches))


def _occurrence_matches(tool: dict, component: dict) -> list[dict[str, Any]]:
    tool_file = _norm_path(tool.get("file"))
    if not tool_file:
        return []
    matches: list[dict[str, Any]] = []
    for occurrence in component.get("occurrences") or []:
        location = _norm_path(occurrence.get("location"))
        if not location:
            continue
        if location == tool_file or location.endswith("/" + tool_file) or tool_file.endswith("/" + location):
            matches.append(
                {
                    "file": tool_file,
                    "line": occurrence.get("line") or tool.get("line"),
                    "detail": f"cdxgen occurrence: {location}",
                }
            )
    return matches


def _build_edges(
    nodes: dict[str, dict],
    components: dict[str, dict],
    radar: dict,
    adjacency: dict[str, set[str]],
    primary_agent: str,
) -> dict[tuple[str, str, str], dict]:
    edges: dict[tuple[str, str, str], dict] = {}

    def add_edge(
        source: str,
        target: str,
        kind: str,
        confidence: str,
        evidence: list[dict[str, Any]] | None = None,
    ) -> None:
        if source == target or source not in nodes or target not in nodes:
            return
        key = (source, target, kind)
        existing = edges.get(key)
        if existing is None:
            edges[key] = {
                "source": source,
                "target": target,
                "kind": kind,
                "confidence": confidence,
                "evidence": list(evidence or []),
            }
            return
        if CONFIDENCE_RANK.get(confidence, 0) > CONFIDENCE_RANK.get(existing["confidence"], 0):
            existing["confidence"] = confidence
        seen = {
            (item.get("file"), item.get("line"), item.get("detail"))
            for item in existing.get("evidence") or []
        }
        for item in evidence or []:
            marker = (item.get("file"), item.get("line"), item.get("detail"))
            if marker not in seen:
                existing["evidence"].append(item)
                seen.add(marker)

    # Explicit framework edges from radar/generic. Old graphs without a
    # confidence field are treated as weak inferred edges, not verified ones.
    for edge in radar.get("edges") or []:
        if not isinstance(edge, dict):
            continue
        add_edge(
            str(edge.get("source") or ""),
            str(edge.get("target") or ""),
            str(edge.get("kind") or "semantic"),
            str(edge.get("confidence") or "inferred"),
            edge.get("evidence") if isinstance(edge.get("evidence"), list) else None,
        )

    # Isolated Layer 1 nodes get one weak edge from the primary agent. This
    # keeps the topology connected without cross-linking every agent and tool.
    incoming_layer1 = {
        edge["target"]
        for edge in edges.values()
        if nodes.get(edge["target"], {}).get("layer") == 1
    }
    for node_id, node in nodes.items():
        if node.get("layer") != 1:
            continue
        if node_id in incoming_layer1:
            continue
        add_edge(primary_agent, node_id, "semantic", "inferred")

    direct_components = [
        component
        for component in components.values()
        if component["id"] in nodes and nodes[component["id"]].get("layer") == 2
    ]
    bridged_direct: set[str] = set()

    # MCP runtime bridge: package name -> dependency, preferring matching ecosystem.
    for mcp in radar.get("mcp_servers") or []:
        if not isinstance(mcp, dict):
            continue
        mcp_id = str(mcp.get("id") or "")
        package_name = mcp.get("package_name")
        if not mcp_id or mcp_id not in nodes or not package_name:
            continue
        ecosystem = norm_ecosystem(mcp.get("package_ecosystem"))
        matches = [
            component
            for component in direct_components
            if component["normalized_name"] == norm_name(component["ecosystem"], package_name)
            and (not ecosystem or component["ecosystem"] == ecosystem)
        ]
        if not matches:
            matches = [
                component
                for component in direct_components
                if component["normalized_name"] == norm_name(component["ecosystem"], package_name)
            ]
        if not matches:
            continue
        matches.sort(key=lambda item: (nodes[item["id"]]["layer"], item["id"]))
        target = matches[0]["id"]
        add_edge(
            mcp_id,
            target,
            "direct",
            "mcp_runtime",
            [
                {
                    "file": None,
                    "line": None,
                    "detail": f"MCP package {mcp.get('package_spec') or package_name}",
                }
            ],
        )
        bridged_direct.add(target)

    # Verified code bridge: tool file imports / cdxgen occurrences -> direct dependency.
    for node_id, node in nodes.items():
        if node.get("layer") != 1 or node.get("kind") not in {"tool"}:
            continue
        if node.get("boundary") == "separate":
            continue
        imports = node.get("imports") or []
        for component in direct_components:
            if component.get("boundary") == "separate":
                continue
            matched_imports = _import_matches(imports, component)
            matched_occurrences = _occurrence_matches(node, component)
            if not matched_imports and not matched_occurrences:
                continue
            evidence = [
                {
                    "file": node.get("file"),
                    "line": node.get("line"),
                    "detail": f"import {name}",
                }
                for name in matched_imports
            ]
            evidence.extend(matched_occurrences)
            add_edge(node_id, component["id"], "code_ref", "verified_code", evidence)
            bridged_direct.add(component["id"])

    # Direct project dependencies. Separate boundaries stay visible but are
    # excluded from high-confidence paths.
    for component in direct_components:
        node = nodes[component["id"]]
        if component.get("boundary") == "separate":
            add_edge(primary_agent, component["id"], "direct", "separate_boundary")
        elif component["id"] not in bridged_direct:
            add_edge(primary_agent, component["id"], "direct", "manifest")

    # SBOM dependency graph edges.
    for source, targets in adjacency.items():
        if source not in nodes:
            continue
        for target in sorted(targets):
            if target in nodes:
                add_edge(source, target, "transitive", "manifest")

    return edges


def build_graph(
    bom: dict,
    osv: dict,
    radar: dict,
    kev: dict,
    *,
    offline_db_date: str,
    target_root: Path | None = None,
) -> dict[str, Any]:
    components = load_components(bom)
    services = load_services(bom)
    for component in components.values():
        component["boundary"] = compute_boundary(component, target_root)
    adjacency, incoming = load_dependency_graph(bom, components)
    kev_index = kev

    agents_spec = radar.get("agents") or []
    if not agents_spec:
        fallback = radar.get("repo") or "target"
        agents_spec = [{"id": f"agent:{fallback}", "name": fallback}]
    framework = radar.get("framework") or "unknown"
    frameworks = radar.get("frameworks") or (
        [framework] if framework not in {"", "unknown", "generic"} else []
    )

    nodes: dict[str, dict] = {}
    for agent in agents_spec:
        node = build_agent_node(agent, framework)
        nodes[node["id"]] = node
    primary_agent = agents_spec[0]["id"]

    for tool in radar.get("tools") or []:
        node = build_tool_node(tool)
        nodes[node["id"]] = node
    for mcp in radar.get("mcp_servers") or []:
        node = build_mcp_node(mcp)
        nodes[node["id"]] = node

    for component in components.values():
        if component.get("ai_asset") or component.get("type") in {"machine-learning-model", "service"}:
            node = build_ai_node(component)
            nodes[node["id"]] = node
    for service in services.values():
        node = build_service_node(service)
        nodes[node["id"]] = node

    for component in components.values():
        if component["id"] in nodes:
            continue
        is_direct = not incoming.get(component["id"])
        layer = 2 if is_direct else 3
        nodes[component["id"]] = build_package_node(component, layer, osv, kev_index)

    edges = _build_edges(nodes, components, radar, adjacency, primary_agent)

    seeds = [
        node_id
        for node_id, node in nodes.items()
        if node["vulns"] or node["risk_tags"] or node["risk_level"]
    ]
    outgoing: dict[str, set[str]] = defaultdict(set)
    for edge in edges.values():
        if edge["confidence"] == "separate_boundary":
            continue
        outgoing[edge["source"]].add(edge["target"])

    paths_from_agent: dict[str, list[str]] = {primary_agent: [primary_agent]}
    queue = deque([primary_agent])
    while queue:
        current = queue.popleft()
        for nxt in sorted(outgoing.get(current, ())):
            if nxt not in paths_from_agent:
                paths_from_agent[nxt] = [*paths_from_agent[current], nxt]
                queue.append(nxt)

    risk_paths: list[list[str]] = []
    for seed in sorted(set(seeds)):
        path = paths_from_agent.get(seed)
        if path:
            risk_paths.append(path)
        else:
            node = nodes.get(seed) or {}
            if node.get("boundary") == "separate":
                logger.debug("AI-BOM separate-boundary risk node has no agent path: %s", seed)
            else:
                logger.warning("AI-BOM risk node has no path from agent: %s", seed)
    risk_paths.sort(key=lambda path: (len(path), path))
    risk_paths = risk_paths[:100]

    in_scope_nodes = {node_id for path in risk_paths for node_id in path}
    in_scope_nodes.add(primary_agent)
    edge_in_scope = {
        (path[index], path[index + 1])
        for path in risk_paths
        for index in range(len(path) - 1)
    }

    all_vuln_ids: set[str] = {
        vuln["id"]
        for node in nodes.values()
        for vuln in node.get("vulns") or []
    }
    kev_cves: set[str] = set()
    for node in nodes.values():
        for vuln in node.get("vulns") or []:
            if vuln.get("is_kev"):
                kev_cves.add(vuln.get("cve") or vuln["id"])
    risky_tools = [node for node in nodes.values() if node.get("risk_level")]

    return {
        "nodes": nodes,
        "edges": list(edges.values()),
        "risk_paths": risk_paths,
        "in_scope_nodes": in_scope_nodes,
        "edge_in_scope": edge_in_scope,
        "primary_agent": primary_agent,
        "repo": radar.get("repo") or "target",
        "framework": framework,
        "frameworks": frameworks,
        "offline_db_date": offline_db_date,
        "summary_base": {
            "components": len(components),
            "vulns": len(all_vuln_ids),
            "kev_count": len(kev_cves),
            "risk_paths": len(risk_paths),
            "tool_risks": len(risky_tools),
        },
    }


def _is_risk_node(node: dict[str, Any]) -> bool:
    if node.get("vulns") or node.get("risk_level") or node.get("risk_tags"):
        return True
    return any(
        item.get("severity") in {"C", "H"}
        for item in (node.get("sink_evidence") or [])
        if isinstance(item, dict)
    )


def finalize_topology(
    graph: dict[str, Any],
    *,
    protected_nodes: set[str] | None = None,
) -> dict:
    nodes = copy.deepcopy(graph["nodes"])
    in_scope_nodes: set[str] = set(graph["in_scope_nodes"])
    edge_in_scope: set[tuple[str, str]] = set(graph["edge_in_scope"])
    protected = set(protected_nodes or set()) | in_scope_nodes | {graph["primary_agent"]}
    for node_id, node in nodes.items():
        node["in_scope"] = node_id in in_scope_nodes

    hidden: list[dict] = []

    def hide(node_id: str, node: dict, reason: str) -> None:
        hidden.append(
            {
                "id": node_id,
                "label": node["label"],
                "version": node.get("version"),
                "ecosystem": node.get("ecosystem"),
                "reason": reason,
            }
        )

    # Risk-centric pruning: every risk node and every node that can reach a
    # risk node stays visible (along with agents and dossier-protected chains).
    # Non-risk nodes with no path to any risk node are pruned structurally;
    # there is no arbitrary global node-count cap.
    risk_nodes = {node_id for node_id, node in nodes.items() if _is_risk_node(node)}
    reverse_edges: dict[str, set[str]] = defaultdict(set)
    for edge in graph["edges"]:
        source, target = edge["source"], edge["target"]
        if source in nodes and target in nodes and source != target:
            reverse_edges[target].add(source)
    risk_related = set(risk_nodes)
    queue = deque(sorted(risk_nodes))
    while queue:
        current = queue.popleft()
        for parent in sorted(reverse_edges.get(current, ())):
            if parent not in risk_related:
                risk_related.add(parent)
                queue.append(parent)
    keep_nodes = protected | risk_related | {
        node_id for node_id, node in nodes.items() if node.get("layer") == 0
    }

    visible_nodes: dict[str, dict] = {}
    for node_id, node in sorted(nodes.items(), key=lambda item: (item[1]["layer"], item[0])):
        if node_id in keep_nodes:
            visible_nodes[node_id] = node
            continue
        layer = node.get("layer")
        kind = node.get("kind")
        if layer == 3:
            reason = "harmless_transitive"
        elif layer == 2:
            reason = "harmless_direct"
        elif kind in {"tool", "mcp"}:
            reason = "harmless_tool"
        else:
            reason = "unrelated_to_risk"
        hide(node_id, node, reason)

    visible_edges = []
    for edge in graph["edges"]:
        source, target = edge["source"], edge["target"]
        if source not in visible_nodes or target not in visible_nodes:
            continue
        in_scope_edge = (source, target) in edge_in_scope
        item = {
            "source": source,
            "target": target,
            "kind": edge["kind"],
            "confidence": edge.get("confidence") or "inferred",
            "dashed": not in_scope_edge,
            "in_scope": in_scope_edge,
        }
        if edge.get("evidence"):
            item["evidence"] = edge["evidence"]
        visible_edges.append(item)
    visible_edges.sort(key=lambda item: (item["source"], item["target"], item["kind"]))

    ordered_nodes = sorted(
        visible_nodes.values(), key=lambda item: (item["layer"], item["id"])
    )
    summary = dict(graph["summary_base"])
    summary.update(
        {
            "nodes": len(ordered_nodes),
            "edges": len(visible_edges),
            "hidden_transitive": len(hidden),
        }
    )
    return {
        "meta": {
            "schema_version": 2,
            "repo": graph["repo"],
            "framework": graph["framework"],
            "frameworks": graph.get("frameworks") or [],
            "offline_db_date": graph["offline_db_date"],
            "summary": summary,
            "hidden_components": sorted(hidden, key=lambda item: item["id"]),
        },
        "nodes": ordered_nodes,
        "edges": visible_edges,
        "risk_paths": graph["risk_paths"],
    }


def build_topology(
    bom: dict,
    osv: dict,
    radar: dict,
    kev: dict,
    *,
    offline_db_date: str,
    target_root: Path | None = None,
    protected_nodes: set[str] | None = None,
) -> dict:
    graph = build_graph(
        bom,
        osv,
        radar,
        kev,
        offline_db_date=offline_db_date,
        target_root=target_root,
    )
    return finalize_topology(graph, protected_nodes=protected_nodes)
