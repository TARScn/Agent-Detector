"""LLM base-model extraction tool.

Reads only model strings and http(s) endpoints from Agent config files; any
key-shaped value is dropped. The field-path language (``{ref}`` and ``*``) is
unchanged from the legacy ``llm_config`` module, which now delegates here.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field

from agent_detector.contracts.fingerprints import LlmSource
from agent_detector.contracts.tools import ToolResult

from agent_detector.domains.discovery.tools.runtime import ToolRuntime

logger = logging.getLogger(__name__)

# Anything key-shaped is never captured, whatever the rule says.
_SECRET_RE = re.compile(r"sk-[A-Za-z0-9_-]{8,}|[A-Za-z0-9_-]{32,}\.[A-Za-z0-9_-]{8,}")


@dataclass(frozen=True)
class LlmEndpoint:
    """One model/provider pairing read from an Agent's config."""

    model: str
    base_url: str
    provider: str
    provider_id: str
    source: str

    def to_dict(self) -> dict:
        return {"model": self.model, "base_url": self.base_url,
                "provider": self.provider, "provider_id": self.provider_id,
                "source": self.source}


class StructuredLlmParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sources: list[LlmSource] = Field(default_factory=list)


def _provider_map_file() -> Path:
    return Path(__file__).resolve().parent.parent / "data" / "llm_providers.yaml"


def load_provider_map(data_file: Path | None = None) -> list[tuple[str, str]]:
    """(host, vendor) pairs from discovery/data/llm_providers.yaml; broken file -> []."""
    target = data_file or _provider_map_file()
    try:
        raw = yaml.safe_load(target.read_text(encoding="utf-8")) or {}
        return [(str(p["host"]).lower(), str(p["vendor"]))
                for p in raw.get("providers", []) if p.get("host") and p.get("vendor")]
    except (OSError, yaml.YAMLError, KeyError, TypeError):
        return []


def resolve_provider(base_url: str, provider_map: list[tuple[str, str]]) -> str:
    """Translate an endpoint URL into a vendor name via host-suffix match."""
    try:
        host = (urlsplit(base_url).hostname or "").lower()
    except ValueError:
        return ""
    if not host:
        return ""
    if host == "127.0.0.1" or host == "::1" or host.endswith(".localhost") \
            or host == "localhost":
        return "本地中转（上游未知）"
    for mapped_host, vendor in provider_map:
        if host == mapped_host or host.endswith("." + mapped_host):
            return vendor
    return ""


def _safe_str(value) -> str:
    """Keep only short scalar strings; key-shaped values are dropped entirely."""
    if not isinstance(value, str):
        if isinstance(value, (int, float, bool)):
            value = str(value)
        else:
            return ""
    value = value.strip()
    if not value or len(value) > 300 or _SECRET_RE.search(value):
        return ""
    return value


def _resolve_fields(doc: dict, fields: dict[str, str]) -> dict[tuple, dict[str, str]]:
    """Resolve every field path; returns {expansion-group: {field: value}}.

    ``*`` in a path expands across that level's keys; the instantiated keys
    form the group key so fields expanded through the same branches merge
    into one endpoint.
    """
    captured: dict[tuple, dict[str, str]] = {}

    def walk(node, segments, group):
        if node is None:
            return
        if not segments:
            value = _safe_str(node)
            if value:
                captured.setdefault(group, {})[field_name] = value
            return
        if not isinstance(node, dict):
            return
        head, rest = segments[0], segments[1:]
        if head == "*":
            for key in node:
                walk(node[key], rest, group + (key,))
        else:
            walk(node.get(head), rest, group)

    resolved_refs: dict[str, str] = {}
    for field_name, path in fields.items():
        substituted = re.sub(
            r"\{(\w+)\}",
            lambda m: resolved_refs.get(m.group(1), ""),
            path)
        # A {ref} that resolved to nothing voids the whole path (Codex without
        # model_provider has no provider table to look into).
        if re.search(r"\{\w+\}", substituted):
            continue
        walk(doc, substituted.split("."), ())
        if field_name in captured.get((), {}):
            resolved_refs[field_name] = captured[()][field_name]
    return captured


def endpoints_for_sources(sources: list[LlmSource], runtime: ToolRuntime,
                          provider_map: list[tuple[str, str]] | None = None
                          ) -> list[LlmEndpoint]:
    """Read every declared source; missing/unparsable files contribute nothing."""
    provider_map = provider_map if provider_map is not None else load_provider_map()
    endpoints: list[LlmEndpoint] = []
    for source in sources:
        doc = runtime.read_structured_file(source.path, source.format)
        if doc is None:
            continue
        groups = _resolve_fields(doc, source.fields)
        expanded = {group: captured for group, captured in groups.items() if group}
        if expanded and () in groups:
            # Source-level fields (e.g. a top-level model) did not pass through
            # a * expansion: merge them into every expanded group instead of
            # emitting a model-only record.
            bare = groups[()]
            for captured in expanded.values():
                for name, value in bare.items():
                    captured.setdefault(name, value)
            groups = expanded
        source_endpoints: list[LlmEndpoint] = []
        for group, captured in groups.items():
            model = captured.get("model", "")
            base_url = captured.get("base_url", "")
            if not model and not base_url:
                continue
            provider_id = captured.get("provider_id", "")
            provider = (resolve_provider(base_url, provider_map) if base_url
                        else source.default_provider)
            source_endpoints.append(LlmEndpoint(
                model=model, base_url=base_url, provider=provider,
                provider_id=provider_id,
                source=str(runtime.resolve_path(source.path))))
        endpoints.extend(source_endpoints)
    # A config can satisfy both the v1 (``provider``) and v2 (``providers``)
    # field shapes; the shape that does not match only resolves the top-level
    # model and would duplicate the real endpoint. Keep such a model-only
    # record only when no URL was found for the same file+model.
    with_url = {(endpoint.source, endpoint.model)
                for endpoint in endpoints if endpoint.base_url}
    return [endpoint for endpoint in endpoints
            if endpoint.base_url
            or (endpoint.source, endpoint.model) not in with_url]


class StructuredLlmExtractTool:
    name = "structured_llm_extract"
    mode = "passive"
    params_schema = StructuredLlmParams

    def run(self, runtime: ToolRuntime,
            params: StructuredLlmParams) -> ToolResult:
        endpoints = endpoints_for_sources(params.sources, runtime)
        return ToolResult(
            matched=bool(endpoints),
            artifacts={"llm_endpoints": [endpoint.to_dict()
                                         for endpoint in endpoints]})


__all__ = ["LlmEndpoint", "StructuredLlmParams", "StructuredLlmExtractTool",
           "load_provider_map", "resolve_provider", "endpoints_for_sources"]