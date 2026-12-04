"""Atomic tool registry: name -> DiscoveryTool implementation."""
from __future__ import annotations

from pydantic import BaseModel

from agent_detector.contracts.tools import DiscoveryTool

from agent_detector.domains.discovery.tools.docker_tool import DockerLayoutTool
from agent_detector.domains.discovery.tools.fs_tools import (CliVersionProbeTool,
                                                              FsStatTool,
                                                              JsonKeysProbeTool,
                                                              NpmPackageTool,
                                                              SemverDirVersionTool)
from agent_detector.domains.discovery.tools.hook_tool import HookConfigInspectTool
from agent_detector.domains.discovery.tools.process_tool import ProcessMatchTool
from agent_detector.domains.discovery.tools.structured_llm import (
    StructuredLlmExtractTool)
from agent_detector.domains.discovery.tools.structured_mcp import (
    StructuredMcpExtractTool)

DEFAULT_TOOLS: tuple[DiscoveryTool, ...] = (
    FsStatTool(), JsonKeysProbeTool(), NpmPackageTool(), SemverDirVersionTool(),
    CliVersionProbeTool(), ProcessMatchTool(), DockerLayoutTool(),
    StructuredLlmExtractTool(), StructuredMcpExtractTool(),
    HookConfigInspectTool(),
)


class ToolRegistry:
    def __init__(self, tools: tuple[DiscoveryTool, ...] | list[DiscoveryTool] = ()):
        self._tools: dict[str, DiscoveryTool] = {tool.name: tool
                                                 for tool in tools}

    def get(self, name: str) -> DiscoveryTool | None:
        return self._tools.get(name)

    def names(self) -> tuple[str, ...]:
        return tuple(sorted(self._tools))

    def tools(self) -> tuple[DiscoveryTool, ...]:
        return tuple(self._tools[name] for name in self.names())

    def validate_params(self, name: str, params: dict) -> BaseModel:
        tool = self._tools.get(name)
        if tool is None:
            raise KeyError(f"unknown tool {name!r}")
        return tool.params_schema.model_validate(params)


def default_registry() -> ToolRegistry:
    return ToolRegistry(DEFAULT_TOOLS)


__all__ = ["DEFAULT_TOOLS", "ToolRegistry", "default_registry"]