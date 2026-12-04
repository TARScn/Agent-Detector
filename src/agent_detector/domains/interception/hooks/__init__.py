"""Hook adapters, installer and event normalization for supported Agent clients."""

from agent_detector.domains.interception.hooks.claude import ClaudeCodeAdapter
from agent_detector.domains.interception.hooks.cline import ClineAdapter
from agent_detector.domains.interception.hooks.codex import CodexAdapter
from agent_detector.domains.interception.hooks.copilot_cli import CopilotCliAdapter
from agent_detector.domains.interception.hooks.cursor import CursorAdapter
from agent_detector.domains.interception.hooks.kiro import KiroCliAdapter
from agent_detector.domains.interception.hooks.opencode import OpenCodeAdapter

__all__ = ["ClaudeCodeAdapter", "ClineAdapter", "CodexAdapter",
           "CopilotCliAdapter", "CursorAdapter", "KiroCliAdapter",
           "OpenCodeAdapter"]
