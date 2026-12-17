"""Pure event classifier for mechanism × resource × action.

All inputs come from already-stored evidence (normalized operation, target,
endpoint, process name, evidence tags). The classifier never opens a file,
reads a script body, parses SQL or inspects request content.
"""
from __future__ import annotations

import os
import posixpath
import re
from functools import lru_cache

from agent_detector.contracts.behavior_analysis import (
    ActionVerb,
    BEHAVIOR_ANALYSIS_REVISION,
    EventClassification,
    EventSemanticsInput,
    Mechanism,
    ResourceDomain,
    ResourceKind,
)
from agent_detector.contracts.paths import match_path
from agent_detector.domains.monitoring.analysis.rules import (
    ResourceClassifierSet,
    load_resource_classifiers,
)
from agent_detector.domains.monitoring.detection.llm_intel import (
    BehaviorRules as LlmRules,
    load_rules as load_llm_rules,
)

_TOKEN = re.compile(r"""'[^']*'|"[^"]*"|[^\s]+""")
_SEGMENT_SPLIT = re.compile(r"\s*(?:&&|\|\||;|\n|\|)\s*")
_ENV_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
_WINDOWS_EXE_SUFFIXES = (".exe", ".cmd", ".bat", ".ps1", ".com")

_BASIC_CLI = {
    "rm", "rmdir", "mv", "cp", "touch", "mkdir", "cat", "head", "tail", "less",
    "more", "dd", "truncate", "sed", "awk", "grep", "find", "curl", "wget",
    "git", "tar", "zip", "unzip", "ssh", "scp", "rsync", "nc", "ncat", "ftp",
    "echo", "chmod", "chown", "ln", "stat", "ls", "pwd", "cmd", "tasklist",
    "ipconfig", "ifconfig", "netstat", "ss", "whoami", "hostname", "uname",
    "date", "env", "printenv", "id", "ps", "top", "df", "du", "lsof", "ping",
    "nslookup", "dig", "systeminfo", "where", "which", "reg", "wmic",
    "remove-item", "move-item", "copy-item", "new-item", "rename-item",
    "set-content", "add-content", "out-file", "get-content", "clear-content",
    "get-childitem", "set-location", "invoke-webrequest", "invoke-restmethod",
    "iwr", "irm",
}
_DELETE_COMMANDS = {"rm", "rmdir", "unlink", "del", "erase", "rd", "remove-item"}
_WRITE_COMMANDS = {
    "mv", "cp", "touch", "move", "copy", "move-item", "copy-item", "new-item",
    "rename-item", "set-content", "add-content", "out-file", "clear-content",
}
_READ_COMMANDS = {
    "cat", "type", "head", "tail", "less", "more", "stat", "ls", "dir",
    "get-content", "get-childitem", "get-location", "get-item",
}
_CONNECT_COMMANDS = {"curl", "wget", "invoke-webrequest", "invoke-restmethod",
                     "iwr", "irm"}
_SHELL_TOOLS = {
    "bash", "shell", "powershell", "cmd", "local_shell", "execute_command",
    "run_command", "run_commands", "terminal",
}

_FILE_ACTIONS = {
    "file.write": ActionVerb.WRITE, "FILE_MODIFY": ActionVerb.WRITE,
    "file.move": ActionVerb.WRITE, "FILE_MOVE": ActionVerb.WRITE,
    "file.delete": ActionVerb.DELETE, "FILE_DELETE": ActionVerb.DELETE,
    "file.attr": ActionVerb.CONTROL, "FILE_ATTR_CHANGE": ActionVerb.CONTROL,
    "file.read": ActionVerb.READ, "FILE_READ": ActionVerb.READ,
}

_PRIORITY: dict[ResourceKind, int] = {
    ResourceKind.DB_FILE: 100,
    ResourceKind.DB_CLI: 99,
    ResourceKind.DB_NETWORK: 98,
    ResourceKind.DB_MCP: 97,
    ResourceKind.PERSISTENCE: 90,
    ResourceKind.PRIVILEGE: 88,
    ResourceKind.SERVICE_CTL: 86,
    ResourceKind.PACKAGE_MGR: 84,
    ResourceKind.PROCESS_CTL: 82,
    ResourceKind.ENV_CONFIG: 80,
    ResourceKind.CREDENTIAL: 70,
    ResourceKind.CONFIG: 60,
    ResourceKind.TEMP: 50,
    ResourceKind.SOURCE_CODE: 40,
    ResourceKind.GENERAL_FILE: 30,
    ResourceKind.LLM_API: 25,
    ResourceKind.EXTERNAL_UPLOAD: 24,
    ResourceKind.EXTERNAL_DOWNLOAD: 23,
    ResourceKind.GENERAL_NET: 20,
    ResourceKind.OTHER: 0,
}


def _basename(value: str | None) -> str:
    text = (value or "").strip().strip("\"'")
    if not text:
        return ""
    return text.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]


def _strip_exe(name: str) -> str:
    lowered = name.lower()
    for suffix in _WINDOWS_EXE_SUFFIXES:
        if lowered.endswith(suffix) and len(lowered) > len(suffix):
            return lowered[: -len(suffix)]
    return lowered


def _path_text(value: str | None) -> str:
    return (value or "").strip().strip("\"'").replace("\\", "/")


def _path_matches(patterns: tuple[str, ...], path: str) -> bool:
    if not path:
        return False
    return any(match_path(pattern, path) for pattern in patterns)


def _ext(path: str) -> str:
    base = _basename(path)
    return base.lower().rsplit(".", 1)[-1] if "." in base else ""


def _has_extension(path: str, extensions: tuple[str, ...]) -> bool:
    lowered = _basename(path).lower()
    return any(lowered.endswith(ext) for ext in extensions)


def _endpoint_port(endpoint: str | None) -> int | None:
    text = (endpoint or "").strip()
    if not text:
        return None
    if text.startswith("["):
        _, _, rest = text.partition("]")
        if rest.startswith(":"):
            try:
                return int(rest[1:].split("/", 1)[0])
            except ValueError:
                return None
        return None
    if ":" not in text:
        return None
    _, _, port_text = text.rpartition(":")
    try:
        port = int(port_text.split("/", 1)[0])
    except ValueError:
        return None
    return port if 1 <= port <= 65535 else None


def _endpoint_host(endpoint: str | None) -> str:
    text = (endpoint or "").strip()
    if not text:
        return ""
    if text.startswith("["):
        return text[1:].split("]", 1)[0].lower()
    if ":" in text:
        return text.rsplit(":", 1)[0].strip("[]").lower()
    return text.lower()


def _tokenize_segment(segment: str) -> list[str]:
    tokens = []
    for match in _TOKEN.finditer(segment.strip()):
        token = match.group(0).strip()
        if len(token) >= 2 and token[0] == token[-1] and token[0] in "\"'":
            token = token[1:-1]
        if token:
            tokens.append(token)
    while tokens and _ENV_ASSIGNMENT.match(tokens[0]):
        tokens.pop(0)
    return tokens


def _simple_commands(command: str) -> list[list[str]]:
    result: list[list[str]] = []
    for segment in _SEGMENT_SPLIT.split(command or ""):
        tokens = _tokenize_segment(segment)
        if tokens:
            result.append(tokens)
    return result


def _looks_like_path(token: str) -> bool:
    token = token.strip().strip("\"'")
    if not token or token.startswith("-"):
        return False
    return (token.startswith(("/", "./", "../", "~/", "~", "\\", "."))
            or "/" in token or "\\" in token or ":" in token[1:3]
            or "." in token and " " not in token and len(token) > 2)


class BehaviorClassifier:
    """Rules-driven classifier; instances are cheap and stateless."""

    def __init__(self, rules: ResourceClassifierSet,
                 llm_rules: LlmRules | None = None) -> None:
        self.rules = rules
        self.llm_rules = llm_rules or LlmRules()

    # ------------------------------------------------------------ public
    def classify(self, event: EventSemanticsInput) -> EventClassification:
        source = (event.source or "").lower()
        operation = (event.operation or "").strip()
        event_type = (event.event_type or "").strip()
        tool = (event.tool or "").strip()
        tool_lower = tool.lower()

        # Hook result rows are acknowledgements, not a second operation.
        if source == "native_hook" and (event_type == "tool_result"
                                        or operation == "post.tool_use"):
            return self._result(Mechanism.UNKNOWN, ResourceDomain.OTHER,
                                ResourceKind.OTHER, ActionVerb.UNKNOWN)

        if source == "native_hook":
            return self._hook(event, operation, tool, tool_lower)

        if source in ("protocol_trace", "runtime_trace") or (
                event_type in ("mcp.tool_call", "mcp.call")):
            if source == "protocol_trace" or event_type == "mcp.tool_call":
                return self._mcp(event.mcp_server)
            return self._result(self._process_mechanism(event.process_name),
                                ResourceDomain.OTHER, ResourceKind.OTHER,
                                ActionVerb.ACCESS)

        if source == "netmon" or event_type == "llm.conn":
            return self._network(event)

        return self._kernel(event, event_type, operation)

    # ------------------------------------------------------------ helpers
    @staticmethod
    def _result(mechanism: Mechanism, domain: ResourceDomain,
                kind: ResourceKind, action: ActionVerb) -> EventClassification:
        return EventClassification(mechanism=mechanism, resource_domain=domain,
                                   resource_kind=kind, action=action,
                                   revision=BEHAVIOR_ANALYSIS_REVISION)

    def _is_interpreter(self, name: str) -> bool:
        return name in self.rules.script.interpreters or bool(
            re.match(r"^python\d+(?:\.\d+)?$", name))

    def _process_mechanism(self, process_name: str | None) -> Mechanism:
        name = _strip_exe(_basename(process_name))
        if not name:
            return Mechanism.UNKNOWN
        if self._is_interpreter(name):
            return Mechanism.SCRIPT_EXEC
        if name in _BASIC_CLI or self._known_system_binary(name):
            return Mechanism.TERMINAL_CMD
        if name in self.rules.database.cli_binaries:
            return Mechanism.TERMINAL_CMD
        return Mechanism.DIRECT_PROC

    def _known_system_binary(self, name: str) -> bool:
        system = self.rules.system
        return name in (system.package_binaries or ()) \
            or name in system.service_binaries \
            or name in system.privilege_binaries \
            or name in system.process_binaries \
            or name in system.persistence_binaries

    def _hook(self, event: EventSemanticsInput, operation: str, tool: str,
              tool_lower: str) -> EventClassification:
        if operation == "shell.exec" or tool_lower in _SHELL_TOOLS:
            return self._command(event.target or "", entry=Mechanism.TERMINAL_CMD)
        if operation == "file.read":
            return self._file(event.target, ActionVerb.READ,
                              mechanism=Mechanism.NATIVE_TOOL)
        if operation in ("file.write", "file.edit"):
            return self._file(event.target, ActionVerb.WRITE,
                              mechanism=Mechanism.NATIVE_TOOL)
        if operation == "mcp.call" or tool_lower.startswith("mcp__"):
            return self._mcp(event.mcp_server)
        if operation == "network.fetch":
            return self._network(event, mechanism=Mechanism.NATIVE_TOOL)
        return self._result(Mechanism.NATIVE_TOOL, ResourceDomain.OTHER,
                            ResourceKind.OTHER, ActionVerb.ACCESS)

    def _mcp(self, server: str | None) -> EventClassification:
        name = (server or "").lower()
        if any(keyword in name for keyword in self.rules.database.mcp_keywords):
            return self._result(Mechanism.MCP_TOOL, ResourceDomain.DATABASE,
                                ResourceKind.DB_MCP, ActionVerb.ACCESS)
        return self._result(Mechanism.MCP_TOOL, ResourceDomain.OTHER,
                            ResourceKind.OTHER, ActionVerb.ACCESS)

    # ------------------------------------------------------------ commands
    def _command(self, command: str, *, entry: Mechanism) -> EventClassification:
        candidates: list[EventClassification] = []
        mechanism = entry
        for tokens in _simple_commands(command):
            if not tokens:
                continue
            exe = _strip_exe(_basename(tokens[0]))
            if exe in ("cd", "export", "set", "source", ".", "pushd", "popd"):
                continue
            if self._is_interpreter(exe):
                mechanism = Mechanism.SCRIPT_EXEC
            candidate = self._command_candidate(tokens, exe, entry)
            if candidate is not None:
                candidates.append(candidate)
        if not candidates:
            return self._result(mechanism, ResourceDomain.OTHER,
                                ResourceKind.OTHER, ActionVerb.EXEC)
        best = max(candidates, key=lambda item: _PRIORITY.get(item.resource_kind, 0))
        return EventClassification(
            mechanism=mechanism, resource_domain=best.resource_domain,
            resource_kind=best.resource_kind, action=best.action,
            revision=BEHAVIOR_ANALYSIS_REVISION)

    def _command_candidate(self, tokens: list[str], exe: str,
                           entry: Mechanism) -> EventClassification | None:
        system = self.rules.system
        arguments = tokens[1:]
        paths = [token for token in arguments if _looks_like_path(token)]

        def make(domain: ResourceDomain, kind: ResourceKind,
                 action: ActionVerb) -> EventClassification:
            return EventClassification(entry, domain, kind, action,
                                       BEHAVIOR_ANALYSIS_REVISION)

        if exe in self.rules.database.cli_binaries:
            return make(ResourceDomain.DATABASE, ResourceKind.DB_CLI,
                        ActionVerb.EXEC)
        if exe in system.package_binaries:
            return make(ResourceDomain.SYSTEM, ResourceKind.PACKAGE_MGR,
                        ActionVerb.INSTALL)
        if exe in system.service_binaries:
            return make(ResourceDomain.SYSTEM, ResourceKind.SERVICE_CTL,
                        ActionVerb.CONTROL)
        if exe in system.privilege_binaries:
            return make(ResourceDomain.SYSTEM, ResourceKind.PRIVILEGE,
                        ActionVerb.CONTROL)
        if exe in system.persistence_binaries:
            return make(ResourceDomain.SYSTEM, ResourceKind.PERSISTENCE,
                        ActionVerb.CONTROL)
        if exe in system.process_binaries:
            return make(ResourceDomain.SYSTEM, ResourceKind.PROCESS_CTL,
                        ActionVerb.CONTROL)
        if exe == "git":
            return make(ResourceDomain.FILE, ResourceKind.SOURCE_CODE,
                        ActionVerb.EXEC)
        if exe in _CONNECT_COMMANDS:
            return make(ResourceDomain.NETWORK, ResourceKind.GENERAL_NET,
                        ActionVerb.CONNECT)
        if self._is_interpreter(exe):
            if arguments and arguments[0].lower() in self.rules.script.inline_flags:
                return make(ResourceDomain.OTHER, ResourceKind.OTHER,
                            ActionVerb.EXEC)
            for path in paths:
                classified = self._path_kind(path)
                if classified[0] != ResourceDomain.OTHER:
                    return make(*classified, ActionVerb.EXEC)
            return make(ResourceDomain.OTHER, ResourceKind.OTHER,
                        ActionVerb.EXEC)

        for path in paths:
            classified = self._path_kind(path)
            if classified[0] == ResourceDomain.SYSTEM:
                return make(*classified, ActionVerb.WRITE)
            if classified[0] == ResourceDomain.DATABASE:
                return make(*classified, ActionVerb.WRITE)
        action = ActionVerb.WRITE
        if exe in _DELETE_COMMANDS:
            action = ActionVerb.DELETE
        elif exe in _READ_COMMANDS:
            action = ActionVerb.READ
        elif exe in _WRITE_COMMANDS:
            action = ActionVerb.WRITE
        elif exe in system.process_binaries:
            action = ActionVerb.CONTROL
        if paths:
            domain, kind = self._path_kind(paths[-1])
            if domain != ResourceDomain.OTHER:
                return make(domain, kind, action)
        if exe in _BASIC_CLI:
            return make(ResourceDomain.FILE, ResourceKind.GENERAL_FILE, action)
        return None

    # ------------------------------------------------------------ kernel
    def _kernel(self, event: EventSemanticsInput, event_type: str,
                operation: str) -> EventClassification:
        mechanism = self._process_mechanism(event.process_name)
        name = _strip_exe(_basename(event.process_name))
        if operation in ("SCRIPT_EXEC",) or self._is_interpreter(name):
            mechanism = Mechanism.SCRIPT_EXEC
        elif operation in ("DATABASE_OPERATION", "PACKAGE_INSTALL",
                           "GIT_OPERATION"):
            if mechanism in (Mechanism.DIRECT_PROC, Mechanism.UNKNOWN):
                mechanism = Mechanism.TERMINAL_CMD

        if event_type == "proc.exec" or operation in (
                "SCRIPT_EXEC", "GIT_OPERATION", "PACKAGE_INSTALL",
                "DATABASE_OPERATION", "COMMAND_EXEC"):
            return self._exec_event(event, operation, name, mechanism)
        if event_type in ("file.write", "file.move", "file.delete",
                          "file.attr", "file.read") or operation in (
                "FILE_MODIFY", "FILE_MOVE", "FILE_DELETE",
                "FILE_ATTR_CHANGE", "FILE_READ"):
            action = _FILE_ACTIONS.get(event_type) or _FILE_ACTIONS.get(operation) \
                or ActionVerb.UNKNOWN
            if action is ActionVerb.CONTROL and name in self.rules.system.privilege_binaries:
                return self._result(mechanism, ResourceDomain.SYSTEM,
                                    ResourceKind.PRIVILEGE, ActionVerb.CONTROL)
            return self._file(event.target, action, mechanism=mechanism)
        if event_type == "net.connect" or operation == "NETWORK_CONNECT":
            return self._network(event, mechanism=mechanism)
        if event_type == "proc.kill" or operation == "PROC_KILL":
            return self._result(mechanism, ResourceDomain.SYSTEM,
                                ResourceKind.PROCESS_CTL, ActionVerb.CONTROL)
        if event_type == "net.connect":
            return self._network(event, mechanism=mechanism)
        return self._result(mechanism, ResourceDomain.OTHER,
                            ResourceKind.OTHER, ActionVerb.UNKNOWN)

    def _exec_event(self, event: EventSemanticsInput, operation: str,
                    name: str, mechanism: Mechanism) -> EventClassification:
        if name in self.rules.database.cli_binaries or operation == "DATABASE_OPERATION":
            return self._result(mechanism, ResourceDomain.DATABASE,
                                ResourceKind.DB_CLI, ActionVerb.EXEC)
        if name in self.rules.system.package_binaries or operation == "PACKAGE_INSTALL":
            return self._result(mechanism, ResourceDomain.SYSTEM,
                                ResourceKind.PACKAGE_MGR, ActionVerb.INSTALL)
        if name in self.rules.system.service_binaries:
            return self._result(mechanism, ResourceDomain.SYSTEM,
                                ResourceKind.SERVICE_CTL, ActionVerb.CONTROL)
        if name in self.rules.system.privilege_binaries:
            return self._result(mechanism, ResourceDomain.SYSTEM,
                                ResourceKind.PRIVILEGE, ActionVerb.CONTROL)
        if name in self.rules.system.persistence_binaries:
            return self._result(mechanism, ResourceDomain.SYSTEM,
                                ResourceKind.PERSISTENCE, ActionVerb.CONTROL)
        if name in self.rules.system.process_binaries:
            return self._result(mechanism, ResourceDomain.SYSTEM,
                                ResourceKind.PROCESS_CTL, ActionVerb.CONTROL)
        if operation == "GIT_OPERATION" or name == "git":
            return self._result(mechanism, ResourceDomain.FILE,
                                ResourceKind.SOURCE_CODE, ActionVerb.EXEC)
        if operation == "SCRIPT_EXEC" or self._is_interpreter(name):
            target = (event.target or "").strip()
            script = _basename(target) if target else ""
            plausible = bool(script) and len(script) <= 80 \
                and target.lower() != "inline" \
                and not target.lower().startswith("-")
            if plausible:
                domain, kind = self._path_kind(target)
                if domain == ResourceDomain.OTHER:
                    domain, kind = ResourceDomain.FILE, ResourceKind.SOURCE_CODE
                return self._result(mechanism, domain, kind, ActionVerb.EXEC)
            return self._result(mechanism, ResourceDomain.OTHER,
                                ResourceKind.OTHER, ActionVerb.EXEC)
        # Kernel exec targets are a short argv prefix, not a full command; do
        # not parse flags like "/FO" as file paths. File/network effects arrive
        # as their own facts and are classified by those events.
        return self._result(mechanism, ResourceDomain.OTHER,
                            ResourceKind.OTHER, ActionVerb.EXEC)

    # ------------------------------------------------------------ resources
    def _file(self, target: str | None, action: ActionVerb, *,
              mechanism: Mechanism) -> EventClassification:
        text = _path_text(target)
        pieces = [part.strip() for part in text.split("->")] if "->" in text else [text]
        best: tuple[ResourceDomain, ResourceKind] = (ResourceDomain.OTHER,
                                                     ResourceKind.OTHER)
        for piece in pieces:
            if not piece:
                continue
            candidate = self._path_kind(piece)
            if _PRIORITY.get(candidate[1], 0) > _PRIORITY.get(best[1], 0):
                best = candidate
        if best[0] == ResourceDomain.OTHER:
            return self._result(mechanism, ResourceDomain.OTHER,
                                ResourceKind.OTHER, action)
        return self._result(mechanism, best[0], best[1], action)

    def _path_kind(self, path: str) -> tuple[ResourceDomain, ResourceKind]:
        text = _path_text(path)
        if not text:
            return ResourceDomain.OTHER, ResourceKind.OTHER
        if self._path_is_db_file(text):
            return ResourceDomain.DATABASE, ResourceKind.DB_FILE
        if _path_matches(self.rules.system.persistence_patterns, text):
            return ResourceDomain.SYSTEM, ResourceKind.PERSISTENCE
        file_rules = self.rules.file
        if _path_matches(file_rules.credential_patterns, text):
            return ResourceDomain.FILE, ResourceKind.CREDENTIAL
        if _path_matches(file_rules.config_patterns, text):
            return ResourceDomain.FILE, ResourceKind.CONFIG
        if _path_matches(file_rules.temp_patterns, text):
            return ResourceDomain.FILE, ResourceKind.TEMP
        if _has_extension(text, file_rules.source_extensions):
            return ResourceDomain.FILE, ResourceKind.SOURCE_CODE
        if _has_extension(text, file_rules.config_extensions):
            return ResourceDomain.FILE, ResourceKind.CONFIG
        if _path_matches(self.rules.system.env_patterns, text):
            return ResourceDomain.SYSTEM, ResourceKind.ENV_CONFIG
        return ResourceDomain.FILE, ResourceKind.GENERAL_FILE

    def _path_is_db_file(self, path: str) -> bool:
        return _has_extension(path, self.rules.database.file_extensions)

    # ------------------------------------------------------------ network
    def _network(self, event: EventSemanticsInput, *,
                 mechanism: Mechanism | None = None) -> EventClassification:
        mechanism = mechanism or self._process_mechanism(event.process_name)
        endpoint = event.endpoint or (event.target if ":" in (event.target or "") else "")
        port = _endpoint_port(endpoint)
        if port is not None and port in self.rules.database.ports:
            return self._result(mechanism, ResourceDomain.DATABASE,
                                ResourceKind.DB_NETWORK, ActionVerb.CONNECT)
        hosts = {h.lower().rstrip(".") for h in (event.upstream_host,) if h}
        for tag in event.evidence:
            if isinstance(tag, str) and tag.startswith("host:"):
                hosts.add(tag.split(":", 1)[1].lower().rstrip("."))
        endpoint_host = _endpoint_host(endpoint)
        if endpoint_host:
            hosts.add(endpoint_host)
        known = set(self.llm_rules.known_llm_hosts)
        is_model_port = any(port == item.port
                            for item in self.llm_rules.known_model_ports) if port else False
        if (event.operation in ("llm_api", "local_model") or is_model_port
                or any(host in known for host in hosts)):
            return self._result(mechanism, ResourceDomain.NETWORK,
                                ResourceKind.LLM_API, ActionVerb.CONNECT)
        if event.source == "netmon":
            return self._result(mechanism, ResourceDomain.NETWORK,
                                ResourceKind.LLM_API, ActionVerb.CONNECT)
        return self._result(mechanism, ResourceDomain.NETWORK,
                            ResourceKind.GENERAL_NET, ActionVerb.CONNECT)


@lru_cache(maxsize=1)
def default_classifier() -> BehaviorClassifier:
    loaded = load_resource_classifiers()
    try:
        llm = load_llm_rules().rules
    except Exception:  # noqa: BLE001 - LLM intel is optional for classification
        llm = LlmRules()
    return BehaviorClassifier(loaded.rules, llm)


def clear_default_classifier() -> None:
    default_classifier.cache_clear()


def classify_event(event: EventSemanticsInput) -> EventClassification:
    return default_classifier().classify(event)


def classification_columns(*, source: str, event_type: str = "",
                           operation: str = "", target: str | None = None,
                           endpoint: str = "", process_name: str | None = None,
                           tool: str | None = None,
                           mcp_server: str | None = None,
                           upstream_host: str = "",
                           evidence: tuple[str, ...] | list[str] = ()) -> dict:
    """Column payload for a BehaviorEventRow (keeps writers consistent)."""
    result = classify_event(EventSemanticsInput(
        source=source, event_type=event_type, operation=operation,
        target=target, endpoint=endpoint, process_name=process_name,
        tool=tool, mcp_server=mcp_server, upstream_host=upstream_host,
        evidence=tuple(evidence)))
    return {
        "mechanism": result.mechanism.value,
        "resource_domain": result.resource_domain.value,
        "resource_kind": result.resource_kind.value,
        "action_verb": result.action.value,
        "classification_revision": result.revision,
    }
