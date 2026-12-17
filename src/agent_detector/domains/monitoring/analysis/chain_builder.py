"""Pure cross-source behavior-chain builder.

The builder works on :class:`ChainEvent` read models and never touches the
database. It joins events through persisted process-instance keys
(``actor_process_key``/``parent_process_key``) and the always-available
``(entity, scope, container)`` boundary. Hook triggers are linked to kernel
carrier processes only when the command skeleton matches and the candidate is
unique; ambiguous joins remain separate chains instead of being guessed.
"""
from __future__ import annotations

import hashlib
import posixpath
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

from agent_detector.contracts.behavior_analysis import (
    BEHAVIOR_ANALYSIS_REVISION,
    ActionVerb,
    BehaviorChain,
    ChainEffect,
    ChainEvent,
    ChainEventRole,
    ChainMember,
    CoverageState,
    Mechanism,
    ResourceDomain,
    ResourceKind,
)

# A hook is written at decision time; the spawned process normally starts well
# within this window even on a cold machine. Longer than the old 2s sketch on
# purpose, but uniqueness still prevents guessing between concurrent calls.
MATCH_WINDOW_SECONDS = 60.0
CLOCK_SKEW_SECONDS = 2.0
PARENT_LINK_WINDOW_SECONDS = 900.0

_HOOK_SOURCES = {"native_hook"}
_KERNEL_SOURCES = {"sysmon", "auditd", "tetragon", "poll", "netmon"}
_TRIGGER_TOOLS = {
    "bash", "shell", "powershell", "cmd", "local_shell", "execute_command",
    "run_command", "run_commands", "terminal",
}
_INTERPRETERS = {
    "python", "python2", "python3", "py", "node", "nodejs", "deno", "bun",
    "bash", "sh", "dash", "zsh", "ksh", "ruby", "perl", "php", "pwsh",
    "powershell", "lua", "rscript",
}
_INLINE_FLAGS = {"-c", "-e", "--eval", "-enc", "-encodedcommand", "-command"}
_WINDOWS_SUFFIXES = (".exe", ".cmd", ".bat", ".ps1", ".com")
_TOKEN = re.compile(r"""'[^']*'|"[^"]*"|[^\s]+""")
_SEGMENT_SPLIT = re.compile(r"\s*(?:&&|\|\||;|\n|\|)\s*")
_ENV_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
_SKIP_COMMANDS = {"cd", "export", "set", "source", ".", "pushd", "popd"}

_MECHANISM_LABELS = {
    Mechanism.NATIVE_TOOL: "原生工具",
    Mechanism.TERMINAL_CMD: "终端命令",
    Mechanism.SCRIPT_EXEC: "脚本执行",
    Mechanism.MCP_TOOL: "MCP 工具",
    Mechanism.DIRECT_PROC: "进程直连",
    Mechanism.UNKNOWN: "未分类方式",
}
_DOMAIN_ORDER = {
    ResourceDomain.DATABASE: 0,
    ResourceDomain.SYSTEM: 1,
    ResourceDomain.NETWORK: 2,
    ResourceDomain.FILE: 3,
    ResourceDomain.OTHER: 4,
}
_RISK_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
_ACTION_VERBS = {
    ActionVerb.READ: "读取",
    ActionVerb.WRITE: "写入",
    ActionVerb.DELETE: "删除",
    ActionVerb.EXEC: "执行",
    ActionVerb.CONNECT: "连接",
    ActionVerb.INSTALL: "安装",
    ActionVerb.CONTROL: "控制",
    ActionVerb.ACCESS: "访问",
    ActionVerb.UNKNOWN: "操作",
}


def _ts(value: str) -> float:
    try:
        parsed = datetime.fromisoformat((value or "").replace("Z", "+00:00"))
    except ValueError:
        return 0.0
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def _basename(value: str | None) -> str:
    text = (value or "").strip().strip("\"'")
    if not text:
        return ""
    return text.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]


def _strip_exe(name: str) -> str:
    lowered = name.lower()
    for suffix in _WINDOWS_SUFFIXES:
        if lowered.endswith(suffix) and len(lowered) > len(suffix):
            return lowered[: -len(suffix)]
    return lowered


def _is_interpreter(name: str) -> bool:
    return name in _INTERPRETERS or bool(re.match(r"^python\d+(?:\.\d+)?$", name))


def _tokens(segment: str) -> list[str]:
    result = []
    for match in _TOKEN.finditer(segment.strip()):
        token = match.group(0).strip()
        if len(token) >= 2 and token[0] == token[-1] and token[0] in "\"'":
            token = token[1:-1]
        if token:
            result.append(token)
    while result and _ENV_ASSIGNMENT.match(result[0]):
        result.pop(0)
    return result


def command_candidates(command: str | None) -> tuple[tuple[str, str], ...]:
    """(executable, script/module spec) pairs for a shell-command skeleton."""
    pairs: list[tuple[str, str]] = []
    for segment in _SEGMENT_SPLIT.split(command or ""):
        tokens = _tokens(segment)
        if not tokens:
            continue
        exe = _strip_exe(_basename(tokens[0]))
        if not exe or exe in _SKIP_COMMANDS:
            continue
        args = tokens[1:]
        spec = ""
        if _is_interpreter(exe) and args:
            if args[0].lower() in _INLINE_FLAGS:
                spec = "inline"
            elif args[0].lower() == "-m" and len(args) > 1:
                spec = f"-m {basename_safe(args[1])}"[:80]
            else:
                for arg in args:
                    if not arg.startswith("-"):
                        candidate = basename_safe(arg)
                        spec = candidate if len(candidate) <= 80 else ""
                        break
        pairs.append((exe, spec))
    return tuple(pairs)


def basename_safe(value: str) -> str:
    return _basename(value)


def _carrier_event_candidates(event: ChainEvent) -> tuple[tuple[str, str], ...]:
    exe = _strip_exe(_basename(event.process_name)) if event.process_name else ""
    if not exe and event.target:
        candidates = command_candidates(event.target)
        return candidates
    if event.operation == "SCRIPT_EXEC" or _is_interpreter(exe):
        target = (event.target or "").strip()
        if target == "inline":
            spec = "inline"
        elif target.startswith("-m "):
            spec = " ".join(
                [target.split()[0], basename_safe(target.split()[1])]
            ) if len(target.split()) > 1 else target
        else:
            spec = basename_safe(target) if target else ""
        return ((exe, spec),) if exe else ()
    return ((exe, ""),) if exe else ()


def _commands_match(trigger: ChainEvent, carrier: ChainEvent) -> bool:
    if trigger.operation != "shell.exec" and (
            (trigger.tool or "").lower() not in _TRIGGER_TOOLS):
        return False
    trig = command_candidates(trigger.target)
    car = _carrier_event_candidates(carrier)
    for t_exe, t_spec in trig:
        for c_exe, c_spec in car:
            if t_exe != c_exe:
                continue
            if t_spec and c_spec:
                if t_spec != c_spec:
                    continue
            return True
    return False


@dataclass
class _Instance:
    key: str
    partition: tuple[str, str, str]
    entity_id: str | None
    scope_key: str | None
    pid: int | None = None
    parent_pid: int | None = None
    parent_hint: str | None = None
    first_ts: float = 0.0
    last_ts: float = 0.0
    events: list[ChainEvent] = field(default_factory=list)
    execs: list[ChainEvent] = field(default_factory=list)
    fallback: bool = False
    parent_key: str | None = None


def _partition(event: ChainEvent) -> tuple[str, str, str]:
    return (event.actor_entity_id or "", event.scope_key or "",
            event.container_id or "")


def _instance_key_for(event: ChainEvent, counters: dict[tuple, int],
                      active: dict[tuple, str]) -> str:
    if event.actor_process_key:
        return f"k:{event.actor_process_key}"
    partition = _partition(event)
    pid = event.pid
    if pid is None:
        return f"e:{event.event_id}"
    base = (partition, pid)
    if event.event_type == "proc.exec" and event.source not in _HOOK_SOURCES:
        counters[base] = counters.get(base, 0) + 1
        key = f"p:{partition}:{pid}:{counters[base]}"
        active[base] = key
        return key
    if base in active:
        return active[base]
    key = f"p:{partition}:{pid}:0"
    active[base] = key
    return key


def _build_instances(events: list[ChainEvent]) -> dict[str, _Instance]:
    instances: dict[str, _Instance] = {}
    counters: dict[tuple, int] = {}
    active: dict[tuple, str] = {}
    ordered = sorted(events, key=lambda item: (item.observed_at, item.event_id))
    for event in ordered:
        key = _instance_key_for(event, counters, active)
        instance = instances.get(key)
        ts = _ts(event.observed_at)
        if instance is None:
            instance = _Instance(
                key=key, partition=_partition(event),
                entity_id=event.actor_entity_id,
                scope_key=event.scope_key,
                pid=event.pid, fallback=not bool(event.actor_process_key))
            instances[key] = instance
        instance.events.append(event)
        if instance.pid is None and event.pid is not None:
            instance.pid = event.pid
        if instance.parent_pid is None and event.ppid is not None:
            instance.parent_pid = event.ppid
        if instance.parent_hint is None and event.parent_process_key:
            instance.parent_hint = f"k:{event.parent_process_key}"
        if event.event_type == "proc.exec":
            instance.execs.append(event)
        instance.first_ts = min(instance.first_ts, ts) if instance.first_ts else ts
        instance.last_ts = max(instance.last_ts, ts)
    return instances


def _link_parents(instances: dict[str, _Instance],
                  agent_root_keys: set[str]) -> None:
    by_partition_pid: dict[tuple, list[_Instance]] = {}
    for instance in instances.values():
        if instance.pid is not None:
            by_partition_pid.setdefault(
                (instance.partition, instance.pid), []).append(instance)

    for instance in instances.values():
        if instance.key in agent_root_keys:
            continue
        parent: _Instance | None = None
        if instance.parent_hint and instance.parent_hint in instances:
            parent = instances[instance.parent_hint]
        elif instance.parent_pid is not None:
            candidates = [
                item for item in by_partition_pid.get(
                    (instance.partition, instance.parent_pid), [])
                if item.key != instance.key
                and item.first_ts <= instance.first_ts + CLOCK_SKEW_SECONDS
                and instance.first_ts - item.first_ts
                <= PARENT_LINK_WINDOW_SECONDS
            ]
            if candidates:
                parent = max(candidates, key=lambda item: item.first_ts)
        if parent is None:
            continue
        if parent.key in agent_root_keys:
            continue
        # A long-lived process with no exec evidence is not an anchor; only a
        # process that actually executed in this window owns a run tree.
        if not parent.execs:
            continue
        if instance.first_ts - parent.first_ts > PARENT_LINK_WINDOW_SECONDS:
            continue
        instance.parent_key = parent.key


def _component_root(instance_key: str, instances: dict[str, _Instance]) -> str:
    seen: set[str] = set()
    current = instance_key
    while current in instances and instances[current].parent_key:
        if current in seen:
            break
        seen.add(current)
        current = instances[current].parent_key
    return current


def _component_members(instances: dict[str, _Instance]) -> dict[str, list[_Instance]]:
    groups: dict[str, list[_Instance]] = {}
    for instance in instances.values():
        root = _component_root(instance.key, instances)
        groups.setdefault(root, []).append(instance)
    return groups


def _is_trigger(event: ChainEvent) -> bool:
    return (event.source in _HOOK_SOURCES
            and event.event_type == "tool_call")


def _is_hook_result(event: ChainEvent) -> bool:
    return (event.source in _HOOK_SOURCES
            and event.event_type == "tool_result")


def _hook_entry_mechanism(event: ChainEvent) -> Mechanism:
    tool = (event.tool or "").lower()
    operation = event.operation
    if operation == "shell.exec" or tool in _TRIGGER_TOOLS:
        return Mechanism.TERMINAL_CMD
    if tool.startswith("mcp__") or operation == "mcp.call":
        return Mechanism.MCP_TOOL
    if operation.startswith("file.") or tool in (
            "read", "write", "edit", "apply_patch", "read_file", "write_file"):
        return Mechanism.NATIVE_TOOL
    if operation == "network.fetch":
        return Mechanism.NATIVE_TOOL
    return event.mechanism


def _match_triggers(triggers: list[ChainEvent],
                    carriers: list[ChainEvent]) -> tuple[dict[int, list[int]],
                                                         set[int]]:
    """Return trigger_id -> carrier ids (unique joins only)."""
    candidates: dict[int, list[int]] = {}
    for trigger in triggers:
        t_ts = _ts(trigger.observed_at)
        matched: list[int] = []
        for carrier in carriers:
            if trigger.actor_entity_id != carrier.actor_entity_id:
                continue
            if trigger.scope_key and carrier.scope_key \
                    and trigger.scope_key != carrier.scope_key:
                continue
            c_ts = _ts(carrier.observed_at)
            if not (t_ts - CLOCK_SKEW_SECONDS <= c_ts
                    <= t_ts + MATCH_WINDOW_SECONDS):
                continue
            if _commands_match(trigger, carrier):
                matched.append(carrier.event_id)
        candidates[trigger.event_id] = matched
    by_carrier: dict[int, list[int]] = {}
    for trigger_id, carrier_ids in candidates.items():
        for carrier_id in carrier_ids:
            by_carrier.setdefault(carrier_id, []).append(trigger_id)
    result: dict[int, list[int]] = {}
    ambiguous: set[int] = set()
    for trigger_id, carrier_ids in candidates.items():
        unique = [cid for cid in carrier_ids if len(by_carrier.get(cid, ())) == 1]
        result[trigger_id] = unique
        ambiguous.update(cid for cid in carrier_ids if len(by_carrier.get(cid, ())) > 1)
    return result, ambiguous


def _attach_results(triggers: list[ChainEvent],
                    results: list[ChainEvent]) -> tuple[dict[int, list[ChainEvent]],
                                                         list[ChainEvent]]:
    attached: dict[int, list[ChainEvent]] = {}
    leftovers: list[ChainEvent] = []
    ordered = sorted(triggers, key=lambda item: (_ts(item.observed_at),
                                                 item.event_id))
    for result in results:
        r_ts = _ts(result.observed_at)
        candidates = [
            trigger for trigger in ordered
            if trigger.actor_entity_id == result.actor_entity_id
            and trigger.session_id and trigger.session_id == result.session_id
            and (not result.tool or not trigger.tool
                 or trigger.tool == result.tool)
            and _ts(trigger.observed_at) - CLOCK_SKEW_SECONDS <= r_ts
            and r_ts <= _ts(trigger.observed_at) + 3600.0
        ]
        if candidates:
            chosen = max(candidates, key=lambda item: _ts(item.observed_at))
            attached.setdefault(chosen.event_id, []).append(result)
        else:
            leftovers.append(result)
    return attached, leftovers


def _event_role(event: ChainEvent) -> ChainEventRole:
    if event.event_type == "proc.exec":
        return ChainEventRole.CARRIER
    return ChainEventRole.EFFECT


def _safe_carrier(event: ChainEvent) -> str:
    exe = _strip_exe(_basename(event.process_name))
    if not exe and event.target:
        candidates = command_candidates(event.target)
        if candidates:
            exe = candidates[0][0]
    target = (event.target or "").strip()
    if event.operation == "SCRIPT_EXEC" or _is_interpreter(exe):
        if target.lower() == "inline":
            return f"{exe or '脚本'}（内联脚本）"[:120]
        if target.lower().startswith("-m ") and len(target) <= 80:
            return f"{exe} {target}"[:120]
        script = basename_safe(target) if target else ""
        # Encoded commands / giant inline payloads may arrive as a pseudo
        # "script path" from the argv-prefix deriver; never echo them.
        if not script or len(script) > 80:
            script = ""
        return f"{exe} {script}".strip()[:120] or _MECHANISM_LABELS.get(
            event.mechanism, "行为")
    return exe or _MECHANISM_LABELS.get(event.mechanism, "行为")


def _trigger_carrier(trigger: ChainEvent) -> str:
    is_shell = (trigger.operation == "shell.exec"
                or (trigger.tool or "").lower() in _TRIGGER_TOOLS)
    if is_shell:
        candidates = command_candidates(trigger.target)
        if candidates:
            exe, spec = candidates[0]
            if spec and spec != "inline" and len(spec) <= 80:
                return f"{exe} {spec}"[:120]
            if spec == "inline":
                return f"{exe}（内联脚本）"[:120]
            return exe[:120]
    if trigger.tool:
        return trigger.tool[:120]
    target = (trigger.target or "").strip()
    if target:
        script = basename_safe(target)
        if trigger.operation.startswith("file.") and script:
            return script[:120]
    if trigger.tool and trigger.mcp_server:
        return f"MCP {trigger.mcp_server}"[:120]
    return _MECHANISM_LABELS.get(trigger.mechanism, "行为")[:120]


def _short_target(event: ChainEvent) -> str:
    if event.resource_domain is ResourceDomain.NETWORK:
        return (event.upstream_host or event.endpoint or "").strip()[:120]
    if event.resource_kind is ResourceKind.DB_NETWORK:
        return (event.endpoint or event.target or "").strip()[:120]
    if event.resource_kind is ResourceKind.DB_MCP:
        return (event.mcp_server or event.tool or "").strip()[:120]
    if event.resource_kind in (ResourceKind.DB_CLI, ResourceKind.PACKAGE_MGR,
                               ResourceKind.SERVICE_CTL, ResourceKind.PRIVILEGE,
                               ResourceKind.PROCESS_CTL):
        return (_strip_exe(_basename(event.process_name))
                or _basename(event.target) or "").strip()[:120]
    target = (event.target or "").strip()
    if "->" in target:
        target = target.split("->")[-1].strip()
    return basename_safe(target)[:120] if target else ""


def _phrase(event: ChainEvent) -> str:
    target = _short_target(event)
    action = _ACTION_VERBS.get(event.action, "操作")
    kind = event.resource_kind
    if event.resource_domain is ResourceDomain.DATABASE:
        if kind is ResourceKind.DB_FILE:
            return f"{action}数据库文件 {target}".strip()
        if kind is ResourceKind.DB_CLI:
            return f"执行数据库客户端 {target}".strip()
        if kind is ResourceKind.DB_NETWORK:
            return f"连接数据库 {target}".strip()
        if kind is ResourceKind.DB_MCP:
            return f"调用数据库 MCP {target}".strip()
    if event.resource_domain is ResourceDomain.SYSTEM:
        if kind is ResourceKind.PACKAGE_MGR:
            return f"安装软件包（{target}）"
        if kind is ResourceKind.SERVICE_CTL:
            return f"控制系统服务（{target}）"
        if kind is ResourceKind.PRIVILEGE:
            return f"变更权限（{target}）"
        if kind is ResourceKind.PERSISTENCE:
            return f"写入持久化位置（{target}）"
        if kind is ResourceKind.PROCESS_CTL:
            return f"控制进程（{target}）"
        if kind is ResourceKind.ENV_CONFIG:
            return f"修改环境配置（{target}）"
    if event.resource_domain is ResourceDomain.NETWORK:
        if kind is ResourceKind.LLM_API:
            return f"访问 LLM 服务（{target}）"
        return f"连接网络 {target}".strip()
    if event.resource_domain is ResourceDomain.FILE:
        labels = {
            ResourceKind.CREDENTIAL: "凭据文件",
            ResourceKind.CONFIG: "配置文件",
            ResourceKind.TEMP: "临时文件",
            ResourceKind.SOURCE_CODE: "源码文件",
            ResourceKind.GENERAL_FILE: "文件",
        }
        label = labels.get(kind, "文件")
        return f"{action}{label}（{target}）" if target else f"{action}{label}"
    if event.resource_domain is ResourceDomain.OTHER:
        return ""
    return f"{action} {target}".strip()


def _coverage(members: list[ChainMember]) -> CoverageState:
    sources = {member.event.source for member in members}
    has_hook = bool(sources & _HOOK_SOURCES)
    has_kernel = bool(sources & _KERNEL_SOURCES)
    if has_hook and has_kernel:
        return CoverageState.MIXED
    if has_kernel:
        return CoverageState.KERNEL_OBSERVED
    if has_hook:
        return CoverageState.HOOK_ONLY
    return CoverageState.UNKNOWN


def _highest_risk(events: list[ChainEvent]) -> str | None:
    levels = [event.risk_level for event in events
              if event.risk_level in _RISK_RANK]
    if not levels:
        return None
    return max(levels, key=lambda level: _RISK_RANK[level])


def _chain_bounds(members: list[ChainMember]) -> tuple[str, str]:
    ordered = sorted(members, key=lambda item: (_ts(item.event.observed_at),
                                                item.event.event_id))
    return ordered[0].event.observed_at, ordered[-1].event.observed_at


def _make_chain(entity_id: str | None, scope_key: str | None,
                members: list[ChainMember], *,
                trigger: ChainEvent | None,
                link_confidence: str) -> BehaviorChain:
    members = sorted(members, key=lambda item: (
        _ts(item.event.observed_at), item.event.event_id))
    ordered_members = tuple(
        ChainMember(event=member.event, role=member.role, ordinal=index)
        for index, member in enumerate(members))
    events = [member.event for member in ordered_members]
    carriers = [member.event for member in ordered_members
                if member.role is ChainEventRole.CARRIER]
    effects: list[ChainEffect] = []
    effect_targets: dict[tuple[str, str, str], list[str]] = {}
    for member in ordered_members:
        event = member.event
        if member.role is ChainEventRole.TRIGGER:
            continue
        if _is_hook_result(event):
            continue
        if event.resource_domain is ResourceDomain.OTHER:
            continue
        if (member.role is ChainEventRole.CARRIER
                and event.resource_domain is ResourceDomain.FILE
                and event.action is ActionVerb.EXEC):
            continue
        triple = (event.mechanism.value, event.resource_domain.value,
                  event.resource_kind.value)
        target = _short_target(event)
        bucket = effect_targets.setdefault(triple, [])
        if target and target not in bucket and len(bucket) < 20:
            bucket.append(target)
    for triple, targets in effect_targets.items():
        effects.append(ChainEffect(
            mechanism=Mechanism(triple[0]),
            resource_domain=ResourceDomain(triple[1]),
            resource_kind=ResourceKind(triple[2]),
            targets=tuple(targets)))
    if not effects and trigger is not None \
            and trigger.resource_domain is not ResourceDomain.OTHER:
        target = _short_target(trigger)
        effects.append(ChainEffect(
            mechanism=trigger.mechanism,
            resource_domain=trigger.resource_domain,
            resource_kind=trigger.resource_kind,
            targets=(target,) if target else ()))

    effect_events = [
        member.event for member in ordered_members
        if member.role is not ChainEventRole.TRIGGER
        and not _is_hook_result(member.event)
        and member.event.resource_domain is not ResourceDomain.OTHER
        and not (member.role is ChainEventRole.CARRIER
                 and member.event.resource_domain is ResourceDomain.FILE
                 and member.event.action is ActionVerb.EXEC)
    ]
    if not effect_events and trigger is not None:
        effect_events = [trigger]

    if trigger is not None:
        entry = _hook_entry_mechanism(trigger)
    elif events:
        entry = events[0].mechanism
    else:
        entry = Mechanism.UNKNOWN
    if effect_events:
        primary = max(
            {ev.mechanism for ev in effect_events},
            key=lambda item: (sum(1 for ev in effect_events if ev.mechanism is item),
                              -list(Mechanism).index(item)))
    elif carriers:
        primary = carriers[0].mechanism
    else:
        primary = entry

    if carriers:
        selected = sorted(carriers, key=lambda item: (
            0 if item.mechanism is primary else 1,
            0 if item.operation == "SCRIPT_EXEC" else 1,
            _ts(item.observed_at), item.event_id))[0]
        carrier = _safe_carrier(selected)
    elif trigger is not None:
        carrier = _trigger_carrier(trigger)
    elif events:
        carrier = _safe_carrier(events[0])
    else:
        carrier = "行为"

    phrases: list[str] = []
    for event in effect_events:
        phrase = _phrase(event)
        if phrase and phrase not in phrases:
            phrases.append(phrase)
        if len(phrases) >= 3:
            break
    mechanism_label = _MECHANISM_LABELS.get(primary, "行为")
    carrier_label = "" if carrier in (mechanism_label, "行为") else carrier
    prefix = (f"通过{mechanism_label} {carrier_label}"
              if carrier_label else f"通过{mechanism_label}")
    if phrases:
        summary = f"{prefix}：{'；'.join(phrases)}"
    else:
        summary = prefix

    domains: list[ResourceDomain] = []
    for effect in sorted(effects, key=lambda item: _DOMAIN_ORDER.get(
            item.resource_domain, 99)):
        if effect.resource_domain not in domains:
            domains.append(effect.resource_domain)

    started_at, ended_at = _chain_bounds(list(ordered_members))
    root_event = trigger if trigger is not None else (
        events[0] if events else None)
    root_id = root_event.event_id if root_event is not None else 0
    chain_id = "bc-" + hashlib.sha256(
        f"{entity_id or ''}|{root_id}".encode("utf-8")).hexdigest()[:24]
    blocked = any(
        (event.decision or "") == "deny"
        or (event.execution_status or "") == "blocked_by_hook"
        for event in events)
    if trigger is not None and carriers:
        confidence = "trigger_linked"
    elif trigger is not None:
        confidence = link_confidence
    elif carriers:
        confidence = "process_tree"
    else:
        confidence = link_confidence

    return BehaviorChain(
        chain_id=chain_id, entity_id=entity_id, scope_key=scope_key,
        started_at=started_at, ended_at=ended_at,
        entry_mechanism=entry, primary_mechanism=primary, carrier=carrier,
        resource_domains=tuple(domains), effects=tuple(effects),
        summary=summary[:500], event_count=len(ordered_members),
        has_blocked=blocked, coverage=_coverage(list(ordered_members)),
        link_confidence=confidence, builder_revision=BEHAVIOR_ANALYSIS_REVISION,
        members=ordered_members, risk_level=_highest_risk(events))


def build_chains(events: list[ChainEvent]) -> list[BehaviorChain]:
    """Partition every supplied event into exactly one behavior chain."""
    if not events:
        return []
    ordered = sorted(events, key=lambda item: (item.observed_at, item.event_id))
    hooks = [event for event in ordered if event.source in _HOOK_SOURCES]
    kernel = [event for event in ordered if event.source not in _HOOK_SOURCES]
    triggers = [event for event in hooks if _is_trigger(event)]
    results = [event for event in hooks if not _is_trigger(event)]
    attached_results, leftover_results = _attach_results(triggers, results)

    agent_roots = {f"k:{event.actor_process_key}" for event in triggers
                   if event.actor_process_key}
    instances = _build_instances(kernel)
    _link_parents(instances, agent_roots)
    components = _component_members(instances)
    carriers = [event for instance in instances.values() for event in instance.execs]
    matches, _ambiguous = _match_triggers(triggers, carriers)

    event_to_component: dict[int, str] = {}
    for root, members in components.items():
        for instance in members:
            for event in instance.events:
                event_to_component[event.event_id] = root

    trigger_components: dict[int, set[str]] = {}
    component_triggers: dict[str, set[int]] = {}
    for trigger in triggers:
        for carrier_id in matches.get(trigger.event_id, []):
            root = event_to_component.get(carrier_id)
            if root is None:
                continue
            trigger_components.setdefault(trigger.event_id, set()).add(root)
            component_triggers.setdefault(root, set()).add(trigger.event_id)

    assigned: dict[str, int] = {}
    for root, trigger_ids in component_triggers.items():
        if len(trigger_ids) == 1:
            assigned[root] = next(iter(trigger_ids))

    chains: list[BehaviorChain] = []
    used_events: set[int] = set()

    for trigger in triggers:
        roots = {root for root in trigger_components.get(trigger.event_id, set())
                 if assigned.get(root) == trigger.event_id}
        members: list[ChainMember] = [ChainMember(
            event=trigger, role=ChainEventRole.TRIGGER, ordinal=0)]
        used_events.add(trigger.event_id)
        for result in attached_results.get(trigger.event_id, []):
            members.append(ChainMember(
                event=result, role=ChainEventRole.EFFECT, ordinal=0))
            used_events.add(result.event_id)
        for root in sorted(roots):
            for instance in components.get(root, []):
                for event in instance.events:
                    if event.event_id in used_events:
                        continue
                    members.append(ChainMember(
                        event=event, role=_event_role(event), ordinal=0))
                    used_events.add(event.event_id)
        chains.append(_make_chain(
            trigger.actor_entity_id, trigger.scope_key or None, members,
            trigger=trigger, link_confidence="trigger_only"))

    for root, members_instances in components.items():
        if root in assigned:
            continue
        component_events = [event for instance in members_instances
                            for event in instance.events
                            if event.event_id not in used_events]
        if not component_events:
            continue
        members = [ChainMember(event=event, role=_event_role(event), ordinal=0)
                   for event in component_events]
        used_events.update(event.event_id for event in component_events)
        first = min(component_events, key=lambda item: (
            _ts(item.observed_at), item.event_id))
        chains.append(_make_chain(
            first.actor_entity_id, first.scope_key or None, members,
            trigger=None, link_confidence="process_tree"))

    for event in leftover_results:
        if event.event_id in used_events:
            continue
        used_events.add(event.event_id)
        chains.append(_make_chain(
            event.actor_entity_id, event.scope_key or None,
            [ChainMember(event=event, role=ChainEventRole.EFFECT, ordinal=0)],
            trigger=None, link_confidence="single"))

    for event in ordered:
        if event.event_id in used_events:
            continue
        used_events.add(event.event_id)
        chains.append(_make_chain(
            event.actor_entity_id, event.scope_key or None,
            [ChainMember(event=event, role=_event_role(event), ordinal=0)],
            trigger=None, link_confidence="single"))

    return sorted(chains, key=lambda item: (item.started_at, item.chain_id))
