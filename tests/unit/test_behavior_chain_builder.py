from agent_detector.contracts.behavior_analysis import (
    ActionVerb,
    ChainEvent,
    ChainEventRole,
    CoverageState,
    Mechanism,
    ResourceDomain,
    ResourceKind,
)
from agent_detector.domains.monitoring.analysis.chain_builder import build_chains


def _event(event_id, observed_at, *, source="tetragon", event_type="",
           operation="", target=None, endpoint="", process_name=None,
           actor_process_key=None, parent_process_key=None, pid=None, ppid=None,
           mechanism=Mechanism.UNKNOWN, domain=ResourceDomain.OTHER,
           kind=ResourceKind.OTHER, action=ActionVerb.UNKNOWN, tool=None,
           entity="agent-1", scope="scope-1", session=None, decision="audit",
           risk_level=None):
    return ChainEvent(
        event_id=event_id, observed_at=observed_at, source=source,
        event_type=event_type, operation=operation, target=target,
        endpoint=endpoint, process_name=process_name, tool=tool,
        mcp_server="postgres" if tool and "postgres" in tool else None,
        upstream_host="", actor_entity_id=entity, scope_key=scope,
        actor_process_key=actor_process_key,
        parent_process_key=parent_process_key, pid=pid, ppid=ppid,
        container_id=None, session_id=session, decision=decision,
        execution_status="succeeded", evidence=(),
        mechanism=mechanism, resource_domain=domain, resource_kind=kind,
        action=action, risk_level=risk_level)


def _python_scenario():
    return [
        _event(1, "2026-12-15T12:00:00+00:00", source="native_hook",
               event_type="tool_call", operation="shell.exec",
               target="python3 fix_db.py", tool="Bash", pid=100,
               actor_process_key="agent", session="s1",
               mechanism=Mechanism.SCRIPT_EXEC, domain=ResourceDomain.FILE,
               kind=ResourceKind.SOURCE_CODE, action=ActionVerb.EXEC),
        _event(2, "2026-12-15T12:00:00+00:00", event_type="proc.exec",
               operation="COMMAND_EXEC", target="bash -c",
               process_name="bash", pid=500, ppid=100,
               actor_process_key="bash-key", parent_process_key="agent",
               mechanism=Mechanism.TERMINAL_CMD, action=ActionVerb.EXEC),
        _event(3, "2026-12-15T12:00:01+00:00", event_type="proc.exec",
               operation="SCRIPT_EXEC", target="fix_db.py",
               process_name="python3", pid=501, ppid=500,
               actor_process_key="py-key", parent_process_key="bash-key",
               mechanism=Mechanism.SCRIPT_EXEC,
               domain=ResourceDomain.FILE, kind=ResourceKind.SOURCE_CODE,
               action=ActionVerb.EXEC),
        _event(4, "2026-12-15T12:00:02+00:00", event_type="file.write",
               operation="FILE_MODIFY", target="/srv/app/data.sqlite3",
               process_name="python3", pid=501, ppid=500,
               actor_process_key="py-key", parent_process_key="bash-key",
               mechanism=Mechanism.SCRIPT_EXEC,
               domain=ResourceDomain.DATABASE, kind=ResourceKind.DB_FILE,
               action=ActionVerb.WRITE),
        _event(5, "2026-12-15T12:00:03+00:00", event_type="net.connect",
               operation="NETWORK_CONNECT", endpoint="127.0.0.1:5432",
               process_name="python3", pid=501, ppid=500,
               actor_process_key="py-key", parent_process_key="bash-key",
               mechanism=Mechanism.SCRIPT_EXEC,
               domain=ResourceDomain.DATABASE, kind=ResourceKind.DB_NETWORK,
               action=ActionVerb.CONNECT),
    ]


def test_hook_script_effects_merge_into_one_chain():
    chains = build_chains(_python_scenario())
    assert len(chains) == 1
    chain = chains[0]
    assert chain.entry_mechanism is Mechanism.TERMINAL_CMD
    assert chain.primary_mechanism is Mechanism.SCRIPT_EXEC
    assert chain.link_confidence == "trigger_linked"
    assert chain.coverage is CoverageState.MIXED
    assert chain.carrier == "python3 fix_db.py"
    assert "data.sqlite3" in chain.summary
    assert "127.0.0.1:5432" in chain.summary
    assert {(e.resource_domain, e.resource_kind) for e in chain.effects} >= {
        (ResourceDomain.DATABASE, ResourceKind.DB_FILE),
        (ResourceDomain.DATABASE, ResourceKind.DB_NETWORK),
    }
    roles = {m.event.event_id: m.role for m in chain.members}
    assert roles[1] is ChainEventRole.TRIGGER
    assert roles[3] is ChainEventRole.CARRIER
    assert roles[4] is ChainEventRole.EFFECT


def test_hook_only_chain_is_marked_hook_only():
    chains = build_chains([_event(
        1, "2026-12-15T12:00:00+00:00", source="native_hook",
        event_type="tool_call", operation="shell.exec",
        target="psql -h 127.0.0.1 app", tool="Bash",
        mechanism=Mechanism.TERMINAL_CMD, domain=ResourceDomain.DATABASE,
        kind=ResourceKind.DB_CLI, action=ActionVerb.EXEC)])
    assert len(chains) == 1
    assert chains[0].coverage is CoverageState.HOOK_ONLY
    assert chains[0].link_confidence == "trigger_only"
    assert chains[0].entry_mechanism is Mechanism.TERMINAL_CMD


def test_concurrent_identical_commands_are_not_merged():
    first = _event(
        1, "2026-12-15T12:00:00+00:00", source="native_hook",
        event_type="tool_call", operation="shell.exec",
        target="python3 fix_db.py", tool="Bash", pid=100,
        actor_process_key="agent", session="s1", mechanism=Mechanism.SCRIPT_EXEC,
        domain=ResourceDomain.FILE, kind=ResourceKind.SOURCE_CODE,
        action=ActionVerb.EXEC)
    second = _event(
        2, "2026-12-15T12:00:00+00:00", source="native_hook",
        event_type="tool_call", operation="shell.exec",
        target="python3 fix_db.py", tool="Bash", pid=100,
        actor_process_key="agent", session="s2", mechanism=Mechanism.SCRIPT_EXEC,
        domain=ResourceDomain.FILE, kind=ResourceKind.SOURCE_CODE,
        action=ActionVerb.EXEC)
    carrier = _event(
        3, "2026-12-15T12:00:01+00:00", event_type="proc.exec",
        operation="SCRIPT_EXEC", target="fix_db.py", process_name="python3",
        pid=501, actor_process_key="py-key", mechanism=Mechanism.SCRIPT_EXEC,
        domain=ResourceDomain.FILE, kind=ResourceKind.SOURCE_CODE,
        action=ActionVerb.EXEC)
    chains = build_chains([first, second, carrier])
    assert len(chains) == 3
    assert all(chain.link_confidence != "trigger_linked" for chain in chains)


def test_delayed_start_and_cross_scope_exclusion():
    trigger = _python_scenario()[0]
    delayed = _event(
        3, "2026-12-15T12:00:20+00:00", event_type="proc.exec",
        operation="SCRIPT_EXEC", target="fix_db.py", process_name="python3",
        pid=501, actor_process_key="py-key", mechanism=Mechanism.SCRIPT_EXEC,
        domain=ResourceDomain.FILE, kind=ResourceKind.SOURCE_CODE,
        action=ActionVerb.EXEC)
    assert build_chains([trigger, delayed])[0].link_confidence == "trigger_linked"
    other_scope = _event(
        3, "2026-12-15T12:00:01+00:00", event_type="proc.exec",
        operation="SCRIPT_EXEC", target="fix_db.py", process_name="python3",
        pid=501, actor_process_key="py-key", scope="other-host",
        mechanism=Mechanism.SCRIPT_EXEC, domain=ResourceDomain.FILE,
        kind=ResourceKind.SOURCE_CODE, action=ActionVerb.EXEC)
    assert len(build_chains([trigger, other_scope])) == 2


def test_chain_keeps_highest_risk_and_blocked_state():
    chain = build_chains([_event(
        1, "2026-12-15T12:00:00+00:00", source="native_hook",
        event_type="tool_call", operation="file.read",
        target="C:/Users/demo/.ssh/id_rsa", tool="Read",
        mechanism=Mechanism.NATIVE_TOOL, domain=ResourceDomain.FILE,
        kind=ResourceKind.CREDENTIAL, action=ActionVerb.READ,
        decision="deny", risk_level="critical")])[0]
    assert chain.has_blocked is True
    assert chain.risk_level == "critical"


def test_long_encoded_command_is_not_echoed_in_carrier_or_summary():
    encoded = "powershell " + "A" * 200
    chains = build_chains([_event(
        1, "2026-12-15T12:00:00+00:00", event_type="proc.exec",
        operation="SCRIPT_EXEC", target=encoded, process_name="powershell",
        actor_process_key="ps-key", mechanism=Mechanism.SCRIPT_EXEC,
        domain=ResourceDomain.FILE, kind=ResourceKind.GENERAL_FILE,
        action=ActionVerb.EXEC)])
    assert len(chains) == 1
    assert chains[0].carrier == "powershell"
    assert "AAAAAAAA" not in chains[0].summary


def test_process_tree_without_hook_and_threaded_effect():
    parent = _event(
        10, "2026-12-15T12:00:00+00:00", event_type="proc.exec",
        operation="SCRIPT_EXEC", target="run.sh", process_name="bash",
        pid=700, actor_process_key="shell-key", mechanism=Mechanism.SCRIPT_EXEC,
        domain=ResourceDomain.FILE, kind=ResourceKind.SOURCE_CODE,
        action=ActionVerb.EXEC)
    child = _event(
        11, "2026-12-15T12:00:02+00:00", event_type="file.write",
        operation="FILE_MODIFY", target="/etc/hosts", process_name="bash",
        pid=700, actor_process_key="shell-key",
        mechanism=Mechanism.SCRIPT_EXEC, domain=ResourceDomain.FILE,
        kind=ResourceKind.CONFIG, action=ActionVerb.WRITE)
    chains = build_chains([parent, child])
    assert len(chains) == 1
    assert chains[0].link_confidence == "process_tree"
    assert chains[0].coverage is CoverageState.KERNEL_OBSERVED
    assert "run.sh" in chains[0].summary
