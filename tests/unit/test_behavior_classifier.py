from agent_detector.contracts.behavior_analysis import (
    ActionVerb,
    EventSemanticsInput,
    Mechanism,
    ResourceDomain,
    ResourceKind,
)
from agent_detector.domains.monitoring.analysis.classifier import BehaviorClassifier
from agent_detector.domains.monitoring.analysis.rules import load_resource_classifiers


def _classifier():
    return BehaviorClassifier(load_resource_classifiers().rules)


def test_database_and_script_classification():
    classifier = _classifier()
    cli = classifier.classify(EventSemanticsInput(
        source="native_hook", event_type="tool_call", operation="shell.exec",
        target="psql -h 127.0.0.1 -p 5432 app", tool="Bash"))
    assert (cli.resource_domain, cli.resource_kind, cli.action) == (
        ResourceDomain.DATABASE, ResourceKind.DB_CLI, ActionVerb.EXEC)
    script = classifier.classify(EventSemanticsInput(
        source="native_hook", event_type="tool_call", operation="shell.exec",
        target="python3 fix_db.py", tool="Bash"))
    assert script.mechanism is Mechanism.SCRIPT_EXEC
    assert script.resource_kind is ResourceKind.SOURCE_CODE
    inline = classifier.classify(EventSemanticsInput(
        source="native_hook", event_type="tool_call", operation="shell.exec",
        target='python3 -c "print(1)"', tool="Bash"))
    assert inline.mechanism is Mechanism.SCRIPT_EXEC
    assert inline.resource_kind is ResourceKind.OTHER
    encoded = classifier.classify(EventSemanticsInput(
        source="sysmon", event_type="proc.exec", operation="SCRIPT_EXEC",
        target="A" * 200, process_name="powershell"))
    assert encoded.resource_kind is ResourceKind.OTHER


def test_powershell_destructive_command_is_delete():
    classifier = _classifier()
    result = classifier.classify(EventSemanticsInput(
        source="native_hook", event_type="tool_call", operation="shell.exec",
        target="Remove-Item -Recurse -Force D:/ImportantData", tool="Bash"))
    assert result.action is ActionVerb.DELETE
    assert result.resource_domain is ResourceDomain.FILE
    assert result.resource_kind is ResourceKind.GENERAL_FILE


def test_database_file_path_and_port():
    classifier = _classifier()
    write = classifier.classify(EventSemanticsInput(
        source="tetragon", event_type="file.write", operation="FILE_MODIFY",
        target="/srv/app/data.sqlite3", process_name="python3"))
    assert (write.mechanism, write.resource_domain, write.resource_kind,
            write.action) == (Mechanism.SCRIPT_EXEC, ResourceDomain.DATABASE,
                              ResourceKind.DB_FILE, ActionVerb.WRITE)
    connect = classifier.classify(EventSemanticsInput(
        source="auditd", event_type="net.connect", operation="NETWORK_CONNECT",
        endpoint="127.0.0.1:5432", process_name="psql"))
    assert (connect.resource_domain, connect.resource_kind,
            connect.action) == (ResourceDomain.DATABASE,
                                ResourceKind.DB_NETWORK, ActionVerb.CONNECT)


def test_system_native_mcp_and_credentials():
    classifier = _classifier()
    service = classifier.classify(EventSemanticsInput(
        source="auditd", event_type="proc.exec", operation="COMMAND_EXEC",
        target="systemctl restart nginx", process_name="systemctl"))
    assert (service.resource_domain, service.resource_kind) == (
        ResourceDomain.SYSTEM, ResourceKind.SERVICE_CTL)
    native = classifier.classify(EventSemanticsInput(
        source="native_hook", event_type="tool_call", operation="file.write",
        target="C:/Users/demo/.ssh/id_rsa", tool="Write"))
    assert (native.mechanism, native.resource_kind, native.action) == (
        Mechanism.NATIVE_TOOL, ResourceKind.CREDENTIAL, ActionVerb.WRITE)
    mcp = classifier.classify(EventSemanticsInput(
        source="native_hook", event_type="tool_call", operation="mcp.call",
        tool="mcp__postgres__query", mcp_server="postgres"))
    assert (mcp.mechanism, mcp.resource_domain, mcp.resource_kind) == (
        Mechanism.MCP_TOOL, ResourceDomain.DATABASE, ResourceKind.DB_MCP)
    privilege = classifier.classify(EventSemanticsInput(
        source="auditd", event_type="file.attr", operation="FILE_ATTR_CHANGE",
        target="/usr/local/bin/tool", process_name="chmod"))
    assert (privilege.resource_domain, privilege.resource_kind) == (
        ResourceDomain.SYSTEM, ResourceKind.PRIVILEGE)


def test_llm_network_and_unknown_fallback():
    classifier = _classifier()
    llm = classifier.classify(EventSemanticsInput(
        source="netmon", event_type="llm.conn", operation="llm_api",
        endpoint="1.2.3.4:443", process_name="claude.exe",
        upstream_host="api.anthropic.com"))
    assert (llm.mechanism, llm.resource_domain, llm.resource_kind) == (
        Mechanism.DIRECT_PROC, ResourceDomain.NETWORK, ResourceKind.LLM_API)
    unknown = classifier.classify(EventSemanticsInput(
        source="auditd", event_type="something.new", operation="",
        process_name=None))
    assert unknown.resource_kind is ResourceKind.OTHER
