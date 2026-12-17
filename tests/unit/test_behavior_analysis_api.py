from datetime import datetime, timedelta, timezone

from agent_detector.application.runtime.behavior_analysis import rebuild_entity_chains
from agent_detector.application.runtime.classification import backfill_classifications
from agent_detector.infra.db.tables import BehaviorEventRow


def _row(observed_at, *, source, event_type, operation, target=None,
         endpoint="", process_name=None, actor_process_key=None,
         parent_process_key=None, pid=None, ppid=None, tool=None,
         entity="agent-1", scope="scope-1", session=None, decision="audit",
         execution_status="succeeded"):
    return BehaviorEventRow(
        observed_at=observed_at, source=source, agent_label="claude",
        asset_id=entity, actor_asset_id=entity, actor_entity_id=entity,
        actor_process_key=actor_process_key,
        parent_process_key=parent_process_key, scope_key=scope,
        source_event_uid=f"{source}-{pid}-{observed_at}-{event_type}",
        flow_id=f"{source}-{pid}-{observed_at}",
        upstream_host="", protocol="SYS", event_type=event_type,
        operation=operation, confidence="high", endpoint=endpoint,
        target=target, pid=pid, ppid=ppid, process_name=process_name,
        tool=tool, session_id=session, result="success", risk_level=None,
        decision=decision,
        execution_status=execution_status, evidence_json="[]")


def _seed(services):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    t0 = (now - timedelta(seconds=10)).isoformat()
    t1 = (now - timedelta(seconds=9)).isoformat()
    t2 = (now - timedelta(seconds=8)).isoformat()
    t3 = (now - timedelta(seconds=7)).isoformat()
    with services.session() as session:
        session.add_all([
            _row(t0, source="native_hook", event_type="tool_call",
                 operation="shell.exec", target="python3 fix_db.py",
                 tool="Bash", pid=100, actor_process_key="agent",
                 session="s1"),
            _row(t0, source="tetragon", event_type="proc.exec",
                 operation="SCRIPT_EXEC", target="fix_db.py",
                 process_name="python3", actor_process_key="py-key",
                 parent_process_key="agent", pid=501, ppid=100),
            _row(t1, source="tetragon", event_type="file.write",
                 operation="FILE_MODIFY", target="/srv/app/data.sqlite3",
                 process_name="python3", actor_process_key="py-key",
                 parent_process_key="agent", pid=501, ppid=100),
            _row(t2, source="tetragon", event_type="net.connect",
                 operation="NETWORK_CONNECT", endpoint="127.0.0.1:5432",
                 process_name="python3", actor_process_key="py-key",
                 parent_process_key="agent", pid=501, ppid=100),
            _row(t3, source="native_hook", event_type="tool_result",
                 operation="post.tool_use", target="fix_db.py", tool="Bash",
                 pid=100, actor_process_key="agent", session="s1"),
        ])
        session.commit()


def test_backfill_chain_api_and_idempotent_rebuild(services, client):
    _seed(services)
    assert backfill_classifications(services.engine) == 5
    assert backfill_classifications(services.engine) == 0
    assert rebuild_entity_chains(services.engine, "agent-1") == 1

    profile = client.get(
        "/api/v1/agents/agent-1/behavior-profile?window=7d").json()
    assert profile["chain_count"] == 1
    assert profile["coverage"]["state"] == "kernel_observed"
    cells = {(item["mechanism"], item["resource_domain"]): item
             for item in profile["matrix"]}
    assert cells[("script_exec", "database")]["chain_count"] == 1
    assert cells[("script_exec", "database")]["target_count"] == 2

    listing = client.get(
        "/api/v1/agents/agent-1/behavior-chains"
        "?window=7d&mechanism=script_exec&domain=database").json()
    assert listing["total"] == 1
    chain = listing["items"][0]
    assert chain["link_confidence"] == "trigger_linked"
    assert "data.sqlite3" in chain["summary"]

    detail = client.get(f"/api/v1/behavior-chains/{chain['chain_id']}").json()
    assert len(detail["steps"]) == 5
    assert {step["role"] for step in detail["steps"]} == {
        "trigger", "carrier", "effect"}

    # Reading the profile again must not duplicate chains.
    again = client.get(
        "/api/v1/agents/agent-1/behavior-profile?window=7d").json()
    assert again["chain_count"] == 1

    overview = client.get("/api/v1/behavior/overview?window=7d").json()
    assert overview["chain_count"] == 1


def test_invalid_filters_are_rejected(services, client):
    bad = client.get(
        "/api/v1/agents/agent-1/behavior-chains?mechanism=bogus")
    assert bad.status_code == 422
    bad_window = client.get(
        "/api/v1/agents/agent-1/behavior-profile?window=1y")
    assert bad_window.status_code == 422
