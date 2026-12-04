"""Console MCP view: status, protocol identity and poisoning flags."""
from __future__ import annotations

import json

from sqlalchemy.orm import Session

from agent_detector.infra.db.tables import (EntityAttributeRow, McpConfigRefRow,
                                           McpToolSnapshotRow)


def test_agent_mcp_exposes_protocol_and_tool_flags(client, engine):
    with Session(engine) as session:
        session.add(EntityAttributeRow(entity_id="ent-1",
                                       agent_type="claude_code",
                                       name="Claude Code"))
        session.add(McpConfigRefRow(
            ref_id="ref-1", entity_id="ent-1", client="claude_code",
            server_name="fs", scope="user", config_path="p",
            transport="http", endpoint="http://127.0.0.1:9/mcp",
            probe_status="verified", protocol_version="2026-07-28",
            server_info="modern 2.0", run_status="correlated"))
        session.add(McpToolSnapshotRow(
            ref_id="ref-1", tool_name="fs_read", desc_hash="h1",
            schema_hash="s1", hidden_chars=1,
            injection_json='{"ignore_instructions": 1}', hash_version=2))
        session.commit()

    response = client.get("/api/v1/agents/ent-1/mcp")
    assert response.status_code == 200
    item = response.json()["items"][0]
    assert item["probe_status"] == "verified"
    assert item["protocol_version"] == "2026-07-28"
    assert item["server_info"] == "modern 2.0"
    assert item["tools"][0]["poisoned"] is True
    assert item["tools"][0]["injection_indicators"] == {
        "ignore_instructions": 1}
    assert "description" not in item["tools"][0]
    payload = json.dumps(item)
    assert "args" not in payload and "environment" not in payload
