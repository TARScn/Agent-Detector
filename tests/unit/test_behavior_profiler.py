from agent_detector.domains.monitoring.analysis.profiler import (
    ProfileChain,
    build_profile,
    coverage_summary,
)


def _chain(chain_id, *, effects, coverage="kernel_observed", blocked=False,
           carrier="python3 fix_db.py", mechanism="script_exec"):
    return ProfileChain(
        chain_id=chain_id, entity_id="agent-1",
        started_at="2026-12-15T12:00:00+00:00",
        entry_mechanism="terminal_cmd", primary_mechanism=mechanism,
        carrier=carrier, resource_domains=tuple(sorted({e[1] for e in effects})),
        effects=tuple(effects), has_blocked=blocked, coverage=coverage,
        link_confidence="trigger_linked", summary="summary", event_count=3)


def test_profile_counts_distinct_chains_and_targets():
    chains = [
        _chain("c1", effects=[("script_exec", "database", "db_file",
                              ("data.sqlite3",))]),
        _chain("c2", effects=[("script_exec", "database", "db_file",
                              ("data.sqlite3",))], blocked=True),
        _chain("c3", effects=[("script_exec", "database", "db_network",
                              ("127.0.0.1:5432",))]),
    ]
    profile = build_profile(chains)
    cell = next(item for item in profile["matrix"]
                if item["mechanism"] == "script_exec"
                and item["resource_domain"] == "database")
    assert cell["chain_count"] == 3
    assert cell["blocked_count"] == 1
    assert cell["target_count"] == 2
    assert profile["top_carriers"][0]["chain_count"] == 3


def test_insights_are_observable_patterns_with_thresholds():
    file_effects = [("script_exec", "file", "source_code", ("a.py",))]
    one = build_profile([_chain("c1", effects=file_effects)])
    assert "SHELL_FILE_IO" not in {item["code"] for item in one["insights"]}
    two = build_profile([
        _chain("c1", effects=file_effects),
        _chain("c2", effects=file_effects),
    ])
    codes = {item["code"] for item in two["insights"]}
    assert "SHELL_FILE_IO" in codes
    db = build_profile([
        _chain("c1", effects=[("script_exec", "database", "db_file",
                               ("data.sqlite3",))]),
        _chain("c2", effects=[("script_exec", "database", "db_file",
                               ("data.sqlite3",))]),
    ])
    db_insight = next(item for item in db["insights"]
                      if item["code"] == "SCRIPT_DB_ACCESS")
    assert db_insight["chain_count"] == 2
    assert db_insight["chain_ids"] == ["c1", "c2"]


def test_network_followup_requires_kernel_coverage():
    effects = [
        ("script_exec", "network", "general_net", ("example.com",)),
        ("script_exec", "file", "temp", ("payload.bin",)),
    ]
    kernel = build_profile([_chain("c1", effects=effects)])
    hook = build_profile([_chain("c2", effects=effects, coverage="hook_only")])
    assert "NETWORK_EXEC_SEQUENCE" in {i["code"] for i in kernel["insights"]}
    assert "NETWORK_EXEC_SEQUENCE" not in {i["code"] for i in hook["insights"]}


def test_coverage_summary_keeps_hook_only_distinct():
    summary = coverage_summary([
        _chain("c1", effects=[], coverage="hook_only"),
    ])
    assert summary["state"] == "hook_only"
    mixed = coverage_summary([
        _chain("c1", effects=[], coverage="hook_only"),
        _chain("c2", effects=[], coverage="mixed"),
    ])
    assert mixed["state"] == "kernel_observed"
