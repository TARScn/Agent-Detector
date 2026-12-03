"""Rule loader tests: framework rules parse, bad files are isolated errors,
and external rule directories override packaged rules by id.

Named products live in Agent Manifests now; a legacy ``client_rule`` file is
rejected with an explicit error instead of being silently ignored.
"""
import yaml

from agent_detector.domains.discovery.fingerprints.loader import load_rules


def test_packaged_framework_rules_load_cleanly():
    loaded = load_rules()
    assert loaded.errors == []
    assert {"langchain", "langgraph", "langflow", "crewai", "autogen"} <= {
        rule.id for rule in loaded.framework_rules}


def test_broken_rule_file_is_isolated(tmp_path):
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "broken.yaml").write_text("kind: framework_rule\nid: [unclosed",
                                           encoding="utf-8")
    (rules_dir / "unknown_kind.yaml").write_text("kind: mystery\n", encoding="utf-8")
    (rules_dir / "bad_framework.yaml").write_text(
        yaml.safe_dump({"kind": "framework_rule", "id": "x", "name": "X",
                        "dependencies": "nope"}),
        encoding="utf-8")
    loaded = load_rules(extra_dir=rules_dir)
    assert len(loaded.errors) == 3
    assert len(loaded.framework_rules) >= 5  # packaged set still intact


def test_client_rule_files_are_rejected_with_a_pointer(tmp_path):
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "legacy.yaml").write_text(
        yaml.safe_dump({"kind": "client_rule", "id": "legacy",
                        "name": "Legacy", "asset_type": "AGENT_CLIENT"}),
        encoding="utf-8")
    loaded = load_rules(extra_dir=rules_dir)
    assert loaded.framework_rules
    assert any("Agent Manifest" in error.error for error in loaded.errors)


def test_external_dir_overrides_packaged_framework_rule_by_id(tmp_path):
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    override = {
        "kind": "framework_rule",
        "id": "langchain",
        "name": "LangChain (site override)",
        "dependencies": {"any": ["langchain"]},
    }
    (rules_dir / "langchain.yaml").write_text(yaml.safe_dump(override),
                                              encoding="utf-8")
    loaded = load_rules(extra_dir=rules_dir)
    langchain = [rule for rule in loaded.framework_rules
                 if rule.id == "langchain"]
    assert len(langchain) == 1  # overridden, not duplicated
    assert langchain[0].name == "LangChain (site override)"