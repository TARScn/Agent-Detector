"""The shipped Sysmon template must never enable copy-on-delete archiving.

Sysmon event 23 (``<FileDelete>``) saves every matching deleted file under
``<volume>:\\Sysmon`` (the default ``ArchiveDirectory``, no ``-a`` needed).
Event 26 carries the same fields and is what the collector needs, so the
template only enables 26.
"""
from __future__ import annotations

import xml.etree.ElementTree as ElementTree
from pathlib import Path

from agent_detector.domains.monitoring.collectors.host.sysmon import config_snippet

CONFIG_PATH = Path(__file__).resolve().parents[2] / "configs" / "sysmon.xml"


def _root() -> ElementTree.Element:
    return ElementTree.parse(CONFIG_PATH).getroot()


def _tags() -> list[str]:
    return [element.tag for element in _root().iter()]


def test_template_never_enables_file_delete_archiving():
    assert "FileDelete" not in _tags()


def test_delete_detection_keeps_the_documented_scope():
    group = _root().find(".//FileDeleteDetected")
    assert group is not None
    assert {rule.text for rule in group.findall("TargetFilename")} == {
        "C:\\Users\\", "D:\\"}


def test_template_only_enables_the_four_collected_events():
    tags = _tags()
    for tag in ("ProcessCreate", "NetworkConnect", "FileCreate", "FileDeleteDetected"):
        assert tag in tags
    # Recognised by the parser but never persisted: they only churn the channel.
    assert "ProcessTerminate" not in tags
    assert "DnsQuery" not in tags


def test_snippet_recommends_26_and_warns_about_23():
    snippet = config_snippet()
    assert "FileDeleteDetected=26" in snippet
    assert "Never enable FileDelete=23" in snippet
    assert "Sysmon" in snippet
