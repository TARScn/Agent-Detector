"""Detectors are assembled from declarative YAML rules (fingerprints/rules/).

Adding detection targets means editing rule data — a new client rule file in
the rules directory (or an AGENT_DETECTOR_RULES_DIR override) — never touching
the scan service or this module.
"""
from agent_detector.domains.discovery.scanner.registry import Detector
from agent_detector.domains.discovery.fingerprints.engine import ClientRuleDetector
from agent_detector.domains.discovery.fingerprints.loader import load_rules


def build_detectors() -> list[Detector]:
    loaded = load_rules()
    return [ClientRuleDetector(rule) for rule in loaded.client_rules]
