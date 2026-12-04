"""Container re-confirmation verdict matrix (pure)."""
from __future__ import annotations

from agent_detector.domains.coverage.reconfirm import (ABSENT, UNVERIFIED,
                                               reconfirm_container)


def test_incomplete_enumeration_is_unverified():
    result = reconfirm_container("c1", engine_complete=False,
                                 containers_seen=(), candidates_seen=(),
                                 deep_scan_status=None)
    assert result.verdict == UNVERIFIED


def test_container_missing_from_complete_enumeration_is_absent():
    result = reconfirm_container("c1", engine_complete=True,
                                 containers_seen={"c2"}, candidates_seen={"c2"},
                                 deep_scan_status=None)
    assert result.verdict == ABSENT


def test_present_but_not_deep_scanned_is_unverified():
    result = reconfirm_container("c1", engine_complete=True,
                                 containers_seen={"c1"}, candidates_seen=set(),
                                 deep_scan_status=None)
    assert result.verdict == UNVERIFIED


def test_complete_deep_scan_without_asset_is_absent():
    result = reconfirm_container("c1", engine_complete=True,
                                 containers_seen={"c1"}, candidates_seen={"c1"},
                                 deep_scan_status="COMPLETE")
    assert result.verdict == ABSENT


def test_incomplete_deep_scan_is_unverified():
    result = reconfirm_container("c1", engine_complete=True,
                                 containers_seen={"c1"}, candidates_seen={"c1"},
                                 deep_scan_status="PARTIAL")
    assert result.verdict == UNVERIFIED
